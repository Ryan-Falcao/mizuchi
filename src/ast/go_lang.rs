use std::collections::HashMap;

use tree_sitter::{Node, Parser};

use crate::ast::{FileAnalysis, ImportInfo, LangAdapter, RouteInfo, SideEffects, SymbolInfo};
use crate::core::{contains_icase, fnv1a_update, FNV1A_OFFSET_BASIS};

pub struct GoAdapter;

struct GoRouterGroup {
    prefix: String,
    auth_summary: Option<String>,
}

struct GoWalkCtx<'a> {
    src: &'a str,
    out: &'a mut FileAnalysis,
    /// Maps router/group variable name (e.g. `"r"`, `"admin"`) to accumulated prefix & auth guard.
    router_groups: HashMap<String, GoRouterGroup>,
    /// Maps local function names to detected inline auth guard summary.
    fn_auth_guards: HashMap<String, String>,
    /// Pending routes whose named handler may be defined later in the file.
    pending_routes: Vec<RouteInfo>,
}

fn node_text<'a>(node: Node<'_>, src: &'a str) -> &'a str {
    let start = node.start_byte();
    let end = node.end_byte();
    src.get(start..end).unwrap_or("")
}

fn normalize_go_sig(raw: &str) -> String {
    let bytes = raw.as_bytes();
    let mut buf = String::with_capacity(raw.len());
    let mut i = 0;
    let mut in_string = false;
    let mut quote = b'\0';
    let mut in_line_comment = false;
    let mut in_block_comment = false;

    while i < bytes.len() {
        let b = bytes[i];
        let next = if i + 1 < bytes.len() { bytes[i + 1] } else { 0 };

        if in_line_comment {
            if b == b'\n' {
                in_line_comment = false;
            }
            i += 1;
            continue;
        }
        if in_block_comment {
            if b == b'*' && next == b'/' {
                in_block_comment = false;
                i += 2;
            } else {
                i += 1;
            }
            continue;
        }
        if in_string {
            buf.push(b as char);
            if quote != b'`' && b == b'\\' && i + 1 < bytes.len() {
                i += 1;
                buf.push(bytes[i] as char);
            } else if b == quote {
                in_string = false;
            }
            i += 1;
            continue;
        }
        if b == b'/' && next == b'/' {
            in_line_comment = true;
            i += 2;
            continue;
        }
        if b == b'/' && next == b'*' {
            in_block_comment = true;
            i += 2;
            continue;
        }
        if b == b'"' || b == b'`' || b == b'\'' {
            in_string = true;
            quote = b;
            buf.push(b as char);
            i += 1;
            continue;
        }
        if b.is_ascii_whitespace() {
            i += 1;
            continue;
        }
        if b == b',' {
            let mut j = i + 1;
            while j < bytes.len() && bytes[j].is_ascii_whitespace() {
                j += 1;
            }
            if j < bytes.len() && matches!(bytes[j], b')' | b']' | b'}') {
                i += 1;
                continue;
            }
        }
        let rest = &raw[i..];
        let ch = rest.chars().next().unwrap();
        buf.push(ch);
        i += ch.len_utf8();
    }

    buf
}

fn hash_go_ast_node(node: Node<'_>, src: &str, mut h: u64) -> u64 {
    let kind = node.kind();
    if kind == "comment" {
        return h;
    }
    if !node.is_named() && matches!(kind, "\n" | "," | ";") {
        return h;
    }

    h = fnv1a_update(h, kind.as_bytes());
    h = fnv1a_update(h, b"|");

    let child_count = node.child_count();
    if child_count == 0 {
        let txt = node_text(node, src).trim();
        h = fnv1a_update(h, txt.as_bytes());
        h = fnv1a_update(h, b";");
        return h;
    }

    for i in 0..child_count {
        if let Some(child) = node.child(i) {
            h = hash_go_ast_node(child, src, h);
        }
    }
    h = fnv1a_update(h, b")");
    h
}

/// Converts `"internal/services/billing.go"` -> `"internal/services"`.
fn path_to_module(path: &str) -> String {
    let norm = path.replace('\\', "/");
    match norm.rsplit_once('/') {
        Some((dir, _)) if !dir.is_empty() => dir.to_string(),
        _ => ".".to_string(),
    }
}

fn is_go_exported(name: &str) -> bool {
    name.chars()
        .next()
        .map(|c| c.is_ascii_uppercase())
        .unwrap_or(false)
}

fn go_looks_like_auth_keyword(text: &str) -> bool {
    const AUTH_TERMS: &[&str] = &[
        "auth",
        "login",
        "admin",
        "perm",
        "role",
        "jwt",
        "claims",
        "token",
        "guard",
        "security",
        "session",
        "currentuser",
        "current_user",
        "verify",
        "require",
        "protect",
        "oauth",
        "bearer",
        "rbac",
        "acl",
        "apikey",
        "api_key",
    ];
    AUTH_TERMS.iter().any(|t| contains_icase(text, t))
}

fn add_unique_name(vec: &mut Vec<String>, name: &str) {
    if name.is_empty() {
        return;
    }
    if !vec.iter().any(|existing| existing == name) {
        vec.push(name.to_string());
    }
}

fn unquote_go_str(raw: &str) -> String {
    let t = raw.trim();
    if t.len() >= 2
        && ((t.starts_with('"') && t.ends_with('"')) || (t.starts_with('`') && t.ends_with('`')))
    {
        t[1..t.len() - 1].to_string()
    } else {
        t.to_string()
    }
}

fn join_url_paths(prefix: &str, sub: &str) -> String {
    let p = prefix.trim_matches('/');
    let s = sub.trim_matches('/');
    match (p.is_empty(), s.is_empty()) {
        (true, true) => "/".to_string(),
        (true, false) => format!("/{s}"),
        (false, true) => format!("/{p}"),
        (false, false) => format!("/{p}/{s}"),
    }
}

fn classify_go_call_side_effect(callee: &str) -> SideEffects {
    let mut flags = SideEffects::NONE;

    // Shell / process execution
    if matches!(
        callee,
        "exec.Command" | "exec.CommandContext" | "syscall.Exec" | "os.StartProcess"
    ) {
        flags |= SideEffects::SHELL_EXEC;
    }

    // Network
    if matches!(
        callee,
        "http.Get"
            | "http.Post"
            | "http.PostForm"
            | "http.Head"
            | "http.Do"
            | "http.NewRequest"
            | "http.NewRequestWithContext"
            | "net.Dial"
            | "net.DialTimeout"
    ) || callee.ends_with(".Do")
    {
        flags |= SideEffects::NETWORK;
    }

    // Database
    if callee.starts_with("sql.")
        || callee.starts_with("sqlx.")
        || callee.starts_with("gorm.")
        || callee.ends_with(".Exec")
        || callee.ends_with(".ExecContext")
        || callee.ends_with(".Query")
        || callee.ends_with(".QueryContext")
        || callee.ends_with(".QueryRow")
        || callee.ends_with(".QueryRowContext")
    {
        flags |= SideEffects::DATABASE;
    }

    // Filesystem
    if matches!(
        callee,
        "os.Open"
            | "os.Create"
            | "os.OpenFile"
            | "os.ReadFile"
            | "os.WriteFile"
            | "os.Remove"
            | "os.RemoveAll"
            | "os.Mkdir"
            | "os.MkdirAll"
            | "ioutil.ReadFile"
            | "ioutil.WriteFile"
    ) {
        flags |= SideEffects::FILESYSTEM;
    }

    // Environment variables
    if matches!(
        callee,
        "os.Getenv" | "os.LookupEnv" | "os.Setenv" | "os.Environ"
    ) {
        flags |= SideEffects::ENV_ACCESS;
    }

    flags
}

fn match_go_http_method(m: &str) -> Option<&'static str> {
    match m {
        "GET" | "Get" => Some("GET"),
        "POST" | "Post" => Some("POST"),
        "PUT" | "Put" => Some("PUT"),
        "PATCH" | "Patch" => Some("PATCH"),
        "DELETE" | "Delete" => Some("DELETE"),
        "HEAD" | "Head" => Some("HEAD"),
        "OPTIONS" | "Options" => Some("OPTIONS"),
        "Any" | "All" | "HandleFunc" | "Handle" => Some("ROUTE"),
        _ => None,
    }
}

fn is_known_non_router_go_receiver(obj: &str) -> bool {
    matches!(
        obj,
        "http" | "client" | "httpClient" | "req" | "res" | "resp" | "header" | "headers" | "ctx" | "c" | "os" | "fmt" | "log" | "strings" | "bytes" | "json" | "url" | "values" | "db" | "tx" | "cache" | "redis"
    )
}

fn scan_go_body(
    node: Node<'_>,
    src: &str,
    out_se: &mut SideEffects,
    file_calls: &mut Vec<String>,
    mut out_auth: Option<&mut Option<String>>,
) {
    if node.kind() == "call_expression" {
        if let Some(fn_node) = node.child_by_field_name("function") {
            let callee = node_text(fn_node, src);
            *out_se |= classify_go_call_side_effect(callee);

            if let Some(auth_slot) = out_auth.as_deref_mut() {
                if go_looks_like_auth_keyword(callee) && auth_slot.is_none() {
                    *auth_slot = Some(format!("{callee}()"));
                }
            }

            match fn_node.kind() {
                "identifier" => add_unique_name(file_calls, callee),
                "selector_expression" => {
                    if let Some(field) = fn_node.child_by_field_name("field") {
                        add_unique_name(file_calls, node_text(field, src));
                    }
                    add_unique_name(file_calls, callee);
                }
                _ => {}
            }
        }
    }

    for i in 0..node.named_child_count() {
        if let Some(child) = node.named_child(i) {
            if child.kind() == "func_literal" {
                continue;
            }
            scan_go_body(child, src, out_se, file_calls, out_auth.as_deref_mut());
        }
    }
}

fn is_go_string_node(node: Node<'_>) -> bool {
    matches!(
        node.kind(),
        "interpreted_string_literal" | "raw_string_literal"
    )
}

/// Scans statements inside Go functions for Gin/Echo/Fiber/net/http router groups, middleware, and routes.
fn scan_go_routes(ctx: &mut GoWalkCtx<'_>, node: Node<'_>) {
    let src = ctx.src;

    // Handle `admin := r.Group("/api/admin", RequireAuth())`
    if matches!(node.kind(), "short_var_declaration" | "assignment_statement") {
        if let (Some(left), Some(right)) = (
            node.child_by_field_name("left"),
            node.child_by_field_name("right"),
        ) {
            if let (Some(lhs_ident), Some(rhs_call)) = (left.named_child(0), right.named_child(0)) {
                if lhs_ident.kind() == "identifier" && rhs_call.kind() == "call_expression" {
                    try_register_go_router_group(ctx, node_text(lhs_ident, src), rhs_call);
                }
            }
        }
    }

    if node.kind() == "call_expression" {
        try_extract_go_route_or_use(ctx, node);
    }

    for i in 0..node.named_child_count() {
        if let Some(child) = node.named_child(i) {
            scan_go_routes(ctx, child);
        }
    }
}

fn try_register_go_router_group(ctx: &mut GoWalkCtx<'_>, var_name: &str, call_node: Node<'_>) {
    let src = ctx.src;
    let Some(fn_node) = call_node.child_by_field_name("function") else {
        return;
    };
    let Some(args) = call_node.child_by_field_name("arguments") else {
        return;
    };
    if fn_node.kind() != "selector_expression" {
        return;
    }
    let Some(obj) = fn_node.child_by_field_name("operand") else {
        return;
    };
    let Some(field) = fn_node.child_by_field_name("field") else {
        return;
    };
    if node_text(field, src) != "Group" {
        return;
    }

    let parent_name = node_text(obj, src);
    let parent_prefix = ctx
        .router_groups
        .get(parent_name)
        .map(|g| g.prefix.clone())
        .unwrap_or_default();
    let mut auth_summary = ctx
        .router_groups
        .get(parent_name)
        .and_then(|g| g.auth_summary.clone());

    let mut sub_prefix = String::new();
    for i in 0..args.named_child_count() {
        let Some(arg) = args.named_child(i) else {
            continue;
        };
        if i == 0 && is_go_string_node(arg) {
            sub_prefix = unquote_go_str(node_text(arg, src));
            continue;
        }
        let atxt = node_text(arg, src).trim();
        if go_looks_like_auth_keyword(atxt) {
            auth_summary = Some(match auth_summary {
                Some(prev) => format!("{prev}, {atxt}"),
                None => atxt.to_string(),
            });
        }
    }

    let prefix = join_url_paths(&parent_prefix, &sub_prefix);
    ctx.router_groups.insert(
        var_name.to_string(),
        GoRouterGroup {
            prefix,
            auth_summary,
        },
    );
}

fn try_extract_go_route_or_use(ctx: &mut GoWalkCtx<'_>, call_node: Node<'_>) {
    let src = ctx.src;
    let Some(fn_node) = call_node.child_by_field_name("function") else {
        return;
    };
    let Some(args) = call_node.child_by_field_name("arguments") else {
        return;
    };
    if fn_node.kind() != "selector_expression" {
        return;
    }
    let Some(obj) = fn_node.child_by_field_name("operand") else {
        return;
    };
    let Some(field) = fn_node.child_by_field_name("field") else {
        return;
    };

    let obj_str = node_text(obj, src);
    let field_str = node_text(field, src);
    let argc = args.named_child_count();
    let line = call_node.start_position().row as u32 + 1;

    // 1. Router middleware registration: r.Use(RequireAuth())
    if field_str == "Use" {
        for i in 0..argc {
            if let Some(arg) = args.named_child(i) {
                let atxt = node_text(arg, src).trim();
                if go_looks_like_auth_keyword(atxt) {
                    let entry = ctx
                        .router_groups
                        .entry(obj_str.to_string())
                        .or_insert_with(|| GoRouterGroup {
                            prefix: String::new(),
                            auth_summary: None,
                        });
                    let summary = format!("{obj_str}.Use({atxt})");
                    entry.auth_summary = Some(match &entry.auth_summary {
                        Some(prev) => format!("{prev}, {summary}"),
                        None => summary,
                    });
                    break;
                }
            }
        }
        return;
    }

    // 2. Route registration: http.HandleFunc / mux.HandleFunc / r.GET / r.POST / e.DELETE / app.Post
    let Some(mut http_method) = match_go_http_method(field_str) else {
        return;
    };
    let is_net_http = matches!(field_str, "HandleFunc" | "Handle");
    if !is_net_http && is_known_non_router_go_receiver(obj_str) {
        return;
    }
    if argc < 2 {
        return;
    }
    let Some(first) = args.named_child(0) else {
        return;
    };
    if !is_go_string_node(first) {
        return;
    }

    let raw_pattern = unquote_go_str(node_text(first, src));
    // Support Go 1.22 net/http method patterns like `"POST /api/admin/refund"`
    let raw_path = if is_net_http {
        if let Some((verb, rest)) = raw_pattern.split_once(' ') {
            if let Some(m) = match_go_http_method(verb) {
                http_method = m;
                rest.trim().to_string()
            } else {
                raw_pattern
            }
        } else {
            raw_pattern
        }
    } else {
        raw_pattern
    };

    if !raw_path.starts_with('/') {
        return;
    }

    let (group_prefix, group_auth) = ctx
        .router_groups
        .get(obj_str)
        .map(|g| (g.prefix.as_str(), g.auth_summary.clone()))
        .unwrap_or(("", None));
    let full_path = if group_prefix.is_empty() {
        raw_path
    } else {
        join_url_paths(group_prefix, &raw_path)
    };

    let Some(handler_node) = args.named_child(argc - 1) else {
        return;
    };
    let handler_name = match handler_node.kind() {
        "identifier" | "selector_expression" => node_text(handler_node, src).to_string(),
        "call_expression" => handler_node
            .child_by_field_name("function")
            .map(|n| node_text(n, src).to_string())
            .unwrap_or_else(|| "anonymous".to_string()),
        _ => "anonymous".to_string(),
    };

    let mut auth_parts: Vec<String> = Vec::new();
    if let Some(ga) = group_auth {
        auth_parts.push(ga);
    }

    // Intermediate middleware args (Gin/Echo/Fiber)
    for i in 1..argc - 1 {
        if let Some(mw) = args.named_child(i) {
            let mtxt = node_text(mw, src).trim();
            if go_looks_like_auth_keyword(mtxt) {
                auth_parts.push(mtxt.to_string());
            }
        }
    }

    // Wrapped handler HOF, e.g. `http.HandleFunc("/api/admin", RequireAuth(refundHandler))`
    if handler_node.kind() == "call_expression" {
        let htxt = node_text(handler_node, src).trim();
        if go_looks_like_auth_keyword(htxt) {
            auth_parts.push(htxt.to_string());
        }
    }

    // Inline func literal body check
    if handler_node.kind() == "func_literal" {
        if let Some(body) = handler_node.child_by_field_name("body") {
            let mut dummy_se = SideEffects::NONE;
            let mut body_auth: Option<String> = None;
            scan_go_body(
                body,
                src,
                &mut dummy_se,
                &mut ctx.out.call_names,
                Some(&mut body_auth),
            );
            if let Some(ba) = body_auth {
                auth_parts.push(ba);
            }
        }
    }

    let has_auth_guard = !auth_parts.is_empty();
    ctx.pending_routes.push(RouteInfo {
        method: http_method.to_string(),
        path: full_path,
        handler_name,
        line,
        has_auth_guard,
        auth_summary: auth_parts.join(", "),
    });
}

fn extract_go_receiver_type(receiver_node: Node<'_>, src: &str) -> Option<String> {
    let txt = node_text(receiver_node, src);
    // e.g. `(s *BillingService)` -> `BillingService`
    let inner = txt.trim().trim_start_matches('(').trim_end_matches(')').trim();
    let ty = inner.split_whitespace().last()?;
    let clean = ty.trim_start_matches('*');
    if clean.is_empty() {
        None
    } else {
        Some(clean.to_string())
    }
}

fn extract_go_function(ctx: &mut GoWalkCtx<'_>, fn_node: Node<'_>, receiver_type: Option<String>) {
    let src = ctx.src;
    let Some(name_node) = fn_node.child_by_field_name("name") else {
        return;
    };
    let short_name = node_text(name_node, src);
    let full_name = match &receiver_type {
        Some(recv) => format!("{recv}.{short_name}"),
        None => short_name.to_string(),
    };

    let raw_params = fn_node
        .child_by_field_name("parameters")
        .map(|n| node_text(n, src))
        .unwrap_or("()");
    let raw_ret = fn_node
        .child_by_field_name("result")
        .map(|n| node_text(n, src))
        .unwrap_or("");

    let mut side_effects = SideEffects::NONE;
    let mut body_hash = FNV1A_OFFSET_BASIS;
    let mut body_auth: Option<String> = None;

    if let Some(body_node) = fn_node.child_by_field_name("body") {
        scan_go_body(
            body_node,
            src,
            &mut side_effects,
            &mut ctx.out.call_names,
            Some(&mut body_auth),
        );
        body_hash = hash_go_ast_node(body_node, src, FNV1A_OFFSET_BASIS);
        scan_go_routes(ctx, body_node);
    }

    if let Some(ba) = body_auth {
        ctx.fn_auth_guards.insert(full_name.clone(), ba.clone());
        ctx.fn_auth_guards.insert(short_name.to_string(), ba);
    }

    ctx.out.symbols.push(SymbolInfo {
        name: full_name,
        short_name: short_name.to_string(),
        params_sig: normalize_go_sig(raw_params),
        return_type: normalize_go_sig(raw_ret),
        line: fn_node.start_position().row as u32 + 1,
        is_async: false,
        is_public: is_go_exported(short_name),
        is_method: receiver_type.is_some(),
        side_effects,
        body_hash,
    });
}

fn extract_go_type_decl(ctx: &mut GoWalkCtx<'_>, decl: Node<'_>) {
    let src = ctx.src;
    for i in 0..decl.named_child_count() {
        let Some(spec) = decl.named_child(i) else {
            continue;
        };
        if spec.kind() != "type_spec" {
            continue;
        }
        let Some(name_node) = spec.child_by_field_name("name") else {
            continue;
        };
        let sname = node_text(name_node, src);
        if !is_go_exported(sname) {
            continue;
        }
        let Some(ty_node) = spec.child_by_field_name("type") else {
            continue;
        };
        let label = match ty_node.kind() {
            "struct_type" => "struct",
            "interface_type" => "interface",
            _ => "type",
        };
        ctx.out.symbols.push(SymbolInfo {
            name: sname.to_string(),
            short_name: sname.to_string(),
            params_sig: normalize_go_sig(node_text(ty_node, src)),
            return_type: label.to_string(),
            line: spec.start_position().row as u32 + 1,
            is_async: false,
            is_public: true,
            is_method: false,
            side_effects: SideEffects::NONE,
            body_hash: hash_go_ast_node(ty_node, src, FNV1A_OFFSET_BASIS),
        });
    }
}

fn extract_go_imports(ctx: &mut GoWalkCtx<'_>, decl: Node<'_>) {
    let src = ctx.src;
    fn walk_specs(node: Node<'_>, src: &str, out: &mut Vec<ImportInfo>) {
        if node.kind() == "import_spec" {
            if let Some(path_node) = node.child_by_field_name("path") {
                let pkg = unquote_go_str(node_text(path_node, src));
                if !pkg.is_empty() {
                    out.push(ImportInfo {
                        module_name: pkg,
                        imported_sym: String::new(),
                        line: node.start_position().row as u32 + 1,
                    });
                }
            }
            return;
        }
        for i in 0..node.named_child_count() {
            if let Some(ch) = node.named_child(i) {
                walk_specs(ch, src, out);
            }
        }
    }
    walk_specs(decl, src, &mut ctx.out.imports);
}

impl LangAdapter for GoAdapter {
    fn name(&self) -> &'static str {
        "go"
    }

    fn file_ext(&self) -> &'static str {
        ".go"
    }

    fn matches_path(&self, path: &str) -> bool {
        if path.starts_with("vendor/") || path.contains("/vendor/") {
            return false;
        }
        path.ends_with(".go")
    }

    fn is_test_file(&self, path: &str) -> bool {
        path.ends_with("_test.go") || path.starts_with("tests/") || path.contains("/tests/")
    }

    fn analyze_file(&self, path: &str, source: &str) -> Option<FileAnalysis> {
        let mut parser = Parser::new();
        parser
            .set_language(&tree_sitter_go::LANGUAGE.into())
            .ok()?;
        let tree = parser.parse(source, None)?;
        let root = tree.root_node();

        let mut out = FileAnalysis {
            path: path.to_string(),
            module_name: path_to_module(path),
            semantic_hash: hash_go_ast_node(root, source, FNV1A_OFFSET_BASIS),
            ..Default::default()
        };

        let mut ctx = GoWalkCtx {
            src: source,
            out: &mut out,
            router_groups: HashMap::new(),
            fn_auth_guards: HashMap::new(),
            pending_routes: Vec::new(),
        };

        for i in 0..root.named_child_count() {
            let Some(child) = root.named_child(i) else {
                continue;
            };
            match child.kind() {
                "import_declaration" => extract_go_imports(&mut ctx, child),
                "function_declaration" => extract_go_function(&mut ctx, child, None),
                "method_declaration" => {
                    let recv = child
                        .child_by_field_name("receiver")
                        .and_then(|r| extract_go_receiver_type(r, source));
                    extract_go_function(&mut ctx, child, recv);
                }
                "type_declaration" => extract_go_type_decl(&mut ctx, child),
                _ => {}
            }
        }

        // Finalize routes: enrich with handler-body auth checks when handler is defined in this file
        let pending = std::mem::take(&mut ctx.pending_routes);
        for mut r in pending {
            if !r.has_auth_guard {
                let short = r.handler_name.rsplit('.').next().unwrap_or(&r.handler_name);
                if let Some(ha) = ctx
                    .fn_auth_guards
                    .get(&r.handler_name)
                    .or_else(|| ctx.fn_auth_guards.get(short))
                {
                    r.has_auth_guard = true;
                    r.auth_summary = ha.clone();
                }
            }
            ctx.out.routes.push(r);
        }

        Some(out)
    }

    fn ast_semantic_hash(&self, source: &str) -> u64 {
        let mut parser = Parser::new();
        if parser
            .set_language(&tree_sitter_go::LANGUAGE.into())
            .is_err()
        {
            return FNV1A_OFFSET_BASIS;
        }
        match parser.parse(source, None) {
            Some(tree) => hash_go_ast_node(tree.root_node(), source, FNV1A_OFFSET_BASIS),
            None => FNV1A_OFFSET_BASIS,
        }
    }

    fn import_matches_module(
        &self,
        _importer_path: &str,
        importer_mod: &str,
        imp: &ImportInfo,
        _candidate_path: &str,
        candidate_mod: &str,
    ) -> bool {
        if imp.module_name.is_empty() || candidate_mod.is_empty() || candidate_mod == "." {
            return false;
        }
        // Same-package files don't import each other via import statements
        if importer_mod == candidate_mod {
            return false;
        }
        let spec = imp.module_name.trim_end_matches('/');
        if spec == candidate_mod {
            return true;
        }
        // Match module path suffix: `github.com/org/repo/internal/services` -> `internal/services`
        spec.ends_with(&format!("/{candidate_mod}"))
    }
}
