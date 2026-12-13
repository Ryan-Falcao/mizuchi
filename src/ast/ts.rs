use tree_sitter::{Node, Parser};

use crate::ast::{FileAnalysis, ImportInfo, LangAdapter, RouteInfo, SideEffects, SymbolInfo};
use crate::core::{contains_icase, fnv1a_update, FNV1A_OFFSET_BASIS};

pub struct TsAdapter;

struct RouterGuard {
    router_name: String,
    path_prefix: String,
    auth_summary: String,
}

struct TsWalkCtx<'a> {
    src: &'a str,
    out: &'a mut FileAnalysis,
    router_guards: Vec<RouterGuard>,
    deferred_exports: Vec<String>,
    is_next_app_route: bool,
    next_app_url: String,
    is_next_pages_api: bool,
    next_pages_url: String,
}

fn node_text<'a>(node: Node<'_>, src: &'a str) -> &'a str {
    let start = node.start_byte();
    let end = node.end_byte();
    src.get(start..end).unwrap_or("")
}

fn has_tsx_extension(path: &str) -> bool {
    path.ends_with(".tsx") || path.ends_with(".jsx")
}

fn strip_ts_ext(path: &str) -> String {
    const EXTS: &[&str] = &[
        ".tsx", ".jsx", ".mts", ".cts", ".mjs", ".cjs", ".ts", ".js",
    ];
    let norm: String = path
        .chars()
        .map(|c| if c == '\\' { '/' } else { c })
        .collect();
    for ext in EXTS {
        if norm.len() > ext.len() {
            if let Some(stripped) = norm.strip_suffix(ext) {
                return stripped.to_string();
            }
        }
    }
    norm
}

/// Normalizes whitespace, strips line/block comments, and drops trailing commas/semicolons
/// so formatter-only edits (Prettier/Biome) never trigger false CONTRACT-BREAK findings.
fn normalize_ts_sig(raw: &str) -> String {
    let mut trimmed = raw.trim();
    if let Some(rest) = trimmed.strip_prefix(':') {
        trimmed = rest.trim();
    }

    let bytes = trimmed.as_bytes();
    let mut buf = String::with_capacity(trimmed.len());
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
            if b == b'\\' && i + 1 < bytes.len() {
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
        if b == b'\'' || b == b'"' || b == b'`' {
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
        // Drop trailing comma or semicolon before closing delimiter
        if b == b',' || b == b';' {
            let mut j = i + 1;
            while j < bytes.len() && bytes[j].is_ascii_whitespace() {
                j += 1;
            }
            if j < bytes.len() && matches!(bytes[j], b')' | b']' | b'}') {
                i += 1;
                continue;
            }
        }
        let rest = &trimmed[i..];
        let ch = rest.chars().next().unwrap();
        buf.push(ch);
        i += ch.len_utf8();
    }

    buf
}

fn hash_ts_ast_node(node: Node<'_>, src: &str, mut h: u64) -> u64 {
    let kind = node.kind();
    if kind == "comment" {
        return h;
    }
    // Ignore formatting-only unnamed tokens (semicolons, trailing commas, quote style)
    if !node.is_named() && matches!(kind, "\n" | ";" | "," | "'" | "\"") {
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
            h = hash_ts_ast_node(child, src, h);
        }
    }
    h = fnv1a_update(h, b")");
    h
}

fn ts_looks_like_auth_keyword(text: &str) -> bool {
    const AUTH_TERMS: &[&str] = &[
        "auth",
        "login",
        "admin",
        "perm",
        "role",
        "jwt",
        "token",
        "guard",
        "security",
        "verify",
        "require",
        "protect",
        "session",
        "oauth",
        "scope",
        "passport",
        "acl",
        "rbac",
        "clerk",
        "bearer",
        "currentuser",
        "current_user",
        "superuser",
        "staff",
        "canactivate",
        "apikey",
        "api_key",
        "isadmin",
        "checkuser",
    ];
    AUTH_TERMS.iter().any(|t| contains_icase(text, t))
}

fn ts_is_public_override_decorator(text: &str) -> bool {
    const PUBLIC_TERMS: &[&str] = &[
        "public",
        "allowanonymous",
        "skipauth",
        "ispublic",
        "noauth",
    ];
    PUBLIC_TERMS.iter().any(|t| contains_icase(text, t))
}

fn ts_looks_like_auth_check_call(callee: &str) -> bool {
    const AUTH_CALLS: &[&str] = &[
        "getserversession",
        "getsession",
        "auth",
        "currentuser",
        "getauth",
        "requireauth",
        "requireadmin",
        "verifyjwt",
        "verifytoken",
        "authenticate",
        "checkauth",
        "assertauth",
        "assertadmin",
        "validatesession",
        "validatetoken",
        "getcurrentuser",
        "verifyrequest",
        "checksession",
        "verifyaccess",
        "authorize",
        "guard",
    ];
    AUTH_CALLS.iter().any(|t| contains_icase(callee, t))
}

fn add_unique_name(vec: &mut Vec<String>, name: &str) {
    if name.is_empty() {
        return;
    }
    if !vec.iter().any(|existing| existing == name) {
        vec.push(name.to_string());
    }
}

fn unquote_string_node(node: Node<'_>, src: &str) -> String {
    let raw = node_text(node, src).trim();
    if raw.len() >= 2
        && ((raw.starts_with('"') && raw.ends_with('"'))
            || (raw.starts_with('\'') && raw.ends_with('\''))
            || (raw.starts_with('`') && raw.ends_with('`')))
    {
        return raw[1..raw.len() - 1].to_string();
    }
    raw.to_string()
}

fn is_string_like_node(node: Node<'_>) -> bool {
    matches!(node.kind(), "string" | "template_string")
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

fn classify_ts_call_side_effect(callee: &str) -> SideEffects {
    let mut flags = SideEffects::NONE;

    // Network
    if callee == "fetch"
        || callee == "axios"
        || callee.starts_with("axios.")
        || callee.starts_with("got.")
        || callee.starts_with("ky.")
        || callee.starts_with("superagent.")
        || callee.starts_with("undici.")
        || callee == "http.request"
        || callee == "https.request"
        || callee == "http.get"
        || callee == "https.get"
        || callee == "WebSocket"
        || callee == "XMLHttpRequest"
    {
        flags |= SideEffects::NETWORK;
    }

    // Database
    if callee.starts_with("prisma.")
        || callee.starts_with("knex.")
        || callee.starts_with("sequelize.")
        || callee.starts_with("mongoose.")
        || callee.starts_with("db.")
        || callee.starts_with("pool.")
        || callee.ends_with(".query")
        || callee.ends_with(".execute")
        || callee.ends_with(".$executeRaw")
        || callee.ends_with(".$queryRaw")
        || callee.ends_with(".findMany")
        || callee.ends_with(".findUnique")
        || callee.ends_with(".findOne")
        || callee.ends_with(".deleteMany")
        || callee.ends_with(".updateMany")
        || callee.ends_with(".bulkCreate")
    {
        flags |= SideEffects::DATABASE;
    }

    // Shell / dynamic code execution
    if matches!(
        callee,
        "exec"
            | "execSync"
            | "spawn"
            | "spawnSync"
            | "execFile"
            | "execFileSync"
            | "eval"
            | "Function"
            | "Bun.spawn"
            | "Deno.Command"
    ) || callee.ends_with(".exec")
        || callee.ends_with(".execSync")
        || callee.ends_with(".spawn")
        || callee.ends_with(".spawnSync")
        || callee.ends_with(".execFile")
        || callee.ends_with(".execFileSync")
        || callee.starts_with("vm.run")
    {
        flags |= SideEffects::SHELL_EXEC;
    }

    // Filesystem
    if callee.starts_with("fs.")
        || callee.starts_with("fsPromises.")
        || callee.starts_with("fsp.")
        || matches!(
            callee,
            "readFile"
                | "readFileSync"
                | "writeFile"
                | "writeFileSync"
                | "unlink"
                | "unlinkSync"
                | "rm"
                | "rmSync"
                | "mkdir"
                | "mkdirSync"
                | "appendFile"
                | "appendFileSync"
                | "createWriteStream"
                | "createReadStream"
                | "Bun.write"
                | "Deno.writeTextFile"
                | "Deno.remove"
        )
    {
        flags |= SideEffects::FILESYSTEM;
    }

    flags
}

fn is_async_fn_node(fn_node: Node<'_>) -> bool {
    for i in 0..fn_node.child_count() {
        if let Some(c) = fn_node.child(i) {
            match c.kind() {
                "async" => return true,
                "formal_parameters" | "statement_block" => break,
                _ => {}
            }
        }
    }
    false
}

fn has_private_or_protected_modifier(node: Node<'_>, src: &str) -> bool {
    for i in 0..node.named_child_count() {
        if let Some(c) = node.named_child(i) {
            if c.kind() == "accessibility_modifier" {
                let txt = node_text(c, src).trim();
                if txt == "private" || txt == "protected" {
                    return true;
                }
            }
        }
    }
    false
}

fn scan_ts_body(
    node: Node<'_>,
    src: &str,
    out_se: &mut SideEffects,
    file_calls: &mut Vec<String>,
    mut out_auth: Option<&mut Option<String>>,
    skip_nested_fns: bool,
) {
    match node.kind() {
        "call_expression" => {
            if let Some(fn_node) = node.child_by_field_name("function") {
                let callee = node_text(fn_node, src);
                *out_se |= classify_ts_call_side_effect(callee);

                if let Some(auth_slot) = out_auth.as_deref_mut() {
                    if ts_looks_like_auth_check_call(callee) && auth_slot.is_none() {
                        *auth_slot = Some(format!("{callee}()"));
                    }
                }

                match fn_node.kind() {
                    "identifier" => add_unique_name(file_calls, callee),
                    "member_expression" => {
                        if let Some(prop) = fn_node.child_by_field_name("property") {
                            add_unique_name(file_calls, node_text(prop, src));
                        }
                        add_unique_name(file_calls, callee);
                    }
                    _ => {}
                }
            }
        }
        "new_expression" => {
            if let Some(ctor) = node.child_by_field_name("constructor") {
                let cname = node_text(ctor, src);
                *out_se |= classify_ts_call_side_effect(cname);
                add_unique_name(file_calls, cname);
            }
        }
        "member_expression" => {
            if matches!(
                node_text(node, src),
                "process.env" | "import.meta.env" | "Deno.env" | "Bun.env"
            ) {
                *out_se |= SideEffects::ENV_ACCESS;
            }
        }
        "jsx_opening_element" | "jsx_self_closing_element" => {
            if let Some(jname) = node.child_by_field_name("name") {
                let jsv = node_text(jname, src);
                if jsv
                    .as_bytes()
                    .first()
                    .map(|b| b.is_ascii_uppercase())
                    .unwrap_or(false)
                {
                    add_unique_name(file_calls, jsv);
                }
            }
        }
        _ => {}
    }

    for i in 0..node.named_child_count() {
        if let Some(child) = node.named_child(i) {
            if skip_nested_fns
                && matches!(
                    child.kind(),
                    "function_declaration" | "class_declaration" | "abstract_class_declaration"
                )
            {
                continue;
            }
            scan_ts_body(
                child,
                src,
                out_se,
                file_calls,
                out_auth.as_deref_mut(),
                skip_nested_fns,
            );
        }
    }
}

fn is_next_http_method_name(name: &str) -> bool {
    matches!(
        name,
        "GET" | "POST" | "PUT" | "PATCH" | "DELETE" | "HEAD" | "OPTIONS"
    )
}

#[allow(clippy::too_many_arguments)]
fn record_ts_function_symbol(
    ctx: &mut TsWalkCtx<'_>,
    fn_node: Node<'_>,
    short_name: &str,
    class_prefix: Option<&str>,
    is_exported: bool,
    is_default_export: bool,
    force_private: bool,
    wrapper_auth_name: Option<&str>,
) {
    let src = ctx.src;
    let full_name = match class_prefix {
        Some(prefix) => format!("{prefix}.{short_name}"),
        None => short_name.to_string(),
    };

    let params_sig = if let Some(params_node) = fn_node.child_by_field_name("parameters") {
        normalize_ts_sig(node_text(params_node, src))
    } else if let Some(single_param) = fn_node.child_by_field_name("parameter") {
        format!("({})", normalize_ts_sig(node_text(single_param, src)))
    } else {
        "()".to_string()
    };

    let return_type = fn_node
        .child_by_field_name("return_type")
        .map(|n| normalize_ts_sig(node_text(n, src)))
        .unwrap_or_default();

    let mut side_effects = SideEffects::NONE;
    let mut body_hash = FNV1A_OFFSET_BASIS;
    let mut body_auth: Option<String> = None;

    if let Some(body_node) = fn_node.child_by_field_name("body") {
        scan_ts_body(
            body_node,
            src,
            &mut side_effects,
            &mut ctx.out.call_names,
            Some(&mut body_auth),
            true,
        );
        body_hash = hash_ts_ast_node(body_node, src, FNV1A_OFFSET_BASIS);
    }

    let is_public = is_exported
        && !force_private
        && !short_name.starts_with('_')
        && !short_name.starts_with('#');
    let line = fn_node.start_position().row as u32 + 1;

    ctx.out.symbols.push(SymbolInfo {
        name: full_name.clone(),
        short_name: short_name.to_string(),
        params_sig,
        return_type,
        line,
        is_async: is_async_fn_node(fn_node),
        is_public,
        is_method: class_prefix.is_some(),
        side_effects,
        body_hash,
    });

    // Next.js App Router: export async function GET/POST/... in app/.../route.ts
    if class_prefix.is_none()
        && ctx.is_next_app_route
        && is_exported
        && is_next_http_method_name(short_name)
    {
        let (has_auth_guard, auth_summary) = if let Some(w) = wrapper_auth_name.filter(|s| !s.is_empty()) {
            (true, w.to_string())
        } else if let Some(b) = body_auth.clone() {
            (true, b)
        } else {
            (false, String::new())
        };
        ctx.out.routes.push(RouteInfo {
            method: short_name.to_string(),
            path: ctx.next_app_url.clone(),
            handler_name: full_name.clone(),
            line,
            has_auth_guard,
            auth_summary,
        });
    }

    // Next.js Pages API: export default function handler(req, res) in pages/api/...
    if class_prefix.is_none()
        && ctx.is_next_pages_api
        && is_exported
        && (is_default_export || short_name == "default")
    {
        let (has_auth_guard, auth_summary) = if let Some(w) = wrapper_auth_name.filter(|s| !s.is_empty()) {
            (true, w.to_string())
        } else if let Some(b) = body_auth {
            (true, b)
        } else {
            (false, String::new())
        };
        ctx.out.routes.push(RouteInfo {
            method: "ROUTE".to_string(),
            path: ctx.next_pages_url.clone(),
            handler_name: full_name,
            line,
            has_auth_guard,
            auth_summary,
        });
    }
}

/// Extracts `import ... from '...'` and `export ... from '...'`.
fn extract_ts_import_from_source(ctx: &mut TsWalkCtx<'_>, stmt: Node<'_>, source_node: Node<'_>) {
    let src = ctx.src;
    let mod_name = unquote_string_node(source_node, src);
    if mod_name.is_empty() {
        return;
    }
    let line = stmt.start_position().row as u32 + 1;
    let mut pushed_any = false;

    for i in 0..stmt.named_child_count() {
        let Some(child) = stmt.named_child(i) else {
            continue;
        };
        match child.kind() {
            "import_clause" => {
                for j in 0..child.named_child_count() {
                    let Some(sub) = child.named_child(j) else {
                        continue;
                    };
                    match sub.kind() {
                        "identifier" => {
                            ctx.out.imports.push(ImportInfo {
                                module_name: mod_name.clone(),
                                imported_sym: node_text(sub, src).to_string(),
                                line,
                            });
                            pushed_any = true;
                        }
                        "named_imports" => {
                            for k in 0..sub.named_child_count() {
                                if let Some(spec) = sub.named_child(k) {
                                    if spec.kind() == "import_specifier" {
                                        if let Some(nm) = spec.child_by_field_name("name") {
                                            ctx.out.imports.push(ImportInfo {
                                                module_name: mod_name.clone(),
                                                imported_sym: node_text(nm, src).to_string(),
                                                line,
                                            });
                                            pushed_any = true;
                                        }
                                    }
                                }
                            }
                        }
                        _ => {}
                    }
                }
            }
            "export_clause" => {
                for k in 0..child.named_child_count() {
                    if let Some(spec) = child.named_child(k) {
                        if spec.kind() == "export_specifier" {
                            if let Some(nm) = spec.child_by_field_name("name") {
                                ctx.out.imports.push(ImportInfo {
                                    module_name: mod_name.clone(),
                                    imported_sym: node_text(nm, src).to_string(),
                                    line,
                                });
                                pushed_any = true;
                            }
                        }
                    }
                }
            }
            _ => {}
        }
    }

    if !pushed_any {
        ctx.out.imports.push(ImportInfo {
            module_name: mod_name,
            imported_sym: String::new(),
            line,
        });
    }
}

/// Extracts `const { a, b } = require('./mod')` or `require('./mod')`.
fn try_extract_require_or_dynamic_import(
    ctx: &mut TsWalkCtx<'_>,
    call_node: Node<'_>,
    lhs_pattern: Option<Node<'_>>,
) {
    let src = ctx.src;
    let Some(fn_node) = call_node.child_by_field_name("function") else {
        return;
    };
    let fn_txt = node_text(fn_node, src);
    if fn_txt != "require" && fn_txt != "import" {
        return;
    }
    let Some(args) = call_node.child_by_field_name("arguments") else {
        return;
    };
    let Some(first) = args.named_child(0) else {
        return;
    };
    if !is_string_like_node(first) {
        return;
    }
    let mod_name = unquote_string_node(first, src);
    if mod_name.is_empty() {
        return;
    }

    let line = call_node.start_position().row as u32 + 1;
    let mut pushed_any = false;

    if let Some(lhs) = lhs_pattern {
        if lhs.kind() == "object_pattern" {
            for i in 0..lhs.named_child_count() {
                if let Some(prop) = lhs.named_child(i) {
                    match prop.kind() {
                        "shorthand_property_identifier_pattern" => {
                            ctx.out.imports.push(ImportInfo {
                                module_name: mod_name.clone(),
                                imported_sym: node_text(prop, src).to_string(),
                                line,
                            });
                            pushed_any = true;
                        }
                        "pair_pattern" => {
                            if let Some(key) = prop.child_by_field_name("key") {
                                ctx.out.imports.push(ImportInfo {
                                    module_name: mod_name.clone(),
                                    imported_sym: node_text(key, src).to_string(),
                                    line,
                                });
                                pushed_any = true;
                            }
                        }
                        _ => {}
                    }
                }
            }
        }
    }

    if !pushed_any {
        ctx.out.imports.push(ImportInfo {
            module_name: mod_name,
            imported_sym: String::new(),
            line,
        });
    }
}

fn match_http_method_name(m: &str) -> Option<&'static str> {
    match m {
        "get" | "Get" => Some("GET"),
        "post" | "Post" => Some("POST"),
        "put" | "Put" => Some("PUT"),
        "patch" | "Patch" => Some("PATCH"),
        "delete" | "Delete" | "del" => Some("DELETE"),
        "all" | "All" => Some("ROUTE"),
        "head" | "Head" => Some("HEAD"),
        "options" | "Options" => Some("OPTIONS"),
        _ => None,
    }
}

fn is_known_non_router_receiver(obj: &str) -> bool {
    const EXCLUDED: &[&str] = &[
        "axios",
        "http",
        "https",
        "got",
        "ky",
        "superagent",
        "undici",
        "fetch",
        "client",
        "apiClient",
        "httpClient",
        "request",
        "req",
        "res",
        "response",
        "headers",
        "params",
        "searchParams",
        "cookies",
        "map",
        "set",
        "cache",
        "store",
        "redis",
        "localStorage",
        "sessionStorage",
        "formData",
        "console",
        "process",
        "Math",
        "Object",
        "Array",
        "Reflect",
        "document",
        "window",
        "db",
        "prisma",
    ];
    if EXCLUDED.contains(&obj) {
        return true;
    }
    contains_icase(obj, "client")
        || contains_icase(obj, "axios")
        || contains_icase(obj, "headers")
        || contains_icase(obj, "cache")
        || contains_icase(obj, "store")
        || contains_icase(obj, "params")
}

fn is_handler_like_arg(arg: Node<'_>) -> bool {
    matches!(
        arg.kind(),
        "arrow_function"
            | "function_expression"
            | "identifier"
            | "member_expression"
            | "call_expression"
    )
}

fn find_router_guard<'a>(
    ctx: &'a TsWalkCtx<'_>,
    router_name: &str,
    route_path: &str,
) -> Option<&'a str> {
    for g in &ctx.router_guards {
        if g.router_name != router_name {
            continue;
        }
        if g.path_prefix.is_empty() || route_path.starts_with(&g.path_prefix) {
            return Some(&g.auth_summary);
        }
    }
    None
}

fn try_extract_http_route_call(ctx: &mut TsWalkCtx<'_>, call_node: Node<'_>) {
    let src = ctx.src;
    let Some(fn_node) = call_node.child_by_field_name("function") else {
        return;
    };
    let Some(args) = call_node.child_by_field_name("arguments") else {
        return;
    };
    if fn_node.kind() != "member_expression" {
        return;
    }
    let Some(obj) = fn_node.child_by_field_name("object") else {
        return;
    };
    let Some(prop) = fn_node.child_by_field_name("property") else {
        return;
    };

    let obj_str = node_text(obj, src);
    let prop_str = node_text(prop, src);
    let argc = args.named_child_count();
    let line = call_node.start_position().row as u32 + 1;

    // 1. Router-level middleware / Fastify hook registration
    if prop_str == "use" || prop_str == "addHook" {
        let mut prefix = String::new();
        for i in 0..argc {
            let Some(arg) = args.named_child(i) else {
                continue;
            };
            if i == 0 && prop_str == "use" && is_string_like_node(arg) {
                prefix = unquote_string_node(arg, src);
                continue;
            }
            let atxt = node_text(arg, src).trim();
            if ts_looks_like_auth_keyword(atxt) {
                ctx.router_guards.push(RouterGuard {
                    router_name: obj_str.to_string(),
                    path_prefix: prefix,
                    auth_summary: format!("{obj_str}.{prop_str}({atxt})"),
                });
                break;
            }
        }
        return;
    }

    // 2. Fastify object-style route: fastify.route({ method, url, preHandler, handler })
    if prop_str == "route" && argc >= 1 && !is_known_non_router_receiver(obj_str) {
        if let Some(first) = args.named_child(0) {
            if first.kind() == "object" {
                let mut method = "ROUTE".to_string();
                let mut url: Option<String> = None;
                let mut handler_name = "anonymous".to_string();
                let mut has_auth = false;
                let mut auth_summary = String::new();

                for i in 0..first.named_child_count() {
                    let Some(pair) = first.named_child(i) else {
                        continue;
                    };
                    if pair.kind() != "pair" {
                        continue;
                    }
                    let Some(key) = pair.child_by_field_name("key") else {
                        continue;
                    };
                    let Some(val) = pair.child_by_field_name("value") else {
                        continue;
                    };
                    let kstr = node_text(key, src);
                    if kstr == "method" && is_string_like_node(val) {
                        let mstr = unquote_string_node(val, src);
                        method = match_http_method_name(&mstr)
                            .map(str::to_string)
                            .unwrap_or(mstr);
                    } else if (kstr == "url" || kstr == "path") && is_string_like_node(val) {
                        url = Some(unquote_string_node(val, src));
                    } else if matches!(kstr, "preHandler" | "onRequest" | "preValidation") {
                        let vtxt = node_text(val, src).trim();
                        if ts_looks_like_auth_keyword(vtxt) {
                            has_auth = true;
                            auth_summary = vtxt.to_string();
                        }
                    } else if kstr == "handler"
                        && matches!(val.kind(), "identifier" | "member_expression")
                    {
                        handler_name = node_text(val, src).to_string();
                    }
                }

                if let Some(url) = url {
                    if let Some(rg) = find_router_guard(ctx, obj_str, &url) {
                        has_auth = true;
                        auth_summary = if auth_summary.is_empty() {
                            rg.to_string()
                        } else {
                            format!("{rg}, {auth_summary}")
                        };
                    }
                    ctx.out.routes.push(RouteInfo {
                        method,
                        path: url,
                        handler_name,
                        line,
                        has_auth_guard: has_auth,
                        auth_summary,
                    });
                }
            }
        }
        return;
    }

    // 3. Standard router method call: app.get/post/put/patch/delete(...) or chained app.route('/x').post(...)
    let Some(http_method) = match_http_method_name(prop_str) else {
        return;
    };

    let mut route_path: Option<String> = None;
    let mut router_ident = obj_str;
    let mut mw_start = 1usize;

    // Check chained app.route('/path').post(mw, handler)
    if obj.kind() == "call_expression" {
        if let (Some(inner_fn), Some(inner_args)) = (
            obj.child_by_field_name("function"),
            obj.child_by_field_name("arguments"),
        ) {
            if inner_fn.kind() == "member_expression" {
                let inner_obj = inner_fn.child_by_field_name("object");
                let inner_prop = inner_fn.child_by_field_name("property");
                if let Some(ip) = inner_prop {
                    if node_text(ip, src) == "route" && inner_args.named_child_count() >= 1 {
                        if let Some(pnode) = inner_args.named_child(0) {
                            if is_string_like_node(pnode) {
                                route_path = Some(unquote_string_node(pnode, src));
                                router_ident = inner_obj
                                    .map(|io| node_text(io, src))
                                    .unwrap_or(obj_str);
                                mw_start = 0;
                            }
                        }
                    }
                }
            }
        }
    }

    let route_path = match route_path {
        Some(p) => p,
        None => {
            if is_known_non_router_receiver(obj_str) || argc < 2 {
                return;
            }
            let Some(first) = args.named_child(0) else {
                return;
            };
            if !is_string_like_node(first) {
                return;
            }
            let p = unquote_string_node(first, src);
            // Guard against non-route 2-arg calls like storage.get('key', defaultVal)
            if !p.starts_with('/') && p != "*" {
                return;
            }
            p
        }
    };

    if argc <= mw_start {
        return;
    }

    let Some(handler_node) = args.named_child(argc - 1) else {
        return;
    };
    if !is_handler_like_arg(handler_node) {
        return;
    }

    let ht = handler_node.kind();
    let handler_name = match ht {
        "identifier" | "member_expression" => node_text(handler_node, src).to_string(),
        "function_expression" => handler_node
            .child_by_field_name("name")
            .map(|n| node_text(n, src).to_string())
            .unwrap_or_else(|| "anonymous".to_string()),
        "call_expression" => handler_node
            .child_by_field_name("function")
            .map(|n| node_text(n, src).to_string())
            .unwrap_or_else(|| "anonymous".to_string()),
        _ => "anonymous".to_string(),
    };

    let mut has_auth = false;
    let mut auth_summary = String::new();

    // Router-level guard (router.use / fastify.addHook)
    if let Some(rg) = find_router_guard(ctx, router_ident, &route_path) {
        has_auth = true;
        auth_summary = rg.to_string();
    }

    // Inspect intermediate middleware arguments & Fastify route options object
    for i in mw_start..argc.saturating_sub(1) {
        if let Some(arg) = args.named_child(i) {
            let atxt = node_text(arg, src).trim();
            if ts_looks_like_auth_keyword(atxt) {
                has_auth = true;
                if auth_summary.is_empty() {
                    auth_summary = atxt.to_string();
                } else {
                    auth_summary.push_str(", ");
                    auth_summary.push_str(atxt);
                }
            }
        }
    }

    // Check if the handler itself is wrapped with an auth HOF, e.g. withAuth(handler)
    if !has_auth && ht == "call_expression" {
        let htxt = node_text(handler_node, src).trim();
        if ts_looks_like_auth_keyword(htxt) {
            has_auth = true;
            auth_summary = htxt.to_string();
        }
    }

    // Check inline handler body for auth checks
    if !has_auth && (ht == "arrow_function" || ht == "function_expression") {
        if let Some(hbody) = handler_node.child_by_field_name("body") {
            let mut dummy_se = SideEffects::NONE;
            let mut body_auth: Option<String> = None;
            scan_ts_body(
                hbody,
                src,
                &mut dummy_se,
                &mut ctx.out.call_names,
                Some(&mut body_auth),
                false,
            );
            if let Some(auth_nm) = body_auth {
                has_auth = true;
                auth_summary = auth_nm;
            }
        }
    }

    ctx.out.routes.push(RouteInfo {
        method: http_method.to_string(),
        path: route_path,
        handler_name,
        line,
        has_auth_guard: has_auth,
        auth_summary,
    });
}

/// Extracts decorator call name, optional first string argument, and full trimmed text (NestJS).
fn parse_ts_decorator<'a>(
    dec_node: Node<'_>,
    src: &'a str,
) -> Option<(&'a str, String, &'a str)> {
    let full_txt = node_text(dec_node, src).trim();
    let expr = dec_node.named_child(0)?;
    match expr.kind() {
        "call_expression" => {
            let fn_node = expr.child_by_field_name("function")?;
            let name = node_text(fn_node, src);
            let mut first_str = String::new();
            if let Some(args) = expr.child_by_field_name("arguments") {
                if let Some(first) = args.named_child(0) {
                    if is_string_like_node(first) {
                        first_str = unquote_string_node(first, src);
                    }
                }
            }
            Some((name, first_str, full_txt))
        }
        "identifier" | "member_expression" => Some((node_text(expr, src), String::new(), full_txt)),
        _ => None,
    }
}

fn extract_ts_class(
    ctx: &mut TsWalkCtx<'_>,
    cls_node: Node<'_>,
    outer_decs: &[Node<'_>],
    is_exported: bool,
) {
    let src = ctx.src;
    let Some(cbody_node) = cls_node.child_by_field_name("body") else {
        return;
    };
    let class_name = cls_node
        .child_by_field_name("name")
        .map(|n| node_text(n, src).to_string())
        .unwrap_or_else(|| "AnonymousClass".to_string());

    // Collect class-level decorators from both export_statement and class_declaration
    let mut class_decs: Vec<Node<'_>> = outer_decs.to_vec();
    for i in 0..cls_node.named_child_count() {
        if let Some(ch) = cls_node.named_child(i) {
            if ch.kind() == "decorator" {
                class_decs.push(ch);
            }
        }
    }

    let mut controller_prefix: Option<String> = None;
    let mut class_has_auth = false;
    let mut class_auth_summary = String::new();

    for dec in &class_decs {
        let Some((dname, dstr, dfull)) = parse_ts_decorator(*dec, src) else {
            continue;
        };
        if dname == "Controller" {
            controller_prefix = Some(dstr);
        } else if ts_looks_like_auth_keyword(dfull) {
            class_has_auth = true;
            if class_auth_summary.is_empty() {
                class_auth_summary = dfull.to_string();
            } else {
                class_auth_summary.push_str(", ");
                class_auth_summary.push_str(dfull);
            }
        }
    }

    // Walk class_body: preceding sibling decorators attach to the next method_definition
    let mut pending_decs: Vec<Node<'_>> = Vec::new();
    for i in 0..cbody_node.named_child_count() {
        let Some(member) = cbody_node.named_child(i) else {
            continue;
        };
        match member.kind() {
            "decorator" => {
                pending_decs.push(member);
                continue;
            }
            "method_definition" => {
                let mname = member
                    .child_by_field_name("name")
                    .map(|n| node_text(n, src))
                    .unwrap_or("anonymous");
                let priv_mod = has_private_or_protected_modifier(member, src);
                record_ts_function_symbol(
                    ctx,
                    member,
                    mname,
                    Some(&class_name),
                    is_exported,
                    false,
                    priv_mod,
                    None,
                );

                // Inspect NestJS method route & auth decorators
                let mut route_method: Option<&'static str> = None;
                let mut route_subpath = String::new();
                let mut has_auth = class_has_auth;
                let mut auth_summary = class_auth_summary.clone();
                let mut explicit_public = false;

                for dec in &pending_decs {
                    let Some((dname, dstr, dfull)) = parse_ts_decorator(*dec, src) else {
                        continue;
                    };
                    if let Some(hm) = match_http_method_name(dname) {
                        route_method = Some(hm);
                        route_subpath = dstr;
                    } else if ts_is_public_override_decorator(dname) {
                        explicit_public = true;
                    } else if ts_looks_like_auth_keyword(dfull) {
                        has_auth = true;
                        if auth_summary.is_empty() {
                            auth_summary = dfull.to_string();
                        } else {
                            auth_summary.push_str(", ");
                            auth_summary.push_str(dfull);
                        }
                    }
                }

                if let Some(rm) = route_method {
                    if explicit_public {
                        has_auth = false;
                        auth_summary.clear();
                    }
                    ctx.out.routes.push(RouteInfo {
                        method: rm.to_string(),
                        path: join_url_paths(
                            controller_prefix.as_deref().unwrap_or(""),
                            &route_subpath,
                        ),
                        handler_name: format!("{class_name}.{mname}"),
                        line: member.start_position().row as u32 + 1,
                        has_auth_guard: has_auth,
                        auth_summary,
                    });
                }
            }
            "public_field_definition" => {
                if let (Some(fname), Some(fval)) = (
                    member.child_by_field_name("name"),
                    member.child_by_field_name("value"),
                ) {
                    if matches!(fval.kind(), "arrow_function" | "function_expression") {
                        let fnm = node_text(fname, src);
                        let priv_mod = has_private_or_protected_modifier(member, src);
                        record_ts_function_symbol(
                            ctx,
                            fval,
                            fnm,
                            Some(&class_name),
                            is_exported,
                            false,
                            priv_mod,
                            None,
                        );
                    }
                }
            }
            _ => {}
        }

        pending_decs.clear();
    }
}

fn extract_ts_var_decl(ctx: &mut TsWalkCtx<'_>, decl: Node<'_>, is_exported: bool) {
    let src = ctx.src;
    for i in 0..decl.named_child_count() {
        let Some(child) = decl.named_child(i) else {
            continue;
        };
        if child.kind() != "variable_declarator" {
            continue;
        }
        let Some(name_node) = child.child_by_field_name("name") else {
            continue;
        };
        let Some(val_node) = child.child_by_field_name("value") else {
            continue;
        };

        match val_node.kind() {
            "arrow_function" | "function_expression" => {
                if name_node.kind() == "identifier" {
                    let sname = node_text(name_node, src);
                    record_ts_function_symbol(
                        ctx,
                        val_node,
                        sname,
                        None,
                        is_exported,
                        false,
                        false,
                        None,
                    );
                }
            }
            "call_expression" => {
                try_extract_require_or_dynamic_import(ctx, val_node, Some(name_node));
                try_extract_http_route_call(ctx, val_node);

                // Handle HOF-wrapped exported functions, e.g. export const POST = withAuth(async (req) => ...)
                if is_exported && name_node.kind() == "identifier" {
                    let wrapper_auth = val_node
                        .child_by_field_name("function")
                        .map(|cfn| node_text(cfn, src).trim())
                        .filter(|wtxt| ts_looks_like_auth_keyword(wtxt))
                        .map(|wtxt| format!("{wtxt}(...)"));

                    if let Some(cargs) = val_node.child_by_field_name("arguments") {
                        for k in 0..cargs.named_child_count() {
                            if let Some(arg) = cargs.named_child(k) {
                                if matches!(arg.kind(), "arrow_function" | "function_expression") {
                                    let sname = node_text(name_node, src);
                                    record_ts_function_symbol(
                                        ctx,
                                        arg,
                                        sname,
                                        None,
                                        true,
                                        false,
                                        false,
                                        wrapper_auth.as_deref(),
                                    );
                                    break;
                                }
                            }
                        }
                    }
                }

                let mut dummy_se = SideEffects::NONE;
                scan_ts_body(
                    val_node,
                    src,
                    &mut dummy_se,
                    &mut ctx.out.call_names,
                    None,
                    true,
                );
            }
            _ => {
                let mut dummy_se = SideEffects::NONE;
                scan_ts_body(
                    val_node,
                    src,
                    &mut dummy_se,
                    &mut ctx.out.call_names,
                    None,
                    true,
                );
            }
        }
    }
}

fn extract_ts_interface_or_type(ctx: &mut TsWalkCtx<'_>, node: Node<'_>, is_exported: bool) {
    if !is_exported {
        return;
    }
    let src = ctx.src;
    let kind = node.kind();
    let Some(name_node) = node.child_by_field_name("name") else {
        return;
    };
    let sname = node_text(name_node, src).to_string();

    let payload = if kind == "interface_declaration" {
        node.child_by_field_name("body")
    } else {
        node.child_by_field_name("value")
    };
    let Some(payload) = payload else {
        return;
    };

    ctx.out.symbols.push(SymbolInfo {
        name: sname.clone(),
        short_name: sname,
        params_sig: normalize_ts_sig(node_text(payload, src)),
        return_type: if kind == "interface_declaration" {
            "interface".to_string()
        } else {
            "type".to_string()
        },
        line: node.start_position().row as u32 + 1,
        is_async: false,
        is_public: true,
        is_method: false,
        side_effects: SideEffects::NONE,
        body_hash: hash_ts_ast_node(payload, src, FNV1A_OFFSET_BASIS),
    });
}

fn scan_for_route_calls(ctx: &mut TsWalkCtx<'_>, node: Node<'_>) {
    if node.kind() == "call_expression" {
        try_extract_require_or_dynamic_import(ctx, node, None);
        try_extract_http_route_call(ctx, node);
    }
    for i in 0..node.named_child_count() {
        if let Some(child) = node.named_child(i) {
            scan_for_route_calls(ctx, child);
        }
    }
}

fn extract_commonjs_exports(ctx: &mut TsWalkCtx<'_>, expr_stmt: Node<'_>) {
    let src = ctx.src;
    let Some(expr) = expr_stmt.named_child(0) else {
        return;
    };
    if expr.kind() != "assignment_expression" {
        return;
    }
    let Some(left) = expr.child_by_field_name("left") else {
        return;
    };
    let Some(right) = expr.child_by_field_name("right") else {
        return;
    };
    let ltxt = node_text(left, src);

    if ltxt.starts_with("exports.") || ltxt.starts_with("module.exports.") {
        let sname = ltxt.rsplit('.').next().unwrap_or("default");
        match right.kind() {
            "arrow_function" | "function_expression" => {
                record_ts_function_symbol(ctx, right, sname, None, true, false, false, None);
            }
            "identifier" => {
                add_unique_name(&mut ctx.deferred_exports, node_text(right, src));
            }
            _ => {}
        }
    } else if ltxt == "module.exports" {
        match right.kind() {
            "identifier" => {
                add_unique_name(&mut ctx.deferred_exports, node_text(right, src));
            }
            "object" => {
                for i in 0..right.named_child_count() {
                    if let Some(prop) = right.named_child(i) {
                        match prop.kind() {
                            "shorthand_property_identifier" => {
                                add_unique_name(&mut ctx.deferred_exports, node_text(prop, src));
                            }
                            "pair" => {
                                if let Some(val) = prop.child_by_field_name("value") {
                                    if val.kind() == "identifier" {
                                        add_unique_name(
                                            &mut ctx.deferred_exports,
                                            node_text(val, src),
                                        );
                                    }
                                }
                            }
                            _ => {}
                        }
                    }
                }
            }
            _ => {}
        }
    }
}

fn export_stmt_is_default(export_stmt: Node<'_>) -> bool {
    for i in 0..export_stmt.child_count() {
        if let Some(c) = export_stmt.child(i) {
            if !c.is_named() && c.kind() == "default" {
                return true;
            }
        }
    }
    false
}

fn walk_ts_statement(
    ctx: &mut TsWalkCtx<'_>,
    stmt: Node<'_>,
    is_exported: bool,
    is_default_export: bool,
    outer_decs: &[Node<'_>],
) {
    let src = ctx.src;
    match stmt.kind() {
        "import_statement" => {
            if let Some(src_node) = stmt.child_by_field_name("source") {
                extract_ts_import_from_source(ctx, stmt, src_node);
            }
        }
        "export_statement" => {
            if let Some(src_node) = stmt.child_by_field_name("source") {
                // Re-export: export { x } from './y' or export * from './y'
                extract_ts_import_from_source(ctx, stmt, src_node);
                return;
            }

            let is_def = export_stmt_is_default(stmt);

            // Collect decorators on export_statement (NestJS @Controller export class ...)
            let mut decs = Vec::new();
            for i in 0..stmt.named_child_count() {
                if let Some(ch) = stmt.named_child(i) {
                    if ch.kind() == "decorator" {
                        decs.push(ch);
                    }
                }
            }

            if let Some(decl) = stmt.child_by_field_name("declaration") {
                walk_ts_statement(ctx, decl, true, is_def, &decs);
                return;
            }

            // export default <expr>
            if let Some(val) = stmt.child_by_field_name("value") {
                match val.kind() {
                    "arrow_function" | "function_expression" => {
                        record_ts_function_symbol(
                            ctx, val, "default", None, true, true, false, None,
                        );
                    }
                    "call_expression" => {
                        let wrapper_auth = val
                            .child_by_field_name("function")
                            .map(|cfn| node_text(cfn, src).trim())
                            .filter(|wtxt| ts_looks_like_auth_keyword(wtxt))
                            .map(|wtxt| format!("{wtxt}(...)"));

                        let mut recorded = false;
                        if let Some(cargs) = val.child_by_field_name("arguments") {
                            for k in 0..cargs.named_child_count() {
                                if let Some(arg) = cargs.named_child(k) {
                                    if matches!(
                                        arg.kind(),
                                        "arrow_function" | "function_expression"
                                    ) {
                                        record_ts_function_symbol(
                                            ctx,
                                            arg,
                                            "default",
                                            None,
                                            true,
                                            true,
                                            false,
                                            wrapper_auth.as_deref(),
                                        );
                                        recorded = true;
                                        break;
                                    }
                                }
                            }
                        }

                        if !recorded && ctx.is_next_pages_api {
                            ctx.out.routes.push(RouteInfo {
                                method: "ROUTE".to_string(),
                                path: ctx.next_pages_url.clone(),
                                handler_name: "default".to_string(),
                                line: val.start_position().row as u32 + 1,
                                has_auth_guard: wrapper_auth.is_some(),
                                auth_summary: wrapper_auth.unwrap_or_default(),
                            });
                        }
                    }
                    "identifier" => {
                        add_unique_name(&mut ctx.deferred_exports, node_text(val, src));
                    }
                    _ => {}
                }
                return;
            }

            // export { foo, bar }
            for i in 0..stmt.named_child_count() {
                if let Some(ch) = stmt.named_child(i) {
                    if ch.kind() == "export_clause" {
                        for k in 0..ch.named_child_count() {
                            if let Some(spec) = ch.named_child(k) {
                                if spec.kind() == "export_specifier" {
                                    if let Some(nm) = spec.child_by_field_name("name") {
                                        add_unique_name(
                                            &mut ctx.deferred_exports,
                                            node_text(nm, src),
                                        );
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
        "function_declaration" | "generator_function_declaration" => {
            let sname = stmt
                .child_by_field_name("name")
                .map(|n| node_text(n, src))
                .unwrap_or("default");
            record_ts_function_symbol(
                ctx,
                stmt,
                sname,
                None,
                is_exported,
                is_default_export,
                false,
                None,
            );
            // Also detect routes registered inside setup/register functions
            if let Some(body) = stmt.child_by_field_name("body") {
                scan_for_route_calls(ctx, body);
            }
        }
        "class_declaration" | "abstract_class_declaration" => {
            extract_ts_class(ctx, stmt, outer_decs, is_exported);
        }
        "lexical_declaration" | "variable_declaration" => {
            extract_ts_var_decl(ctx, stmt, is_exported);
        }
        "interface_declaration" | "type_alias_declaration" => {
            extract_ts_interface_or_type(ctx, stmt, is_exported);
        }
        "expression_statement" => {
            extract_commonjs_exports(ctx, stmt);
            scan_for_route_calls(ctx, stmt);
            let mut dummy_se = SideEffects::NONE;
            scan_ts_body(
                stmt,
                src,
                &mut dummy_se,
                &mut ctx.out.call_names,
                None,
                true,
            );
        }
        _ => {
            scan_for_route_calls(ctx, stmt);
            let mut dummy_se = SideEffects::NONE;
            scan_ts_body(
                stmt,
                src,
                &mut dummy_se,
                &mut ctx.out.call_names,
                None,
                true,
            );
        }
    }
}

fn detect_nextjs_file_route(ctx: &mut TsWalkCtx<'_>, path: &str) {
    let norm = strip_ts_ext(path);

    // Next.js App Router: [src/]app/.../route
    if norm.ends_with("/route") || norm == "app/route" || norm == "src/app/route" {
        let app_pos = if let Some(rest) = norm.strip_prefix("src/app") {
            Some(rest)
        } else if let Some(rest) = norm.strip_prefix("app") {
            Some(rest)
        } else {
            norm.find("/app/").map(|idx| &norm[idx + 4..])
        };

        if let Some(ap) = app_pos {
            if let Some(url) = ap.strip_suffix("/route") {
                ctx.is_next_app_route = true;
                ctx.next_app_url = if url.is_empty() {
                    "/".to_string()
                } else {
                    url.to_string()
                };
            }
        }
        return;
    }

    // Next.js Pages API: [src/]pages/api/...
    let api_pos = if norm.starts_with("src/pages/api/") {
        Some(&norm[9..])
    } else if norm.starts_with("pages/api/") {
        Some(&norm[5..])
    } else {
        norm.find("/pages/api/").map(|idx| &norm[idx + 6..])
    };

    if let Some(mut ap) = api_pos {
        if ap.len() > 6 {
            if let Some(stripped) = ap.strip_suffix("/index") {
                ap = stripped;
            }
        }
        ctx.is_next_pages_api = true;
        ctx.next_pages_url = ap.to_string();
    }
}

/// Normalizes a slash-separated path by resolving `.` and `..` segments.
fn normalize_rel_path(importer_path: &str, spec: &str) -> String {
    let mut segs: Vec<&str> = Vec::new();

    if let Some(last_slash) = importer_path.rfind(['/', '\\']) {
        let dir = &importer_path[..last_slash];
        for s in dir.split(['/', '\\']) {
            if !s.is_empty() {
                segs.push(s);
            }
        }
    }

    for s in spec.split(['/', '\\']) {
        match s {
            "" | "." => {}
            ".." => {
                segs.pop();
            }
            part => segs.push(part),
        }
    }

    segs.join("/")
}

impl LangAdapter for TsAdapter {
    fn name(&self) -> &'static str {
        "typescript"
    }

    fn file_ext(&self) -> &'static str {
        ".ts"
    }

    fn matches_path(&self, path: &str) -> bool {
        if path.starts_with("node_modules/") || path.contains("/node_modules/") {
            return false;
        }
        if path.ends_with(".d.ts") || path.ends_with(".d.mts") || path.ends_with(".d.cts") {
            return false;
        }
        path.ends_with(".ts")
            || path.ends_with(".tsx")
            || path.ends_with(".mts")
            || path.ends_with(".cts")
            || path.ends_with(".js")
            || path.ends_with(".jsx")
            || path.ends_with(".mjs")
            || path.ends_with(".cjs")
    }

    fn is_test_file(&self, path: &str) -> bool {
        if path.starts_with("tests/")
            || path.starts_with("test/")
            || path.starts_with("__tests__/")
            || path.starts_with("e2e/")
            || path.contains("/tests/")
            || path.contains("/test/")
            || path.contains("/__tests__/")
            || path.contains("/__mocks__/")
        {
            return true;
        }
        let base = path.rsplit('/').next().unwrap_or(path);
        base.contains(".test.")
            || base.contains(".spec.")
            || base.ends_with("_test.ts")
            || base.ends_with("_test.tsx")
            || base.ends_with("_test.js")
            || base.ends_with("_test.jsx")
            || base.starts_with("test_")
    }

    fn analyze_file(&self, path: &str, source: &str) -> Option<FileAnalysis> {
        let mut parser = Parser::new();
        let lang = if has_tsx_extension(path) {
            tree_sitter_typescript::LANGUAGE_TSX.into()
        } else {
            tree_sitter_typescript::LANGUAGE_TYPESCRIPT.into()
        };
        parser.set_language(&lang).ok()?;
        let tree = parser.parse(source, None)?;
        let root = tree.root_node();

        let mut out = FileAnalysis {
            path: path.to_string(),
            module_name: strip_ts_ext(path),
            semantic_hash: hash_ts_ast_node(root, source, FNV1A_OFFSET_BASIS),
            ..Default::default()
        };

        let mut ctx = TsWalkCtx {
            src: source,
            out: &mut out,
            router_guards: Vec::new(),
            deferred_exports: Vec::new(),
            is_next_app_route: false,
            next_app_url: String::new(),
            is_next_pages_api: false,
            next_pages_url: String::new(),
        };
        detect_nextjs_file_route(&mut ctx, path);

        for i in 0..root.named_child_count() {
            if let Some(stmt) = root.named_child(i) {
                walk_ts_statement(&mut ctx, stmt, false, false, &[]);
            }
        }

        // Promote symbols listed in `export { foo }` or `module.exports = { foo }` to public
        for exp_name in &ctx.deferred_exports {
            for sym in &mut ctx.out.symbols {
                if sym.name == *exp_name || sym.short_name == *exp_name {
                    sym.is_public = true;
                }
            }
        }

        Some(out)
    }

    fn ast_semantic_hash(&self, source: &str) -> u64 {
        let mut parser = Parser::new();
        if parser
            .set_language(&tree_sitter_typescript::LANGUAGE_TYPESCRIPT.into())
            .is_err()
        {
            return FNV1A_OFFSET_BASIS;
        }
        match parser.parse(source, None) {
            Some(tree) => hash_ts_ast_node(tree.root_node(), source, FNV1A_OFFSET_BASIS),
            None => FNV1A_OFFSET_BASIS,
        }
    }

    fn import_matches_module(
        &self,
        importer_path: &str,
        _importer_mod: &str,
        imp: &ImportInfo,
        _candidate_path: &str,
        candidate_mod: &str,
    ) -> bool {
        if imp.module_name.is_empty() || candidate_mod.is_empty() {
            return false;
        }

        let mut spec_owned = strip_ts_ext(&imp.module_name);
        while spec_owned.len() > 1 && spec_owned.ends_with('/') {
            spec_owned.pop();
        }
        let mut spec = spec_owned.as_str();

        // Case 1: Relative import (./billing, ../services/billing, ., ..)
        if spec.starts_with('.') {
            let resolved = normalize_rel_path(importer_path, spec);
            if resolved.is_empty() {
                return candidate_mod == "index";
            }
            if candidate_mod == resolved {
                return true;
            }
            return candidate_mod == format!("{resolved}/index");
        }

        // Case 2: TS/Next.js path alias (@/services/billing, ~/utils/foo, #/lib/bar)
        let mut is_alias = false;
        if let Some(rest) = spec
            .strip_prefix("@/")
            .or_else(|| spec.strip_prefix("~/"))
            .or_else(|| spec.strip_prefix("#/"))
        {
            spec = rest;
            is_alias = true;
        }

        // Avoid matching bare external npm package names (e.g. "react", "fs", "zod") against local files
        if !is_alias && !spec.contains('/') {
            return false;
        }

        if candidate_mod == spec {
            return true;
        }
        if candidate_mod == format!("{spec}/index") {
            return true;
        }

        // Suffix match for src/ or app/ baseUrl layouts (e.g. "src/services/billing" matches "@/services/billing")
        if candidate_mod.ends_with(&format!("/{spec}")) {
            return true;
        }
        if candidate_mod.ends_with(&format!("/{spec}/index")) {
            return true;
        }
        false
    }
}
