use tree_sitter::{Node, Parser};

use crate::ast::{FileAnalysis, ImportInfo, LangAdapter, RouteInfo, SideEffects, SymbolInfo};
use crate::core::{contains_icase, fnv1a_update, FNV1A_OFFSET_BASIS};

pub struct PythonAdapter;

fn node_text<'a>(node: Node<'_>, src: &'a str) -> &'a str {
    let start = node.start_byte();
    let end = node.end_byte();
    src.get(start..end).unwrap_or("")
}

/// Normalizes whitespace and strips comments inside signatures/type annotations
/// so formatting-only edits never trigger false contract breaks.
fn normalize_sig(raw: &str) -> String {
    let bytes = raw.as_bytes();
    let mut buf = String::with_capacity(raw.len());
    let mut i = 0;
    let mut in_string = false;
    let mut quote = b'\0';
    let mut in_comment = false;

    while i < bytes.len() {
        let b = bytes[i];
        if in_comment {
            if b == b'\n' {
                in_comment = false;
            }
            i += 1;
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
        if b == b'#' {
            in_comment = true;
            i += 1;
            continue;
        }
        if b == b'\'' || b == b'"' {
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
        // Drop trailing comma before closing paren/bracket for multi-line formatting tolerance
        if b == b',' {
            let mut j = i + 1;
            while j < bytes.len() && bytes[j].is_ascii_whitespace() {
                j += 1;
            }
            if j < bytes.len() && (bytes[j] == b')' || bytes[j] == b']') {
                i += 1;
                continue;
            }
        }
        // Preserve multi-byte UTF-8 characters safely
        let rest = &raw[i..];
        let ch = rest.chars().next().unwrap();
        buf.push(ch);
        i += ch.len_utf8();
    }

    buf
}

fn hash_ast_node(node: Node<'_>, src: &str, mut h: u64) -> u64 {
    let kind = node.kind();
    if kind == "comment" {
        return h;
    }
    // Ignore insignificant punctuation/newlines/indents while preserving structure
    if !node.is_named() && (kind == "\n" || kind == ";" || kind == ",") {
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
            h = hash_ast_node(child, src, h);
        }
    }
    h = fnv1a_update(h, b")");
    h
}

/// Converts `"app/services/billing.py"` -> `"app.services.billing"`.
fn path_to_module(path: &str) -> String {
    let trimmed = path.strip_suffix(".py").unwrap_or(path);
    let mut mod_name: String = trimmed
        .chars()
        .map(|c| if c == '/' || c == '\\' { '.' } else { c })
        .collect();
    if let Some(stripped) = mod_name.strip_suffix(".__init__") {
        mod_name = stripped.to_string();
    }
    mod_name
}

fn looks_like_auth_keyword(text: &str) -> bool {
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
        "current_user",
        "verify_",
        "require_",
        "protected",
        "superuser",
        "staff",
        "oauth",
        "scope",
    ];
    AUTH_TERMS.iter().any(|term| contains_icase(text, term))
}

fn add_unique_call(calls: &mut Vec<String>, name: &str) {
    if name.is_empty() {
        return;
    }
    if !calls.iter().any(|existing| existing == name) {
        calls.push(name.to_string());
    }
}

fn classify_call_side_effect(callee: &str) -> SideEffects {
    let mut flags = SideEffects::NONE;

    if callee.starts_with("requests.")
        || callee.starts_with("httpx.")
        || callee.starts_with("urllib.")
        || callee.starts_with("aiohttp.")
        || callee.contains(".get(")
        || callee == "urlopen"
    {
        flags |= SideEffects::NETWORK;
    }

    if callee.ends_with(".execute")
        || callee.ends_with(".executemany")
        || callee.ends_with(".commit")
        || callee.ends_with(".raw")
        || callee.starts_with("cursor.")
        || callee.starts_with("session.add")
        || callee.starts_with("session.delete")
        || callee.starts_with("db.add")
        || callee.starts_with("db.delete")
        || callee.starts_with("db.execute")
        || callee.starts_with("db.commit")
        || callee.ends_with(".bulk_create")
    {
        flags |= SideEffects::DATABASE;
    }

    if callee.starts_with("subprocess.")
        || callee == "os.system"
        || callee == "os.popen"
        || callee == "eval"
        || callee == "exec"
        || callee == "__import__"
    {
        flags |= SideEffects::SHELL_EXEC;
    }

    if callee == "open"
        || callee == "os.remove"
        || callee == "os.unlink"
        || callee.starts_with("shutil.")
        || callee.ends_with(".write_text")
        || callee.ends_with(".write_bytes")
        || callee.ends_with(".unlink")
    {
        flags |= SideEffects::FILESYSTEM;
    }

    if callee == "os.getenv" || callee.starts_with("os.environ") {
        flags |= SideEffects::ENV_ACCESS;
    }

    flags
}

/// Recursively scans a function body for side-effects and called symbol names.
fn scan_body_calls(
    node: Node<'_>,
    src: &str,
    out_se: &mut SideEffects,
    file_calls: &mut Vec<String>,
) {
    match node.kind() {
        "call" => {
            if let Some(fn_node) = node.child_by_field_name("function") {
                let callee = node_text(fn_node, src);
                *out_se |= classify_call_side_effect(callee);

                match fn_node.kind() {
                    "identifier" => add_unique_call(file_calls, callee),
                    "attribute" => {
                        if let Some(attr) = fn_node.child_by_field_name("attribute") {
                            add_unique_call(file_calls, node_text(attr, src));
                        }
                        add_unique_call(file_calls, callee);
                    }
                    _ => {}
                }
            }
        }
        "attribute" if node_text(node, src) == "os.environ" => {
            *out_se |= SideEffects::ENV_ACCESS;
        }
        _ => {}
    }

    let count = node.named_child_count();
    for i in 0..count {
        if let Some(child) = node.named_child(i) {
            // Avoid double-counting nested function/class defs inside this scan
            if matches!(child.kind(), "function_definition" | "class_definition") {
                continue;
            }
            scan_body_calls(child, src, out_se, file_calls);
        }
    }
}

/// Extracts string literal content inside a route decorator, e.g. `@app.get("/users")` -> `"/users"`.
fn extract_first_string_arg(call_node: Node<'_>, src: &str) -> String {
    let Some(args) = call_node.child_by_field_name("arguments") else {
        return "/".to_string();
    };
    let n = args.named_child_count();
    for i in 0..n {
        if let Some(arg) = args.named_child(i) {
            if arg.kind() == "string" {
                let raw = node_text(arg, src);
                if raw.len() >= 2
                    && (raw.starts_with('"') || raw.starts_with('\''))
                    && (raw.ends_with('"') || raw.ends_with('\''))
                {
                    return raw[1..raw.len() - 1].to_string();
                }
                return raw.to_string();
            }
        }
    }
    "/".to_string()
}

fn match_http_route_decorator(
    dec_node: Node<'_>,
    src: &str,
) -> Option<(&'static str, String, bool)> {
    let expr = dec_node.named_child(0)?;
    if expr.kind() != "call" {
        return None;
    }
    let fn_node = expr.child_by_field_name("function")?;
    if fn_node.kind() != "attribute" {
        return None;
    }
    let attr = fn_node.child_by_field_name("attribute")?;
    let http_method = match node_text(attr, src) {
        "get" => "GET",
        "post" => "POST",
        "put" => "PUT",
        "patch" => "PATCH",
        "delete" => "DELETE",
        "route" | "api_route" => "ROUTE",
        "websocket" => "WS",
        _ => return None,
    };

    // Check if decorator itself passes FastAPI `dependencies=[Depends(auth...)]`
    let full_dec = node_text(expr, src);
    let dec_has_auth = full_dec.contains("dependencies=") && looks_like_auth_keyword(full_dec);
    let route_path = extract_first_string_arg(expr, src);

    Some((http_method, route_path, dec_has_auth))
}

fn extract_function(
    fn_node: Node<'_>,
    decorators: &[Node<'_>],
    class_prefix: Option<&str>,
    src: &str,
    out: &mut FileAnalysis,
) {
    let Some(name_node) = fn_node.child_by_field_name("name") else {
        return;
    };
    let short_name = node_text(name_node, src);
    let full_name = match class_prefix {
        Some(prefix) => format!("{prefix}.{short_name}"),
        None => short_name.to_string(),
    };

    let raw_params = fn_node
        .child_by_field_name("parameters")
        .map(|n| node_text(n, src))
        .unwrap_or("()");
    let raw_ret = fn_node
        .child_by_field_name("return_type")
        .map(|n| node_text(n, src))
        .unwrap_or("");

    let is_async = fn_node
        .child(0)
        .map(|first| first.kind() == "async")
        .unwrap_or(false);

    let mut side_effects = SideEffects::NONE;
    let mut body_hash = FNV1A_OFFSET_BASIS;
    if let Some(body_node) = fn_node.child_by_field_name("body") {
        scan_body_calls(body_node, src, &mut side_effects, &mut out.call_names);
        body_hash = hash_ast_node(body_node, src, FNV1A_OFFSET_BASIS);
    }

    let line = fn_node.start_position().row as u32 + 1;
    let is_public = !short_name.is_empty() && !short_name.starts_with('_');

    out.symbols.push(SymbolInfo {
        name: full_name.clone(),
        short_name: short_name.to_string(),
        params_sig: normalize_sig(raw_params),
        return_type: normalize_sig(raw_ret),
        line,
        is_async,
        is_public,
        is_method: class_prefix.is_some(),
        side_effects,
        body_hash,
    });

    // Inspect decorators and FastAPI parameters for HTTP routes & auth guards
    let mut route_method: Option<&'static str> = None;
    let mut route_path: Option<String> = None;
    let mut has_auth = false;
    let mut auth_summary = String::new();

    for &dec in decorators {
        if let Some((m, p, dec_auth)) = match_http_route_decorator(dec, src) {
            route_method = Some(m);
            route_path = Some(p);
            if dec_auth {
                has_auth = true;
                auth_summary = "route dependencies(auth)".to_string();
            }
        } else {
            let dec_txt = node_text(dec, src).trim();
            if looks_like_auth_keyword(dec_txt) {
                has_auth = true;
                if auth_summary.is_empty() {
                    auth_summary = dec_txt.to_string();
                } else {
                    auth_summary.push_str(", ");
                    auth_summary.push_str(dec_txt);
                }
            }
        }
    }

    // FastAPI Depends(...) / Security(...) inside parameters
    if (raw_params.contains("Depends(") || raw_params.contains("Security("))
        && looks_like_auth_keyword(raw_params)
    {
        has_auth = true;
        if auth_summary.is_empty() {
            auth_summary = "Depends(auth)".to_string();
        } else {
            auth_summary.push_str(", Depends(auth)");
        }
    }

    if let (Some(method), Some(path)) = (route_method, route_path) {
        out.routes.push(RouteInfo {
            method: method.to_string(),
            path,
            handler_name: full_name,
            line,
            has_auth_guard: has_auth,
            auth_summary,
        });
    }
}

fn extract_imports(node: Node<'_>, src: &str, out: &mut FileAnalysis) {
    let line = node.start_position().row as u32 + 1;

    match node.kind() {
        "import_statement" => {
            for i in 0..node.named_child_count() {
                if let Some(c) = node.named_child(i) {
                    let mod_name = match c.kind() {
                        "dotted_name" => Some(node_text(c, src)),
                        "aliased_import" => {
                            c.child_by_field_name("name").map(|mn| node_text(mn, src))
                        }
                        _ => None,
                    };
                    if let Some(m) = mod_name {
                        if !m.is_empty() {
                            out.imports.push(ImportInfo {
                                module_name: m.to_string(),
                                imported_sym: String::new(),
                                line,
                            });
                        }
                    }
                }
            }
        }
        "import_from_statement" => {
            let mod_node = node.child_by_field_name("module_name");
            let mod_str = mod_node.map(|mn| node_text(mn, src)).unwrap_or("");
            let mut pushed_any = false;

            for i in 0..node.named_child_count() {
                if let Some(c) = node.named_child(i) {
                    if let Some(mn) = mod_node {
                        if c.id() == mn.id() {
                            continue;
                        }
                    }
                    let sym = match c.kind() {
                        "dotted_name" | "identifier" => Some(node_text(c, src)),
                        "aliased_import" => {
                            c.child_by_field_name("name").map(|sn| node_text(sn, src))
                        }
                        _ => None,
                    };
                    if let Some(s) = sym {
                        if !s.is_empty() {
                            out.imports.push(ImportInfo {
                                module_name: mod_str.to_string(),
                                imported_sym: s.to_string(),
                                line,
                            });
                            pushed_any = true;
                        }
                    }
                }
            }

            if !pushed_any && !mod_str.is_empty() {
                out.imports.push(ImportInfo {
                    module_name: mod_str.to_string(),
                    imported_sym: String::new(),
                    line,
                });
            }
        }
        _ => {}
    }
}

fn walk_statements(
    container: Node<'_>,
    class_prefix: Option<&str>,
    src: &str,
    out: &mut FileAnalysis,
) {
    for i in 0..container.named_child_count() {
        let Some(child) = container.named_child(i) else {
            continue;
        };
        match child.kind() {
            "import_statement" | "import_from_statement" => {
                extract_imports(child, src, out);
            }
            "function_definition" => {
                extract_function(child, &[], class_prefix, src, out);
            }
            "decorated_definition" => {
                let mut decs = Vec::new();
                let mut def_node = None;
                for j in 0..child.named_child_count() {
                    if let Some(sub) = child.named_child(j) {
                        match sub.kind() {
                            "decorator" => decs.push(sub),
                            "function_definition" | "class_definition" => def_node = Some(sub),
                            _ => {}
                        }
                    }
                }
                if let Some(def) = def_node {
                    match def.kind() {
                        "function_definition" => {
                            extract_function(def, &decs, class_prefix, src, out);
                        }
                        "class_definition" => {
                            if let (Some(cname), Some(cbody)) = (
                                def.child_by_field_name("name"),
                                def.child_by_field_name("body"),
                            ) {
                                let prefix = node_text(cname, src);
                                walk_statements(cbody, Some(prefix), src, out);
                            }
                        }
                        _ => {}
                    }
                }
            }
            "class_definition" => {
                if let (Some(cname), Some(cbody)) = (
                    child.child_by_field_name("name"),
                    child.child_by_field_name("body"),
                ) {
                    let prefix = node_text(cname, src);
                    walk_statements(cbody, Some(prefix), src, out);
                }
            }
            _ => {
                // Capture module-level calls (e.g. scripts / CLI entrypoints)
                let mut dummy_se = SideEffects::NONE;
                scan_body_calls(child, src, &mut dummy_se, &mut out.call_names);
            }
        }
    }
}

/// Resolves relative Python imports like `".billing"` or `"..core.auth"` against `importer_mod`.
fn py_resolve_import_module(importer_mod: &str, raw_import: &str) -> String {
    if !raw_import.starts_with('.') {
        return raw_import.to_string();
    }
    let dots = raw_import.bytes().take_while(|&b| b == b'.').count();
    let tail = &raw_import[dots..];

    let bytes = importer_mod.as_bytes();
    let mut end = bytes.len();
    let mut segments_to_drop = dots;
    while segments_to_drop > 0 && end > 0 {
        while end > 0 && bytes[end - 1] != b'.' {
            end -= 1;
        }
        if end > 0 && bytes[end - 1] == b'.' {
            end -= 1;
        }
        segments_to_drop -= 1;
    }

    if end == 0 {
        return tail.to_string();
    }
    if tail.is_empty() {
        return importer_mod[..end].to_string();
    }
    format!("{}.{}", &importer_mod[..end], tail)
}

impl LangAdapter for PythonAdapter {
    fn name(&self) -> &'static str {
        "python"
    }

    fn file_ext(&self) -> &'static str {
        ".py"
    }

    fn matches_path(&self, path: &str) -> bool {
        path.ends_with(".py")
    }

    fn is_test_file(&self, path: &str) -> bool {
        if path.starts_with("tests/")
            || path.starts_with("test/")
            || path.contains("/tests/")
            || path.contains("/test/")
        {
            return true;
        }
        let base = path.rsplit('/').next().unwrap_or(path);
        base.starts_with("test_") || base.ends_with("_test.py") || base == "conftest.py"
    }

    fn analyze_file(&self, path: &str, source: &str) -> Option<FileAnalysis> {
        let mut parser = Parser::new();
        parser
            .set_language(&tree_sitter_python::LANGUAGE.into())
            .ok()?;
        let tree = parser.parse(source, None)?;
        let root = tree.root_node();

        let mut out = FileAnalysis {
            path: path.to_string(),
            module_name: path_to_module(path),
            semantic_hash: hash_ast_node(root, source, FNV1A_OFFSET_BASIS),
            ..Default::default()
        };
        walk_statements(root, None, source, &mut out);
        Some(out)
    }

    fn ast_semantic_hash(&self, source: &str) -> u64 {
        let mut parser = Parser::new();
        if parser
            .set_language(&tree_sitter_python::LANGUAGE.into())
            .is_err()
        {
            return FNV1A_OFFSET_BASIS;
        }
        match parser.parse(source, None) {
            Some(tree) => hash_ast_node(tree.root_node(), source, FNV1A_OFFSET_BASIS),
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
        let resolved = py_resolve_import_module(importer_mod, &imp.module_name);
        if resolved.is_empty() {
            return false;
        }
        if candidate_mod == resolved {
            return true;
        }
        // Handle src-layout: candidate "src.app.billing" matches import "app.billing"
        let dot_res = format!(".{resolved}");
        if candidate_mod.ends_with(&dot_res) {
            return true;
        }
        // Handle `from app.services import billing` targeting `app.services.billing`
        if !imp.imported_sym.is_empty() {
            let joined = format!("{resolved}.{}", imp.imported_sym);
            if candidate_mod == joined {
                return true;
            }
            let dot_joined = format!(".{joined}");
            if candidate_mod.ends_with(&dot_joined) {
                return true;
            }
        }
        false
    }
}
