use std::collections::HashMap;

use tree_sitter::{Node, Parser};

use crate::ast::{FileAnalysis, ImportInfo, LangAdapter, RouteInfo, SideEffects, SymbolInfo};
use crate::core::{contains_icase, fnv1a_update, FNV1A_OFFSET_BASIS};

pub struct RustAdapter;

struct RustWalkCtx<'a> {
    src: &'a str,
    out: &'a mut FileAnalysis,
    /// Maps local function names in this file to detected auth guard summary (from params or body).
    fn_auth_guards: HashMap<String, String>,
    /// Deferred Axum `.route(...)` entries to resolve against handler functions after walking the file.
    pending_axum_routes: Vec<PendingAxumRoute>,
}

struct PendingAxumRoute {
    method: String,
    path: String,
    handler_name: String,
    line: u32,
    router_auth: Option<String>,
}

fn node_text<'a>(node: Node<'_>, src: &'a str) -> &'a str {
    let start = node.start_byte();
    let end = node.end_byte();
    src.get(start..end).unwrap_or("")
}

fn normalize_rust_sig(raw: &str) -> String {
    let bytes = raw.as_bytes();
    let mut buf = String::with_capacity(raw.len());
    let mut i = 0;
    let mut in_string = false;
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
            } else if b == b'"' {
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
        if b == b'"' {
            in_string = true;
            buf.push('"');
            i += 1;
            continue;
        }
        if b.is_ascii_whitespace() {
            i += 1;
            continue;
        }
        // Drop trailing comma before closing delimiter for rustfmt tolerance
        if b == b',' {
            let mut j = i + 1;
            while j < bytes.len() && bytes[j].is_ascii_whitespace() {
                j += 1;
            }
            if j < bytes.len() && matches!(bytes[j], b')' | b']' | b'}' | b'>') {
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

fn hash_rust_ast_node(node: Node<'_>, src: &str, mut h: u64) -> u64 {
    let kind = node.kind();
    if matches!(kind, "line_comment" | "block_comment") {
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
            h = hash_rust_ast_node(child, src, h);
        }
    }
    h = fnv1a_update(h, b")");
    h
}

/// Converts `"src/analysis/deps.rs"` -> `"crate::analysis::deps"`, `"src/analysis/mod.rs"` -> `"crate::analysis"`.
fn path_to_module(path: &str) -> String {
    let norm = path.replace('\\', "/");
    let no_ext = norm.strip_suffix(".rs").unwrap_or(&norm);

    let stripped = if let Some(rest) = no_ext.strip_prefix("src/") {
        rest
    } else if let Some(idx) = no_ext.find("/src/") {
        &no_ext[idx + 5..]
    } else {
        no_ext
    };

    if matches!(stripped, "lib" | "main") {
        return "crate".to_string();
    }

    let trimmed = stripped.strip_suffix("/mod").unwrap_or(stripped);
    let parts = trimmed.replace('/', "::");
    if parts.is_empty() {
        "crate".to_string()
    } else {
        format!("crate::{parts}")
    }
}

fn rs_looks_like_auth_keyword(text: &str) -> bool {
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
        "current_user",
        "currentuser",
        "verify_",
        "require_",
        "protect",
        "oauth",
        "bearer",
        "rbac",
        "acl",
        "api_key",
        "apikey",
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

fn classify_rust_call_side_effect(callee: &str) -> SideEffects {
    let mut flags = SideEffects::NONE;

    // Shell / process execution
    if callee.contains("Command::new")
        || callee == "Command"
        || callee.contains("process::Command")
        || callee.ends_with("libc::system")
        || callee.ends_with("libc::execve")
    {
        flags |= SideEffects::SHELL_EXEC;
    }

    // Network
    if callee.starts_with("reqwest::")
        || callee.starts_with("hyper::")
        || callee.starts_with("ureq::")
        || callee.starts_with("surf::")
        || callee.contains("TcpStream::connect")
        || callee.contains("UdpSocket::bind")
    {
        flags |= SideEffects::NETWORK;
    }

    // Database
    if callee.starts_with("sqlx::")
        || callee.starts_with("diesel::")
        || callee.starts_with("rusqlite::")
        || callee.starts_with("sea_orm::")
        || callee.ends_with(".execute")
        || callee.ends_with(".fetch_one")
        || callee.ends_with(".fetch_all")
        || callee.ends_with(".fetch_optional")
        || callee.ends_with(".query_row")
    {
        flags |= SideEffects::DATABASE;
    }

    // Filesystem
    if callee.starts_with("std::fs::")
        || callee.starts_with("tokio::fs::")
        || callee.starts_with("fs::")
        || callee.contains("File::open")
        || callee.contains("File::create")
        || callee.contains("OpenOptions::new")
    {
        flags |= SideEffects::FILESYSTEM;
    }

    // Env access
    if callee.starts_with("std::env::var")
        || callee.starts_with("env::var")
        || callee.starts_with("std::env::set_var")
        || callee.starts_with("env::set_var")
        || callee.contains("dotenv")
    {
        flags |= SideEffects::ENV_ACCESS;
    }

    flags
}

fn has_pub_visibility(node: Node<'_>, src: &str) -> bool {
    for i in 0..node.named_child_count() {
        if let Some(ch) = node.named_child(i) {
            if ch.kind() == "visibility_modifier" {
                return node_text(ch, src).trim().starts_with("pub");
            }
        }
    }
    false
}

fn is_async_rust_fn(node: Node<'_>, src: &str) -> bool {
    for i in 0..node.named_child_count() {
        if let Some(ch) = node.named_child(i) {
            if ch.kind() == "function_modifiers" && node_text(ch, src).contains("async") {
                return true;
            }
        }
    }
    false
}

fn scan_rust_body(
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
                *out_se |= classify_rust_call_side_effect(callee);

                if let Some(auth_slot) = out_auth.as_deref_mut() {
                    if rs_looks_like_auth_keyword(callee) && auth_slot.is_none() {
                        *auth_slot = Some(format!("{callee}()"));
                    }
                }

                match fn_node.kind() {
                    "identifier" => add_unique_name(file_calls, callee),
                    "scoped_identifier" => {
                        if let Some(tail) = callee.rsplit("::").next() {
                            add_unique_name(file_calls, tail);
                        }
                        add_unique_name(file_calls, callee);
                    }
                    "field_expression" => {
                        if let Some(field) = fn_node.child_by_field_name("field") {
                            add_unique_name(file_calls, node_text(field, src));
                        }
                        add_unique_name(file_calls, callee);
                    }
                    _ => {}
                }
            }
        }
        "macro_invocation" => {
            if let Some(mac) = node.child_by_field_name("macro") {
                let mname = node_text(mac, src);
                *out_se |= classify_rust_call_side_effect(mname);
                add_unique_name(file_calls, mname);
            }
        }
        _ => {}
    }

    for i in 0..node.named_child_count() {
        if let Some(child) = node.named_child(i) {
            if skip_nested_fns && child.kind() == "function_item" {
                continue;
            }
            scan_rust_body(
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

fn unquote_rust_str(raw: &str) -> String {
    let t = raw.trim();
    if t.len() >= 2 && t.starts_with('"') && t.ends_with('"') {
        t[1..t.len() - 1].to_string()
    } else {
        t.to_string()
    }
}

fn match_rust_http_method(m: &str) -> Option<&'static str> {
    match m {
        "get" => Some("GET"),
        "post" => Some("POST"),
        "put" => Some("PUT"),
        "patch" => Some("PATCH"),
        "delete" => Some("DELETE"),
        "head" => Some("HEAD"),
        "options" => Some("OPTIONS"),
        "route" | "any" => Some("ROUTE"),
        _ => None,
    }
}

/// Parses Actix-web / Rocket route attributes such as `#[post("/api/admin/refund")]`.
fn parse_rust_route_attribute(attr_item: Node<'_>, src: &str) -> Option<(&'static str, String)> {
    let attr = attr_item.named_child(0)?;
    if attr.kind() != "attribute" {
        return None;
    }
    let name_node = attr.named_child(0)?;
    let raw_name = node_text(name_node, src);
    let short = raw_name.rsplit("::").next().unwrap_or(raw_name);
    let method = match_rust_http_method(short)?;

    let args = attr.child_by_field_name("arguments")?;
    let args_txt = node_text(args, src);
    // Extract first quoted string inside token_tree
    let start = args_txt.find('"')?;
    let rest = &args_txt[start + 1..];
    let end = rest.find('"')?;
    let route_path = rest[..end].to_string();
    Some((method, route_path))
}

/// Scans an expression/block for Axum `.route("/path", post(handler))` & `.layer(auth)` chains.
fn scan_axum_router_calls(ctx: &mut RustWalkCtx<'_>, node: Node<'_>, inherited_auth: Option<&str>) {
    let src = ctx.src;
    let mut chain_auth: Option<String> = inherited_auth.map(str::to_string);

    if node.kind() == "call_expression" {
        if let Some(fn_node) = node.child_by_field_name("function") {
            if fn_node.kind() == "field_expression" {
                let obj = fn_node.child_by_field_name("value");
                let field = fn_node.child_by_field_name("field");
                let args = node.child_by_field_name("arguments");

                if let (Some(field), Some(args)) = (field, args) {
                    let fname = node_text(field, src);
                    if matches!(fname, "layer" | "route_layer") {
                        let atxt = node_text(args, src).trim();
                        if rs_looks_like_auth_keyword(atxt) {
                            chain_auth = Some(format!(".{fname}{atxt}"));
                        }
                    } else if fname == "route" && args.named_child_count() >= 2 {
                        if let (Some(path_arg), Some(method_router_arg)) =
                            (args.named_child(0), args.named_child(1))
                        {
                            if path_arg.kind() == "string_literal" {
                                let route_path = unquote_rust_str(node_text(path_arg, src));
                                let line = node.start_position().row as u32 + 1;
                                extract_axum_method_router(
                                    ctx,
                                    method_router_arg,
                                    &route_path,
                                    line,
                                    chain_auth.as_deref(),
                                );
                            }
                        }
                    }

                    // Continue walking receiver chain with updated `chain_auth`
                    if let Some(obj) = obj {
                        scan_axum_router_calls(ctx, obj, chain_auth.as_deref());
                    }
                    // Also inspect arguments (e.g. `.nest("/api", inner_router)`)
                    scan_axum_router_calls(ctx, args, chain_auth.as_deref());
                    return;
                }
            }
        }
    }

    for i in 0..node.named_child_count() {
        if let Some(child) = node.named_child(i) {
            scan_axum_router_calls(ctx, child, chain_auth.as_deref());
        }
    }
}

/// Extracts `get(handler)`, `post(handler)`, or chained `get(h1).post(h2)` inside Axum `.route(...)`.
fn extract_axum_method_router(
    ctx: &mut RustWalkCtx<'_>,
    node: Node<'_>,
    route_path: &str,
    line: u32,
    router_auth: Option<&str>,
) {
    let src = ctx.src;
    if node.kind() != "call_expression" {
        return;
    }
    let Some(fn_node) = node.child_by_field_name("function") else {
        return;
    };
    let Some(args) = node.child_by_field_name("arguments") else {
        return;
    };

    let (method_ident, receiver) = match fn_node.kind() {
        "identifier" => (node_text(fn_node, src), None),
        "scoped_identifier" => {
            let txt = node_text(fn_node, src);
            (txt.rsplit("::").next().unwrap_or(txt), None)
        }
        "field_expression" => {
            let f = fn_node
                .child_by_field_name("field")
                .map(|n| node_text(n, src))
                .unwrap_or("");
            let obj = fn_node.child_by_field_name("value");
            (f, obj)
        }
        _ => ("", None),
    };

    let mut effective_auth = router_auth.map(str::to_string);
    if matches!(method_ident, "layer" | "route_layer") {
        let atxt = node_text(args, src).trim();
        if rs_looks_like_auth_keyword(atxt) {
            effective_auth = Some(format!(".{method_ident}{atxt}"));
        }
    }

    if let Some(recv) = receiver {
        extract_axum_method_router(ctx, recv, route_path, line, effective_auth.as_deref());
    }

    if let Some(http_method) = match_rust_http_method(method_ident) {
        let handler_name = args
            .named_child(0)
            .map(|h| node_text(h, src).trim().to_string())
            .unwrap_or_else(|| "anonymous".to_string());
        ctx.pending_axum_routes.push(PendingAxumRoute {
            method: http_method.to_string(),
            path: route_path.to_string(),
            handler_name,
            line,
            router_auth: effective_auth,
        });
    }
}

fn extract_rust_function(
    ctx: &mut RustWalkCtx<'_>,
    fn_node: Node<'_>,
    attrs: &[Node<'_>],
    impl_type: Option<&str>,
) {
    let src = ctx.src;
    let Some(name_node) = fn_node.child_by_field_name("name") else {
        return;
    };
    let short_name = node_text(name_node, src);
    let full_name = match impl_type {
        Some(ty) => format!("{ty}::{short_name}"),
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

    let mut side_effects = SideEffects::NONE;
    let mut body_hash = FNV1A_OFFSET_BASIS;
    let mut body_auth: Option<String> = None;

    if let Some(body_node) = fn_node.child_by_field_name("body") {
        scan_rust_body(
            body_node,
            src,
            &mut side_effects,
            &mut ctx.out.call_names,
            Some(&mut body_auth),
            true,
        );
        body_hash = hash_rust_ast_node(body_node, src, FNV1A_OFFSET_BASIS);
        scan_axum_router_calls(ctx, body_node, None);
    }

    let is_public = has_pub_visibility(fn_node, src);
    let line = fn_node.start_position().row as u32 + 1;

    ctx.out.symbols.push(SymbolInfo {
        name: full_name.clone(),
        short_name: short_name.to_string(),
        params_sig: normalize_rust_sig(raw_params),
        return_type: normalize_rust_sig(raw_ret),
        line,
        is_async: is_async_rust_fn(fn_node, src),
        is_public,
        is_method: impl_type.is_some(),
        side_effects,
        body_hash,
    });

    // Determine auth guards from attributes, extractor parameters, or body calls
    let mut route_method: Option<&'static str> = None;
    let mut route_path: Option<String> = None;
    let mut auth_parts: Vec<String> = Vec::new();

    for &attr in attrs {
        if let Some((m, p)) = parse_rust_route_attribute(attr, src) {
            route_method = Some(m);
            route_path = Some(p);
        } else {
            let atxt = node_text(attr, src).trim();
            if rs_looks_like_auth_keyword(atxt) {
                auth_parts.push(atxt.to_string());
            }
        }
    }

    if rs_looks_like_auth_keyword(raw_params) {
        auth_parts.push("auth_extractor".to_string());
    }
    if let Some(ba) = body_auth {
        auth_parts.push(ba);
    }

    if !auth_parts.is_empty() {
        let joined = auth_parts.join(", ");
        ctx.fn_auth_guards.insert(full_name.clone(), joined.clone());
        ctx.fn_auth_guards.insert(short_name.to_string(), joined);
    }

    if let (Some(method), Some(path)) = (route_method, route_path) {
        let has_auth_guard = !auth_parts.is_empty();
        ctx.out.routes.push(RouteInfo {
            method: method.to_string(),
            path,
            handler_name: full_name,
            line,
            has_auth_guard,
            auth_summary: auth_parts.join(", "),
        });
    }
}

fn extract_rust_type_contract(ctx: &mut RustWalkCtx<'_>, node: Node<'_>, kind_label: &str) {
    let src = ctx.src;
    if !has_pub_visibility(node, src) {
        return;
    }
    let Some(name_node) = node.child_by_field_name("name") else {
        return;
    };
    let sname = node_text(name_node, src).to_string();
    let payload = node
        .child_by_field_name("body")
        .or_else(|| node.child_by_field_name("type"))
        .unwrap_or(node);

    ctx.out.symbols.push(SymbolInfo {
        name: sname.clone(),
        short_name: sname,
        params_sig: normalize_rust_sig(node_text(payload, src)),
        return_type: kind_label.to_string(),
        line: node.start_position().row as u32 + 1,
        is_async: false,
        is_public: true,
        is_method: false,
        side_effects: SideEffects::NONE,
        body_hash: hash_rust_ast_node(payload, src, FNV1A_OFFSET_BASIS),
    });
}

fn collect_use_paths(node: Node<'_>, prefix: &str, src: &str, line: u32, out: &mut Vec<ImportInfo>) {
    match node.kind() {
        "scoped_identifier" => {
            let full = if prefix.is_empty() {
                node_text(node, src).to_string()
            } else {
                format!("{prefix}::{}", node_text(node, src))
            };
            if let Some((mod_part, sym_part)) = full.rsplit_once("::") {
                out.push(ImportInfo {
                    module_name: mod_part.to_string(),
                    imported_sym: sym_part.to_string(),
                    line,
                });
            } else {
                out.push(ImportInfo {
                    module_name: full,
                    imported_sym: String::new(),
                    line,
                });
            }
        }
        "identifier" => {
            let id = node_text(node, src);
            if prefix.is_empty() {
                out.push(ImportInfo {
                    module_name: id.to_string(),
                    imported_sym: String::new(),
                    line,
                });
            } else {
                out.push(ImportInfo {
                    module_name: prefix.to_string(),
                    imported_sym: id.to_string(),
                    line,
                });
            }
        }
        "self" => {
            if !prefix.is_empty() {
                out.push(ImportInfo {
                    module_name: prefix.to_string(),
                    imported_sym: String::new(),
                    line,
                });
            }
        }
        "use_as_clause" => {
            if let Some(path) = node.child_by_field_name("path") {
                collect_use_paths(path, prefix, src, line, out);
            }
        }
        "use_wildcard" => {
            let txt = node_text(node, src);
            let stripped = txt.trim_end_matches("::*").trim_end_matches('*');
            let mod_name = if prefix.is_empty() {
                stripped.to_string()
            } else if stripped.is_empty() {
                prefix.to_string()
            } else {
                format!("{prefix}::{stripped}")
            };
            if !mod_name.is_empty() {
                out.push(ImportInfo {
                    module_name: mod_name,
                    imported_sym: String::new(),
                    line,
                });
            }
        }
        "scoped_use_list" => {
            let sub_prefix = node
                .child_by_field_name("path")
                .map(|p| {
                    let pt = node_text(p, src);
                    if prefix.is_empty() {
                        pt.to_string()
                    } else {
                        format!("{prefix}::{pt}")
                    }
                })
                .unwrap_or_else(|| prefix.to_string());
            if let Some(list) = node.child_by_field_name("list") {
                for i in 0..list.named_child_count() {
                    if let Some(item) = list.named_child(i) {
                        collect_use_paths(item, &sub_prefix, src, line, out);
                    }
                }
            }
        }
        "use_list" => {
            for i in 0..node.named_child_count() {
                if let Some(item) = node.named_child(i) {
                    collect_use_paths(item, prefix, src, line, out);
                }
            }
        }
        _ => {}
    }
}

fn walk_rust_items(ctx: &mut RustWalkCtx<'_>, container: Node<'_>, impl_type: Option<&str>) {
    let src = ctx.src;
    let mut pending_attrs: Vec<Node<'_>> = Vec::new();

    for i in 0..container.named_child_count() {
        let Some(child) = container.named_child(i) else {
            continue;
        };
        match child.kind() {
            "attribute_item" => {
                pending_attrs.push(child);
                continue;
            }
            "use_declaration" => {
                let line = child.start_position().row as u32 + 1;
                if let Some(arg) = child.child_by_field_name("argument") {
                    collect_use_paths(arg, "", src, line, &mut ctx.out.imports);
                }
            }
            "mod_item" => {
                let line = child.start_position().row as u32 + 1;
                if let Some(name) = child.child_by_field_name("name") {
                    let mname = node_text(name, src);
                    if let Some(body) = child.child_by_field_name("body") {
                        // Inline module (e.g. `mod tests { ... }`)
                        let is_cfg_test = pending_attrs
                            .iter()
                            .any(|a| node_text(*a, src).contains("cfg(test)"));
                        if !is_cfg_test {
                            walk_rust_items(ctx, body, None);
                        }
                    } else {
                        // External file module `mod deps;`
                        ctx.out.imports.push(ImportInfo {
                            module_name: format!("self::{mname}"),
                            imported_sym: String::new(),
                            line,
                        });
                    }
                }
            }
            "function_item" => {
                extract_rust_function(ctx, child, &pending_attrs, impl_type);
            }
            "impl_item" => {
                let ty_name = child
                    .child_by_field_name("type")
                    .map(|t| node_text(t, src).split('<').next().unwrap_or("").trim())
                    .filter(|s| !s.is_empty());
                if let Some(body) = child.child_by_field_name("body") {
                    walk_rust_items(ctx, body, ty_name);
                }
            }
            "struct_item" => extract_rust_type_contract(ctx, child, "struct"),
            "enum_item" => extract_rust_type_contract(ctx, child, "enum"),
            "trait_item" => extract_rust_type_contract(ctx, child, "trait"),
            "type_item" => extract_rust_type_contract(ctx, child, "type"),
            _ => {}
        }

        pending_attrs.clear();
    }
}

fn resolve_rust_import_mod(importer_mod: &str, raw_mod: &str) -> String {
    if let Some(rest) = raw_mod.strip_prefix("self::") {
        return format!("{importer_mod}::{rest}");
    }
    if raw_mod == "self" {
        return importer_mod.to_string();
    }
    if let Some(rest) = raw_mod.strip_prefix("super::") {
        let parent = importer_mod
            .rsplit_once("::")
            .map(|(p, _)| p)
            .unwrap_or("crate");
        return format!("{parent}::{rest}");
    }
    if raw_mod == "super" {
        return importer_mod
            .rsplit_once("::")
            .map(|(p, _)| p.to_string())
            .unwrap_or_else(|| "crate".to_string());
    }
    raw_mod.to_string()
}

impl LangAdapter for RustAdapter {
    fn name(&self) -> &'static str {
        "rust"
    }

    fn file_ext(&self) -> &'static str {
        ".rs"
    }

    fn matches_path(&self, path: &str) -> bool {
        if path.starts_with("target/") || path.contains("/target/") {
            return false;
        }
        path.ends_with(".rs")
    }

    fn is_test_file(&self, path: &str) -> bool {
        if path.starts_with("tests/")
            || path.contains("/tests/")
            || path.starts_with("benches/")
            || path.contains("/benches/")
        {
            return true;
        }
        let base = path.rsplit('/').next().unwrap_or(path);
        base.ends_with("_test.rs") || base.ends_with("_tests.rs") || base.starts_with("test_")
    }

    fn analyze_file(&self, path: &str, source: &str) -> Option<FileAnalysis> {
        let mut parser = Parser::new();
        parser
            .set_language(&tree_sitter_rust::LANGUAGE.into())
            .ok()?;
        let tree = parser.parse(source, None)?;
        let root = tree.root_node();

        let mut out = FileAnalysis {
            path: path.to_string(),
            module_name: path_to_module(path),
            semantic_hash: hash_rust_ast_node(root, source, FNV1A_OFFSET_BASIS),
            ..Default::default()
        };

        let mut ctx = RustWalkCtx {
            src: source,
            out: &mut out,
            fn_auth_guards: HashMap::new(),
            pending_axum_routes: Vec::new(),
        };

        walk_rust_items(&mut ctx, root, None);

        // Finalize pending Axum routes, combining router `.layer(...)` and handler-level auth guards
        let pending = std::mem::take(&mut ctx.pending_axum_routes);
        for pr in pending {
            let handler_short = pr
                .handler_name
                .rsplit("::")
                .next()
                .unwrap_or(&pr.handler_name);
            let handler_auth = ctx
                .fn_auth_guards
                .get(&pr.handler_name)
                .or_else(|| ctx.fn_auth_guards.get(handler_short))
                .cloned();

            let mut parts = Vec::new();
            if let Some(ra) = pr.router_auth {
                parts.push(ra);
            }
            if let Some(ha) = handler_auth {
                parts.push(ha);
            }
            let has_auth_guard = !parts.is_empty();
            ctx.out.routes.push(RouteInfo {
                method: pr.method,
                path: pr.path,
                handler_name: pr.handler_name,
                line: pr.line,
                has_auth_guard,
                auth_summary: parts.join(", "),
            });
        }

        Some(out)
    }

    fn ast_semantic_hash(&self, source: &str) -> u64 {
        let mut parser = Parser::new();
        if parser
            .set_language(&tree_sitter_rust::LANGUAGE.into())
            .is_err()
        {
            return FNV1A_OFFSET_BASIS;
        }
        match parser.parse(source, None) {
            Some(tree) => hash_rust_ast_node(tree.root_node(), source, FNV1A_OFFSET_BASIS),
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
        if imp.module_name.is_empty() || candidate_mod.is_empty() {
            return false;
        }
        let resolved = resolve_rust_import_mod(importer_mod, &imp.module_name);
        if candidate_mod == resolved {
            return true;
        }
        // `use crate::analysis::deps;` where `module_name = "crate::analysis"`, `imported_sym = "deps"`
        if !imp.imported_sym.is_empty() {
            let joined = format!("{resolved}::{}", imp.imported_sym);
            if candidate_mod == joined {
                return true;
            }
        }
        // External crate binary importing lib crate by package name, e.g. `use mizuchi::analysis::deps;`
        if let Some((_, rest)) = resolved.split_once("::") {
            let as_crate = format!("crate::{rest}");
            if candidate_mod == as_crate {
                return true;
            }
            if !imp.imported_sym.is_empty()
                && candidate_mod == format!("{as_crate}::{}", imp.imported_sym)
            {
                return true;
            }
        }
        false
    }
}
