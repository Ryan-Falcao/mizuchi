use tree_sitter::{Node, Parser};

use crate::ast::{FileAnalysis, ImportInfo, LangAdapter, RouteInfo, SideEffects, SymbolInfo};
use crate::core::{contains_icase, fnv1a_update, FNV1A_OFFSET_BASIS};

pub struct JavaAdapter;

fn node_text<'a>(node: Node<'_>, src: &'a str) -> &'a str {
    let start = node.start_byte();
    let end = node.end_byte();
    src.get(start..end).unwrap_or("")
}

fn normalize_java_sig(raw: &str) -> String {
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
        let rest = &raw[i..];
        let ch = rest.chars().next().unwrap();
        buf.push(ch);
        i += ch.len_utf8();
    }

    buf
}

fn hash_java_ast_node(node: Node<'_>, src: &str, mut h: u64) -> u64 {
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
            h = hash_java_ast_node(child, src, h);
        }
    }
    h = fnv1a_update(h, b")");
    h
}

fn path_to_module(path: &str, package_name: Option<&str>) -> String {
    let norm = path.replace('\\', "/");
    let base = norm
        .rsplit('/')
        .next()
        .unwrap_or(&norm)
        .strip_suffix(".java")
        .unwrap_or(&norm);

    if let Some(pkg) = package_name.filter(|p| !p.is_empty()) {
        return format!("{pkg}.{base}");
    }

    let no_ext = norm.strip_suffix(".java").unwrap_or(&norm);
    let stripped = no_ext
        .strip_prefix("src/main/java/")
        .or_else(|| no_ext.strip_prefix("src/test/java/"))
        .or_else(|| no_ext.strip_prefix("src/"))
        .unwrap_or(no_ext);
    stripped.replace('/', ".")
}

fn java_looks_like_auth_keyword(text: &str) -> bool {
    const AUTH_TERMS: &[&str] = &[
        "preauthorize",
        "postauthorize",
        "secured",
        "rolesallowed",
        "requiresauthentication",
        "requiresroles",
        "requirespermissions",
        "authenticated",
        "auth",
        "admin",
        "jwt",
        "token",
        "guard",
        "security",
        "login",
        "principal",
        "oauth",
        "bearer",
        "role",
        "perm",
    ];
    AUTH_TERMS.iter().any(|t| contains_icase(text, t))
}

fn java_is_public_override_annotation(text: &str) -> bool {
    contains_icase(text, "permitall")
        || contains_icase(text, "anonymous")
        || contains_icase(text, "publicendpoint")
        || contains_icase(text, "allowanonymous")
}

fn add_unique_name(vec: &mut Vec<String>, name: &str) {
    if name.is_empty() {
        return;
    }
    if !vec.iter().any(|existing| existing == name) {
        vec.push(name.to_string());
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

fn extract_first_quoted_str(text: &str) -> Option<String> {
    let start = text.find('"')?;
    let rest = &text[start + 1..];
    let end = rest.find('"')?;
    Some(rest[..end].to_string())
}

fn classify_java_call_side_effect(callee: &str) -> SideEffects {
    let mut flags = SideEffects::NONE;

    if callee.contains("ProcessBuilder")
        || callee.ends_with(".exec")
        || callee.contains("getRuntime().exec")
    {
        flags |= SideEffects::SHELL_EXEC;
    }

    if callee.contains("HttpClient")
        || callee.contains("RestTemplate")
        || callee.contains("WebClient")
        || callee.contains("OkHttpClient")
        || callee.ends_with(".openConnection")
        || callee.ends_with(".exchange")
        || callee.ends_with(".getForObject")
        || callee.ends_with(".postForObject")
    {
        flags |= SideEffects::NETWORK;
    }

    if callee.contains("JdbcTemplate")
        || callee.contains("EntityManager")
        || callee.contains("DriverManager")
        || callee.ends_with(".executeQuery")
        || callee.ends_with(".executeUpdate")
        || callee.ends_with(".createNativeQuery")
        || callee.ends_with(".createQuery")
        || callee.contains("Repository.")
        || callee.contains("repository.")
    {
        flags |= SideEffects::DATABASE;
    }

    if callee.starts_with("Files.write")
        || callee.starts_with("Files.read")
        || callee.starts_with("Files.delete")
        || callee.starts_with("Files.create")
        || callee.contains("FileOutputStream")
        || callee.contains("FileWriter")
        || callee.contains("FileInputStream")
        || callee.contains("FileReader")
    {
        flags |= SideEffects::FILESYSTEM;
    }

    if callee == "System.getenv" || callee.ends_with(".getenv") {
        flags |= SideEffects::ENV_ACCESS;
    }

    flags
}

fn scan_java_body(
    node: Node<'_>,
    src: &str,
    out_se: &mut SideEffects,
    file_calls: &mut Vec<String>,
) {
    match node.kind() {
        "method_invocation" => {
            let full = node_text(node, src);
            let callee_part = full.split('(').next().unwrap_or(full).trim();
            *out_se |= classify_java_call_side_effect(callee_part);

            if let Some(name) = node.child_by_field_name("name") {
                add_unique_name(file_calls, node_text(name, src));
            }
            add_unique_name(file_calls, callee_part);
        }
        "object_creation_expression" => {
            if let Some(ty) = node.child_by_field_name("type") {
                let tname = node_text(ty, src);
                *out_se |= classify_java_call_side_effect(tname);
                add_unique_name(file_calls, tname);
            }
        }
        _ => {}
    }

    for i in 0..node.named_child_count() {
        if let Some(ch) = node.named_child(i) {
            scan_java_body(ch, src, out_se, file_calls);
        }
    }
}

struct JavaModInfo {
    is_public: bool,
    route_method: Option<&'static str>,
    route_path: Option<String>,
    has_auth: bool,
    auth_summary: String,
    explicit_public: bool,
}

fn inspect_java_modifiers(node: Node<'_>, src: &str, default_public: bool) -> JavaModInfo {
    let mut info = JavaModInfo {
        is_public: default_public,
        route_method: None,
        route_path: None,
        has_auth: false,
        auth_summary: String::new(),
        explicit_public: false,
    };

    let mut mods_node = None;
    for i in 0..node.named_child_count() {
        if let Some(ch) = node.named_child(i) {
            if ch.kind() == "modifiers" {
                mods_node = Some(ch);
                break;
            }
        }
    }
    let Some(mods) = mods_node else {
        return info;
    };

    for i in 0..mods.child_count() {
        let Some(ch) = mods.child(i) else {
            continue;
        };
        if !ch.is_named() {
            if ch.kind() == "public" {
                info.is_public = true;
            } else if matches!(ch.kind(), "private" | "protected") {
                info.is_public = false;
            }
            continue;
        }

        if matches!(ch.kind(), "annotation" | "marker_annotation") {
            let full_txt = node_text(ch, src).trim();
            let aname = ch
                .child_by_field_name("name")
                .map(|n| node_text(n, src))
                .unwrap_or("");
            let short = aname.rsplit('.').next().unwrap_or(aname);

            match short {
                "GetMapping" | "GET" => {
                    info.route_method = Some("GET");
                    if let Some(p) = extract_first_quoted_str(full_txt) {
                        info.route_path = Some(p);
                    }
                }
                "PostMapping" | "POST" => {
                    info.route_method = Some("POST");
                    if let Some(p) = extract_first_quoted_str(full_txt) {
                        info.route_path = Some(p);
                    }
                }
                "PutMapping" | "PUT" => {
                    info.route_method = Some("PUT");
                    if let Some(p) = extract_first_quoted_str(full_txt) {
                        info.route_path = Some(p);
                    }
                }
                "PatchMapping" | "PATCH" => {
                    info.route_method = Some("PATCH");
                    if let Some(p) = extract_first_quoted_str(full_txt) {
                        info.route_path = Some(p);
                    }
                }
                "DeleteMapping" | "DELETE" => {
                    info.route_method = Some("DELETE");
                    if let Some(p) = extract_first_quoted_str(full_txt) {
                        info.route_path = Some(p);
                    }
                }
                "RequestMapping" => {
                    if info.route_method.is_none() {
                        let m = if full_txt.contains("RequestMethod.POST") {
                            "POST"
                        } else if full_txt.contains("RequestMethod.PUT") {
                            "PUT"
                        } else if full_txt.contains("RequestMethod.PATCH") {
                            "PATCH"
                        } else if full_txt.contains("RequestMethod.DELETE") {
                            "DELETE"
                        } else if full_txt.contains("RequestMethod.GET") {
                            "GET"
                        } else {
                            "ROUTE"
                        };
                        info.route_method = Some(m);
                    }
                    if let Some(p) = extract_first_quoted_str(full_txt) {
                        info.route_path = Some(p);
                    }
                }
                "Path" => {
                    if let Some(p) = extract_first_quoted_str(full_txt) {
                        info.route_path = Some(p);
                    }
                }
                _ => {
                    if java_is_public_override_annotation(short) {
                        info.explicit_public = true;
                    } else if java_looks_like_auth_keyword(full_txt) {
                        info.has_auth = true;
                        if info.auth_summary.is_empty() {
                            info.auth_summary = full_txt.to_string();
                        } else {
                            info.auth_summary.push_str(", ");
                            info.auth_summary.push_str(full_txt);
                        }
                    }
                }
            }
        }
    }

    info
}

fn extract_java_type_decl(node: Node<'_>, src: &str, out: &mut FileAnalysis, is_interface: bool) {
    let Some(name_node) = node.child_by_field_name("name") else {
        return;
    };
    let class_name = node_text(name_node, src);
    let class_mod = inspect_java_modifiers(node, src, false);

    // For Java records, emit the record header as a public contract symbol
    if node.kind() == "record_declaration" && class_mod.is_public {
        if let Some(params) = node.child_by_field_name("parameters") {
            out.symbols.push(SymbolInfo {
                name: class_name.to_string(),
                short_name: class_name.to_string(),
                params_sig: normalize_java_sig(node_text(params, src)),
                return_type: "record".to_string(),
                line: node.start_position().row as u32 + 1,
                is_async: false,
                is_public: true,
                is_method: false,
                side_effects: SideEffects::NONE,
                body_hash: hash_java_ast_node(params, src, FNV1A_OFFSET_BASIS),
            });
        }
    }

    let Some(body) = node.child_by_field_name("body") else {
        return;
    };
    let class_prefix = class_mod.route_path.as_deref().unwrap_or("");

    for i in 0..body.named_child_count() {
        let Some(member) = body.named_child(i) else {
            continue;
        };
        match member.kind() {
            "method_declaration" => {
                let Some(mname_node) = member.child_by_field_name("name") else {
                    continue;
                };
                let short_name = node_text(mname_node, src);
                let full_name = format!("{class_name}.{short_name}");
                let mmod = inspect_java_modifiers(member, src, is_interface);

                let raw_params = member
                    .child_by_field_name("parameters")
                    .map(|n| node_text(n, src))
                    .unwrap_or("()");
                let raw_ret = member
                    .child_by_field_name("type")
                    .map(|n| node_text(n, src))
                    .unwrap_or("");

                let mut side_effects = SideEffects::NONE;
                let mut body_hash = FNV1A_OFFSET_BASIS;
                if let Some(mbody) = member.child_by_field_name("body") {
                    scan_java_body(mbody, src, &mut side_effects, &mut out.call_names);
                    body_hash = hash_java_ast_node(mbody, src, FNV1A_OFFSET_BASIS);
                }

                let line = member.start_position().row as u32 + 1;
                out.symbols.push(SymbolInfo {
                    name: full_name.clone(),
                    short_name: short_name.to_string(),
                    params_sig: normalize_java_sig(raw_params),
                    return_type: normalize_java_sig(raw_ret),
                    line,
                    is_async: false,
                    is_public: class_mod.is_public && mmod.is_public,
                    is_method: true,
                    side_effects,
                    body_hash,
                });

                if let Some(rm) = mmod.route_method {
                    let mut has_auth = class_mod.has_auth || mmod.has_auth;
                    let mut auth_summary = match (
                        class_mod.auth_summary.is_empty(),
                        mmod.auth_summary.is_empty(),
                    ) {
                        (true, true) => String::new(),
                        (false, true) => class_mod.auth_summary.clone(),
                        (true, false) => mmod.auth_summary.clone(),
                        (false, false) => {
                            format!("{}, {}", class_mod.auth_summary, mmod.auth_summary)
                        }
                    };
                    if mmod.explicit_public {
                        has_auth = false;
                        auth_summary.clear();
                    }
                    out.routes.push(RouteInfo {
                        method: rm.to_string(),
                        path: join_url_paths(class_prefix, mmod.route_path.as_deref().unwrap_or("")),
                        handler_name: full_name,
                        line,
                        has_auth_guard: has_auth,
                        auth_summary,
                    });
                }
            }
            "class_declaration" => extract_java_type_decl(member, src, out, false),
            "interface_declaration" => extract_java_type_decl(member, src, out, true),
            "record_declaration" => extract_java_type_decl(member, src, out, false),
            _ => {}
        }
    }
}

impl LangAdapter for JavaAdapter {
    fn name(&self) -> &'static str {
        "java"
    }

    fn file_ext(&self) -> &'static str {
        ".java"
    }

    fn matches_path(&self, path: &str) -> bool {
        if path.starts_with("target/")
            || path.contains("/target/")
            || path.starts_with("build/")
            || path.contains("/build/")
        {
            return false;
        }
        path.ends_with(".java")
    }

    fn is_test_file(&self, path: &str) -> bool {
        if path.starts_with("src/test/")
            || path.contains("/src/test/")
            || path.starts_with("tests/")
            || path.contains("/tests/")
        {
            return true;
        }
        let base = path.rsplit('/').next().unwrap_or(path);
        base.ends_with("Test.java")
            || base.ends_with("Tests.java")
            || base.ends_with("IT.java")
            || base.starts_with("Test")
    }

    fn analyze_file(&self, path: &str, source: &str) -> Option<FileAnalysis> {
        let mut parser = Parser::new();
        parser
            .set_language(&tree_sitter_java::LANGUAGE.into())
            .ok()?;
        let tree = parser.parse(source, None)?;
        let root = tree.root_node();

        let mut package_name: Option<String> = None;
        for i in 0..root.named_child_count() {
            if let Some(ch) = root.named_child(i) {
                if ch.kind() == "package_declaration" {
                    let txt = node_text(ch, source)
                        .trim()
                        .trim_start_matches("package")
                        .trim_end_matches(';')
                        .trim();
                    if !txt.is_empty() {
                        package_name = Some(txt.to_string());
                    }
                    break;
                }
            }
        }

        let mut out = FileAnalysis {
            path: path.to_string(),
            module_name: path_to_module(path, package_name.as_deref()),
            semantic_hash: hash_java_ast_node(root, source, FNV1A_OFFSET_BASIS),
            ..Default::default()
        };

        for i in 0..root.named_child_count() {
            let Some(child) = root.named_child(i) else {
                continue;
            };
            match child.kind() {
                "import_declaration" => {
                    let line = child.start_position().row as u32 + 1;
                    let raw = node_text(child, source)
                        .trim()
                        .trim_start_matches("import")
                        .trim()
                        .trim_start_matches("static")
                        .trim()
                        .trim_end_matches(';')
                        .trim();
                    if !raw.is_empty() {
                        let clean = raw.trim_end_matches(".*");
                        let sym = if raw.ends_with(".*") {
                            String::new()
                        } else {
                            clean.rsplit('.').next().unwrap_or("").to_string()
                        };
                        out.imports.push(ImportInfo {
                            module_name: clean.to_string(),
                            imported_sym: sym,
                            line,
                        });
                    }
                }
                "class_declaration" => extract_java_type_decl(child, source, &mut out, false),
                "interface_declaration" => extract_java_type_decl(child, source, &mut out, true),
                "record_declaration" => extract_java_type_decl(child, source, &mut out, false),
                _ => {}
            }
        }

        Some(out)
    }

    fn ast_semantic_hash(&self, source: &str) -> u64 {
        let mut parser = Parser::new();
        if parser
            .set_language(&tree_sitter_java::LANGUAGE.into())
            .is_err()
        {
            return FNV1A_OFFSET_BASIS;
        }
        match parser.parse(source, None) {
            Some(tree) => hash_java_ast_node(tree.root_node(), source, FNV1A_OFFSET_BASIS),
            None => FNV1A_OFFSET_BASIS,
        }
    }

    fn import_matches_module(
        &self,
        _importer_path: &str,
        _importer_mod: &str,
        imp: &ImportInfo,
        _candidate_path: &str,
        candidate_mod: &str,
    ) -> bool {
        if imp.module_name.is_empty() || candidate_mod.is_empty() {
            return false;
        }
        // Exact class import: `import com.acme.billing.InvoiceService;`
        if candidate_mod == imp.module_name {
            return true;
        }
        // Wildcard package import: `import com.acme.billing.*;` -> module_name = `com.acme.billing`
        if imp.imported_sym.is_empty() {
            if let Some(pkg) = candidate_mod.rsplit_once('.').map(|(p, _)| p) {
                if pkg == imp.module_name {
                    return true;
                }
            }
        }
        // Static method import: `import static com.acme.billing.InvoiceService.calculate;`
        if let Some((cls, _)) = imp.module_name.rsplit_once('.') {
            if candidate_mod == cls {
                return true;
            }
        }
        false
    }
}
