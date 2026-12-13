use std::collections::BTreeMap;

use crate::analysis::{Finding, FindingCode, Severity};
use crate::core::contains_icase;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ManifestKind {
    PackageJson,
    PyprojectToml,
    RequirementsTxt,
    CargoToml,
    GoMod,
    PomXml,
}

#[derive(Debug, Clone)]
struct DepEntry {
    name: String,
    spec: String,
    section: String,
    line: u32,
}

#[derive(Debug, Default)]
struct ManifestSnapshot {
    deps: BTreeMap<String, DepEntry>,
    scripts: BTreeMap<String, (String, u32)>,
    extra_indexes: BTreeMap<String, u32>,
}

impl ManifestSnapshot {
    fn semantically_eq(&self, other: &Self) -> bool {
        if self.deps.len() != other.deps.len()
            || self.scripts.len() != other.scripts.len()
            || self.extra_indexes.len() != other.extra_indexes.len()
        {
            return false;
        }
        let deps_eq = self.deps.iter().all(|(k, a)| {
            other
                .deps
                .get(k)
                .map(|b| a.name == b.name && a.spec == b.spec && a.section == b.section)
                .unwrap_or(false)
        });
        let scripts_eq = self.scripts.iter().all(|(k, (a_cmd, _))| {
            other
                .scripts
                .get(k)
                .map(|(b_cmd, _)| a_cmd == b_cmd)
                .unwrap_or(false)
        });
        let idx_eq = self
            .extra_indexes
            .keys()
            .all(|k| other.extra_indexes.contains_key(k));
        deps_eq && scripts_eq && idx_eq
    }
}

pub fn classify_manifest(path: &str) -> Option<ManifestKind> {
    let norm = path.replace('\\', "/");
    if norm.starts_with("node_modules/")
        || norm.contains("/node_modules/")
        || norm.starts_with("target/")
        || norm.contains("/target/")
    {
        return None;
    }
    let base = norm.rsplit('/').next().unwrap_or(&norm);
    if base == "package.json" {
        return Some(ManifestKind::PackageJson);
    }
    if base == "pyproject.toml" {
        return Some(ManifestKind::PyprojectToml);
    }
    if base == "Cargo.toml" {
        return Some(ManifestKind::CargoToml);
    }
    if base == "go.mod" {
        return Some(ManifestKind::GoMod);
    }
    if base == "pom.xml" {
        return Some(ManifestKind::PomXml);
    }
    if base.ends_with(".txt")
        && (base == "requirements.txt"
            || base.starts_with("requirements-")
            || base.starts_with("requirements_")
            || norm.contains("/requirements/")
            || norm.starts_with("requirements/"))
    {
        return Some(ManifestKind::RequirementsTxt);
    }
    None
}

pub fn manifest_matches_lang_filter(kind: ManifestKind, lang_filter: &str) -> bool {
    match lang_filter {
        "" | "auto" | "all" => true,
        "python" | "py" => matches!(
            kind,
            ManifestKind::PyprojectToml | ManifestKind::RequirementsTxt
        ),
        "ts" | "typescript" | "js" | "javascript" => matches!(kind, ManifestKind::PackageJson),
        "rust" | "rs" => matches!(kind, ManifestKind::CargoToml),
        "go" | "golang" => matches!(kind, ManifestKind::GoMod),
        "java" => matches!(kind, ManifestKind::PomXml),
        _ => true,
    }
}

fn is_risky_spec(spec: &str) -> bool {
    let s = spec.trim();
    s == "*"
        || s.eq_ignore_ascii_case("latest")
        || contains_icase(s, "git+")
        || contains_icase(s, "git://")
        || contains_icase(s, "http://")
        || contains_icase(s, "https://")
        || contains_icase(s, "github:")
        || s.contains("git=")
}

fn is_suspicious_lifecycle_script(name: &str) -> bool {
    matches!(
        name,
        "preinstall"
            | "install"
            | "postinstall"
            | "preuninstall"
            | "postuninstall"
            | "prepare"
            | "prepublish"
    )
}

fn script_has_exec_red_flags(cmd: &str) -> bool {
    const FLAGS: &[&str] = &[
        "curl ",
        "wget ",
        "powershell",
        "cmd /c",
        "bash -c",
        "sh -c",
        "node -e",
        "python -c",
        "python3 -c",
        "eval ",
        "base64",
        "| sh",
        "| bash",
        "http://",
        "https://",
    ];
    FLAGS.iter().any(|f| contains_icase(cmd, f))
}

fn extract_major_version(spec: &str) -> Option<u32> {
    let bytes = spec.as_bytes();
    let mut i = 0;
    while i < bytes.len() && !bytes[i].is_ascii_digit() {
        i += 1;
    }
    let start = i;
    while i < bytes.len() && bytes[i].is_ascii_digit() {
        i += 1;
    }
    if start == i {
        return None;
    }
    spec[start..i].parse::<u32>().ok()
}

/// Minimal line-aware JSON object string-map extractor for top-level keys in `package.json`.
fn parse_package_json(src: &str) -> ManifestSnapshot {
    let mut snap = ManifestSnapshot::default();
    let bytes = src.as_bytes();
    let mut i = 0usize;
    let mut line = 1u32;

    fn skip_ws(bytes: &[u8], i: &mut usize, line: &mut u32) {
        while *i < bytes.len() {
            match bytes[*i] {
                b'\n' => {
                    *line += 1;
                    *i += 1;
                }
                b' ' | b'\t' | b'\r' => *i += 1,
                _ => break,
            }
        }
    }

    fn read_json_string(bytes: &[u8], i: &mut usize, line: &mut u32) -> Option<String> {
        if *i >= bytes.len() || bytes[*i] != b'"' {
            return None;
        }
        *i += 1;
        let mut out = String::new();
        while *i < bytes.len() {
            let b = bytes[*i];
            if b == b'\\' && *i + 1 < bytes.len() {
                *i += 1;
                let esc = bytes[*i];
                match esc {
                    b'"' => out.push('"'),
                    b'\\' => out.push('\\'),
                    b'n' => out.push('\n'),
                    b'r' => out.push('\r'),
                    b't' => out.push('\t'),
                    other => out.push(other as char),
                }
                *i += 1;
            } else if b == b'"' {
                *i += 1;
                return Some(out);
            } else {
                if b == b'\n' {
                    *line += 1;
                }
                out.push(b as char);
                *i += 1;
            }
        }
        None
    }

    fn skip_json_value(bytes: &[u8], i: &mut usize, line: &mut u32) {
        skip_ws(bytes, i, line);
        if *i >= bytes.len() {
            return;
        }
        match bytes[*i] {
            b'"' => {
                let _ = read_json_string(bytes, i, line);
            }
            b'{' | b'[' => {
                let open = bytes[*i];
                let close = if open == b'{' { b'}' } else { b']' };
                let mut depth = 0usize;
                while *i < bytes.len() {
                    let b = bytes[*i];
                    if b == b'"' {
                        let _ = read_json_string(bytes, i, line);
                        continue;
                    }
                    if b == b'\n' {
                        *line += 1;
                    }
                    if b == open {
                        depth += 1;
                    } else if b == close {
                        depth -= 1;
                        *i += 1;
                        if depth == 0 {
                            break;
                        }
                        continue;
                    }
                    *i += 1;
                }
            }
            _ => {
                while *i < bytes.len() && !matches!(bytes[*i], b',' | b'}' | b']' | b'\n') {
                    *i += 1;
                }
            }
        }
    }

    skip_ws(bytes, &mut i, &mut line);
    if i >= bytes.len() || bytes[i] != b'{' {
        return snap;
    }
    i += 1;

    while i < bytes.len() {
        skip_ws(bytes, &mut i, &mut line);
        if i >= bytes.len() || bytes[i] == b'}' {
            break;
        }
        if bytes[i] == b',' {
            i += 1;
            continue;
        }
        let Some(top_key) = read_json_string(bytes, &mut i, &mut line) else {
            break;
        };
        skip_ws(bytes, &mut i, &mut line);
        if i < bytes.len() && bytes[i] == b':' {
            i += 1;
        }
        skip_ws(bytes, &mut i, &mut line);

        let is_dep_section = matches!(
            top_key.as_str(),
            "dependencies" | "devDependencies" | "peerDependencies" | "optionalDependencies"
        );
        let is_scripts = top_key == "scripts";

        if (is_dep_section || is_scripts) && i < bytes.len() && bytes[i] == b'{' {
            i += 1;
            while i < bytes.len() {
                skip_ws(bytes, &mut i, &mut line);
                if i >= bytes.len() || bytes[i] == b'}' {
                    if i < bytes.len() {
                        i += 1;
                    }
                    break;
                }
                if bytes[i] == b',' {
                    i += 1;
                    continue;
                }
                let entry_line = line;
                let Some(k) = read_json_string(bytes, &mut i, &mut line) else {
                    break;
                };
                skip_ws(bytes, &mut i, &mut line);
                if i < bytes.len() && bytes[i] == b':' {
                    i += 1;
                }
                skip_ws(bytes, &mut i, &mut line);
                if i < bytes.len() && bytes[i] == b'"' {
                    if let Some(v) = read_json_string(bytes, &mut i, &mut line) {
                        if is_scripts {
                            snap.scripts.insert(k, (v, entry_line));
                        } else {
                            let map_key = format!("{top_key}:{k}");
                            snap.deps.insert(
                                map_key,
                                DepEntry {
                                    name: k,
                                    spec: v,
                                    section: top_key.clone(),
                                    line: entry_line,
                                },
                            );
                        }
                    }
                } else {
                    skip_json_value(bytes, &mut i, &mut line);
                }
            }
        } else {
            skip_json_value(bytes, &mut i, &mut line);
        }
    }

    snap
}

fn strip_toml_comment(line: &str) -> &str {
    let mut in_single = false;
    let mut in_double = false;
    let mut prev_escape = false;
    for (idx, ch) in line.char_indices() {
        if in_double {
            if ch == '\\' && !prev_escape {
                prev_escape = true;
                continue;
            }
            if ch == '"' && !prev_escape {
                in_double = false;
            }
            prev_escape = false;
        } else if in_single {
            if ch == '\'' {
                in_single = false;
            }
        } else {
            match ch {
                '"' => in_double = true,
                '\'' => in_single = true,
                '#' => return &line[..idx],
                _ => {}
            }
        }
    }
    line
}

fn unquote_toml_str(s: &str) -> String {
    let t = s.trim();
    if t.len() >= 2
        && ((t.starts_with('"') && t.ends_with('"')) || (t.starts_with('\'') && t.ends_with('\'')))
    {
        t[1..t.len() - 1].to_string()
    } else {
        t.to_string()
    }
}

fn parse_cargo_toml(src: &str) -> ManifestSnapshot {
    let mut snap = ManifestSnapshot::default();
    let mut section = String::new();

    for (idx, raw_line) in src.lines().enumerate() {
        let line_no = idx as u32 + 1;
        let line = strip_toml_comment(raw_line).trim();
        if line.is_empty() {
            continue;
        }
        if line.starts_with('[') && line.ends_with(']') {
            section = line[1..line.len() - 1].trim().to_string();
            continue;
        }

        let is_dep_table = matches!(
            section.as_str(),
            "dependencies" | "dev-dependencies" | "build-dependencies" | "workspace.dependencies"
        );
        let sub_dep = section
            .strip_prefix("dependencies.")
            .or_else(|| section.strip_prefix("dev-dependencies."))
            .or_else(|| section.strip_prefix("build-dependencies."));

        if is_dep_table {
            if let Some((k, v)) = line.split_once('=') {
                let name = unquote_toml_str(k);
                let val = v.trim();
                let spec = if val.starts_with('{') {
                    // Extract compact representation (version/git/path)
                    val.split_whitespace().collect::<Vec<_>>().join(" ")
                } else {
                    unquote_toml_str(val)
                };
                if !name.is_empty() {
                    let map_key = format!("{section}:{name}");
                    snap.deps.insert(
                        map_key,
                        DepEntry {
                            name,
                            spec,
                            section: section.clone(),
                            line: line_no,
                        },
                    );
                }
            }
        } else if let Some(pkg) = sub_dep {
            if let Some((k, v)) = line.split_once('=') {
                let key = k.trim();
                if matches!(key, "version" | "git" | "path" | "rev" | "branch" | "tag") {
                    let parent = section.split('.').next().unwrap_or("dependencies");
                    let map_key = format!("{parent}:{pkg}");
                    let val = unquote_toml_str(v);
                    let entry = snap.deps.entry(map_key).or_insert_with(|| DepEntry {
                        name: pkg.to_string(),
                        spec: String::new(),
                        section: parent.to_string(),
                        line: line_no,
                    });
                    if !entry.spec.is_empty() {
                        entry.spec.push_str(", ");
                    }
                    if key == "version" {
                        entry.spec.push_str(&val);
                    } else {
                        entry.spec.push_str(&format!("{key}={val}"));
                    }
                }
            }
        }
    }

    snap
}

/// Splits a PEP 508 requirement string (e.g. `"fastapi[standard]>=0.115.0"`) into `(name, spec)`.
fn split_pep508(raw: &str) -> Option<(String, String)> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.starts_with('#') {
        return None;
    }
    // Direct URL dependency like `git+https://...`
    if trimmed.starts_with("git+")
        || trimmed.starts_with("http://")
        || trimmed.starts_with("https://")
    {
        return Some((trimmed.to_string(), trimmed.to_string()));
    }
    let mut split_at = trimmed.len();
    for (idx, ch) in trimmed.char_indices() {
        if matches!(ch, '=' | '<' | '>' | '~' | '!' | '@' | ';' | ' ') {
            split_at = idx;
            break;
        }
    }
    let name_part = trimmed[..split_at].trim();
    let name = name_part
        .split('[')
        .next()
        .unwrap_or(name_part)
        .trim()
        .to_ascii_lowercase();
    if name.is_empty() {
        return None;
    }
    let spec = trimmed[split_at..].trim().to_string();
    Some((
        name,
        if spec.is_empty() {
            "*".to_string()
        } else {
            spec
        },
    ))
}

fn parse_pyproject_toml(src: &str) -> ManifestSnapshot {
    let mut snap = ManifestSnapshot::default();
    let mut section = String::new();
    let mut in_dep_array = false;
    let mut array_section = String::new();

    for (idx, raw_line) in src.lines().enumerate() {
        let line_no = idx as u32 + 1;
        let line = strip_toml_comment(raw_line).trim();
        if line.is_empty() {
            continue;
        }
        if line.starts_with('[') && line.ends_with(']') && !in_dep_array {
            section = line[1..line.len() - 1].trim().to_string();
            continue;
        }

        if in_dep_array {
            extract_quoted_pep508_items(line, &array_section, line_no, &mut snap);
            if line.contains(']') {
                in_dep_array = false;
            }
            continue;
        }

        // PEP 621: [project] dependencies = [ ... ]
        if section == "project" {
            if let Some((k, v)) = line.split_once('=') {
                if k.trim() == "dependencies" {
                    array_section = "dependencies".to_string();
                    extract_quoted_pep508_items(v, &array_section, line_no, &mut snap);
                    if v.contains('[') && !v.contains(']') {
                        in_dep_array = true;
                    }
                }
            }
        } else if section == "project.optional-dependencies" {
            if let Some((k, v)) = line.split_once('=') {
                array_section = format!("optional-dependencies.{}", k.trim());
                extract_quoted_pep508_items(v, &array_section, line_no, &mut snap);
                if v.contains('[') && !v.contains(']') {
                    in_dep_array = true;
                }
            }
        } else if section == "tool.poetry.dependencies"
            || (section.starts_with("tool.poetry.group.") && section.ends_with(".dependencies"))
        {
            if let Some((k, v)) = line.split_once('=') {
                let name = unquote_toml_str(k).to_ascii_lowercase();
                if name == "python" || name.is_empty() {
                    continue;
                }
                let spec = unquote_toml_str(v);
                let map_key = format!("{section}:{name}");
                snap.deps.insert(
                    map_key,
                    DepEntry {
                        name,
                        spec,
                        section: section.clone(),
                        line: line_no,
                    },
                );
            }
        }
    }

    snap
}

fn extract_quoted_pep508_items(
    line: &str,
    section: &str,
    line_no: u32,
    snap: &mut ManifestSnapshot,
) {
    let bytes = line.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'"' || bytes[i] == b'\'' {
            let quote = bytes[i];
            i += 1;
            let start = i;
            while i < bytes.len() && bytes[i] != quote {
                i += 1;
            }
            if i <= bytes.len() {
                let item = &line[start..i];
                if let Some((name, spec)) = split_pep508(item) {
                    let map_key = format!("{section}:{name}");
                    snap.deps.insert(
                        map_key,
                        DepEntry {
                            name,
                            spec,
                            section: section.to_string(),
                            line: line_no,
                        },
                    );
                }
            }
            if i < bytes.len() {
                i += 1;
            }
        } else {
            i += 1;
        }
    }
}

fn parse_requirements_txt(src: &str) -> ManifestSnapshot {
    let mut snap = ManifestSnapshot::default();
    for (idx, raw_line) in src.lines().enumerate() {
        let line_no = idx as u32 + 1;
        let line = raw_line.split('#').next().unwrap_or("").trim();
        if line.is_empty() {
            continue;
        }
        if line.starts_with("--extra-index-url")
            || line.starts_with("--index-url")
            || line.starts_with("-i ")
        {
            snap.extra_indexes.insert(line.to_string(), line_no);
            continue;
        }
        if line.starts_with('-') {
            continue;
        }
        if let Some((name, spec)) = split_pep508(line) {
            let map_key = format!("requirements:{name}");
            snap.deps.insert(
                map_key,
                DepEntry {
                    name,
                    spec,
                    section: "requirements".to_string(),
                    line: line_no,
                },
            );
        }
    }
    snap
}

fn parse_go_mod(src: &str) -> ManifestSnapshot {
    let mut snap = ManifestSnapshot::default();
    let mut in_require = false;
    let mut in_replace = false;

    for (idx, raw_line) in src.lines().enumerate() {
        let line_no = idx as u32 + 1;
        let line = raw_line.split("//").next().unwrap_or("").trim();
        if line.is_empty() {
            continue;
        }
        if line == ")" {
            in_require = false;
            in_replace = false;
            continue;
        }
        if line.starts_with("require (") || line == "require(" {
            in_require = true;
            continue;
        }
        if line.starts_with("replace (") || line == "replace(" {
            in_replace = true;
            continue;
        }

        if let Some(rest) = line.strip_prefix("require ") {
            let parts: Vec<&str> = rest.split_whitespace().collect();
            if parts.len() >= 2 {
                let name = parts[0].to_string();
                let spec = parts[1].to_string();
                snap.deps.insert(
                    format!("require:{name}"),
                    DepEntry {
                        name,
                        spec,
                        section: "require".to_string(),
                        line: line_no,
                    },
                );
            }
            continue;
        }
        if let Some(rest) = line.strip_prefix("replace ") {
            if let Some((lhs, rhs)) = rest.split_once("=>") {
                let name = lhs.split_whitespace().next().unwrap_or("").to_string();
                let target = rhs.trim().to_string();
                if !name.is_empty() && !target.is_empty() {
                    snap.deps.insert(
                        format!("replace:{name}"),
                        DepEntry {
                            name,
                            spec: format!("=> {target}"),
                            section: "replace".to_string(),
                            line: line_no,
                        },
                    );
                }
            }
            continue;
        }

        if in_require {
            let parts: Vec<&str> = line.split_whitespace().collect();
            if parts.len() >= 2 {
                let name = parts[0].to_string();
                let spec = parts[1].to_string();
                snap.deps.insert(
                    format!("require:{name}"),
                    DepEntry {
                        name,
                        spec,
                        section: "require".to_string(),
                        line: line_no,
                    },
                );
            }
        } else if in_replace {
            if let Some((lhs, rhs)) = line.split_once("=>") {
                let name = lhs.split_whitespace().next().unwrap_or("").to_string();
                let target = rhs.trim().to_string();
                if !name.is_empty() && !target.is_empty() {
                    snap.deps.insert(
                        format!("replace:{name}"),
                        DepEntry {
                            name,
                            spec: format!("=> {target}"),
                            section: "replace".to_string(),
                            line: line_no,
                        },
                    );
                }
            }
        }
    }

    snap
}

fn extract_xml_tag<'a>(line: &'a str, tag: &str) -> Option<&'a str> {
    let open = format!("<{tag}>");
    let close = format!("</{tag}>");
    let start = line.find(&open)? + open.len();
    let end = line[start..].find(&close)? + start;
    Some(line[start..end].trim())
}

fn parse_pom_xml(src: &str) -> ManifestSnapshot {
    let mut snap = ManifestSnapshot::default();
    let mut in_dep = false;
    let mut group_id = String::new();
    let mut artifact_id = String::new();
    let mut version = String::new();
    let mut scope = String::new();
    let mut dep_line = 1u32;

    for (idx, raw_line) in src.lines().enumerate() {
        let line_no = idx as u32 + 1;
        let line = raw_line.trim();
        if line.starts_with("<!--") {
            continue;
        }
        if line.contains("<dependency>") {
            in_dep = true;
            group_id.clear();
            artifact_id.clear();
            version.clear();
            scope.clear();
            dep_line = line_no;
            continue;
        }
        if in_dep {
            if let Some(g) = extract_xml_tag(line, "groupId") {
                group_id = g.to_string();
            }
            if let Some(a) = extract_xml_tag(line, "artifactId") {
                artifact_id = a.to_string();
            }
            if let Some(v) = extract_xml_tag(line, "version") {
                version = v.to_string();
            }
            if let Some(s) = extract_xml_tag(line, "scope") {
                scope = s.to_string();
            }
            if line.contains("</dependency>") {
                in_dep = false;
                if !artifact_id.is_empty() {
                    let name = if group_id.is_empty() {
                        artifact_id.clone()
                    } else {
                        format!("{group_id}:{artifact_id}")
                    };
                    let sec = if scope == "test" {
                        "dev-dependencies"
                    } else {
                        "dependencies"
                    };
                    let spec = if version.is_empty() {
                        "managed".to_string()
                    } else {
                        version.clone()
                    };
                    snap.deps.insert(
                        format!("{sec}:{name}"),
                        DepEntry {
                            name,
                            spec,
                            section: sec.to_string(),
                            line: dep_line,
                        },
                    );
                }
            }
        }
    }

    snap
}

fn parse_manifest(kind: ManifestKind, src: &str) -> ManifestSnapshot {
    match kind {
        ManifestKind::PackageJson => parse_package_json(src),
        ManifestKind::CargoToml => parse_cargo_toml(src),
        ManifestKind::PyprojectToml => parse_pyproject_toml(src),
        ManifestKind::RequirementsTxt => parse_requirements_txt(src),
        ManifestKind::GoMod => parse_go_mod(src),
        ManifestKind::PomXml => parse_pom_xml(src),
    }
}

/// Analyzes dependency manifest changes between `base_src` and `head_src`.
/// Returns `(is_cosmetic, findings)`.
pub fn analyze_manifest_diff(
    path: &str,
    kind: ManifestKind,
    base_src: Option<&str>,
    head_src: Option<&str>,
) -> (bool, Vec<Finding>) {
    let base = base_src
        .map(|s| parse_manifest(kind, s))
        .unwrap_or_default();
    let head = head_src
        .map(|s| parse_manifest(kind, s))
        .unwrap_or_default();

    if base.semantically_eq(&head) {
        return (true, Vec::new());
    }

    let mut findings = Vec::new();

    // 1. Suspicious package.json lifecycle scripts (supply-chain execution vector)
    for (script_name, (head_cmd, line)) in &head.scripts {
        if !is_suspicious_lifecycle_script(script_name) {
            continue;
        }
        let changed = match base.scripts.get(script_name) {
            None => true,
            Some((base_cmd, _)) => base_cmd != head_cmd,
        };
        if changed {
            let is_crit = script_has_exec_red_flags(head_cmd);
            findings.push(Finding {
                severity: if is_crit {
                    Severity::Critical
                } else {
                    Severity::High
                },
                code: FindingCode::DepsDrift,
                file_path: path.to_string(),
                symbol_name: format!("scripts.{script_name}"),
                line: *line,
                title: format!(
                    "Lifecycle script '{}' added/modified in {}",
                    script_name, path
                ),
                detail: format!("Runs automatically on install: `{head_cmd}`"),
                blast_radius: 0,
                affected_files: Vec::new(),
            });
        }
    }

    // 2. Python requirements custom index URLs (dependency confusion risk)
    for (idx_line, line_no) in &head.extra_indexes {
        if !base.extra_indexes.contains_key(idx_line) {
            findings.push(Finding {
                severity: Severity::High,
                code: FindingCode::DepsDrift,
                file_path: path.to_string(),
                symbol_name: "index-url".to_string(),
                line: *line_no,
                title: format!("Custom package index added in {path}"),
                detail: format!("Added `{idx_line}` (verify against dependency confusion risk)"),
                blast_radius: 0,
                affected_files: Vec::new(),
            });
        }
    }

    // 3. Added or updated dependencies
    for (key, hdep) in &head.deps {
        let is_dev = contains_icase(&hdep.section, "dev");
        match base.deps.get(key) {
            None => {
                let risky = is_risky_spec(&hdep.spec);
                let sev = if risky {
                    Severity::High
                } else {
                    Severity::Medium
                };
                findings.push(Finding {
                    severity: sev,
                    code: FindingCode::DepsDrift,
                    file_path: path.to_string(),
                    symbol_name: hdep.name.clone(),
                    line: hdep.line,
                    title: format!("New dependency added: {} ({})", hdep.name, hdep.spec),
                    detail: if risky {
                        format!(
                            "Added to [{}] with unpinned/external source spec `{}`",
                            hdep.section, hdep.spec
                        )
                    } else {
                        format!("Added to [{}] with spec `{}`", hdep.section, hdep.spec)
                    },
                    blast_radius: 0,
                    affected_files: Vec::new(),
                });
            }
            Some(bdep) if bdep.spec != hdep.spec => {
                let risky = is_risky_spec(&hdep.spec);
                let major_bump = match (
                    extract_major_version(&bdep.spec),
                    extract_major_version(&hdep.spec),
                ) {
                    (Some(bm), Some(hm)) => hm != bm,
                    _ => false,
                };
                let sev = if risky || (major_bump && !is_dev) {
                    Severity::High
                } else {
                    Severity::Medium
                };
                findings.push(Finding {
                    severity: sev,
                    code: FindingCode::DepsDrift,
                    file_path: path.to_string(),
                    symbol_name: hdep.name.clone(),
                    line: hdep.line,
                    title: format!(
                        "Dependency version changed: {} ({} -> {})",
                        hdep.name, bdep.spec, hdep.spec
                    ),
                    detail: if risky {
                        format!(
                            "Updated in [{}] to unpinned/external source `{}`",
                            hdep.section, hdep.spec
                        )
                    } else if major_bump {
                        format!(
                            "Major version shift in [{}]: `{}` -> `{}`",
                            hdep.section, bdep.spec, hdep.spec
                        )
                    } else {
                        format!(
                            "Updated in [{}]: `{}` -> `{}`",
                            hdep.section, bdep.spec, hdep.spec
                        )
                    },
                    blast_radius: 0,
                    affected_files: Vec::new(),
                });
            }
            Some(_) => {}
        }
    }

    // 4. Removed dependencies
    for (key, bdep) in &base.deps {
        if !head.deps.contains_key(key) {
            findings.push(Finding {
                severity: Severity::Medium,
                code: FindingCode::DepsDrift,
                file_path: path.to_string(),
                symbol_name: bdep.name.clone(),
                line: bdep.line,
                title: format!("Dependency removed: {} ({})", bdep.name, bdep.spec),
                detail: format!("Removed from [{}]", bdep.section),
                blast_radius: 0,
                affected_files: Vec::new(),
            });
        }
    }

    (false, findings)
}
