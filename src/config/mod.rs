use std::fs;
use std::path::Path;

use crate::analysis::{FindingCode, Severity};

#[derive(Debug, Clone)]
pub struct RulesConfig {
    pub auth_drop: bool,
    pub public_route: bool,
    pub contract_break: bool,
    pub new_side_effect: bool,
    pub uncovered_diff: bool,
    pub deps_drift: bool,
}

impl Default for RulesConfig {
    fn default() -> Self {
        Self {
            auth_drop: true,
            public_route: true,
            contract_break: true,
            new_side_effect: true,
            uncovered_diff: true,
            deps_drift: true,
        }
    }
}

impl RulesConfig {
    pub fn is_enabled(&self, code: FindingCode) -> bool {
        match code {
            FindingCode::AuthDrop => self.auth_drop,
            FindingCode::PublicRoute => self.public_route,
            FindingCode::ContractBreak => self.contract_break,
            FindingCode::NewSideEffect => self.new_side_effect,
            FindingCode::UncoveredDiff => self.uncovered_diff,
            FindingCode::DepsDrift => self.deps_drift,
        }
    }
}

#[derive(Debug, Clone, Default)]
pub struct AuthConfig {
    /// Route patterns intentionally left public (e.g. `"/api/webhooks/*"`, `"/api/health"`).
    pub public_routes: Vec<String>,
}

#[derive(Debug, Clone, Default)]
pub struct MizuConfig {
    /// Glob patterns for paths to ignore (e.g. `"generated/**"`, `"docs/*"`).
    pub ignore: Vec<String>,
    /// Optional default language filter (`auto`, `python`, `ts`, `rust`, `go`, `java`).
    pub lang: Option<String>,
    /// Optional default `--fail-on` severity threshold.
    pub fail_on: Option<Severity>,
    /// Optional minimum severity to include in reports.
    pub min_severity: Option<Severity>,
    pub rules: RulesConfig,
    pub auth: AuthConfig,
}

impl MizuConfig {
    /// Loads `<repo_path>/.mizuchi.toml` if present, otherwise returns defaults.
    pub fn load_from_repo(repo_path: &str) -> Self {
        let base = if repo_path.is_empty() { "." } else { repo_path };
        let candidate = Path::new(base).join(".mizuchi.toml");
        if let Ok(content) = fs::read_to_string(candidate) {
            Self::parse_toml(&content)
        } else {
            Self::default()
        }
    }

    /// Loads an explicit config file path.
    pub fn load_from_file(path: &str) -> Result<Self, String> {
        let content =
            fs::read_to_string(path).map_err(|e| format!("failed to read '{path}': {e}"))?;
        Ok(Self::parse_toml(&content))
    }

    pub fn is_ignored(&self, path: &str) -> bool {
        let norm = path.replace('\\', "/");
        self.ignore.iter().any(|pat| glob_matches(pat, &norm))
    }

    pub fn is_allowlisted_public_route(&self, route_path: &str) -> bool {
        self.auth
            .public_routes
            .iter()
            .any(|pat| glob_matches(pat, route_path))
    }

    pub fn parse_toml(src: &str) -> Self {
        let mut cfg = Self::default();
        let mut section = String::new();
        let mut active_array_key: Option<(String, String)> = None;

        for raw_line in src.lines() {
            let line = strip_comment(raw_line).trim();
            if line.is_empty() {
                continue;
            }

            if let Some((sec, key)) = active_array_key.clone() {
                let items = extract_quoted_items(line);
                apply_array_items(&mut cfg, &sec, &key, items);
                if line.contains(']') {
                    active_array_key = None;
                }
                continue;
            }

            if line.starts_with('[') && line.ends_with(']') {
                section = line[1..line.len() - 1].trim().to_string();
                continue;
            }

            let Some((raw_k, raw_v)) = line.split_once('=') else {
                continue;
            };
            let key = raw_k.trim();
            let val = raw_v.trim();

            if val.starts_with('[') {
                let items = extract_quoted_items(val);
                apply_array_items(&mut cfg, &section, key, items);
                if !val.contains(']') {
                    active_array_key = Some((section.clone(), key.to_string()));
                }
                continue;
            }

            match (section.as_str(), key) {
                ("", "lang") => {
                    let v = unquote(val);
                    if !v.is_empty() {
                        cfg.lang = Some(v);
                    }
                }
                ("", "fail_on") => {
                    cfg.fail_on = parse_severity(&unquote(val));
                }
                ("", "min_severity") => {
                    cfg.min_severity = parse_severity(&unquote(val));
                }
                ("rules", "auth_drop") => {
                    if let Some(b) = parse_bool(val) {
                        cfg.rules.auth_drop = b;
                    }
                }
                ("rules", "public_route") => {
                    if let Some(b) = parse_bool(val) {
                        cfg.rules.public_route = b;
                    }
                }
                ("rules", "contract_break") => {
                    if let Some(b) = parse_bool(val) {
                        cfg.rules.contract_break = b;
                    }
                }
                ("rules", "new_side_effect") => {
                    if let Some(b) = parse_bool(val) {
                        cfg.rules.new_side_effect = b;
                    }
                }
                ("rules", "uncovered_diff") => {
                    if let Some(b) = parse_bool(val) {
                        cfg.rules.uncovered_diff = b;
                    }
                }
                ("rules", "deps_drift") => {
                    if let Some(b) = parse_bool(val) {
                        cfg.rules.deps_drift = b;
                    }
                }
                _ => {}
            }
        }

        cfg
    }
}

fn apply_array_items(cfg: &mut MizuConfig, section: &str, key: &str, items: Vec<String>) {
    match (section, key) {
        ("", "ignore") => cfg.ignore.extend(items),
        ("auth", "public_routes") => cfg.auth.public_routes.extend(items),
        _ => {}
    }
}

fn strip_comment(line: &str) -> &str {
    let mut in_single = false;
    let mut in_double = false;
    let mut prev_esc = false;
    for (idx, ch) in line.char_indices() {
        if in_double {
            if ch == '\\' && !prev_esc {
                prev_esc = true;
                continue;
            }
            if ch == '"' && !prev_esc {
                in_double = false;
            }
            prev_esc = false;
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

fn unquote(s: &str) -> String {
    let t = s.trim();
    if t.len() >= 2
        && ((t.starts_with('"') && t.ends_with('"')) || (t.starts_with('\'') && t.ends_with('\'')))
    {
        t[1..t.len() - 1].to_string()
    } else {
        t.to_string()
    }
}

fn parse_bool(s: &str) -> Option<bool> {
    match s.trim() {
        "true" => Some(true),
        "false" => Some(false),
        _ => None,
    }
}

fn parse_severity(s: &str) -> Option<Severity> {
    match s.trim().to_ascii_lowercase().as_str() {
        "critical" => Some(Severity::Critical),
        "high" => Some(Severity::High),
        "medium" => Some(Severity::Medium),
        "info" => Some(Severity::Info),
        _ => None,
    }
}

fn extract_quoted_items(line: &str) -> Vec<String> {
    let mut out = Vec::new();
    let bytes = line.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'"' || bytes[i] == b'\'' {
            let q = bytes[i];
            i += 1;
            let start = i;
            while i < bytes.len() && bytes[i] != q {
                i += 1;
            }
            if i <= bytes.len() {
                out.push(line[start..i].to_string());
            }
            if i < bytes.len() {
                i += 1;
            }
        } else {
            i += 1;
        }
    }
    out
}

/// Glob matcher supporting `*` (single path segment), `**` (any depth), and `?`.
pub fn glob_matches(pattern: &str, text: &str) -> bool {
    let p: Vec<char> = pattern.chars().collect();
    let t: Vec<char> = text.chars().collect();
    glob_rec(&p, &t)
}

fn glob_rec(p: &[char], t: &[char]) -> bool {
    if p.is_empty() {
        return t.is_empty();
    }
    // Handle `**` matching across `/`
    if p.len() >= 2 && p[0] == '*' && p[1] == '*' {
        let rest_p = if p.len() >= 3 && p[2] == '/' {
            &p[3..]
        } else {
            &p[2..]
        };
        if glob_rec(rest_p, t) {
            return true;
        }
        return !t.is_empty() && glob_rec(p, &t[1..]);
    }
    if p[0] == '*' {
        if glob_rec(&p[1..], t) {
            return true;
        }
        return !t.is_empty() && t[0] != '/' && glob_rec(p, &t[1..]);
    }
    if t.is_empty() {
        return false;
    }
    if p[0] == '?' && t[0] != '/' {
        return glob_rec(&p[1..], &t[1..]);
    }
    if p[0] == t[0] {
        return glob_rec(&p[1..], &t[1..]);
    }
    false
}
