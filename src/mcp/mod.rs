use std::collections::BTreeMap;
use std::io::{self, BufRead, Write};

use crate::analysis;
use crate::ast::registry::LangRegistry;
use crate::cli::MIZU_VERSION;
use crate::config::MizuConfig;
use crate::git;
use crate::report::{self, write_json_str, ReportFormat};

#[derive(Debug, Clone)]
enum JsonVal {
    Null,
    Bool(bool),
    Num(String),
    Str(String),
    Arr(Vec<JsonVal>),
    Obj(BTreeMap<String, JsonVal>),
}

impl JsonVal {
    fn as_str(&self) -> Option<&str> {
        match self {
            Self::Str(s) => Some(s),
            _ => None,
        }
    }

    fn get(&self, key: &str) -> Option<&JsonVal> {
        match self {
            Self::Obj(map) => map.get(key),
            _ => None,
        }
    }

    fn to_raw_json(&self) -> String {
        let mut buf = Vec::new();
        self.write_json(&mut buf).ok();
        String::from_utf8(buf).unwrap_or_else(|_| "null".to_string())
    }

    fn write_json<W: Write>(&self, out: &mut W) -> io::Result<()> {
        match self {
            Self::Null => out.write_all(b"null"),
            Self::Bool(b) => out.write_all(if *b { b"true" } else { b"false" }),
            Self::Num(n) => out.write_all(n.as_bytes()),
            Self::Str(s) => write_json_str(out, s),
            Self::Arr(items) => {
                out.write_all(b"[")?;
                for (i, item) in items.iter().enumerate() {
                    if i > 0 {
                        out.write_all(b",")?;
                    }
                    item.write_json(out)?;
                }
                out.write_all(b"]")
            }
            Self::Obj(map) => {
                out.write_all(b"{")?;
                for (i, (k, v)) in map.iter().enumerate() {
                    if i > 0 {
                        out.write_all(b",")?;
                    }
                    write_json_str(out, k)?;
                    out.write_all(b":")?;
                    v.write_json(out)?;
                }
                out.write_all(b"}")
            }
        }
    }
}

struct JsonParser<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> JsonParser<'a> {
    fn new(src: &'a str) -> Self {
        Self {
            bytes: src.as_bytes(),
            pos: 0,
        }
    }

    fn skip_ws(&mut self) {
        while self.pos < self.bytes.len() && self.bytes[self.pos].is_ascii_whitespace() {
            self.pos += 1;
        }
    }

    fn parse_value(&mut self) -> Option<JsonVal> {
        self.skip_ws();
        let &b = self.bytes.get(self.pos)?;
        match b {
            b'"' => self.parse_string().map(JsonVal::Str),
            b'{' => self.parse_object(),
            b'[' => self.parse_array(),
            b't' if self.bytes[self.pos..].starts_with(b"true") => {
                self.pos += 4;
                Some(JsonVal::Bool(true))
            }
            b'f' if self.bytes[self.pos..].starts_with(b"false") => {
                self.pos += 5;
                Some(JsonVal::Bool(false))
            }
            b'n' if self.bytes[self.pos..].starts_with(b"null") => {
                self.pos += 4;
                Some(JsonVal::Null)
            }
            b'-' | b'0'..=b'9' => self.parse_number(),
            _ => None,
        }
    }

    fn parse_string(&mut self) -> Option<String> {
        if *self.bytes.get(self.pos)? != b'"' {
            return None;
        }
        self.pos += 1;
        let mut out = String::new();
        while self.pos < self.bytes.len() {
            let b = self.bytes[self.pos];
            if b == b'"' {
                self.pos += 1;
                return Some(out);
            }
            if b == b'\\' {
                self.pos += 1;
                let esc = *self.bytes.get(self.pos)?;
                match esc {
                    b'"' => out.push('"'),
                    b'\\' => out.push('\\'),
                    b'/' => out.push('/'),
                    b'b' => out.push('\x08'),
                    b'f' => out.push('\x0c'),
                    b'n' => out.push('\n'),
                    b'r' => out.push('\r'),
                    b't' => out.push('\t'),
                    b'u' => {
                        let hex_slice = self.bytes.get(self.pos + 1..self.pos + 5)?;
                        let hex = std::str::from_utf8(hex_slice).ok()?;
                        let code = u32::from_str_radix(hex, 16).ok()?;
                        if let Some(ch) = char::from_u32(code) {
                            out.push(ch);
                        }
                        self.pos += 4;
                    }
                    other => out.push(other as char),
                }
                self.pos += 1;
            } else {
                let s = std::str::from_utf8(&self.bytes[self.pos..]).ok()?;
                let ch = s.chars().next()?;
                out.push(ch);
                self.pos += ch.len_utf8();
            }
        }
        None
    }

    fn parse_number(&mut self) -> Option<JsonVal> {
        let start = self.pos;
        while self.pos < self.bytes.len()
            && matches!(
                self.bytes[self.pos],
                b'0'..=b'9' | b'-' | b'+' | b'.' | b'e' | b'E'
            )
        {
            self.pos += 1;
        }
        let s = std::str::from_utf8(&self.bytes[start..self.pos]).ok()?;
        Some(JsonVal::Num(s.to_string()))
    }

    fn parse_array(&mut self) -> Option<JsonVal> {
        self.pos += 1; // '['
        let mut items = Vec::new();
        loop {
            self.skip_ws();
            if *self.bytes.get(self.pos)? == b']' {
                self.pos += 1;
                return Some(JsonVal::Arr(items));
            }
            items.push(self.parse_value()?);
            self.skip_ws();
            match *self.bytes.get(self.pos)? {
                b',' => self.pos += 1,
                b']' => {
                    self.pos += 1;
                    return Some(JsonVal::Arr(items));
                }
                _ => return None,
            }
        }
    }

    fn parse_object(&mut self) -> Option<JsonVal> {
        self.pos += 1; // '{'
        let mut map = BTreeMap::new();
        loop {
            self.skip_ws();
            if *self.bytes.get(self.pos)? == b'}' {
                self.pos += 1;
                return Some(JsonVal::Obj(map));
            }
            let key = self.parse_string()?;
            self.skip_ws();
            if *self.bytes.get(self.pos)? != b':' {
                return None;
            }
            self.pos += 1;
            let val = self.parse_value()?;
            map.insert(key, val);
            self.skip_ws();
            match *self.bytes.get(self.pos)? {
                b',' => self.pos += 1,
                b'}' => {
                    self.pos += 1;
                    return Some(JsonVal::Obj(map));
                }
                _ => return None,
            }
        }
    }
}

fn write_rpc_result<W: Write>(out: &mut W, id_raw: &str, result_json: &str) -> io::Result<()> {
    writeln!(
        out,
        "{{\"jsonrpc\":\"2.0\",\"id\":{id_raw},\"result\":{result_json}}}"
    )?;
    out.flush()
}

fn write_rpc_error<W: Write>(
    out: &mut W,
    id_raw: &str,
    code: i32,
    message: &str,
) -> io::Result<()> {
    let mut msg_buf = Vec::new();
    write_json_str(&mut msg_buf, message)?;
    let msg_json = String::from_utf8(msg_buf).unwrap_or_else(|_| "\"error\"".to_string());
    writeln!(
        out,
        "{{\"jsonrpc\":\"2.0\",\"id\":{id_raw},\"error\":{{\"code\":{code},\"message\":{msg_json}}}}}"
    )?;
    out.flush()
}

fn wrap_tool_text(text: &str, is_error: bool) -> String {
    let mut buf = Vec::new();
    let _ = buf.write_all(b"{\"content\":[{\"type\":\"text\",\"text\":");
    let _ = write_json_str(&mut buf, text);
    let _ = write!(
        buf,
        "}}],\"isError\":{}}}",
        if is_error { "true" } else { "false" }
    );
    String::from_utf8(buf).unwrap_or_else(|_| "{\"content\":[],\"isError\":true}".to_string())
}

fn tools_list_json() -> &'static str {
    concat!(
        "{\"tools\":[",
        "{\"name\":\"mizu_analyze_diff\",",
        "\"description\":\"Run deterministic semantic impact, blast radius, auth-guard, contract-break, side-effect, and dependency-drift analysis on a Git diff (Python, TS/JS, Rust, Go, Java).\",",
        "\"inputSchema\":{\"type\":\"object\",\"properties\":{",
        "\"repo\":{\"type\":\"string\",\"description\":\"Path to git repository (default: .)\"},",
        "\"base\":{\"type\":\"string\",\"description\":\"Base git ref (default: HEAD~1)\"},",
        "\"head\":{\"type\":\"string\",\"description\":\"Head git ref or WORKTREE (default: HEAD)\"},",
        "\"lang\":{\"type\":\"string\",\"description\":\"Language filter: auto | python | ts | rust | go | java\"},",
        "\"format\":{\"type\":\"string\",\"description\":\"Output format: markdown | json | sarif (default: json)\"}",
        "}}},",
        "{\"name\":\"mizu_blast_radius\",",
        "\"description\":\"Compute pre-edit direct and transitive blast radius, public contract symbols, and HTTP routes for a specific file before modifying it.\",",
        "\"inputSchema\":{\"type\":\"object\",\"required\":[\"file\"],\"properties\":{",
        "\"repo\":{\"type\":\"string\",\"description\":\"Path to git repository (default: .)\"},",
        "\"file\":{\"type\":\"string\",\"description\":\"Repository-relative file path\"},",
        "\"git_ref\":{\"type\":\"string\",\"description\":\"Git ref or WORKTREE (default: WORKTREE)\"}",
        "}}},",
        "{\"name\":\"mizu_inspect_file\",",
        "\"description\":\"Parse a source file with tree-sitter and return its public symbols, signatures, runtime side effects, HTTP routes, auth guards, and imports.\",",
        "\"inputSchema\":{\"type\":\"object\",\"required\":[\"file\"],\"properties\":{",
        "\"repo\":{\"type\":\"string\",\"description\":\"Path to git repository (default: .)\"},",
        "\"file\":{\"type\":\"string\",\"description\":\"Repository-relative file path\"},",
        "\"git_ref\":{\"type\":\"string\",\"description\":\"Git ref or WORKTREE (default: WORKTREE)\"}",
        "}}}",
        "]}"
    )
}

fn handle_tool_call(params: Option<&JsonVal>) -> String {
    let Some(params) = params else {
        return wrap_tool_text("missing params", true);
    };
    let Some(name) = params.get("name").and_then(JsonVal::as_str) else {
        return wrap_tool_text("missing tool name", true);
    };
    let args = params.get("arguments");

    match name {
        "mizu_analyze_diff" => {
            let repo = args
                .and_then(|a| a.get("repo"))
                .and_then(JsonVal::as_str)
                .unwrap_or(".");
            let base = args
                .and_then(|a| a.get("base"))
                .and_then(JsonVal::as_str)
                .unwrap_or("HEAD~1");
            let head = args
                .and_then(|a| a.get("head"))
                .and_then(JsonVal::as_str)
                .unwrap_or("HEAD");
            let lang = args
                .and_then(|a| a.get("lang"))
                .and_then(JsonVal::as_str)
                .unwrap_or("auto");
            let fmt_str = args
                .and_then(|a| a.get("format"))
                .and_then(JsonVal::as_str)
                .unwrap_or("json");

            let fmt = match fmt_str {
                "markdown" | "md" => ReportFormat::Markdown,
                "sarif" => ReportFormat::Sarif,
                "cli" => ReportFormat::Cli,
                _ => ReportFormat::Json,
            };
            let Some(reg) = LangRegistry::by_name(Some(lang)) else {
                return wrap_tool_text(&format!("invalid lang '{lang}'"), true);
            };
            let cfg = MizuConfig::load_from_repo(repo);
            let Some(rep) = analysis::analyze_diff_with_config(repo, base, head, &reg, &cfg) else {
                return wrap_tool_text(
                    &format!("failed to analyze git diff ({base}..{head}) in '{repo}'"),
                    true,
                );
            };
            let mut buf = Vec::new();
            if report::render_report(&mut buf, &rep, fmt, false).is_err() {
                return wrap_tool_text("failed to render report", true);
            }
            let out_str = String::from_utf8_lossy(&buf);
            wrap_tool_text(&out_str, false)
        }
        "mizu_blast_radius" => {
            let repo = args
                .and_then(|a| a.get("repo"))
                .and_then(JsonVal::as_str)
                .unwrap_or(".");
            let Some(file) = args.and_then(|a| a.get("file")).and_then(JsonVal::as_str) else {
                return wrap_tool_text("missing required argument 'file'", true);
            };
            let git_ref = args
                .and_then(|a| a.get("git_ref"))
                .and_then(JsonVal::as_str)
                .unwrap_or("WORKTREE");

            let reg = LangRegistry::default_registry();
            let Some(q) = analysis::analyze_file_impact(repo, file, git_ref, &reg) else {
                return wrap_tool_text(
                    &format!("failed to compute blast radius for '{file}' in '{repo}'"),
                    true,
                );
            };
            let mut buf = Vec::new();
            if report::render_file_impact(&mut buf, &q, true, false).is_err() {
                return wrap_tool_text("failed to render blast radius", true);
            }
            let out_str = String::from_utf8_lossy(&buf);
            wrap_tool_text(&out_str, false)
        }
        "mizu_inspect_file" => {
            let repo = args
                .and_then(|a| a.get("repo"))
                .and_then(JsonVal::as_str)
                .unwrap_or(".");
            let Some(file) = args.and_then(|a| a.get("file")).and_then(JsonVal::as_str) else {
                return wrap_tool_text("missing required argument 'file'", true);
            };
            let git_ref = args
                .and_then(|a| a.get("git_ref"))
                .and_then(JsonVal::as_str)
                .unwrap_or("WORKTREE");

            let reg = LangRegistry::default_registry();
            let Some(adapter) = reg.adapter_for_path(file) else {
                return wrap_tool_text(&format!("unsupported file language: '{file}'"), true);
            };
            let Some(src) = git::read_blob(repo, Some(git_ref), file) else {
                return wrap_tool_text(&format!("could not read '{file}' at '{git_ref}'"), true);
            };
            let Some(fa) = adapter.analyze_file(file, &src) else {
                return wrap_tool_text(&format!("failed to parse '{file}'"), true);
            };

            let q = analysis::FileBlastQuery {
                path: fa.path,
                module_name: fa.module_name,
                repo_indexed_files: 1,
                direct_dependents: Vec::new(),
                transitive_dependents: Vec::new(),
                symbols: fa.symbols,
                routes: fa.routes,
                elapsed_ms: 0.0,
            };
            let mut buf = Vec::new();
            let _ = report::render_file_impact(&mut buf, &q, true, false);
            let out_str = String::from_utf8_lossy(&buf);
            wrap_tool_text(&out_str, false)
        }
        other => wrap_tool_text(&format!("unknown tool '{other}'"), true),
    }
}

/// Runs the Mizuchi MCP server over line-delimited JSON-RPC 2.0 stdio.
pub fn run_stdio_server() -> io::Result<()> {
    let stdin = io::stdin();
    let stdout = io::stdout();
    let mut out = stdout.lock();

    for line_res in stdin.lock().lines() {
        let line = line_res?;
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }

        let Some(req) = JsonParser::new(trimmed).parse_value() else {
            write_rpc_error(&mut out, "null", -32700, "Parse error")?;
            continue;
        };

        let id_opt = req.get("id");
        let method = req.get("method").and_then(JsonVal::as_str).unwrap_or("");

        // JSON-RPC notifications have no `id` and expect no response
        let Some(id_val) = id_opt else {
            continue;
        };
        let id_raw = id_val.to_raw_json();

        match method {
            "initialize" => {
                let mut ver_buf = Vec::new();
                write_json_str(&mut ver_buf, MIZU_VERSION)?;
                let ver_json =
                    String::from_utf8(ver_buf).unwrap_or_else(|_| "\"0.7.0\"".to_string());
                let res = format!(
                    "{{\"protocolVersion\":\"2024-11-05\",\"capabilities\":{{\"tools\":{{}}}},\"serverInfo\":{{\"name\":\"mizuchi\",\"version\":{ver_json}}}}}"
                );
                write_rpc_result(&mut out, &id_raw, &res)?;
            }
            "ping" => {
                write_rpc_result(&mut out, &id_raw, "{}")?;
            }
            "tools/list" => {
                write_rpc_result(&mut out, &id_raw, tools_list_json())?;
            }
            "tools/call" => {
                let res = handle_tool_call(req.get("params"));
                write_rpc_result(&mut out, &id_raw, &res)?;
            }
            other => {
                write_rpc_error(&mut out, &id_raw, -32601, &format!("Method not found: {other}"))?;
            }
        }
    }

    Ok(())
}
