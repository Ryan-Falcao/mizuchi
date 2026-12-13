use std::io::{self, Write};

use crate::analysis::{FileBlastQuery, ImpactReport, Severity};
use crate::cli::MIZU_VERSION;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReportFormat {
    Cli,
    Markdown,
    Json,
    Sarif,
}

fn write_json_escaped<W: Write>(out: &mut W, s: &str) -> io::Result<()> {
    out.write_all(b"\"")?;
    for ch in s.chars() {
        match ch {
            '"' => out.write_all(b"\\\"")?,
            '\\' => out.write_all(b"\\\\")?,
            '\x08' => out.write_all(b"\\b")?,
            '\x0c' => out.write_all(b"\\f")?,
            '\n' => out.write_all(b"\\n")?,
            '\r' => out.write_all(b"\\r")?,
            '\t' => out.write_all(b"\\t")?,
            c if (c as u32) < 0x20 => write!(out, "\\u{:04x}", c as u32)?,
            c => write!(out, "{c}")?,
        }
    }
    out.write_all(b"\"")
}

fn write_mermaid_id<W: Write>(out: &mut W, path: &str) -> io::Result<()> {
    out.write_all(b"n_")?;
    for ch in path.chars() {
        if ch.is_ascii_alphanumeric() {
            write!(out, "{ch}")?;
        } else {
            out.write_all(b"_")?;
        }
    }
    Ok(())
}

fn render_cli<W: Write>(out: &mut W, rep: &ImpactReport, color: bool) -> io::Result<()> {
    let c_reset = if color { "\x1b[0m" } else { "" };
    let c_bold = if color { "\x1b[1m" } else { "" };
    let c_dim = if color { "\x1b[2m" } else { "" };
    let c_red = if color { "\x1b[31m" } else { "" };
    let c_yellow = if color { "\x1b[33m" } else { "" };
    let c_cyan = if color { "\x1b[36m" } else { "" };
    let c_green = if color { "\x1b[32m" } else { "" };

    writeln!(
        out,
        "\n{c_bold}{c_cyan}Mizuchi (mizu){c_reset}  Semantic Impact & Blast Radius Report  {c_dim}({}..{}){c_reset}",
        rep.base_ref, rep.head_ref
    )?;
    writeln!(
        out,
        "========================================================================"
    )?;
    writeln!(
        out,
        "Files changed: {}  |  Analyzed: {}  |  Cosmetic/Noise: {}  |  Indexed repo: {}",
        rep.total_changed_files, rep.analyzed_files, rep.cosmetic_files, rep.repo_indexed_files
    )?;
    writeln!(
        out,
        "Findings: {c_red}{} CRITICAL{c_reset}  |  {c_yellow}{} HIGH{c_reset}  |  {c_cyan}{} MEDIUM{c_reset}",
        rep.critical_count, rep.high_count, rep.medium_count
    )?;
    writeln!(
        out,
        "{c_dim}Engine stats: {:.2} ms  |  Rust + tree-sitter{c_reset}\n",
        rep.elapsed_ms
    )?;

    writeln!(out, "{c_bold}REVIEW PRIORITY ORDER{c_reset}")?;
    let mut rank = 1usize;
    for fi in &rep.file_impacts {
        if !fi.is_supported {
            continue;
        }
        if fi.is_cosmetic {
            writeln!(
                out,
                "  {c_dim}[SKIP]  {:<40}  (cosmetic/formatting only){c_reset}",
                fi.path
            )?;
        } else {
            let badge_col = if fi.risk_score >= 50 {
                c_red
            } else if fi.risk_score >= 20 {
                c_yellow
            } else {
                c_green
            };
            writeln!(
                out,
                "  {c_bold}{:>2}.{c_reset} {:<42}  risk={badge_col}{:<3}{c_reset}  blast={}  alerts={}",
                rank, fi.path, fi.risk_score, fi.blast_radius, fi.finding_count
            )?;
            rank += 1;
        }
    }

    if rep.findings.is_empty() {
        writeln!(out, "\n{c_green}No semantic risk findings detected.{c_reset}\n")?;
        return Ok(());
    }

    writeln!(out, "\n{c_bold}DETECTOR FINDINGS{c_reset}")?;
    for f in &rep.findings {
        let scol = match f.severity {
            Severity::Critical => c_red,
            Severity::High => c_yellow,
            Severity::Medium | Severity::Info => c_cyan,
        };
        writeln!(
            out,
            "\n  {scol}[{}] [{}]{c_reset} {}",
            f.severity.label(),
            f.code.label(),
            f.title
        )?;
        writeln!(out, "    Location: {}:{}", f.file_path, f.line)?;
        writeln!(out, "    Detail:   {}", f.detail)?;
        if !f.affected_files.is_empty() {
            writeln!(
                out,
                "    Blast radius ({} affected):",
                f.affected_files.len()
            )?;
            let limit = f.affected_files.len().min(5);
            for af in &f.affected_files[..limit] {
                writeln!(out, "      -> {af}")?;
            }
            if f.affected_files.len() > limit {
                writeln!(out, "      -> ... (+{} more)", f.affected_files.len() - limit)?;
            }
        }
    }
    writeln!(out)?;
    Ok(())
}

fn render_markdown<W: Write>(out: &mut W, rep: &ImpactReport) -> io::Result<()> {
    writeln!(out, "## Mizuchi — Semantic Impact & Blast Radius Report\n")?;
    writeln!(
        out,
        "> Range: `{}..{}` | Analyzed: **{}** files | Cosmetic noise filtered: **{}** | Latency: **{:.2} ms**\n",
        rep.base_ref, rep.head_ref, rep.analyzed_files, rep.cosmetic_files, rep.elapsed_ms
    )?;

    writeln!(out, "| Severity | Count |\n| :--- | ---: |")?;
    writeln!(out, "| CRITICAL | **{}** |", rep.critical_count)?;
    writeln!(out, "| HIGH | **{}** |", rep.high_count)?;
    writeln!(out, "| MEDIUM | **{}** |\n", rep.medium_count)?;

    writeln!(out, "### Recommended Review Order\n")?;
    writeln!(
        out,
        "| Priority | File | Status | Risk Score | Blast Radius | Findings |"
    )?;
    writeln!(out, "| :--- | :--- | :--- | ---: | ---: | ---: |")?;

    let mut rank = 1usize;
    for fi in &rep.file_impacts {
        if !fi.is_supported {
            continue;
        }
        if fi.is_cosmetic {
            writeln!(out, "| SKIP | `{}` | Cosmetic only | 0 | 0 | 0 |", fi.path)?;
        } else {
            writeln!(
                out,
                "| #{} | `{}` | Semantic change | {} | {} | {} |",
                rank, fi.path, fi.risk_score, fi.blast_radius, fi.finding_count
            )?;
            rank += 1;
        }
    }

    if !rep.findings.is_empty() {
        writeln!(out, "\n### Findings\n")?;
        for f in &rep.findings {
            writeln!(
                out,
                "- **[{}] `{}`** — {} (`{}:{}`)",
                f.severity.label(),
                f.code.label(),
                f.title,
                f.file_path,
                f.line
            )?;
            writeln!(out, "  - {}", f.detail)?;
        }
    }

    // Emit Mermaid Blast Radius diagram if any changed file has dependents
    let has_edges = rep
        .file_impacts
        .iter()
        .any(|fi| !fi.is_cosmetic && !fi.affected_files.is_empty());

    if has_edges {
        writeln!(out, "\n### Blast Radius Graph\n\n```mermaid\nflowchart LR")?;
        for fi in &rep.file_impacts {
            if fi.is_cosmetic || fi.affected_files.is_empty() {
                continue;
            }
            let lim = fi.affected_files.len().min(8);
            for af in &fi.affected_files[..lim] {
                out.write_all(b"  ")?;
                write_mermaid_id(out, &fi.path)?;
                write!(out, "[\"{}\"] --> ", fi.path)?;
                write_mermaid_id(out, af)?;
                writeln!(out, "[\"{af}\"]")?;
            }
        }
        writeln!(out, "```")?;
    }

    writeln!(
        out,
        "\n---\n*Analyzed deterministically by [Mizuchi (`mizu`)](https://github.com/Ryan-Falcao/mizuchi)*"
    )?;

    Ok(())
}

fn render_json<W: Write>(out: &mut W, rep: &ImpactReport) -> io::Result<()> {
    writeln!(out, "{{")?;
    write!(out, "  \"base_ref\": ")?;
    write_json_escaped(out, &rep.base_ref)?;
    writeln!(out, ",")?;
    write!(out, "  \"head_ref\": ")?;
    write_json_escaped(out, &rep.head_ref)?;
    writeln!(out, ",")?;

    writeln!(out, "  \"stats\": {{")?;
    writeln!(
        out,
        "    \"total_changed_files\": {},",
        rep.total_changed_files
    )?;
    writeln!(out, "    \"analyzed_files\": {},", rep.analyzed_files)?;
    writeln!(out, "    \"cosmetic_files\": {},", rep.cosmetic_files)?;
    writeln!(
        out,
        "    \"repo_indexed_files\": {},",
        rep.repo_indexed_files
    )?;
    writeln!(out, "    \"critical\": {},", rep.critical_count)?;
    writeln!(out, "    \"high\": {},", rep.high_count)?;
    writeln!(out, "    \"medium\": {},", rep.medium_count)?;
    writeln!(out, "    \"elapsed_ms\": {:.3}", rep.elapsed_ms)?;
    writeln!(out, "  }},")?;

    writeln!(out, "  \"files\": [")?;
    for (i, fi) in rep.file_impacts.iter().enumerate() {
        writeln!(out, "    {{")?;
        write!(out, "      \"path\": ")?;
        write_json_escaped(out, &fi.path)?;
        writeln!(out, ",")?;
        writeln!(out, "      \"supported\": {},", fi.is_supported)?;
        writeln!(out, "      \"cosmetic\": {},", fi.is_cosmetic)?;
        writeln!(out, "      \"risk_score\": {},", fi.risk_score)?;
        writeln!(out, "      \"blast_radius\": {},", fi.blast_radius)?;
        writeln!(out, "      \"findings\": {}", fi.finding_count)?;
        let comma = if i + 1 < rep.file_impacts.len() {
            ","
        } else {
            ""
        };
        writeln!(out, "    }}{comma}")?;
    }
    writeln!(out, "  ],")?;

    writeln!(out, "  \"findings\": [")?;
    for (i, f) in rep.findings.iter().enumerate() {
        writeln!(out, "    {{")?;
        write!(out, "      \"severity\": ")?;
        write_json_escaped(out, f.severity.label())?;
        writeln!(out, ",")?;
        write!(out, "      \"code\": ")?;
        write_json_escaped(out, f.code.label())?;
        writeln!(out, ",")?;
        write!(out, "      \"file\": ")?;
        write_json_escaped(out, &f.file_path)?;
        writeln!(out, ",")?;
        writeln!(out, "      \"line\": {},", f.line)?;
        write!(out, "      \"symbol\": ")?;
        write_json_escaped(out, &f.symbol_name)?;
        writeln!(out, ",")?;
        write!(out, "      \"title\": ")?;
        write_json_escaped(out, &f.title)?;
        writeln!(out, ",")?;
        write!(out, "      \"detail\": ")?;
        write_json_escaped(out, &f.detail)?;
        writeln!(out, ",")?;
        writeln!(out, "      \"blast_radius\": {}", f.blast_radius)?;
        let comma = if i + 1 < rep.findings.len() { "," } else { "" };
        writeln!(out, "    }}{comma}")?;
    }
    writeln!(out, "  ]")?;
    writeln!(out, "}}")
}

struct SarifRuleSpec {
    id: &'static str,
    name: &'static str,
    short_desc: &'static str,
    full_desc: &'static str,
    default_level: &'static str,
    security_severity: &'static str,
    tags: &'static [&'static str],
}

const SARIF_RULES: &[SarifRuleSpec] = &[
    SarifRuleSpec {
        id: "AUTH-DROP",
        name: "AuthDrop",
        short_desc: "Authentication or authorization guard removed from HTTP route",
        full_desc: "An existing HTTP route previously protected by an authentication decorator, middleware, hook, or session check is now unguarded.",
        default_level: "error",
        security_severity: "9.0",
        tags: &["security", "authorization", "external/cwe/cwe-306"],
    },
    SarifRuleSpec {
        id: "PUBLIC-ROUTE",
        name: "PublicRoute",
        short_desc: "New sensitive HTTP route introduced without auth guard",
        full_desc: "A newly added mutating or sensitive HTTP endpoint has no detected authentication guard, middleware, or decorator.",
        default_level: "error",
        security_severity: "7.5",
        tags: &["security", "api", "external/cwe/cwe-306"],
    },
    SarifRuleSpec {
        id: "CONTRACT-BREAK",
        name: "ContractBreak",
        short_desc: "Public API contract modified or removed",
        full_desc: "A public function, method, interface, or type changed its signature, return type, sync/async contract, or was removed.",
        default_level: "error",
        security_severity: "7.0",
        tags: &["correctness", "breaking-change", "api"],
    },
    SarifRuleSpec {
        id: "NEW-SIDE-EFFECT",
        name: "NewSideEffect",
        short_desc: "New runtime side effect introduced in function",
        full_desc: "A function introduced new shell execution, database, network, filesystem, or environment side effects.",
        default_level: "warning",
        security_severity: "6.5",
        tags: &["security", "side-effect"],
    },
    SarifRuleSpec {
        id: "UNCOVERED-DIFF",
        name: "UncoveredDiff",
        short_desc: "High-impact module modified without test updates",
        full_desc: "A module with downstream dependents or risk findings was modified with zero test files updated in the diff.",
        default_level: "warning",
        security_severity: "4.0",
        tags: &["maintainability", "testing"],
    },
    SarifRuleSpec {
        id: "DEPS-DRIFT",
        name: "DepsDrift",
        short_desc: "Dependency manifest drift or supply-chain risk detected",
        full_desc: "A dependency manifest (package.json, pyproject.toml, requirements.txt, Cargo.toml) added, changed, or removed packages, custom indexes, or install lifecycle scripts.",
        default_level: "warning",
        security_severity: "6.0",
        tags: &["security", "supply-chain", "dependencies"],
    },
];

fn sarif_level(sev: Severity) -> &'static str {
    match sev {
        Severity::Critical | Severity::High => "error",
        Severity::Medium => "warning",
        Severity::Info => "note",
    }
}

fn render_sarif<W: Write>(out: &mut W, rep: &ImpactReport) -> io::Result<()> {
    writeln!(out, "{{")?;
    writeln!(
        out,
        "  \"$schema\": \"https://json.schemastore.org/sarif-2.1.0.json\","
    )?;
    writeln!(out, "  \"version\": \"2.1.0\",")?;
    writeln!(out, "  \"runs\": [")?;
    writeln!(out, "    {{")?;
    writeln!(out, "      \"tool\": {{")?;
    writeln!(out, "        \"driver\": {{")?;
    writeln!(out, "          \"name\": \"Mizuchi\",")?;
    write!(out, "          \"semanticVersion\": ")?;
    write_json_escaped(out, MIZU_VERSION)?;
    writeln!(out, ",")?;
    writeln!(
        out,
        "          \"informationUri\": \"https://github.com/Ryan-Falcao/mizuchi\","
    )?;
    writeln!(out, "          \"rules\": [")?;
    for (i, rule) in SARIF_RULES.iter().enumerate() {
        writeln!(out, "            {{")?;
        write!(out, "              \"id\": ")?;
        write_json_escaped(out, rule.id)?;
        writeln!(out, ",")?;
        write!(out, "              \"name\": ")?;
        write_json_escaped(out, rule.name)?;
        writeln!(out, ",")?;
        write!(out, "              \"shortDescription\": {{ \"text\": ")?;
        write_json_escaped(out, rule.short_desc)?;
        writeln!(out, " }},")?;
        write!(out, "              \"fullDescription\": {{ \"text\": ")?;
        write_json_escaped(out, rule.full_desc)?;
        writeln!(out, " }},")?;
        write!(out, "              \"defaultConfiguration\": {{ \"level\": ")?;
        write_json_escaped(out, rule.default_level)?;
        writeln!(out, " }},")?;
        writeln!(out, "              \"properties\": {{")?;
        write!(out, "                \"security-severity\": ")?;
        write_json_escaped(out, rule.security_severity)?;
        writeln!(out, ",")?;
        write!(out, "                \"tags\": [")?;
        for (ti, tag) in rule.tags.iter().enumerate() {
            if ti > 0 {
                out.write_all(b", ")?;
            }
            write_json_escaped(out, tag)?;
        }
        writeln!(out, "]")?;
        writeln!(out, "              }}")?;
        let comma = if i + 1 < SARIF_RULES.len() { "," } else { "" };
        writeln!(out, "            }}{comma}")?;
    }
    writeln!(out, "          ]")?;
    writeln!(out, "        }}")?;
    writeln!(out, "      }},")?;

    writeln!(out, "      \"results\": [")?;
    for (i, f) in rep.findings.iter().enumerate() {
        let uri = f.file_path.replace('\\', "/");
        let msg = format!("{} — {}", f.title, f.detail);
        writeln!(out, "        {{")?;
        write!(out, "          \"ruleId\": ")?;
        write_json_escaped(out, f.code.label())?;
        writeln!(out, ",")?;
        write!(out, "          \"level\": ")?;
        write_json_escaped(out, sarif_level(f.severity))?;
        writeln!(out, ",")?;
        write!(out, "          \"message\": {{ \"text\": ")?;
        write_json_escaped(out, &msg)?;
        writeln!(out, " }},")?;
        writeln!(out, "          \"locations\": [")?;
        writeln!(out, "            {{")?;
        writeln!(out, "              \"physicalLocation\": {{")?;
        write!(out, "                \"artifactLocation\": {{ \"uri\": ")?;
        write_json_escaped(out, &uri)?;
        writeln!(out, " }},")?;
        writeln!(
            out,
            "                \"region\": {{ \"startLine\": {} }}",
            f.line.max(1)
        )?;
        writeln!(out, "              }}")?;
        writeln!(out, "            }}")?;
        writeln!(out, "          ],")?;
        writeln!(out, "          \"properties\": {{")?;
        write!(out, "            \"severity\": ")?;
        write_json_escaped(out, f.severity.label())?;
        writeln!(out, ",")?;
        write!(out, "            \"symbol\": ")?;
        write_json_escaped(out, &f.symbol_name)?;
        writeln!(out, ",")?;
        writeln!(out, "            \"blast_radius\": {},", f.blast_radius)?;
        write!(out, "            \"affected_files\": [")?;
        for (ai, af) in f.affected_files.iter().enumerate() {
            if ai > 0 {
                out.write_all(b", ")?;
            }
            write_json_escaped(out, af)?;
        }
        writeln!(out, "]")?;
        writeln!(out, "          }}")?;
        let comma = if i + 1 < rep.findings.len() { "," } else { "" };
        writeln!(out, "        }}{comma}")?;
    }
    writeln!(out, "      ]")?;
    writeln!(out, "    }}")?;
    writeln!(out, "  ]")?;
    writeln!(out, "}}")
}

pub fn write_json_str<W: Write>(out: &mut W, s: &str) -> io::Result<()> {
    write_json_escaped(out, s)
}

pub fn render_file_impact<W: Write>(
    out: &mut W,
    q: &FileBlastQuery,
    as_json: bool,
    use_color: bool,
) -> io::Result<()> {
    if as_json {
        writeln!(out, "{{")?;
        write!(out, "  \"path\": ")?;
        write_json_escaped(out, &q.path)?;
        writeln!(out, ",")?;
        write!(out, "  \"module_name\": ")?;
        write_json_escaped(out, &q.module_name)?;
        writeln!(out, ",")?;
        writeln!(out, "  \"repo_indexed_files\": {},", q.repo_indexed_files)?;
        writeln!(
            out,
            "  \"direct_dependents_count\": {},",
            q.direct_dependents.len()
        )?;
        writeln!(out, "  \"blast_radius\": {},", q.transitive_dependents.len())?;
        writeln!(out, "  \"elapsed_ms\": {:.3},", q.elapsed_ms)?;

        write!(out, "  \"direct_dependents\": [")?;
        for (i, d) in q.direct_dependents.iter().enumerate() {
            if i > 0 {
                out.write_all(b", ")?;
            }
            write_json_escaped(out, d)?;
        }
        writeln!(out, "],")?;

        write!(out, "  \"transitive_dependents\": [")?;
        for (i, d) in q.transitive_dependents.iter().enumerate() {
            if i > 0 {
                out.write_all(b", ")?;
            }
            write_json_escaped(out, d)?;
        }
        writeln!(out, "],")?;

        writeln!(out, "  \"symbols\": [")?;
        for (i, s) in q.symbols.iter().enumerate() {
            writeln!(out, "    {{")?;
            write!(out, "      \"name\": ")?;
            write_json_escaped(out, &s.name)?;
            writeln!(out, ",")?;
            write!(out, "      \"params\": ")?;
            write_json_escaped(out, &s.params_sig)?;
            writeln!(out, ",")?;
            write!(out, "      \"return_type\": ")?;
            write_json_escaped(out, &s.return_type)?;
            writeln!(out, ",")?;
            writeln!(out, "      \"line\": {},", s.line)?;
            writeln!(out, "      \"public\": {},", s.is_public)?;
            writeln!(out, "      \"async\": {},", s.is_async)?;
            write!(out, "      \"side_effects\": ")?;
            write_json_escaped(out, &s.side_effects.format_list())?;
            writeln!(out)?;
            let comma = if i + 1 < q.symbols.len() { "," } else { "" };
            writeln!(out, "    }}{comma}")?;
        }
        writeln!(out, "  ],")?;

        writeln!(out, "  \"routes\": [")?;
        for (i, r) in q.routes.iter().enumerate() {
            writeln!(out, "    {{")?;
            write!(out, "      \"method\": ")?;
            write_json_escaped(out, &r.method)?;
            writeln!(out, ",")?;
            write!(out, "      \"path\": ")?;
            write_json_escaped(out, &r.path)?;
            writeln!(out, ",")?;
            write!(out, "      \"handler\": ")?;
            write_json_escaped(out, &r.handler_name)?;
            writeln!(out, ",")?;
            writeln!(out, "      \"line\": {},", r.line)?;
            writeln!(out, "      \"has_auth_guard\": {},", r.has_auth_guard)?;
            write!(out, "      \"auth_summary\": ")?;
            write_json_escaped(out, &r.auth_summary)?;
            writeln!(out)?;
            let comma = if i + 1 < q.routes.len() { "," } else { "" };
            writeln!(out, "    }}{comma}")?;
        }
        writeln!(out, "  ]")?;
        return writeln!(out, "}}");
    }

    let c_reset = if use_color { "\x1b[0m" } else { "" };
    let c_bold = if use_color { "\x1b[1m" } else { "" };
    let c_dim = if use_color { "\x1b[2m" } else { "" };
    let c_cyan = if use_color { "\x1b[36m" } else { "" };
    let c_yellow = if use_color { "\x1b[33m" } else { "" };
    let c_green = if use_color { "\x1b[32m" } else { "" };

    writeln!(
        out,
        "\n{c_bold}{c_cyan}Mizuchi (mizu){c_reset}  Pre-Edit Blast Radius  {c_dim}({}){c_reset}",
        q.path
    )?;
    writeln!(
        out,
        "========================================================================"
    )?;
    writeln!(
        out,
        "Module: {}  |  Direct dependents: {}  |  Blast radius: {}  |  Indexed: {}",
        q.module_name,
        q.direct_dependents.len(),
        q.transitive_dependents.len(),
        q.repo_indexed_files
    )?;
    writeln!(out, "{c_dim}Latency: {:.2} ms{c_reset}\n", q.elapsed_ms)?;

    if q.transitive_dependents.is_empty() {
        writeln!(out, "{c_green}No downstream non-test dependents detected.{c_reset}")?;
    } else {
        writeln!(out, "{c_bold}AFFECTED DOWNSTREAM FILES{c_reset}")?;
        for dep in &q.transitive_dependents {
            let tag = if q.direct_dependents.contains(dep) {
                "direct"
            } else {
                "transitive"
            };
            writeln!(out, "  -> {dep}  {c_dim}({tag}){c_reset}")?;
        }
    }

    let public_syms: Vec<_> = q.symbols.iter().filter(|s| s.is_public).collect();
    if !public_syms.is_empty() {
        writeln!(out, "\n{c_bold}PUBLIC CONTRACT SYMBOLS ({}){c_reset}", public_syms.len())?;
        for s in public_syms {
            let async_kw = if s.is_async { "async " } else { "" };
            let ret = if s.return_type.is_empty() {
                String::new()
            } else {
                format!(" -> {}", s.return_type)
            };
            let se = if s.side_effects.is_empty() {
                String::new()
            } else {
                format!("  {c_yellow}[{}]{c_reset}", s.side_effects.format_list())
            };
            writeln!(
                out,
                "  L{:<4} {async_kw}{}{}{ret}{se}",
                s.line, s.name, s.params_sig
            )?;
        }
    }

    if !q.routes.is_empty() {
        writeln!(out, "\n{c_bold}HTTP ROUTES ({}){c_reset}", q.routes.len())?;
        for r in &q.routes {
            let guard = if r.has_auth_guard {
                format!("{c_green}[AUTH: {}]{c_reset}", r.auth_summary)
            } else {
                format!("{c_yellow}[UNGUARDED]{c_reset}")
            };
            writeln!(
                out,
                "  L{:<4} {:<6} {}  ({})  {guard}",
                r.line, r.method, r.path, r.handler_name
            )?;
        }
    }
    writeln!(out)
}

pub fn render_report<W: Write>(
    stream: &mut W,
    rep: &ImpactReport,
    fmt: ReportFormat,
    use_color: bool,
) -> io::Result<()> {
    match fmt {
        ReportFormat::Cli => render_cli(stream, rep, use_color),
        ReportFormat::Markdown => render_markdown(stream, rep),
        ReportFormat::Json => render_json(stream, rep),
        ReportFormat::Sarif => render_sarif(stream, rep),
    }
}
