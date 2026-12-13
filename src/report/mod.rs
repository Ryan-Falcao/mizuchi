use std::io::{self, Write};

use crate::analysis::{ImpactReport, Severity};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReportFormat {
    Cli,
    Markdown,
    Json,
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
    }
}
