use std::io::{self, IsTerminal};
use std::process::ExitCode;

use crate::analysis::{self, Severity};
use crate::ast::registry::LangRegistry;
use crate::config::MizuConfig;
use crate::report::{self, ReportFormat};

pub const MIZU_VERSION: &str = env!("CARGO_PKG_VERSION");

fn print_help() {
    println!(
        "Mizuchi (mizu) {MIZU_VERSION} — Deterministic Semantic Impact & Blast Radius Analyzer (Rust + tree-sitter)\n\n\
         USAGE:\n  \
           mizu diff [<base>..<head>] [OPTIONS]\n\n\
         OPTIONS:\n  \
           --repo <path>          Path to git repository (default: .)\n  \
           --base <ref>           Base git ref (default: HEAD~1)\n  \
           --head <ref>           Head git ref or WORKTREE (default: HEAD)\n  \
           --format <fmt>         Output format: cli | markdown | json | sarif (default: cli)\n  \
           --lang <lang>          Language filter: auto | python | ts | rust | go | java (default: auto)\n  \
           --config <path>        Path to .mizuchi.toml config file (default: <repo>/.mizuchi.toml)\n  \
           --fail-on <sev>        Exit with code 2 if findings >= severity (critical | high | medium)\n  \
           --no-color             Disable ANSI color output\n  \
           --version              Print version\n  \
           --help, -h             Show this help\n\n\
         EXAMPLES:\n  \
           mizu diff main..HEAD\n  \
           mizu diff --base main --head WORKTREE\n  \
           mizu diff main..HEAD --format markdown > pr-comment.md\n  \
           mizu diff main..HEAD --format sarif > mizu.sarif\n  \
           mizu diff main..HEAD --fail-on critical"
    );
}

pub fn run(args: &[String]) -> ExitCode {
    if args.len() < 2 {
        print_help();
        return ExitCode::SUCCESS;
    }

    match args[1].as_str() {
        "--version" | "-v" => {
            println!("Mizuchi (mizu) {MIZU_VERSION}");
            return ExitCode::SUCCESS;
        }
        "--help" | "-h" => {
            print_help();
            return ExitCode::SUCCESS;
        }
        "diff" => {}
        other => {
            eprintln!("mizu: unknown command '{other}'. Run 'mizu --help'.");
            return ExitCode::from(1);
        }
    }

    let mut repo_path = ".".to_string();
    let mut base_ref = "HEAD~1".to_string();
    let mut head_ref = "HEAD".to_string();
    let mut lang_opt: Option<String> = None;
    let mut config_path: Option<String> = None;
    let mut fmt = ReportFormat::Cli;
    let mut no_color = false;
    let mut fail_threshold: Option<Severity> = None;

    let mut i = 2usize;
    while i < args.len() {
        let arg = args[i].as_str();
        match arg {
            "--repo" if i + 1 < args.len() => {
                i += 1;
                repo_path = args[i].clone();
            }
            "--base" if i + 1 < args.len() => {
                i += 1;
                base_ref = args[i].clone();
            }
            "--head" if i + 1 < args.len() => {
                i += 1;
                head_ref = args[i].clone();
            }
            "--format" if i + 1 < args.len() => {
                i += 1;
                match args[i].as_str() {
                    "cli" => fmt = ReportFormat::Cli,
                    "markdown" | "md" => fmt = ReportFormat::Markdown,
                    "json" => fmt = ReportFormat::Json,
                    "sarif" => fmt = ReportFormat::Sarif,
                    other => {
                        eprintln!("mizu: invalid format '{other}'");
                        return ExitCode::from(1);
                    }
                }
            }
            "--lang" if i + 1 < args.len() => {
                i += 1;
                lang_opt = Some(args[i].clone());
            }
            "--config" if i + 1 < args.len() => {
                i += 1;
                config_path = Some(args[i].clone());
            }
            "--fail-on" if i + 1 < args.len() => {
                i += 1;
                match args[i].as_str() {
                    "critical" => fail_threshold = Some(Severity::Critical),
                    "high" => fail_threshold = Some(Severity::High),
                    "medium" => fail_threshold = Some(Severity::Medium),
                    other => {
                        eprintln!("mizu: invalid --fail-on severity '{other}'");
                        return ExitCode::from(1);
                    }
                }
            }
            "--no-color" => {
                no_color = true;
            }
            "--help" | "-h" => {
                print_help();
                return ExitCode::SUCCESS;
            }
            _ if !arg.starts_with('-') => {
                // Parse positional range like main..HEAD
                if let Some((b, h)) = arg.split_once("..") {
                    base_ref = b.to_string();
                    head_ref = h.to_string();
                } else {
                    base_ref = arg.to_string();
                    head_ref = "WORKTREE".to_string();
                }
            }
            _ => {
                eprintln!("mizu: unknown option '{arg}'");
                return ExitCode::from(1);
            }
        }
        i += 1;
    }

    let config = match config_path {
        Some(p) => match MizuConfig::load_from_file(&p) {
            Ok(c) => c,
            Err(err) => {
                eprintln!("mizu: {err}");
                return ExitCode::from(1);
            }
        },
        None => MizuConfig::load_from_repo(&repo_path),
    };

    let effective_lang = lang_opt
        .or_else(|| config.lang.clone())
        .unwrap_or_else(|| "auto".to_string());
    let effective_fail = fail_threshold.or(config.fail_on);

    let Some(registry) = LangRegistry::by_name(Some(&effective_lang)) else {
        eprintln!(
            "mizu: invalid --lang '{effective_lang}' (expected auto | python | ts | rust | go | java)"
        );
        return ExitCode::from(1);
    };

    let Some(report) =
        analysis::analyze_diff_with_config(&repo_path, &base_ref, &head_ref, &registry, &config)
    else {
        eprintln!(
            "mizu: failed to analyze git diff ({base_ref}..{head_ref}) in '{repo_path}'"
        );
        return ExitCode::from(1);
    };

    let stdout = io::stdout();
    let use_color = !no_color && stdout.is_terminal();
    let mut handle = stdout.lock();
    if let Err(err) = report::render_report(&mut handle, &report, fmt, use_color) {
        eprintln!("mizu: failed to write report: {err}");
        return ExitCode::from(1);
    }

    let failed = match effective_fail {
        Some(Severity::Critical) => report.critical_count > 0,
        Some(Severity::High) => (report.critical_count + report.high_count) > 0,
        Some(Severity::Medium) => {
            (report.critical_count + report.high_count + report.medium_count) > 0
        }
        _ => false,
    };

    if failed {
        ExitCode::from(2)
    } else {
        ExitCode::SUCCESS
    }
}
