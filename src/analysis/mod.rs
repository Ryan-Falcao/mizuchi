pub mod deps;

use std::cmp::Ordering;
use std::collections::VecDeque;
use std::time::Instant;

use rayon::prelude::*;

use crate::ast::registry::LangRegistry;
use crate::ast::{FileAnalysis, LangAdapter, RouteInfo, SideEffects, SymbolInfo};
use crate::config::MizuConfig;
use crate::core::contains_icase;
use crate::git::{self, GitChangeKind};

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Severity {
    Info = 0,
    Medium = 1,
    High = 2,
    Critical = 3,
}

impl Severity {
    pub const fn label(self) -> &'static str {
        match self {
            Self::Critical => "CRITICAL",
            Self::High => "HIGH",
            Self::Medium => "MEDIUM",
            Self::Info => "INFO",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FindingCode {
    AuthDrop,
    PublicRoute,
    ContractBreak,
    NewSideEffect,
    UncoveredDiff,
    DepsDrift,
}

impl FindingCode {
    pub const fn label(self) -> &'static str {
        match self {
            Self::AuthDrop => "AUTH-DROP",
            Self::PublicRoute => "PUBLIC-ROUTE",
            Self::ContractBreak => "CONTRACT-BREAK",
            Self::NewSideEffect => "NEW-SIDE-EFFECT",
            Self::UncoveredDiff => "UNCOVERED-DIFF",
            Self::DepsDrift => "DEPS-DRIFT",
        }
    }
}

#[derive(Debug, Clone)]
pub struct Finding {
    pub severity: Severity,
    pub code: FindingCode,
    pub file_path: String,
    pub symbol_name: String,
    pub line: u32,
    pub title: String,
    pub detail: String,
    pub blast_radius: usize,
    pub affected_files: Vec<String>,
}

#[derive(Debug, Clone)]
pub struct FileImpact {
    pub path: String,
    pub change_kind: GitChangeKind,
    pub is_supported: bool,
    pub is_cosmetic: bool,
    pub is_test: bool,
    pub direct_dependents: usize,
    pub blast_radius: usize,
    pub affected_files: Vec<String>,
    pub risk_score: i32,
    pub finding_count: usize,
}

#[derive(Debug, Clone)]
pub struct ImpactReport {
    pub repo_path: String,
    pub base_ref: String,
    pub head_ref: String,
    pub total_changed_files: usize,
    pub analyzed_files: usize,
    pub cosmetic_files: usize,
    pub repo_indexed_files: usize,
    pub critical_count: usize,
    pub high_count: usize,
    pub medium_count: usize,
    pub elapsed_ms: f64,
    pub file_impacts: Vec<FileImpact>,
    pub findings: Vec<Finding>,
}

fn find_symbol_by_name<'a>(fa: &'a FileAnalysis, name: &str) -> Option<&'a SymbolInfo> {
    fa.symbols.iter().find(|s| s.name == name)
}

fn find_route_match<'a>(fa: &'a FileAnalysis, target: &RouteInfo) -> Option<&'a RouteInfo> {
    if let Some(exact) = fa
        .routes
        .iter()
        .find(|r| r.method == target.method && r.path == target.path)
    {
        return Some(exact);
    }
    // Fallback: match by named handler if path was slightly edited (never match anonymous inline handlers)
    if !target.handler_name.is_empty() && target.handler_name != "anonymous" {
        return fa
            .routes
            .iter()
            .find(|r| r.handler_name == target.handler_name);
    }
    None
}

fn file_references_symbol(fa: &FileAnalysis, short_name: &str) -> bool {
    fa.call_names.iter().any(|c| c == short_name)
        || fa.imports.iter().any(|imp| imp.imported_sym == short_name)
}

fn add_finding(rep: &mut ImpactReport, fi: &mut FileImpact, f: Finding, config: &MizuConfig) {
    if !config.rules.is_enabled(f.code) {
        return;
    }
    if let Some(min_sev) = config.min_severity {
        if f.severity < min_sev {
            return;
        }
    }
    fi.finding_count += 1;
    match f.severity {
        Severity::Critical => {
            rep.critical_count += 1;
            fi.risk_score += 50;
        }
        Severity::High => {
            rep.high_count += 1;
            fi.risk_score += 25;
        }
        Severity::Medium => {
            rep.medium_count += 1;
            fi.risk_score += 10;
        }
        Severity::Info => {}
    }
    rep.findings.push(f);
}

#[derive(Debug, Clone)]
pub struct FileBlastQuery {
    pub path: String,
    pub module_name: String,
    pub repo_indexed_files: usize,
    pub direct_dependents: Vec<String>,
    pub transitive_dependents: Vec<String>,
    pub symbols: Vec<SymbolInfo>,
    pub routes: Vec<RouteInfo>,
    pub elapsed_ms: f64,
}

/// Computes the pre-edit blast radius, direct/transitive dependents, public symbols, and routes
/// for a single file at `git_ref` (default `"WORKTREE"`).
pub fn analyze_file_impact(
    repo_path: &str,
    target_path: &str,
    git_ref: &str,
    registry: &LangRegistry,
) -> Option<FileBlastQuery> {
    let t0 = Instant::now();
    let repo_str = if repo_path.is_empty() { "." } else { repo_path };
    let ref_str = if git_ref.is_empty() { "WORKTREE" } else { git_ref };
    let norm_target = target_path
        .replace('\\', "/")
        .trim_start_matches("./")
        .to_string();

    let adapter = registry.adapter_for_path(&norm_target)?;
    let all_tracked = git::list_repo_files(repo_str, Some(ref_str), None)?;
    let mut repo_files: Vec<String> = all_tracked
        .into_iter()
        .filter(|p| registry.adapter_for_path(p).is_some())
        .collect();

    if !repo_files.iter().any(|p| p == &norm_target) {
        repo_files.push(norm_target.clone());
    }

    let n_nodes = repo_files.len();
    let indexed_pairs: Vec<(Option<&'static dyn LangAdapter>, FileAnalysis)> = repo_files
        .par_iter()
        .map(|path| {
            let ad = registry.adapter_for_path(path);
            let analysis = ad
                .and_then(|a| {
                    git::read_blob(repo_str, Some(ref_str), path)
                        .and_then(|blob| a.analyze_file(path, &blob))
                })
                .unwrap_or_else(|| FileAnalysis {
                    path: path.clone(),
                    ..Default::default()
                });
            (ad, analysis)
        })
        .collect();

    let (node_adapters, indexed): (Vec<Option<&'static dyn LangAdapter>>, Vec<FileAnalysis>) =
        indexed_pairs.into_iter().unzip();

    let outgoing_targets: Vec<Vec<usize>> = (0..n_nodes)
        .into_par_iter()
        .map(|importer| {
            let Some(imp_ad) = node_adapters[importer] else {
                return Vec::new();
            };
            let fa = &indexed[importer];
            let mut targets = Vec::new();
            for imp in &fa.imports {
                for target in 0..n_nodes {
                    if target == importer {
                        continue;
                    }
                    let same_lang = node_adapters[target]
                        .map(|ad| ad.name() == imp_ad.name())
                        .unwrap_or(false);
                    if !same_lang || indexed[target].module_name.is_empty() {
                        continue;
                    }
                    if imp_ad.import_matches_module(
                        &fa.path,
                        &fa.module_name,
                        imp,
                        &indexed[target].path,
                        &indexed[target].module_name,
                    ) && !targets.contains(&target)
                    {
                        targets.push(target);
                    }
                }
            }
            targets
        })
        .collect();

    let mut rev_adj: Vec<Vec<usize>> = vec![Vec::new(); n_nodes];
    for (importer, targets) in outgoing_targets.into_iter().enumerate() {
        for target in targets {
            rev_adj[target].push(importer);
        }
    }

    let start_idx = repo_files.iter().position(|p| p == &norm_target)?;
    let target_fa = if indexed[start_idx].symbols.is_empty() && indexed[start_idx].routes.is_empty()
    {
        git::read_blob(repo_str, Some(ref_str), &norm_target)
            .and_then(|blob| adapter.analyze_file(&norm_target, &blob))
            .unwrap_or_else(|| indexed[start_idx].clone())
    } else {
        indexed[start_idx].clone()
    };

    let direct_dependents: Vec<String> = rev_adj[start_idx]
        .iter()
        .map(|&idx| repo_files[idx].clone())
        .filter(|p| !registry.is_test_file(p))
        .collect();

    let mut visited = vec![false; n_nodes];
    let mut queue = VecDeque::with_capacity(n_nodes);
    let mut transitive_dependents = Vec::new();
    visited[start_idx] = true;
    queue.push_back(start_idx);

    while let Some(cur) = queue.pop_front() {
        for &dep in &rev_adj[cur] {
            if !visited[dep] {
                visited[dep] = true;
                queue.push_back(dep);
                if !registry.is_test_file(&repo_files[dep]) {
                    transitive_dependents.push(repo_files[dep].clone());
                }
            }
        }
    }

    Some(FileBlastQuery {
        path: norm_target,
        module_name: target_fa.module_name,
        repo_indexed_files: n_nodes,
        direct_dependents,
        transitive_dependents,
        symbols: target_fa.symbols,
        routes: target_fa.routes,
        elapsed_ms: t0.elapsed().as_secs_f64() * 1000.0,
    })
}

pub fn analyze_diff(
    repo_path: &str,
    base_ref: &str,
    head_ref: &str,
    registry: &LangRegistry,
) -> Option<ImpactReport> {
    let config = MizuConfig::load_from_repo(repo_path);
    analyze_diff_with_config(repo_path, base_ref, head_ref, registry, &config)
}

pub fn analyze_diff_with_config(
    repo_path: &str,
    base_ref: &str,
    head_ref: &str,
    registry: &LangRegistry,
    config: &MizuConfig,
) -> Option<ImpactReport> {
    let t0 = Instant::now();
    let repo_str = if repo_path.is_empty() { "." } else { repo_path };
    let base_str = if base_ref.is_empty() { "HEAD~1" } else { base_ref };
    let head_str = if head_ref.is_empty() { "HEAD" } else { head_ref };

    let changed: Vec<git::GitChangedFile> =
        git::get_changed_files(repo_str, Some(base_str), Some(head_str))?
            .into_iter()
            .filter(|cf| !config.is_ignored(&cf.path))
            .collect();

    let mut out = ImpactReport {
        repo_path: repo_str.to_string(),
        base_ref: base_str.to_string(),
        head_ref: head_str.to_string(),
        total_changed_files: changed.len(),
        analyzed_files: 0,
        cosmetic_files: 0,
        repo_indexed_files: 0,
        critical_count: 0,
        high_count: 0,
        medium_count: 0,
        elapsed_ms: 0.0,
        file_impacts: Vec::new(),
        findings: Vec::new(),
    };

    // Detect if any test files were modified in this diff
    let any_test_changed = changed
        .iter()
        .any(|cf| registry.is_test_file(&cf.path));

    // Index all matching repo files across all registered languages to build the Blast Radius graph
    let all_tracked = git::list_repo_files(repo_str, Some(head_str), None).unwrap_or_default();
    let mut repo_files: Vec<String> = all_tracked
        .into_iter()
        .filter(|p| registry.adapter_for_path(p).is_some())
        .collect();

    // Ensure deleted files are also represented as nodes so we can see who still imports them
    for cf in &changed {
        if cf.kind == GitChangeKind::Deleted
            && registry.adapter_for_path(&cf.path).is_some()
            && !repo_files.iter().any(|p| p == &cf.path)
        {
            repo_files.push(cf.path.clone());
        }
    }

    let n_nodes = repo_files.len();
    out.repo_indexed_files = n_nodes;

    // Parallel repository file indexing & AST parsing via Rayon (preserves deterministic order)
    let indexed_pairs: Vec<(Option<&'static dyn LangAdapter>, FileAnalysis)> = repo_files
        .par_iter()
        .map(|path| {
            let adapter = registry.adapter_for_path(path);
            let analysis = adapter
                .and_then(|ad| {
                    if let Some(blob) = git::read_blob(repo_str, Some(head_str), path) {
                        ad.analyze_file(path, &blob)
                    } else if let Some(blob) = git::read_blob(repo_str, Some(base_str), path) {
                        // Deleted file: populate base analysis so module_name is known
                        ad.analyze_file(path, &blob)
                    } else {
                        None
                    }
                })
                .unwrap_or_else(|| FileAnalysis {
                    path: path.clone(),
                    ..Default::default()
                });
            (adapter, analysis)
        })
        .collect();

    let (node_adapters, indexed): (Vec<Option<&'static dyn LangAdapter>>, Vec<FileAnalysis>) =
        indexed_pairs.into_iter().unzip();

    // Build reverse adjacency list in parallel: compute outgoing targets per importer, then transpose deterministically
    let outgoing_targets: Vec<Vec<usize>> = (0..n_nodes)
        .into_par_iter()
        .map(|importer| {
            let Some(imp_ad) = node_adapters[importer] else {
                return Vec::new();
            };
            let fa = &indexed[importer];
            let mut targets = Vec::new();
            for imp in &fa.imports {
                for target in 0..n_nodes {
                    if target == importer {
                        continue;
                    }
                    let same_lang = node_adapters[target]
                        .map(|ad| ad.name() == imp_ad.name())
                        .unwrap_or(false);
                    if !same_lang || indexed[target].module_name.is_empty() {
                        continue;
                    }
                    if imp_ad.import_matches_module(
                        &fa.path,
                        &fa.module_name,
                        imp,
                        &indexed[target].path,
                        &indexed[target].module_name,
                    ) && !targets.contains(&target)
                    {
                        targets.push(target);
                    }
                }
            }
            targets
        })
        .collect();

    let mut rev_adj: Vec<Vec<usize>> = vec![Vec::new(); n_nodes];
    for (importer, targets) in outgoing_targets.into_iter().enumerate() {
        for target in targets {
            rev_adj[target].push(importer);
        }
    }

    // Parallel pre-parsing of base/head blobs for all changed files
    enum PreparsedChange {
        Code(Box<(Option<FileAnalysis>, Option<FileAnalysis>)>),
        Manifest {
            is_cosmetic: bool,
            findings: Vec<Finding>,
        },
        Unsupported,
    }

    let preparsed: Vec<PreparsedChange> = changed
        .par_iter()
        .map(|cf| {
            if let Some(adapter) = registry.adapter_for_path(&cf.path) {
                let base_fa = if cf.kind != GitChangeKind::Added {
                    let bpath = if cf.kind == GitChangeKind::Renamed {
                        cf.old_path.as_deref().unwrap_or(&cf.path)
                    } else {
                        &cf.path
                    };
                    git::read_blob(repo_str, Some(base_str), bpath)
                        .and_then(|src| adapter.analyze_file(&cf.path, &src))
                } else {
                    None
                };

                let head_fa = if cf.kind != GitChangeKind::Deleted {
                    git::read_blob(repo_str, Some(head_str), &cf.path)
                        .and_then(|src| adapter.analyze_file(&cf.path, &src))
                } else {
                    None
                };

                return PreparsedChange::Code(Box::new((base_fa, head_fa)));
            }

            if let Some(mkind) = deps::classify_manifest(&cf.path) {
                if deps::manifest_matches_lang_filter(mkind, registry.filter_name()) {
                    let base_src = if cf.kind != GitChangeKind::Added {
                        let bpath = if cf.kind == GitChangeKind::Renamed {
                            cf.old_path.as_deref().unwrap_or(&cf.path)
                        } else {
                            &cf.path
                        };
                        git::read_blob(repo_str, Some(base_str), bpath)
                    } else {
                        None
                    };
                    let head_src = if cf.kind != GitChangeKind::Deleted {
                        git::read_blob(repo_str, Some(head_str), &cf.path)
                    } else {
                        None
                    };
                    let (is_cosmetic, findings) = deps::analyze_manifest_diff(
                        &cf.path,
                        mkind,
                        base_src.as_deref(),
                        head_src.as_deref(),
                    );
                    return PreparsedChange::Manifest {
                        is_cosmetic,
                        findings,
                    };
                }
            }

            PreparsedChange::Unsupported
        })
        .collect();

    let mut visited = vec![false; n_nodes];
    let mut queue = VecDeque::with_capacity(n_nodes);

    // Analyze each changed file
    for (cf, parsed) in changed.iter().zip(preparsed) {
        let adapter = registry.adapter_for_path(&cf.path);
        let is_test = adapter
            .map(|ad| ad.is_test_file(&cf.path))
            .unwrap_or_else(|| registry.is_test_file(&cf.path));

        let mut fi = FileImpact {
            path: cf.path.clone(),
            change_kind: cf.kind,
            is_supported: false,
            is_cosmetic: false,
            is_test,
            direct_dependents: 0,
            blast_radius: 0,
            affected_files: Vec::new(),
            risk_score: 0,
            finding_count: 0,
        };

        let (base_fa, head_fa) = match parsed {
            PreparsedChange::Unsupported => {
                out.file_impacts.push(fi);
                continue;
            }
            PreparsedChange::Manifest {
                is_cosmetic,
                findings,
            } => {
                fi.is_supported = true;
                out.analyzed_files += 1;
                if is_cosmetic {
                    fi.is_cosmetic = true;
                    out.cosmetic_files += 1;
                } else {
                    fi.risk_score += 2;
                    for f in findings {
                        add_finding(&mut out, &mut fi, f, config);
                    }
                }
                out.file_impacts.push(fi);
                continue;
            }
            PreparsedChange::Code(pair) => {
                fi.is_supported = true;
                out.analyzed_files += 1;
                *pair
            }
        };

        // 1. Noise / Cosmetic check via semantic AST hash
        if let (Some(bfa), Some(hfa)) = (&base_fa, &head_fa) {
            if bfa.semantic_hash == hfa.semantic_hash {
                fi.is_cosmetic = true;
                out.cosmetic_files += 1;
                out.file_impacts.push(fi);
                continue;
            }
        }

        // 2. Compute Blast Radius via BFS on reverse dependency graph
        let node_idx = repo_files.iter().position(|p| p == &cf.path);
        visited.fill(false);
        queue.clear();

        if let Some(start_idx) = node_idx {
            fi.direct_dependents = rev_adj[start_idx].len();
            visited[start_idx] = true;
            queue.push_back(start_idx);

            while let Some(cur) = queue.pop_front() {
                for &dep in &rev_adj[cur] {
                    if !visited[dep] {
                        visited[dep] = true;
                        queue.push_back(dep);
                        if !registry.is_test_file(&repo_files[dep]) {
                            fi.blast_radius += 1;
                            fi.affected_files.push(repo_files[dep].clone());
                        }
                    }
                }
            }
        }

        fi.risk_score += (fi.blast_radius as i32) * 4;
        if !fi.is_test {
            fi.risk_score += 2;
        }

        // 3. Detector: AUTH-DROP & PUBLIC-ROUTE
        if let Some(bfa) = &base_fa {
            for br in &bfa.routes {
                let hr = head_fa.as_ref().and_then(|hfa| find_route_match(hfa, br));
                if br.has_auth_guard {
                    if let Some(hr) = hr {
                        if !hr.has_auth_guard {
                            let f = Finding {
                                severity: Severity::Critical,
                                code: FindingCode::AuthDrop,
                                file_path: cf.path.clone(),
                                symbol_name: format!(
                                    "{} {} ({})",
                                    hr.method, hr.path, hr.handler_name
                                ),
                                line: hr.line,
                                title: format!(
                                    "Auth guard removed from route {} {}",
                                    hr.method, hr.path
                                ),
                                detail: format!(
                                    "Previously protected by [{}]; route is now unguarded",
                                    br.auth_summary
                                ),
                                blast_radius: fi.blast_radius,
                                affected_files: fi.affected_files.clone(),
                            };
                            add_finding(&mut out, &mut fi, f, config);
                        }
                    }
                }
            }
        }

        if let Some(hfa) = &head_fa {
            for hr in &hfa.routes {
                let br = base_fa.as_ref().and_then(|bfa| find_route_match(bfa, hr));
                if br.is_none()
                    && !hr.has_auth_guard
                    && !config.is_allowlisted_public_route(&hr.path)
                {
                    let sensitive = matches!(
                        hr.method.as_str(),
                        "POST" | "PUT" | "PATCH" | "DELETE"
                    ) || contains_icase(&hr.path, "admin")
                        || contains_icase(&hr.path, "user")
                        || contains_icase(&hr.path, "billing");
                    if sensitive {
                        let f = Finding {
                            severity: Severity::High,
                            code: FindingCode::PublicRoute,
                            file_path: cf.path.clone(),
                            symbol_name: format!(
                                "{} {} ({})",
                                hr.method, hr.path, hr.handler_name
                            ),
                            line: hr.line,
                            title: format!(
                                "New sensitive route without auth guard: {} {}",
                                hr.method, hr.path
                            ),
                            detail: "No auth guard, middleware, or decorator detected on route handler"
                                .to_string(),
                            blast_radius: fi.blast_radius,
                            affected_files: Vec::new(),
                        };
                        add_finding(&mut out, &mut fi, f, config);
                    }
                }
            }
        }

        // 4. Detector: CONTRACT-BREAK & NEW-SIDE-EFFECT
        if let Some(bfa) = &base_fa {
            if !fi.is_test {
                for bs in &bfa.symbols {
                    let hs = head_fa
                        .as_ref()
                        .and_then(|hfa| find_symbol_by_name(hfa, &bs.name));

                    // Gather symbol-specific callers from reverse graph
                    let mut sym_callers = Vec::new();
                    if let Some(nidx) = node_idx {
                        for j in 0..n_nodes {
                            if j != nidx
                                && visited[j]
                                && !registry.is_test_file(&repo_files[j])
                                && file_references_symbol(&indexed[j], &bs.short_name)
                            {
                                sym_callers.push(repo_files[j].clone());
                            }
                        }
                    }
                    let (eff_blast, eff_list) = if !sym_callers.is_empty() {
                        (sym_callers.len(), sym_callers)
                    } else {
                        (fi.blast_radius, fi.affected_files.clone())
                    };

                    if bs.is_public && hs.is_none() {
                        let f = Finding {
                            severity: if eff_blast > 0 {
                                Severity::Critical
                            } else {
                                Severity::High
                            },
                            code: FindingCode::ContractBreak,
                            file_path: cf.path.clone(),
                            symbol_name: bs.name.clone(),
                            line: bs.line,
                            title: format!("Public symbol removed: {}{}", bs.name, bs.params_sig),
                            detail: if eff_blast > 0 {
                                format!("Referenced by {eff_blast} dependent file(s) in repo")
                            } else {
                                "Removed from module public surface".to_string()
                            },
                            blast_radius: eff_blast,
                            affected_files: eff_list,
                        };
                        add_finding(&mut out, &mut fi, f, config);
                        continue;
                    }

                    let Some(hs) = hs else {
                        continue;
                    };

                    if bs.is_public {
                        let params_changed = bs.params_sig != hs.params_sig;
                        let ret_changed = bs.return_type != hs.return_type;
                        let async_flipped = bs.is_async != hs.is_async;

                        if params_changed || ret_changed || async_flipped {
                            let bret = if bs.return_type.is_empty() {
                                "(none)"
                            } else {
                                &bs.return_type
                            };
                            let hret = if hs.return_type.is_empty() {
                                "(none)"
                            } else {
                                &hs.return_type
                            };

                            let (title, detail) = if async_flipped {
                                (
                                    format!("Sync/async contract flipped on {}", hs.name),
                                    format!(
                                        "Changed from {} -> {}",
                                        if bs.is_async { "async" } else { "sync" },
                                        if hs.is_async { "async" } else { "sync" }
                                    ),
                                )
                            } else if params_changed && ret_changed {
                                (
                                    format!("Signature and return type changed on {}", hs.name),
                                    format!(
                                        "{} -> {}  |  return: {bret} -> {hret}",
                                        bs.params_sig, hs.params_sig
                                    ),
                                )
                            } else if params_changed {
                                (
                                    format!("Parameter signature changed on {}", hs.name),
                                    format!("{} -> {}", bs.params_sig, hs.params_sig),
                                )
                            } else {
                                (
                                    format!("Return type changed on {}", hs.name),
                                    format!("{bret} -> {hret}"),
                                )
                            };

                            let f = Finding {
                                severity: if eff_blast > 0 {
                                    Severity::Critical
                                } else {
                                    Severity::High
                                },
                                code: FindingCode::ContractBreak,
                                file_path: cf.path.clone(),
                                symbol_name: hs.name.clone(),
                                line: hs.line,
                                title,
                                detail,
                                blast_radius: eff_blast,
                                affected_files: eff_list.clone(),
                            };
                            add_finding(&mut out, &mut fi, f, config);
                        }
                    }

                    // New side effects introduced in an existing function
                    let added_se = hs.side_effects.difference(bs.side_effects);
                    if !added_se.is_empty() {
                        let f = Finding {
                            severity: if added_se.contains(SideEffects::SHELL_EXEC) {
                                Severity::High
                            } else {
                                Severity::Medium
                            },
                            code: FindingCode::NewSideEffect,
                            file_path: cf.path.clone(),
                            symbol_name: hs.name.clone(),
                            line: hs.line,
                            title: format!("New side-effect introduced in {}()", hs.name),
                            detail: format!("Added: [{}]", added_se.format_list()),
                            blast_radius: eff_blast,
                            affected_files: eff_list,
                        };
                        add_finding(&mut out, &mut fi, f, config);
                    }
                }
            }
        }

        // Also flag newly added functions with dangerous SHELL/EXEC side effects
        if let Some(hfa) = &head_fa {
            if !fi.is_test {
                for hs in &hfa.symbols {
                    let bs = base_fa
                        .as_ref()
                        .and_then(|bfa| find_symbol_by_name(bfa, &hs.name));
                    if bs.is_none() && hs.side_effects.contains(SideEffects::SHELL_EXEC) {
                        let f = Finding {
                            severity: Severity::High,
                            code: FindingCode::NewSideEffect,
                            file_path: cf.path.clone(),
                            symbol_name: hs.name.clone(),
                            line: hs.line,
                            title: format!(
                                "New function executes shell/dynamic code: {}()",
                                hs.name
                            ),
                            detail: format!("Detected: [{}]", hs.side_effects.format_list()),
                            blast_radius: fi.blast_radius,
                            affected_files: Vec::new(),
                        };
                        add_finding(&mut out, &mut fi, f, config);
                    }
                }
            }
        }

        // 5. Detector: UNCOVERED-DIFF
        if !fi.is_test && !any_test_changed && (fi.blast_radius >= 1 || fi.finding_count > 0) {
            let f = Finding {
                severity: Severity::Medium,
                code: FindingCode::UncoveredDiff,
                file_path: cf.path.clone(),
                symbol_name: cf.path.clone(),
                line: 1,
                title: format!("High-impact module modified without test updates: {}", cf.path),
                detail: format!(
                    "Blast radius: {} dependent file(s), 0 test files updated in diff",
                    fi.blast_radius
                ),
                blast_radius: fi.blast_radius,
                affected_files: Vec::new(),
            };
            add_finding(&mut out, &mut fi, f, config);
        }

        out.file_impacts.push(fi);
    }

    out.file_impacts.sort_by(|a, b| {
        a.is_cosmetic
            .cmp(&b.is_cosmetic)
            .then_with(|| b.risk_score.cmp(&a.risk_score))
            .then_with(|| b.blast_radius.cmp(&a.blast_radius))
            .then_with(|| a.path.cmp(&b.path))
    });

    out.findings.sort_by(|a, b| {
        b.severity
            .cmp(&a.severity)
            .then_with(|| b.blast_radius.cmp(&a.blast_radius))
            .then_with(|| a.file_path.cmp(&b.file_path))
            .then_with(|| Ordering::Equal)
    });

    out.elapsed_ms = t0.elapsed().as_secs_f64() * 1000.0;
    Some(out)
}
