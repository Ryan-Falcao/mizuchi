use std::fs;
use std::path::Path;
use std::process::Command;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GitChangeKind {
    Added,
    Modified,
    Deleted,
    Renamed,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GitChangedFile {
    pub kind: GitChangeKind,
    pub path: String,
    pub old_path: Option<String>,
}

fn is_worktree_ref(r: Option<&str>) -> bool {
    match r {
        None => true,
        Some("") | Some("WORKTREE") => true,
        Some(_) => false,
    }
}

fn run_git(repo_path: &str, args: &[&str]) -> Option<Vec<u8>> {
    let repo = if repo_path.is_empty() { "." } else { repo_path };
    let output = Command::new("git")
        .arg("-C")
        .arg(repo)
        .args(args)
        .output()
        .ok()?;
    if output.status.success() {
        Some(output.stdout)
    } else {
        None
    }
}

/// Lists changed files between `base_ref` and `head_ref` (or working tree if `head_ref` is `None` or `"WORKTREE"`).
pub fn get_changed_files(
    repo_path: &str,
    base_ref: Option<&str>,
    head_ref: Option<&str>,
) -> Option<Vec<GitChangedFile>> {
    let raw = if is_worktree_ref(head_ref) {
        let base = base_ref.unwrap_or("HEAD");
        run_git(
            repo_path,
            &["-c", "core.quotepath=false", "diff", "--name-status", base],
        )?
    } else {
        let base = base_ref.unwrap_or("HEAD~1");
        let head = head_ref.unwrap_or("HEAD");
        let range = format!("{base}..{head}");
        run_git(
            repo_path,
            &["-c", "core.quotepath=false", "diff", "--name-status", &range],
        )?
    };

    let text = String::from_utf8_lossy(&raw);
    let mut out = Vec::new();

    for line in text.lines() {
        let line = line.trim_end_matches('\r');
        if line.is_empty() {
            continue;
        }
        let mut parts = line.split('\t');
        let status = match parts.next() {
            Some(s) if !s.is_empty() => s,
            _ => continue,
        };
        let first_path = match parts.next() {
            Some(p) => p,
            None => continue,
        };
        let second_path = parts.next();

        let status_char = status.as_bytes()[0] as char;
        match status_char {
            'A' => out.push(GitChangedFile {
                kind: GitChangeKind::Added,
                path: first_path.to_string(),
                old_path: None,
            }),
            'M' | 'T' => out.push(GitChangedFile {
                kind: GitChangeKind::Modified,
                path: first_path.to_string(),
                old_path: None,
            }),
            'D' => out.push(GitChangedFile {
                kind: GitChangeKind::Deleted,
                path: first_path.to_string(),
                old_path: None,
            }),
            'R' => {
                if let Some(new_path) = second_path {
                    out.push(GitChangedFile {
                        kind: GitChangeKind::Renamed,
                        path: new_path.to_string(),
                        old_path: Some(first_path.to_string()),
                    });
                }
            }
            _ => {}
        }
    }

    Some(out)
}

/// Reads file content at `git_ref`, or from disk if `git_ref` is `None` or `"WORKTREE"`.
pub fn read_blob(repo_path: &str, git_ref: Option<&str>, file_path: &str) -> Option<String> {
    let repo = if repo_path.is_empty() { "." } else { repo_path };
    if is_worktree_ref(git_ref) {
        let full = Path::new(repo).join(file_path);
        let bytes = fs::read(full).ok()?;
        return Some(String::from_utf8_lossy(&bytes).into_owned());
    }

    let r = git_ref.unwrap_or("HEAD");
    let spec = format!("{r}:{file_path}");
    let bytes = run_git(repo, &["show", &spec])?;
    Some(String::from_utf8_lossy(&bytes).into_owned())
}

/// Lists tracked files at `git_ref` (or working tree), optionally filtered by suffix `ext_filter`.
pub fn list_repo_files(
    repo_path: &str,
    git_ref: Option<&str>,
    ext_filter: Option<&str>,
) -> Option<Vec<String>> {
    let raw = if is_worktree_ref(git_ref) {
        run_git(repo_path, &["-c", "core.quotepath=false", "ls-files"])?
    } else {
        let r = git_ref.unwrap_or("HEAD");
        run_git(
            repo_path,
            &["-c", "core.quotepath=false", "ls-tree", "-r", "--name-only", r],
        )?
    };

    let text = String::from_utf8_lossy(&raw);
    let mut out = Vec::new();
    for line in text.lines() {
        let line = line.trim_end_matches('\r');
        if line.is_empty() {
            continue;
        }
        if let Some(ext) = ext_filter {
            if !ext.is_empty() && !line.ends_with(ext) {
                continue;
            }
        }
        out.push(line.to_string());
    }

    Some(out)
}
