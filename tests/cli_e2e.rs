use std::fs;
use std::path::PathBuf;
use std::process::Command;

struct CliTempRepo {
    path: PathBuf,
}

impl CliTempRepo {
    fn new(name: &str) -> Self {
        let dir = std::env::temp_dir().join(format!("mizuchi_cli_{name}_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("create temp dir");
        Self { path: dir }
    }

    fn write_file(&self, rel: &str, content: &str) {
        let full = self.path.join(rel);
        if let Some(parent) = full.parent() {
            fs::create_dir_all(parent).expect("create parent dirs");
        }
        fs::write(&full, content).expect("write file");
    }

    fn git(&self, args: &[&str]) {
        let st = Command::new("git")
            .arg("-C")
            .arg(&self.path)
            .args(args)
            .status()
            .expect("spawn git");
        assert!(st.success(), "git {args:?} failed");
    }
}

impl Drop for CliTempRepo {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

fn mizu_bin() -> &'static str {
    env!("CARGO_BIN_EXE_mizu")
}

#[test]
fn test_cli_version_help_and_errors() {
    let ver = Command::new(mizu_bin())
        .arg("--version")
        .output()
        .expect("run mizu --version");
    assert_eq!(ver.status.code(), Some(0));
    let ver_out = String::from_utf8_lossy(&ver.stdout);
    assert!(ver_out.contains("Mizuchi (mizu)"));
    assert!(ver_out.contains(env!("CARGO_PKG_VERSION")));

    let help = Command::new(mizu_bin())
        .arg("--help")
        .output()
        .expect("run mizu --help");
    assert_eq!(help.status.code(), Some(0));
    assert!(String::from_utf8_lossy(&help.stdout).contains("sarif"));

    let bad_cmd = Command::new(mizu_bin())
        .arg("unknown-subcmd")
        .output()
        .expect("run unknown command");
    assert_eq!(bad_cmd.status.code(), Some(1));

    let bad_lang = Command::new(mizu_bin())
        .args(["diff", "--lang", "cobol"])
        .output()
        .expect("run invalid lang");
    assert_eq!(bad_lang.status.code(), Some(1));

    let bad_fmt = Command::new(mizu_bin())
        .args(["diff", "--format", "xml"])
        .output()
        .expect("run invalid format");
    assert_eq!(bad_fmt.status.code(), Some(1));
}

#[test]
fn test_cli_diff_exit_codes_and_formats() {
    let repo = CliTempRepo::new("gates");
    repo.git(&["init", "-q"]);
    repo.git(&["config", "user.email", "test@mizuchi.dev"]);
    repo.git(&["config", "user.name", "MizuchiTest"]);

    repo.write_file(
        "app/admin.py",
        concat!(
            "@app.post('/api/admin/delete')\n",
            "@login_required\n",
            "def delete_all(id: int) -> bool:\n",
            "    return True\n",
        ),
    );
    repo.git(&["add", "."]);
    repo.git(&["commit", "-q", "-m", "base"]);

    // Drop @login_required -> CRITICAL AUTH-DROP
    repo.write_file(
        "app/admin.py",
        concat!(
            "@app.post('/api/admin/delete')\n",
            "def delete_all(id: int) -> bool:\n",
            "    return True\n",
        ),
    );
    repo.git(&["add", "."]);
    repo.git(&["commit", "-q", "-m", "drop-auth"]);

    // 1. --fail-on critical MUST exit with code 2
    let fail_gate = Command::new(mizu_bin())
        .args([
            "diff",
            "HEAD~1..HEAD",
            "--repo",
            repo.path.to_str().unwrap(),
            "--fail-on",
            "critical",
            "--no-color",
        ])
        .output()
        .expect("run mizu with --fail-on critical");
    assert_eq!(fail_gate.status.code(), Some(2));
    let cli_out = String::from_utf8_lossy(&fail_gate.stdout);
    assert!(cli_out.contains("AUTH-DROP"));

    // 2. --format sarif MUST exit 0 and emit valid SARIF 2.1.0
    let sarif_out = Command::new(mizu_bin())
        .args([
            "diff",
            "HEAD~1..HEAD",
            "--repo",
            repo.path.to_str().unwrap(),
            "--format",
            "sarif",
        ])
        .output()
        .expect("run mizu --format sarif");
    assert_eq!(sarif_out.status.code(), Some(0));
    let sarif_str = String::from_utf8_lossy(&sarif_out.stdout);
    assert!(sarif_str.contains("\"version\": \"2.1.0\""));
    assert!(sarif_str.contains("\"ruleId\": \"AUTH-DROP\""));

    // 3. --format json MUST exit 0 and contain critical: 1
    let json_out = Command::new(mizu_bin())
        .args([
            "diff",
            "HEAD~1..HEAD",
            "--repo",
            repo.path.to_str().unwrap(),
            "--format",
            "json",
        ])
        .output()
        .expect("run mizu --format json");
    assert_eq!(json_out.status.code(), Some(0));
    let json_str = String::from_utf8_lossy(&json_out.stdout);
    assert!(json_str.contains("\"critical\": 1"));

    // 4. Clean WORKTREE against HEAD MUST exit 0 even with --fail-on medium
    let clean = Command::new(mizu_bin())
        .args([
            "diff",
            "--base",
            "HEAD",
            "--head",
            "WORKTREE",
            "--repo",
            repo.path.to_str().unwrap(),
            "--fail-on",
            "medium",
            "--no-color",
        ])
        .output()
        .expect("run mizu clean worktree");
    assert_eq!(clean.status.code(), Some(0));
}
