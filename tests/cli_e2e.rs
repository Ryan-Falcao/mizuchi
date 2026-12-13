use std::fs;
use std::io::Write;
use std::path::PathBuf;
use std::process::{Command, Stdio};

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

#[test]
fn test_cli_init_command() {
    let repo = CliTempRepo::new("init");
    repo.git(&["init", "-q"]);
    repo.git(&["config", "user.email", "test@mizuchi.dev"]);
    repo.git(&["config", "user.name", "MizuchiTest"]);
    repo.write_file("src/app.py", "def main():\n    return 1\n");
    repo.git(&["add", "."]);
    repo.git(&["commit", "-q", "-m", "init"]);

    let out = Command::new(mizu_bin())
        .args(["init", "--repo", repo.path.to_str().unwrap()])
        .output()
        .expect("run mizu init");
    assert_eq!(out.status.code(), Some(0));
    let cfg_path = repo.path.join(".mizuchi.toml");
    assert!(cfg_path.exists());
    let content = fs::read_to_string(&cfg_path).expect("read .mizuchi.toml");
    assert!(content.contains("python"));
    assert!(content.contains("[rules]"));

    // Second run without --force must fail cleanly
    let dup = Command::new(mizu_bin())
        .args(["init", "--repo", repo.path.to_str().unwrap()])
        .output()
        .expect("run mizu init duplicate");
    assert_eq!(dup.status.code(), Some(1));

    // With --force must succeed
    let forced = Command::new(mizu_bin())
        .args(["init", "--repo", repo.path.to_str().unwrap(), "--force"])
        .output()
        .expect("run mizu init --force");
    assert_eq!(forced.status.code(), Some(0));
}

#[test]
fn test_cli_impact_and_mcp_stdio_server() {
    let repo = CliTempRepo::new("impact_mcp");
    repo.git(&["init", "-q"]);
    repo.git(&["config", "user.email", "test@mizuchi.dev"]);
    repo.git(&["config", "user.name", "MizuchiTest"]);

    repo.write_file(
        "src/services/billing.ts",
        "export function calculateInvoice(amount: number): number {\n  return amount * 1.1;\n}\n",
    );
    repo.write_file(
        "src/services/index.ts",
        "export { calculateInvoice } from './billing';\n",
    );
    repo.write_file(
        "src/routes/admin.ts",
        concat!(
            "import { calculateInvoice } from '../services';\n",
            "router.post('/api/admin/charge', requireAuth, async (req, res) => {\n",
            "  res.json({ total: calculateInvoice(50) });\n",
            "});\n",
        ),
    );
    repo.git(&["add", "."]);
    repo.git(&["commit", "-q", "-m", "base"]);

    let repo_str = repo.path.to_str().unwrap();

    // 1. Test `mizu impact` CLI + JSON
    let imp_json = Command::new(mizu_bin())
        .args([
            "impact",
            "src/services/billing.ts",
            "--repo",
            repo_str,
            "--format",
            "json",
        ])
        .output()
        .expect("run mizu impact json");
    assert_eq!(imp_json.status.code(), Some(0));
    let imp_str = String::from_utf8_lossy(&imp_json.stdout);
    assert!(imp_str.contains("\"blast_radius\": 2"));
    assert!(imp_str.contains("src/services/index.ts"));
    assert!(imp_str.contains("src/routes/admin.ts"));
    assert!(imp_str.contains("\"name\": \"calculateInvoice\""));

    // 2. Test `mizu mcp` JSON-RPC 2.0 stdio protocol
    let mut child = Command::new(mizu_bin())
        .arg("mcp")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .expect("spawn mizu mcp");

    let repo_json = repo_str.replace('\\', "\\\\");
    {
        let stdin = child.stdin.as_mut().expect("open mcp stdin");
        writeln!(
            stdin,
            "{{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"initialize\",\"params\":{{}}}}"
        )
        .unwrap();
        writeln!(
            stdin,
            "{{\"jsonrpc\":\"2.0\",\"method\":\"notifications/initialized\"}}"
        )
        .unwrap();
        writeln!(
            stdin,
            "{{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"tools/list\"}}"
        )
        .unwrap();
        writeln!(
            stdin,
            "{{\"jsonrpc\":\"2.0\",\"id\":3,\"method\":\"tools/call\",\"params\":{{\"name\":\"mizu_blast_radius\",\"arguments\":{{\"repo\":\"{repo_json}\",\"file\":\"src/services/billing.ts\"}}}}}}"
        )
        .unwrap();
        writeln!(
            stdin,
            "{{\"jsonrpc\":\"2.0\",\"id\":4,\"method\":\"tools/call\",\"params\":{{\"name\":\"mizu_inspect_file\",\"arguments\":{{\"repo\":\"{repo_json}\",\"file\":\"src/routes/admin.ts\"}}}}}}"
        )
        .unwrap();
    }

    let output = child.wait_with_output().expect("wait mizu mcp");
    assert_eq!(output.status.code(), Some(0));
    let resp = String::from_utf8_lossy(&output.stdout);
    let lines: Vec<&str> = resp.lines().collect();
    // 4 responses (notification produces no response)
    assert_eq!(lines.len(), 4, "unexpected MCP responses:\n{resp}");
    assert!(lines[0].contains("\"protocolVersion\":\"2024-11-05\""));
    assert!(lines[0].contains("\"name\":\"mizuchi\""));
    assert!(lines[1].contains("\"mizu_analyze_diff\""));
    assert!(lines[1].contains("\"mizu_blast_radius\""));
    assert!(lines[1].contains("\"mizu_inspect_file\""));
    assert!(lines[2].contains("\"isError\":false"));
    assert!(lines[2].contains("src/routes/admin.ts"));
    assert!(lines[3].contains("\"isError\":false"));
    assert!(lines[3].contains("/api/admin/charge"));
}
