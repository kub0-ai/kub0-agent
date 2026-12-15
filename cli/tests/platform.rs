//! Offline CLI exercises. Only synthetic programs and /bin/bash are on PATH.
//! No real cluster, API request, browser, account or daemon is needed.

use serde_json::{json, Value};
use std::fs;
use std::os::unix::fs::{symlink, PermissionsExt};
use std::path::PathBuf;
use std::process::Command;
use std::sync::atomic::{AtomicUsize, Ordering};

struct Sandbox(PathBuf);

impl Sandbox {
    fn new() -> Self {
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        let home = std::env::temp_dir().join(format!(
            "kub0-platform-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir(&home).unwrap();
        symlink("/bin/bash", home.join("bash")).unwrap();
        Self(home)
    }

    fn fake(&self, name: &str, program: &str) {
        let path = self.0.join(name);
        fs::write(&path, format!("#!/bin/sh\n{program}\n")).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o700)).unwrap();
    }

    fn run(&self, args: &[&str], code: i32) -> String {
        let out = Command::new(env!("CARGO_BIN_EXE_kub0"))
            .env_clear()
            .env("HOME", &self.0)
            .env("XDG_RUNTIME_DIR", &self.0)
            .env("XDG_STATE_HOME", &self.0)
            .env("PATH", &self.0)
            .current_dir(&self.0)
            .args(args)
            .output()
            .unwrap();
        assert_eq!(out.status.code(), Some(code), "{out:?}");
        let stdout = String::from_utf8(out.stdout).unwrap();
        let stderr = String::from_utf8(out.stderr).unwrap();
        assert!(!stdout.contains("PRIVATE") && !stderr.contains("PRIVATE"));
        assert!(!stderr.contains("cannot reach kub0d"));
        stdout
    }
}

impl Drop for Sandbox {
    fn drop(&mut self) {
        fs::remove_dir_all(&self.0).unwrap();
    }
}

#[test]
fn command_help_describes_the_network_and_account_boundaries() {
    let s = Sandbox::new();
    for (verb, detail) in [
        ("org", "browser"),
        ("cluster", "--plan"),
        ("assay", "public"),
    ] {
        assert!(s.run(&[verb, "--help"], 0).contains(detail));
    }
}

#[test]
fn missing_repeated_or_unsupported_options_are_usage_errors() {
    let s = Sandbox::new();
    for args in [
        "cluster install --installer x --deploy",
        "cluster install --context demo --deploy",
        "cluster install --installer x --context demo --deploy --deploy",
        "cluster install --installer x --context demo --json",
        "cluster verify --context demo --deploy",
        "cluster verify --context demo --context other",
        "cluster verify --context --other",
        "org switch PRIVATE",
        "org members --socket x",
        "org members --open --open",
        "assay lookup PRIVATE",
        "assay lookup 0123456789abcdef0123456789abcdeg",
        "assay lookup 0123456789abcdef0123456789abcdef --token PRIVATE",
    ] {
        s.run(&args.split_whitespace().collect::<Vec<_>>(), 2);
    }
}

#[test]
fn install_requires_the_supported_protocol_and_defaults_to_a_plan() {
    let s = Sandbox::new();
    let mut args = vec![
        "cluster",
        "install",
        "--installer",
        "reviewed file.sh",
        "--context",
        "dev $(exit 2)",
    ];
    let path = s.0.join("reviewed file.sh");
    fs::write(&path, "echo PRIVATE\n").unwrap();
    s.run(&args, 1);
    fs::write(
        &path,
        "#!/bin/bash\n# kub0-hunt-installer: 1\nprintf '%s\\n' \"$@\"\n",
    )
    .unwrap();
    assert_eq!(s.run(&args, 0), "--context\ndev $(exit 2)\n--plan\n");
    args.push("--deploy");
    assert_eq!(s.run(&args, 0), "--context\ndev $(exit 2)\n--deploy\n");
    fs::write(&path, "# kub0-hunt-installer: 1\nexit 9\n").unwrap();
    s.run(&args, 1);
}

#[test]
fn verify_reads_one_daemonset_and_requires_the_current_nonempty_rollout() {
    let s = Sandbox::new();
    let args = [
        "cluster",
        "verify",
        "--context",
        "dev",
        "--json",
        "--timeout",
        "8",
    ];
    for (desired, ready, updated, observed, code) in [
        (2, 2, 2, 3, 0),
        (0, 0, 0, 3, 1),
        (2, 1, 2, 3, 1),
        (2, 2, 1, 3, 1),
        (2, 2, 2, 2, 1),
    ] {
        let ds = json!({"metadata":{"generation":3}, "status":{
            "desiredNumberScheduled":desired,"numberReady":ready,
            "updatedNumberScheduled":updated,"observedGeneration":observed
        }});
        s.fake("kubectl", &format!("test \"$*\" = '--context dev --namespace security --request-timeout=8s get daemonset vigiles-probe -o json' || exit 9\necho '{ds}'"));
        let report: Value = serde_json::from_str(&s.run(&args, code)).unwrap();
        assert_eq!(report["rollout_ready"], code == 0);
        assert_eq!(report["desired"], desired);
        assert!(report.get("ingestion").is_none());
    }
    s.fake("kubectl", "echo PRIVATE >&2\nexit 1");
    s.run(&args, 1);
}

#[test]
fn organization_links_only_launch_when_requested() {
    let s = Sandbox::new();
    s.fake("xdg-open", "printf '%s' \"$1\" > launched");
    let report: Value = serde_json::from_str(&s.run(&["org", "members", "--json"], 0)).unwrap();
    assert_eq!(
        report,
        json!({"url":"https://app.kub0.ai/dashboard/settings#members","launched":false})
    );
    let log = s.0.join("launched");
    assert!(!log.exists());
    s.run(&["org", "switch", "--open"], 0);
    assert_eq!(
        fs::read_to_string(log).unwrap(),
        "https://app.kub0.ai/dashboard/settings#organization"
    );
    s.fake("xdg-open", "echo PRIVATE >&2\nexit 1");
    assert!(s
        .run(&["org", "switch", "--open"], 1)
        .contains("#organization"));
}

#[test]
fn lookup_sends_only_a_normalized_digest_and_returns_a_public_summary() {
    let s = Sandbox::new();
    let sha = "a".repeat(64);
    let result = json!({"sha256":sha,"md5":"a".repeat(32),"sha1":"a".repeat(40),"resolved_verdict":"suspicious","filename":"PRIVATE"});
    for len in [32, 40, 64] {
        let hash = "A".repeat(len);
        s.fake(
            "curl",
            &format!("printf '%s\\n' \"$@\" > args\necho '{result}'\nprintf 200"),
        );
        let report: Value = serde_json::from_str(
            &s.run(&["assay", "lookup", &hash, "--json", "--timeout", "4"], 0),
        )
        .unwrap();
        assert_eq!(
            report,
            json!({"sha256":sha,"verdict":"suspicious","url":format!("https://app.kub0.ai/dashboard/assay#{sha}")})
        );
        let args = fs::read_to_string(s.0.join("args")).unwrap();
        assert_eq!(args,format!("--disable\n--silent\n--max-time\n4\n--max-filesize\n4194304\n--proto\n=https\n--write-out\n\n%{{http_code}}\nhttps://api.kub0.io/detonate/api/samples/{}\n",hash.to_ascii_lowercase()));
    }
}

#[test]
fn failed_or_mismatched_reports_cannot_return_success_or_leak_child_output() {
    let s = Sandbox::new();
    let sha = "a".repeat(64);
    let args = ["assay", "lookup", &sha];
    for response in [
        "echo PRIVATE >&2\nexit 1",
        "echo PRIVATE\nprintf 200",
        "echo PRIVATE\nprintf 302",
        "echo PRIVATE\nprintf 404",
        "echo PRIVATE\nprintf 429",
        "echo '{}'\nprintf 200",
        &format!("echo '{{\"sha256\":\"{}\"}}'\nprintf 200", "b".repeat(64)),
    ] {
        s.fake("curl", response);
        s.run(&args, 1);
    }
}
