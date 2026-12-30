//! End-to-end tests of the watchdog's helpers: `agentdog watchdog-status`, one pass of
//! `agentdog run` with a watchdog, and the report script's own tests (#91, #92).
// See #91
// See #92

use std::path::{Path, PathBuf};
use std::process::{Command, Output};

/// A temp directory removed on drop.
struct Tmp(PathBuf);

impl Tmp {
    fn new(tag: &str) -> Tmp {
        let p = std::env::temp_dir().join(format!("agentdog-wd-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&p);
        std::fs::create_dir_all(&p).unwrap();
        Tmp(std::fs::canonicalize(&p).unwrap())
    }
}

impl Drop for Tmp {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn agentdog(home: &Path, args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_agentdog"))
        .args(args)
        .env_clear()
        .env("HOME", home)
        .env("PATH", "/usr/bin:/bin")
        .output()
        .unwrap()
}

fn status(home: &Path, state: &Path) -> (Option<i32>, String) {
    let out = agentdog(
        home,
        &["watchdog-status", "--state-dir", state.to_str().unwrap()],
    );
    (out.status.code(), String::from_utf8(out.stdout).unwrap())
}

/// #92: missing before a run, healthy after one, not healthy when old.
#[test]
fn watchdog_status_follows_a_run() {
    let t = Tmp::new("status");
    let (home, state) = (t.0.join("home"), t.0.join("state"));
    std::fs::create_dir_all(home.join(".claude")).unwrap();
    std::fs::create_dir_all(&state).unwrap();
    let (code, line) = status(&home, &state);
    assert_eq!(code, Some(1), "{line}");
    assert!(line.starts_with("not healthy: missing"), "{line}");
    // Limits no process reaches.
    std::fs::write(
        state.join("watchdog.conf"),
        "soft_footprint_gib = 4000\nhard_footprint_gib = 4096\ngrowth_soft_gib = 4096\n",
    )
    .unwrap();
    let run = agentdog(
        &home,
        &["run", "--once", "--state-dir", state.to_str().unwrap()],
    );
    assert!(run.status.success(), "{run:?}");
    let (code, line) = status(&home, &state);
    assert_eq!(code, Some(0), "{line}");
    assert!(line.starts_with("healthy: last sample"), "{line}");
    let log = std::fs::read_to_string(state.join("watchdog/coverage.jsonl")).unwrap();
    assert_eq!(log.lines().count(), 1, "{log}");
    // The same file with an old time.
    let file = state.join("watchdog-status.json");
    let mut v: serde_json::Value = serde_json::from_slice(&std::fs::read(&file).unwrap()).unwrap();
    v["last_sample"] = 1_000.into();
    std::fs::write(&file, v.to_string()).unwrap();
    let (code, line) = status(&home, &state);
    assert_eq!(code, Some(1), "{line}");
    assert!(line.starts_with("not healthy: stale"), "{line}");
    assert_eq!(
        agentdog(&home, &["watchdog-status", "x"]).status.code(),
        Some(2)
    );
}

/// #91: the report script's tests, so that CI runs them.
#[test]
fn report_script_tests_pass() {
    let tests = Path::new(env!("CARGO_MANIFEST_DIR")).join("scripts/test_watchdog_report.py");
    let out = Command::new("python3").arg("-B").arg(tests).output();
    let out = out.expect("python3 runs");
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
}
