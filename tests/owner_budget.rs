//! New skills beside known ones, with the binary and its fixed limits (#76).
//!
//! `src/inventory/owner_tests.rs` holds the other cases of the per-owner budget.
// See #76

use std::path::PathBuf;
use std::process::Command;

use serde_json::Value;

/// A canonical temp directory with the arguments of a run over it; removed on drop.
struct Run {
    dir: PathBuf,
    args: Vec<String>,
}

impl Run {
    fn new(tag: &str) -> Run {
        let dir = std::env::temp_dir().join(format!("agentdog-o76-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("home")).unwrap();
        Run {
            dir: std::fs::canonicalize(dir).unwrap(),
            args: Vec::new(),
        }
    }

    fn root(&mut self, flag: &str, rel: &str) {
        let path = self.dir.join(rel);
        std::fs::create_dir_all(&path).unwrap();
        let path = path.to_str().unwrap().to_string();
        self.args.extend([flag.to_string(), path]);
    }

    fn file(&self, rel: &str, body: &str) -> PathBuf {
        let path = self.dir.join(rel);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(&path, body).unwrap();
        path
    }

    /// A skill with `files` files beside its `SKILL.md`.
    fn skill(&self, rel: &str, files: usize) {
        self.file(&format!("{rel}/SKILL.md"), "x");
        for i in 0..files {
            self.file(&format!("{rel}/f{i:03}"), "x");
        }
    }

    /// Runs the inventory with at most 64 open files.
    fn scan(&self) -> Value {
        let mut cmd = Command::new("/bin/sh");
        cmd.env_clear().env("HOME", self.dir.join("home"));
        cmd.env("PATH", "/usr/bin:/bin").current_dir(&self.dir);
        cmd.args(["-c", "ulimit -n 64; exec \"$0\" \"$@\""]);
        cmd.arg(env!("CARGO_BIN_EXE_agentdog"));
        cmd.args(["inventory", "--json", "--state-dir"]);
        cmd.arg(self.dir.join("state")).args(&self.args);
        let out = cmd.output().unwrap();
        let r: Value = serde_json::from_slice(&out.stdout)
            .unwrap_or_else(|_| panic!("{}", String::from_utf8_lossy(&out.stderr)));
        // A slow machine fails here with the reason.
        assert_eq!(gaps(&r, "time_budget"), [] as [PathBuf; 0], "time_budget");
        r
    }
}

impl Drop for Run {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

/// The paths of the gaps with `reason`.
fn gaps(r: &Value, reason: &str) -> Vec<PathBuf> {
    let all = r["gaps"].as_array().unwrap().iter();
    let of = all.filter(|g| g["reason"] == reason);
    of.map(|g| g["path"].as_str().unwrap().into()).collect()
}

/// The paths of the findings, all of which must have `rule`.
fn named(r: &Value, rule: &str) -> Vec<PathBuf> {
    let all = r["findings"].as_array().unwrap().iter();
    let path = |f: &Value| {
        assert_eq!(f["rule"], rule, "{f}");
        f["path"].as_str().unwrap().into()
    };
    all.map(path).collect()
}

/// T13 (b): 300 new skills of 5 files in a small setup that is in the baseline.
/// Expected verdict: no gap, and each new skill is named. The scan runs with 64 open
/// files, so it holds none open while it lists.
#[test]
fn an_ordinary_batch_of_new_skills_has_no_gap() {
    let mut t = Run::new("t13b");
    t.root("--skill-root", "skills");
    t.root("--skill-root", "more");
    for i in 0..10 {
        t.skill(&format!("skills/k{i}"), 10);
    }
    t.scan();
    for i in 0..300 {
        let root = if i < 150 { "skills" } else { "more" };
        t.skill(&format!("{root}/new{i:03}"), 5);
    }
    let r = t.scan();
    assert_eq!(r["gaps"], Value::Array(Vec::new()));
    assert_eq!(r["limits"]["max_files"], 2_560);
    assert_eq!(named(&r, "skill.unknown_provenance").len(), 300);
}
