//! Whole runs under small limits: what one owner may cost another (#76).
//!
//! The limits are shrunk, so a case needs few files.
// See #76

use super::*;

/// A canonical temp directory with the options of a run over it; removed on drop.
struct Case {
    dir: PathBuf,
    opts: Options,
}

impl Case {
    fn new(tag: &str) -> Case {
        let dir = std::env::temp_dir().join(format!("agentdog-b76-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("home")).unwrap();
        let dir = std::fs::canonicalize(dir).unwrap();
        let opts = Options {
            state_dir: Some(dir.join("state")),
            ..Options::default()
        };
        Case { dir, opts }
    }

    fn root(&mut self, kind: Kind, rel: &str) {
        self.opts.roots.push((kind, self.dir.join(rel)));
    }

    fn file(&self, rel: impl AsRef<Path>, body: &str) -> PathBuf {
        let path = self.dir.join(rel);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(&path, body).unwrap();
        path
    }

    /// A skill folder with `files` files beside its `SKILL.md`.
    fn skill(&self, rel: &str, files: usize) -> PathBuf {
        let manifest = self.file(format!("{rel}/SKILL.md"), "x");
        for i in 0..files {
            self.file(format!("{rel}/f{i:04}"), "x");
        }
        manifest.parent().unwrap().to_path_buf()
    }

    fn run(&self, limits: Limits) -> Value {
        let home = self.dir.join("home").into_os_string();
        let env = move |v: &str| (v == "HOME").then(|| home.clone());
        let v = run(&self.opts, limits, &env).unwrap().value();
        // A slow machine fails here with the reason.
        assert!(gaps(&v, "time_budget").is_empty(), "time_budget");
        v
    }
}

impl Drop for Case {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

/// The paths of the gaps with `reason`, sorted.
fn gaps(v: &Value, reason: &str) -> Vec<PathBuf> {
    let all = v["gaps"].as_array().unwrap().iter();
    let of = all.filter(|g| g["reason"] == reason);
    let mut out: Vec<PathBuf> = of.map(|g| g["path"].as_str().unwrap().into()).collect();
    out.sort();
    out
}

/// Findings as `(rule, path)`, sorted.
fn findings(v: &Value) -> Vec<(String, PathBuf)> {
    let all = v["findings"].as_array().unwrap().iter();
    let text = |f: &Value, k: &str| f[k].as_str().unwrap().to_string();
    let mut out: Vec<_> = all
        .map(|f| (text(f, "rule"), text(f, "path").into()))
        .collect();
    out.sort();
    out
}

fn found(rule: &str, path: &Path) -> (String, PathBuf) {
    (rule.into(), path.to_path_buf())
}

/// T9: 17 full skill folders that sort first, then an ordinary skill.
/// Expected verdict: a change in the ordinary skill is named. Before #76 the full
/// folders used every directory entry, and the last skill was not listed.
#[test]
fn full_folders_leave_entries_for_a_later_skill() {
    let mut t = Case::new("entries");
    t.root(Kind::Skills, "skills");
    for i in 0..17 {
        t.skill(&format!("skills/a{i:02}"), 45);
    }
    let last = t.skill("skills/z", 2);
    let limits = Limits {
        max_dir_raw: 40,
        max_dir_candidates: 20,
        ..Limits::default()
    };
    t.run(limits);
    t.file("skills/z/f0001", "two");
    let v = t.run(limits);
    assert_eq!(
        findings(&v),
        [found("skill.file_changed", &last.join("f0001"))]
    );
    assert!(
        gaps(&v, "dir_entry_cap")
            .iter()
            .all(|p| !p.starts_with(&last))
    );
}
