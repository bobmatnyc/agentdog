//! What untrusted names, counts and deletions may do to the stored baseline (#75).
//!
//! The layouts come from the hostile inputs used to review the size limit: folders of
//! unread links with long names, long paths, and many repositories. Each test compares an
//! ordinary skill or repository beside them. Every run passes explicit roots and a temp
//! `HOME`.
// See #75

use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use serde_json::Value;

/// A canonical temp directory with the arguments of a run over it; removed on drop.
struct Run {
    dir: PathBuf,
    args: Vec<String>,
}

impl Run {
    fn new(tag: &str) -> Run {
        let dir = std::env::temp_dir().join(format!("agentdog-b75-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("home")).unwrap();
        Run {
            dir: std::fs::canonicalize(dir).unwrap(),
            args: Vec::new(),
        }
    }

    /// Adds a root argument; `rel` is below the temp directory, as text.
    fn root(&mut self, flag: &str, rel: &str) -> PathBuf {
        let path = format!("{}/{rel}", self.dir.display());
        self.args.extend([flag.to_string(), path.clone()]);
        PathBuf::from(path)
    }

    fn file(&self, rel: impl AsRef<Path>, body: &str) -> PathBuf {
        let path = self.dir.join(rel);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(&path, body).unwrap();
        path
    }

    /// A dangling link: an entry that is listed and never read.
    fn unread(&self, rel: impl AsRef<Path>) -> PathBuf {
        let path = self.dir.join(rel);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::os::unix::fs::symlink("/nonexistent", &path).unwrap();
        path
    }

    fn command(&self) -> Command {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_agentdog"));
        cmd.env_clear().env("HOME", self.dir.join("home"));
        cmd.env("PATH", "/usr/bin:/bin").current_dir(&self.dir);
        cmd.args(["inventory", "--json", "--state-dir"]);
        cmd.arg(self.dir.join("state")).args(&self.args);
        cmd
    }

    fn scan(&self) -> Value {
        let out = self.command().output().unwrap();
        let r = serde_json::from_slice(&out.stdout)
            .unwrap_or_else(|_| panic!("{}", String::from_utf8_lossy(&out.stderr)));
        assert_in_time(&r);
        r
    }

    /// The first scan, which must write a baseline; its size.
    fn record(&self) -> u64 {
        let r = self.scan();
        assert_eq!(r["baseline"]["written"], true);
        std::fs::metadata(self.baseline()).unwrap().len()
    }

    fn baseline(&self) -> PathBuf {
        self.dir.join("state/inventory-baseline.json")
    }
}

impl Drop for Run {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

/// #76: fails a run the scan time limit cut short. It reads less than the test laid out,
/// so a finding missing later would not show the cause.
fn assert_in_time(r: &Value) {
    let gaps = r["gaps"].as_array().unwrap().iter();
    let cut = gaps.filter(|g| g["reason"] == "time_budget").count();
    assert_eq!(cut, 0, "time_budget: the scan ran out of time, {cut} gaps");
}

/// Findings as `(rule, path)`, sorted.
fn findings(r: &Value) -> Vec<(String, PathBuf)> {
    let rows = r["findings"].as_array().unwrap().iter();
    let mut out: Vec<_> = rows
        .map(|f| {
            let path = f["path"].as_str().unwrap().into();
            (f["rule"].as_str().unwrap().to_string(), path)
        })
        .collect();
    out.sort();
    out
}

fn rows(want: &[(&str, &Path)]) -> Vec<(String, PathBuf)> {
    let rows = want.iter().map(|(r, p)| (r.to_string(), p.to_path_buf()));
    let mut out: Vec<_> = rows.collect();
    out.sort();
    out
}

/// `not_in_baseline` gaps as path and count.
fn lost(r: &Value) -> Vec<(PathBuf, Option<u64>)> {
    let gaps = r["gaps"].as_array().unwrap().iter();
    let gaps = gaps.filter(|g| g["reason"] == "not_in_baseline");
    gaps.map(|g| (g["path"].as_str().unwrap().into(), g["count"].as_u64()))
        .collect()
}

/// A name of 253 bytes, six times that in JSON.
fn name(i: usize) -> String {
    format!("{i:03}{}", "\u{1}".repeat(250))
}

/// A path below `base` of nearly the longest length this system opens.
fn long(base: &str, root: &Path) -> String {
    let max = if cfg!(target_os = "linux") {
        3_700
    } else {
        900
    };
    let mut rel = base.to_string();
    while root.as_os_str().len() + rel.len() + 252 < max {
        rel.push('/');
        rel.push_str(&"\u{1}".repeat(250));
    }
    rel
}

/// T1: six skill roots of 250 skills with two unread long names each, then 254 skills
/// with two files below a deep path, beside an ordinary skill.
/// Expected verdict: a script changed in the ordinary skill is named. On 60de2e9 the
/// baseline is not written.
#[test]
fn hostile_skill_folders_cost_no_other_skill() {
    let mut t = Run::new("t1");
    t.root("--skill-root", "good");
    for r in 0..6 {
        t.root("--skill-root", &format!("evil{r}"));
        for i in 0..250 {
            let skill = format!("evil{r}/s{i:03}");
            t.file(format!("{skill}/SKILL.md"), "x");
            for j in 0..2 {
                t.unread(format!("{skill}/{}", name(j)));
            }
        }
    }
    t.file("good/helper/SKILL.md", "x");
    for i in 0..40 {
        t.file(format!("good/helper/scripts/run{i:03}.sh"), "one");
    }
    t.record();
    let script = t.file("good/helper/scripts/run005.sh", "two");
    let want = rows(&[("skill.file_changed", &script)]);
    assert_eq!(findings(&t.scan()), want);
}

/// T1: hashed files, not unread ones, under deep paths.
/// Expected verdict: a changed file is named in the small skill and in each deep one. On
/// 60de2e9 some deep skills are not recorded.
#[test]
fn deep_hashed_files_cost_no_other_skill() {
    let mut t = Run::new("t1h");
    t.root("--skill-root", "good");
    t.root("--skill-root", "evil");
    t.file("good/helper/SKILL.md", "x");
    for i in 0..220 {
        t.file(format!("good/helper/reference/page-{i:03}.md"), "one");
    }
    let below = format!("{}/", "\u{1}".repeat(250)).repeat(2);
    for i in 0..254 {
        t.file(format!("evil/s{i:03}/SKILL.md"), "x");
        for j in 0..5 {
            t.file(format!("evil/s{i:03}/{below}{}", name(j)), "x");
        }
    }
    t.record();
    let page = t.file("good/helper/reference/page-005.md", "two");
    let mut want = vec![("skill.file_changed", page)];
    for i in 0..254 {
        let file = t.file(format!("evil/s{i:03}/{below}{}", name(4)), "y");
        want.push(("skill.file_changed", file));
    }
    let want: Vec<_> = want.iter().map(|(r, p)| (*r, p.as_path())).collect();
    assert_eq!(findings(&t.scan()), rows(&want));
}

/// T2: 62 repositories under long paths with six config files each, and 250 skills with
/// unread names, beside a clean repository.
/// Expected verdict: files added to the clean one are each `config.added`; nothing is
/// `not_in_baseline`. On 60de2e9 the baseline is not written (Linux, where paths are
/// long enough).
#[test]
fn long_repository_paths_cost_no_other_repository() {
    let mut t = Run::new("t2");
    t.root("--repo-root", "clean");
    t.root("--skill-root", "skills");
    t.file("clean/CLAUDE.md", "x");
    for r in 0..62 {
        let repo = long(&format!("evil/{r:02}"), &t.dir);
        t.root("--repo-root", &repo);
        for f in ["CLAUDE.md", "AGENTS.md", "GEMINI.md", ".mcp.json"] {
            t.file(format!("{repo}/{f}"), "{}");
        }
    }
    for i in 0..250 {
        t.file(format!("skills/s{i:03}/SKILL.md"), "x");
        for j in 0..6 {
            t.unread(format!("skills/s{i:03}/{}", name(j)));
        }
    }
    t.record();
    let hook = t.file("clean/.claude/hooks/evil.sh", "x");
    let settings = t.file("clean/.claude/settings.json", "{}");
    let r = t.scan();
    let want = rows(&[("config.added", &hook), ("config.added", &settings)]);
    assert_eq!(findings(&r), want);
    assert_eq!(lost(&r), []);
}

/// T3: 250 links in one skill root to skills under long paths, beside another root.
/// Expected verdict: a new skill in the other root is named, and so is a change in the
/// last linked one. On 60de2e9 the baseline is not written (Linux).
#[test]
fn linked_skills_under_long_paths_cost_no_other_root() {
    let mut t = Run::new("t3");
    t.root("--skill-root", "good");
    let links = t.root("--skill-root", "links");
    t.file("good/one/SKILL.md", "x");
    let mut last = PathBuf::new();
    for i in 0..250 {
        let rel = long(&format!("links/.d/{i:03}"), &t.dir);
        last = t.file(format!("{rel}/s/SKILL.md"), "x");
        std::os::unix::fs::symlink(last.parent().unwrap(), links.join(format!("k{i:03}"))).unwrap();
    }
    t.record();
    let new = t.file("good/new/SKILL.md", "x");
    std::fs::write(&last, "y").unwrap();
    let r = t.scan();
    let want = rows(&[
        ("skill.unknown_provenance", new.parent().unwrap()),
        ("skill.changed_since_baseline", last.parent().unwrap()),
    ]);
    assert_eq!(findings(&r), want);
    assert_eq!(lost(&r), []);
}

/// T4: 60 repositories with 22 hashed hooks under long names and 60 unread rules files
/// each, beside one with 250 hooks; the repositories have long paths too.
/// Expected verdict: a hook changed in that one is named. On 60de2e9 the baseline is not
/// written.
#[test]
fn long_hook_names_cost_no_other_repository() {
    let mut t = Run::new("t4");
    t.root("--repo-root", "clean");
    for i in 0..250 {
        t.file(format!("clean/.claude/hooks/hook-{i:03}.sh"), "one");
    }
    for r in 0..60 {
        let repo = format!("evil/{}/{}", name(r), name(r));
        t.root("--repo-root", &repo);
        for j in 0..22 {
            t.file(format!("{repo}/.claude/hooks/{}", name(j)), "x");
        }
        for j in 0..60 {
            t.unread(format!("{repo}/.cursor/rules/{}", name(j)));
        }
    }
    t.record();
    let hook = t.file("clean/.claude/hooks/hook-005.sh", "two");
    let want = rows(&[("config.changed", &hook)]);
    assert_eq!(findings(&t.scan()), want);
}

/// T5: names and directories the baseline could not read, beside a recorded file.
/// Expected verdict: a file that was unread is never `config.added`, and a directory that
/// was unread makes each file in it a gap; a script with a new name beside 65 unread
/// links is `config.added`, so the gaps of others do not hide it.
#[test]
fn unread_names_are_gaps_and_new_names_are_findings() {
    let mut t = Run::new("t5");
    let repo = t.root("--repo-root", "repo");
    t.file("repo/.claude/hooks/ok.sh", "x");
    for i in 0..65 {
        t.unread(format!("repo/.claude/hooks/l{i:02}"));
    }
    // A directory on the way to a table path that is a link, so nothing in it is read.
    t.unread("repo/.cursor");
    t.record();
    let evil = t.file("repo/.claude/hooks/evil.sh", "x");
    let link = repo.join(".claude/hooks/l07");
    std::fs::remove_file(&link).unwrap();
    std::fs::write(&link, "x").unwrap();
    std::fs::remove_file(repo.join(".cursor")).unwrap();
    let rule = t.file("repo/.cursor/rules/a.mdc", "x");
    let r = t.scan();
    assert_eq!(findings(&r), rows(&[("config.added", &evil)]));
    let want = [(link, None), (repo.join(".cursor"), None), (rule, None)];
    assert_eq!(lost(&r), want);
}

/// T6: a hooks directory with files past the candidate cap and unread links; then it is
/// deleted.
/// Expected verdict: each recorded hook is `config.removed`; the unread ones are one gap
/// on the repository with their count, on every later run.
#[test]
fn a_deleted_directory_keeps_its_unread_count() {
    let mut t = Run::new("t6");
    let repo = t.root("--repo-root", "repo");
    for i in 0..250 {
        t.file(format!("repo/.claude/hooks/h{i:03}"), "x");
    }
    for i in 0..100 {
        t.unread(format!("repo/.claude/hooks/l{i:03}"));
    }
    t.record();
    std::fs::remove_dir_all(repo.join(".claude/hooks")).unwrap();
    for _ in 0..2 {
        let r = t.scan();
        let found = findings(&r);
        assert!(found.iter().all(|f| f.0 == "config.removed"));
        assert_eq!(found.len(), 250);
        assert_eq!(lost(&r), [(repo.clone(), Some(100))]);
    }
}

/// Runs a command and returns its peak resident memory in MB and its JSON output.
#[expect(clippy::zombie_processes, reason = "wait4 reaps the child")]
fn peak_memory(t: &Run, mut cmd: Command) -> (u64, Value) {
    let out = t.dir.join("out");
    cmd.stdout(std::fs::File::create(&out).unwrap());
    let child = cmd.spawn().unwrap();
    let (mut status, mut usage) = (0, unsafe { std::mem::zeroed::<libc::rusage>() });
    // SAFETY: both pointers are live, and nothing else waits for this child.
    let pid = unsafe { libc::wait4(child.id() as i32, &mut status, 0, &mut usage) };
    let json: Value = serde_json::from_slice(&std::fs::read(&out).unwrap()).unwrap_or_default();
    // Before the status: a run with no time for any root exits 1. The sampler has no JSON.
    if !json.is_null() {
        assert_in_time(&json);
    }
    assert_eq!((pid, status), (child.id() as i32, 0));
    // Linux counts in KB, macOS in bytes.
    let unit = if cfg!(target_os = "linux") {
        1 << 10
    } else {
        1 << 20
    };
    (usage.ru_maxrss as u64 / unit, json)
}

/// T9: 5 repositories whose three directories hold 4,000 unread long names each.
/// Expected verdict: the baseline is written with a digest per name, and building it
/// does not multiply the memory of the scan.
#[test]
fn many_unread_names_stay_small_in_memory() {
    let mut t = Run::new("t9");
    for r in 0..5 {
        let repo = t.root("--repo-root", &format!("r{r:02}"));
        for kind in [".claude/hooks", ".cursor/rules", ".github/instructions"] {
            std::fs::create_dir_all(repo.join(kind)).unwrap();
            for j in 0..4_000 {
                let name = format!("{j:04}{}", "\u{1}".repeat(246));
                std::os::unix::fs::symlink("/none", repo.join(kind).join(name)).unwrap();
            }
        }
    }
    // The sampler: `inventory --json` also holds its whole report, 1.7 KB per gap.
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_agentdog"));
    cmd.env_clear().env("HOME", t.dir.join("home"));
    cmd.args(["run", "--once", "--state-dir"]);
    cmd.arg(t.dir.join("state")).args(&t.args);
    let mb = peak_memory(&t, cmd).0;
    // #76: the sampler reports the gaps of its config check only, not those of the scan
    // before it that records the baseline. A cut there shows as a small baseline.
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_agentdog"));
    cmd.env_clear().env("HOME", t.dir.join("home"));
    cmd.args(["events", "--limit", "100000", "--state-dir"]);
    let events = cmd.arg(t.dir.join("state")).output().unwrap();
    assert!(events.status.success());
    let cut = String::from_utf8_lossy(&events.stdout).contains("time_budget");
    assert!(!cut, "time_budget: the scan ran out of time");
    let size = std::fs::metadata(t.baseline()).unwrap().len();
    let names = 5 * 3 * 4_000;
    assert!(size >= names * 35, "{size}: names missing, time_budget?");
    assert!(size < names * 36, "{size}");
    println!("first run: {mb} MB");
    assert!(mb <= 200, "{mb} MB");
}

/// T14: a baseline near the size limit: 2,000 names of 4,095 control bytes and 857,000
/// digests.
/// Expected verdict: it loads within 540 MB, and a changed file is named.
#[test]
fn a_baseline_near_the_limit_loads_in_bounded_memory() {
    use std::io::Write;
    let mut t = Run::new("t14");
    let file = t.root("--repo-root", "repo").join("CLAUDE.md");
    t.file("repo/CLAUDE.md", "two");
    t.file("state/x", "");
    let mut out = std::io::BufWriter::new(std::fs::File::create(t.baseline()).unwrap());
    let hash = format!("sha256:{}", "0".repeat(64));
    write!(
        out,
        r#"{{"schema_version":2,"rest":false,"capped":[],"config":{{"#
    )
    .unwrap();
    let filler = "\\u0001".repeat(4_090);
    for i in 0..2_000 {
        write!(out, r#""/{i:04}{filler}":"{hash}","#).unwrap();
    }
    write!(
        out,
        r#"{}:"{hash}"}},"config_roots":[{{"id":[],"unread":["#,
        Value::from(file.to_str().unwrap())
    )
    .unwrap();
    for i in 0..857_000 {
        let comma = if i == 0 { "" } else { "," };
        write!(
            out,
            r#"{comma}"{:032x}""#,
            i as u128 * 0x9e37_79b9_7f4a_7c15
        )
        .unwrap();
    }
    write!(out, r#"]}}],"skills":{{}},"skill_unread":[]}}"#).unwrap();
    drop(out);
    let size = std::fs::metadata(t.baseline()).unwrap().len();
    assert!((75 << 20..96 << 20).contains(&size), "{size}");
    let (mb, r) = peak_memory(&t, t.command());
    assert_eq!(findings(&r), rows(&[("config.changed", &file)]));
    println!("load: {mb} MB for {size} bytes");
    assert!(mb <= 540, "{mb} MB");
}

const V0_8_1: &str = include_str!("../fixtures/baselines/v0.8.1.json");

/// T16: eight processes at once complete one v0.8.1 file, then eight record a first run.
/// Expected verdict: every run succeeds, one complete file is left, and no temp file.
#[test]
fn concurrent_runs_leave_one_complete_baseline() {
    let mut t = Run::new("t16");
    t.root("--skill-root", "skills");
    t.root("--repo-root", "repo");
    for i in 0..200 {
        t.file(format!("skills/plain/f{i:03}"), "1");
    }
    t.file("skills/plain/SKILL.md", "x");
    t.file("repo/CLAUDE.md", "x");
    for old in [true, false] {
        t.file("state/x", "");
        std::fs::remove_dir_all(t.dir.join("state")).unwrap();
        if old {
            let text = V0_8_1.replace("@ROOT@", t.dir.to_str().unwrap());
            t.file("state/inventory-baseline.json", &text);
        }
        let start = || t.command().stdout(Stdio::piped()).spawn().unwrap();
        let runs: Vec<_> = (0..8).map(|_| start()).collect();
        for run in runs {
            let out = run.wait_with_output().unwrap();
            let r: Value = serde_json::from_slice(&out.stdout).unwrap();
            assert_in_time(&r);
            assert!(out.status.success());
            assert_eq!(findings(&r), [], "{r}");
            assert_eq!(r["gaps"], serde_json::json!([]));
        }
        let names = std::fs::read_dir(t.dir.join("state")).unwrap();
        assert_eq!(names.count(), 1);
        let r = t.scan();
        for section in [
            &r["baseline"],
            &r["config"]["baseline"],
            &r["skill_files"]["baseline"],
        ] {
            assert_eq!(section["status"], "loaded", "{r}");
        }
        assert_eq!(findings(&r), []);
    }
}

fn skip_as_root(test: &str) -> bool {
    // SAFETY: geteuid has no precondition and cannot fail.
    let root = unsafe { libc::geteuid() } == 0;
    if root {
        eprintln!("{test}: skipped, root passes every mode check");
    }
    root
}

fn chmod(path: &Path, mode: u32) {
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).unwrap();
}

/// T15: skills that gave no item when the baseline was recorded: an unreadable
/// `SKILL.md`, a link refused by the allowed roots, and entries past the 256-candidate
/// cap; a whole root that could not be listed; a root that did not exist.
/// Expected verdict: once readable each is a `not_in_baseline` gap, not a new skill. One
/// that was not there, or had no `SKILL.md`, is `skill.unknown_provenance`. On 60de2e9
/// all of them are.
#[test]
fn skills_unread_at_baseline_are_gaps_not_new() {
    if skip_as_root("skills_unread_at_baseline_are_gaps_not_new") {
        return;
    }
    let mut t = Run::new("t15");
    let skills = t.root("--skill-root", "skills");
    let full = t.root("--skill-root", "full");
    let shut = t.root("--skill-root", "shut");
    let absent = t.root("--skill-root", "absent");
    let manifest = t.file("skills/locked/SKILL.md", "x");
    t.file("outside/target/SKILL.md", "x");
    std::os::unix::fs::symlink(t.dir.join("outside/target"), skills.join("linked")).unwrap();
    t.file("skills/empty/note", "x");
    for i in 0..260 {
        t.file(format!("full/s{i:03}/SKILL.md"), "x");
    }
    t.file("shut/one/SKILL.md", "x");
    chmod(&manifest, 0o000);
    chmod(&shut, 0o000);
    let first = t.scan();
    chmod(&manifest, 0o644);
    chmod(&shut, 0o755);
    assert_eq!(first["baseline"]["written"], true);
    assert_eq!(findings(&first), []);
    std::fs::remove_file(skills.join("linked")).unwrap();
    t.file("skills/linked/SKILL.md", "x");
    t.file("skills/empty/SKILL.md", "x");
    t.file("skills/new/SKILL.md", "x");
    t.file("absent/new/SKILL.md", "x");
    for i in 0..10 {
        std::fs::remove_dir_all(full.join(format!("s{i:03}"))).unwrap();
    }
    for _ in 0..2 {
        let r = t.scan();
        let new = [
            &skills.join("empty"),
            &skills.join("new"),
            &absent.join("new"),
        ];
        let want = new.map(|p| ("skill.unknown_provenance", p.as_path()));
        assert_eq!(findings(&r), rows(&want));
        let mut got = lost(&r);
        got.sort();
        let mut want: Vec<_> = (256..260).map(|i| full.join(format!("s{i:03}"))).collect();
        want.extend([skills.join("linked"), skills.join("locked")]);
        want.extend([shut.clone(), shut.join("one")]);
        want.sort();
        let want: Vec<_> = want.into_iter().map(|p| (p, None)).collect();
        assert_eq!(got, want);
        let items = r["items"].as_array().unwrap();
        let locked = items.iter().find(|i| i["name"] == "locked").unwrap();
        assert_eq!(locked["provenance"], "unknown");
    }
}

/// T15: the entries above, deleted. Expected verdict: one counted gap on the baseline
/// file, which does not say where they were, on every run over a skill root.
#[test]
fn unread_entries_that_are_gone_stay_one_gap() {
    let mut t = Run::new("t15d");
    let skills = t.root("--skill-root", "skills");
    t.root("--allow-root", "dev");
    t.file("skills/ok/SKILL.md", "x");
    t.file("outside/target/SKILL.md", "x");
    for name in ["a", "b"] {
        let link = skills.join(name);
        std::os::unix::fs::symlink(t.dir.join("outside/target"), link).unwrap();
    }
    t.record();
    assert_eq!(lost(&t.scan()), []);
    for name in ["a", "b"] {
        std::fs::remove_file(skills.join(name)).unwrap();
    }
    assert_eq!(lost(&t.scan()), [(t.baseline(), Some(2))]);
    std::fs::remove_dir_all(&skills).unwrap();
    assert_eq!(lost(&t.scan()), [(t.baseline(), Some(2))]);
}

/// T12: skills with an unread file; then a skill is deleted, a link with its target, a
/// whole skill root, and a whole repository.
/// Expected verdict: each is a `not_in_baseline` gap with a count on every later run. On
/// 60de2e9 none is.
#[test]
fn deleted_roots_and_links_keep_their_gaps() {
    let mut t = Run::new("t12");
    let one = t.root("--skill-root", "one");
    let two = t.root("--skill-root", "two");
    let dev = t.root("--allow-root", "dev");
    let repo = t.root("--repo-root", "repo");
    for skill in ["one/gone", "one/ok", "two/whole", "dev/target"] {
        t.file(format!("{skill}/SKILL.md"), "x");
    }
    for skill in ["one/gone", "two/whole", "dev/target"] {
        t.unread(format!("{skill}/run.sh"));
        t.unread(format!("{skill}/lib.sh"));
    }
    std::os::unix::fs::symlink(dev.join("target"), one.join("linked")).unwrap();
    t.unread("repo/.claude/hooks/l0");
    t.unread("repo/AGENTS.md");
    t.record();
    assert_eq!(lost(&t.scan()), []);
    std::fs::remove_file(one.join("linked")).unwrap();
    for dir in [&dev.join("target"), &one.join("gone"), &two, &repo] {
        std::fs::remove_dir_all(dir).unwrap();
    }
    for _ in 0..2 {
        let r = t.scan();
        assert_eq!(findings(&r), []);
        let mut got = lost(&r);
        got.sort();
        let want = [
            (dev.join("target"), Some(2)),
            (one.join("gone"), Some(2)),
            (repo.clone(), Some(1)),
            (repo.join("AGENTS.md"), None),
            (two.join("whole"), Some(2)),
        ];
        assert_eq!(got, want);
    }
    // A run over other roots did not look for them.
    t.args = vec!["--skill-root".into(), dev.to_str().unwrap().into()];
    assert_eq!(lost(&t.scan()), []);
}

/// T12: each root is given with a trailing slash, a `.`, a `..`, or through a link, and
/// then deleted, link included.
/// Expected verdict: as for a plain path.
#[test]
fn deleted_roots_match_however_they_are_given() {
    for given in ["real/", "./real/.", "x/../real", "x/..//real//", "link"] {
        let mut t = Run::new("t12g");
        t.file("real/skill/SKILL.md", "x");
        t.unread("real/skill/run.sh");
        t.unread("real/.claude/hooks/l0");
        t.file("x/y", "");
        std::os::unix::fs::symlink(t.dir.join("real"), t.dir.join("link")).unwrap();
        t.root("--skill-root", given);
        t.root("--repo-root", given);
        t.record();
        std::fs::remove_dir_all(t.dir.join("real")).unwrap();
        std::fs::remove_file(t.dir.join("link")).unwrap();
        for relative in [false, true] {
            if relative {
                // The same roots as paths relative to the working directory.
                let given = given.to_string();
                t.args = vec!["--skill-root".into(), given.clone()];
                t.args.extend(["--repo-root".into(), given]);
            }
            let r = t.scan();
            assert_eq!(findings(&r), [], "{given}");
            let name = if given == "link" { "link" } else { "real" };
            let want = [
                (t.dir.join("real/skill"), Some(1)),
                (t.dir.join(name), Some(1)),
            ];
            assert_eq!(lost(&r), want, "{given}");
        }
    }
}

/// T12: 4,200 skill roots past the root cap, more than the baseline names one by one.
/// Expected verdict: a skill in one of them is later a `not_in_baseline` gap, whether the
/// baseline names its root or not.
#[test]
fn skill_roots_past_the_cap_are_gaps_not_new() {
    let mut t = Run::new("t12c");
    for i in 0..4_264 {
        let root = t.root("--skill-root", &format!("r{i}"));
        std::fs::create_dir(root).unwrap();
    }
    for i in [64, 4_263] {
        t.file(format!("r{i}/s/SKILL.md"), "x");
    }
    t.record();
    let stored: Value = serde_json::from_slice(&std::fs::read(t.baseline()).unwrap()).unwrap();
    assert_eq!(stored["rest"], true);
    assert_eq!(stored["capped"].as_array().unwrap().len(), 4_096);
    t.args.clear();
    let roots = [64, 4_263].map(|i| t.root("--skill-root", &format!("r{i}")));
    let r = t.scan();
    assert_eq!(findings(&r), []);
    let mut want = Vec::new();
    for root in &roots {
        want.extend([(root.clone(), None), (root.join("s"), None)]);
    }
    want.sort();
    let mut got = lost(&r);
    got.sort();
    assert_eq!(got, want);
}

/// T12: 6,000 skill roots past the root cap, then 6,000 repositories. The baseline names
/// 4,096 of them in the order of their digests, so about a third of any sample is
/// covered by `rest` alone. A later run scans 60 of them.
/// Expected verdict: every root and every file in one is a gap, and none a finding.
#[test]
fn roots_the_baseline_cannot_name_are_gaps_not_new() {
    for (flag, file) in [("--skill-root", "s/SKILL.md"), ("--repo-root", "CLAUDE.md")] {
        let mut t = Run::new("t12r");
        for i in 0..6_064 {
            let root = t.root(flag, &format!("r{i}"));
            std::fs::create_dir(root).unwrap();
        }
        t.record();
        t.args.clear();
        for i in 64..124 {
            t.root(flag, &format!("r{i}"));
            t.file(format!("r{i}/{file}"), "x");
        }
        let r = t.scan();
        assert_eq!(findings(&r), [], "{flag}");
        assert_eq!(lost(&r).len(), 120, "{flag}");
    }
}

/// A `SKILL.md` over the 64 MiB cap: found, never read. No data is written.
fn oversize(t: &Run, skill: &str) -> PathBuf {
    let path = t.file(format!("{skill}/SKILL.md"), "");
    let file = std::fs::OpenOptions::new().write(true).open(&path);
    file.unwrap().set_len((64 << 20) + 1).unwrap();
    path
}

/// Criterion 8: 64 empty skill roots, and one of them again past the root cap: the same
/// path, another spelling, or a link to it. A skill is planted later.
/// Expected verdict: the root was read, so the skill is `skill.unknown_provenance`, as it
/// is on 60de2e9.
#[test]
fn a_root_also_past_the_cap_is_not_unread() {
    for again in ["r0", "r1/.././r0/", "link"] {
        let mut t = Run::new("t17");
        for i in 0..64 {
            let root = t.root("--skill-root", &format!("r{i}"));
            std::fs::create_dir(root).unwrap();
        }
        std::os::unix::fs::symlink("r0", t.dir.join("link")).unwrap();
        t.root("--skill-root", again);
        t.record();
        t.file("r0/evil/SKILL.md", "x");
        for later in ["r0", again] {
            t.args.clear();
            t.root("--skill-root", later);
            let r = t.scan();
            let evil = t.dir.join("r0/evil");
            let want = rows(&[("skill.unknown_provenance", &evil)]);
            assert_eq!(findings(&r), want, "{again}");
            assert_eq!(lost(&r), [], "{again}");
        }
    }
}

/// #76: 64 empty skill roots, then four past the root cap: one that does not exist, a link
/// to nothing, an empty directory and a link behind a directory that cannot be entered.
/// Expected verdict: a skill planted later in one of the first two is
/// `skill.unknown_provenance`. In the others it is a `not_in_baseline` gap with its root.
#[test]
fn an_absent_root_past_the_cap_is_not_unread() {
    let mut t = Run::new("t23");
    for i in 0..64 {
        let root = t.root("--skill-root", &format!("r{i}"));
        std::fs::create_dir(root).unwrap();
    }
    for (link, target) in [("broken", "target"), ("behind", "shut/s")] {
        std::os::unix::fs::symlink(target, t.dir.join(link)).unwrap();
    }
    for dir in ["there", "shut/s"] {
        std::fs::create_dir_all(t.dir.join(dir)).unwrap();
    }
    for late in ["late", "broken", "there", "behind"] {
        t.root("--skill-root", late);
    }
    chmod(&t.dir.join("shut"), 0o000);
    let first = t.scan();
    chmod(&t.dir.join("shut"), 0o755);
    assert_eq!(first["baseline"]["written"], true);
    for (late, real, absent) in [
        ("late", "late", true),
        ("broken", "target", true),
        ("there", "there", false),
        ("behind", "shut/s", false),
    ] {
        t.file(format!("{real}/evil/SKILL.md"), "x");
        t.args.clear();
        t.root("--skill-root", late);
        let r = t.scan();
        let (root, evil) = (t.dir.join(real), t.dir.join(real).join("evil"));
        let (found, gaps) = if absent {
            (rows(&[("skill.unknown_provenance", &evil)]), vec![])
        } else {
            (vec![], vec![(root, None), (evil, None)])
        };
        assert_eq!(findings(&r), found, "{late}");
        assert_eq!(lost(&r), gaps, "{late}");
    }
}

/// #76: a link to a folder without a `SKILL.md`, which gains one after the baseline.
/// Expected verdict: the folder was no skill then, so it is `skill.unknown_provenance`,
/// not a `not_in_baseline` gap.
#[test]
fn a_linked_folder_without_a_skill_file_is_not_unread() {
    let mut t = Run::new("t24");
    let skills = t.root("--skill-root", "skills");
    t.root("--allow-root", "dev");
    t.file("dev/t/note", "x");
    std::fs::create_dir(&skills).unwrap();
    std::os::unix::fs::symlink("../dev/t", skills.join("t")).unwrap();
    t.record();
    t.file("dev/t/SKILL.md", "x");
    let r = t.scan();
    let want = rows(&[("skill.unknown_provenance", &t.dir.join("dev/t"))]);
    assert_eq!(findings(&r), want);
    assert_eq!(lost(&r), []);
}

/// T15: one skill linked from two roots, its `SKILL.md` too large or not permitted to
/// read. It becomes readable; then only the second root is scanned, or one link is
/// renamed and the other deleted.
/// Expected verdict: a `not_in_baseline` gap on the skill, and one count for the links
/// that are gone or not looked at. Never a new skill.
#[test]
fn linked_skills_unread_at_baseline_are_gaps_not_new() {
    for (locked, renamed) in [(false, false), (false, true), (true, false), (true, true)] {
        if locked && skip_as_root("linked_skills_unread_at_baseline_are_gaps_not_new") {
            continue;
        }
        let mut t = Run::new("t18");
        let claude = t.root("--skill-root", "claude");
        let agents = t.root("--skill-root", "agents");
        t.root("--allow-root", "dev");
        let manifest = oversize(&t, "dev/t");
        if locked {
            t.file("dev/t/SKILL.md", "x");
            chmod(&manifest, 0o000);
        }
        for root in [&claude, &agents] {
            std::fs::create_dir(root).unwrap();
            std::os::unix::fs::symlink("../dev/t", root.join("t")).unwrap();
        }
        t.record();
        assert_eq!(findings(&t.scan()), []);
        chmod(&manifest, 0o644);
        std::fs::write(&manifest, "y").unwrap();
        if renamed {
            std::fs::rename(claude.join("t"), claude.join("u")).unwrap();
            std::fs::remove_file(agents.join("t")).unwrap();
        } else {
            t.args.drain(..2);
        }
        let r = t.scan();
        assert_eq!(findings(&r), [], "{locked} {renamed}");
        // The second link is not read again when the first one led to the skill.
        let links = if locked && renamed { 2 } else { 1 };
        let mut got = lost(&r);
        got.sort();
        let want = [(t.dir.join("dev/t"), None), (t.baseline(), Some(links))];
        assert_eq!(got, want, "{locked} {renamed}");
    }
}

/// T15: a skill in one root with a `SKILL.md` too large to read, and a link to it in
/// another. It becomes readable and only the root of the link is scanned.
/// Expected verdict: one `not_in_baseline` gap on the skill, not a new skill.
#[test]
fn a_link_to_a_skill_unread_at_baseline_is_a_gap_not_new() {
    let mut t = Run::new("t22");
    t.root("--skill-root", "claude");
    let agents = t.root("--skill-root", "agents");
    t.root("--allow-root", "claude");
    let manifest = oversize(&t, "claude/t");
    std::fs::create_dir(&agents).unwrap();
    std::os::unix::fs::symlink("../claude/t", agents.join("t")).unwrap();
    t.record();
    std::fs::write(&manifest, "y").unwrap();
    t.args.drain(..2);
    let r = t.scan();
    assert_eq!(findings(&r), []);
    assert_eq!(lost(&r), [(t.dir.join("claude/t"), None)]);
}

/// T15: a skill root and a repository, each given through a link into a directory that
/// cannot be entered, so neither resolves. Later it can be.
/// Expected verdict: each root and what is in it are `not_in_baseline` gaps. A file added
/// after that run is one too: the baseline cannot tell.
#[test]
fn roots_that_did_not_resolve_are_gaps_not_new() {
    if skip_as_root("roots_that_did_not_resolve_are_gaps_not_new") {
        return;
    }
    let mut t = Run::new("t19");
    t.file("p/s/a/SKILL.md", "x");
    t.file("p/r/CLAUDE.md", "x");
    for (link, target) in [("ls", "p/s"), ("lr", "p/r")] {
        std::os::unix::fs::symlink(target, t.dir.join(link)).unwrap();
    }
    t.root("--skill-root", "ls");
    t.root("--repo-root", "lr");
    chmod(&t.dir.join("p"), 0o000);
    let first = t.scan();
    chmod(&t.dir.join("p"), 0o755);
    assert_eq!(first["baseline"]["written"], true);
    let r = t.scan();
    assert_eq!(findings(&r), []);
    let mut got = lost(&r);
    got.sort();
    let want = ["p/r", "p/r/CLAUDE.md", "p/s", "p/s/a"].map(|p| (t.dir.join(p), None));
    assert_eq!(got, want);
}

/// T12: a baseline that names no root for a skill with an unread file, as a root that
/// vanished during the scan leaves it. The skill is deleted.
/// Expected verdict: its gap stays.
#[test]
fn a_skill_recorded_without_a_root_keeps_its_gap() {
    let mut t = Run::new("t20");
    t.root("--skill-root", "s");
    t.file("s/a/SKILL.md", "x");
    t.unread("s/a/run.sh");
    t.record();
    let skill = t.dir.join("s/a");
    let mut v: Value = serde_json::from_slice(&std::fs::read(t.baseline()).unwrap()).unwrap();
    let roots = &mut v["skills"][skill.to_str().unwrap()]["roots"];
    assert_eq!(roots.as_array().unwrap().len(), 1);
    *roots = serde_json::json!([]);
    std::fs::write(t.baseline(), v.to_string()).unwrap();
    std::fs::remove_dir_all(&skill).unwrap();
    assert_eq!(lost(&t.scan()), [(skill, Some(1))]);
}

/// T15: skills whose `SKILL.md` was too large, with and without a file beside it, in a
/// first run and in one that adds the folder section to a v0.8.1 file.
/// Expected verdict: each is one `not_in_baseline` gap once readable, not a new skill.
#[test]
fn skills_recorded_without_a_hash_are_gaps_not_new() {
    for old in [false, true] {
        let mut t = Run::new("t21");
        t.root("--skill-root", "s");
        let manifests = ["s/a", "s/b"].map(|s| oversize(&t, s));
        t.file("s/a/f", "x");
        if old {
            let text = r#"{"schema_version":1,"skills":{}}"#;
            t.file("state/inventory-baseline.json", text);
        }
        t.scan();
        for m in &manifests {
            std::fs::write(m, "y").unwrap();
        }
        let r = t.scan();
        assert_eq!(r["skill_files"]["baseline"]["status"], "loaded");
        assert_eq!(findings(&r), [], "{old}");
        let gaps = lost(&r);
        for skill in ["s/a", "s/b"] {
            let want = (t.dir.join(skill), None);
            assert!(gaps.contains(&want), "{old} {gaps:?}");
        }
    }
}
