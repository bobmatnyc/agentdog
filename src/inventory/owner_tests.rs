//! Whole runs under small limits: what one owner may cost another (#76).
//!
//! Each case takes `run` through its JSON report, so it also builds against the code
//! before the per-owner budget. The time limit is out of reach, so no result depends on
//! the speed of the machine. `tests/owner_budget.rs` runs the binary.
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
        run(&self.opts, limits, &env).unwrap().value()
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
        ..full()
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

/// The fixed limits without the 10 s stop.
fn full() -> Limits {
    Limits {
        max_time: std::time::Duration::from_secs(3_600),
        ..Limits::default()
    }
}

/// Limits with `max_files` files. Known owners share all but a 20th of them.
fn files(max_files: usize) -> Limits {
    Limits {
        max_files,
        ..full()
    }
}

/// The paths of the findings with `rule`, sorted.
fn named(v: &Value, rule: &str) -> Vec<PathBuf> {
    let all = findings(v).into_iter().filter(|(r, _)| r == rule);
    all.map(|(_, p)| p).collect()
}

/// T3: after the baseline, 60 new skills of 5 files that sort first, beside a known skill
/// of 40 files and ten of 3. 120 files per run, of which the known skills need 81.
/// Expected verdict: a change in the large known skill is named. The 39 files left name
/// 39 new skills; each other new skill is a `file_budget` gap on its `SKILL.md`.
#[test]
fn a_flood_of_new_skills_costs_no_known_skill() {
    let mut t = Case::new("flood");
    t.root(Kind::Skills, "new");
    t.root(Kind::Skills, "skills");
    std::fs::create_dir(t.dir.join("new")).unwrap();
    let large = t.skill("skills/z", 40);
    for i in 0..10 {
        t.skill(&format!("skills/s{i}"), 3);
    }
    assert_eq!(t.run(files(120))["gaps"], json!([]));
    let new: Vec<PathBuf> = (0..60)
        .map(|i| t.skill(&format!("new/a{i:02}"), 5))
        .collect();
    t.file("skills/z/f0039", "two");
    let v = t.run(files(120));
    assert_eq!(named(&v, "skill.file_changed"), [large.join("f0039")]);
    assert_eq!(named(&v, "skill.unknown_provenance"), new[..39]);
    let unread = gaps(&v, "file_budget");
    for skill in &new[39..] {
        assert!(unread.contains(&skill.join("SKILL.md")), "{skill:?}");
    }
    assert!(unread.iter().all(|p| p.starts_with(t.dir.join("new"))));
    assert_eq!(v["usage"]["files"], 120);
}

/// T4: 26 files for 30 skills: two known ones with 5 files each, then 28 new ones.
/// Expected verdict: the known ones are read in full and a change is named. The first 14
/// new ones keep their `SKILL.md`; each other one is one `file_budget` gap that names it.
#[test]
fn skills_past_the_total_are_one_gap_each() {
    let mut t = Case::new("total");
    t.root(Kind::Skills, "skills");
    for name in ["y", "z"] {
        t.skill(&format!("skills/{name}"), 5);
    }
    t.run(files(26));
    let new: Vec<PathBuf> = (0..28)
        .map(|i| t.skill(&format!("skills/a{i:02}"), 0))
        .collect();
    let script = t.file("skills/z/f0004", "two");
    let v = t.run(files(26));
    assert_eq!(named(&v, "skill.file_changed"), [script]);
    assert_eq!(named(&v, "skill.unknown_provenance"), new[..14]);
    let unread: Vec<PathBuf> = new[14..].iter().map(|s| s.join("SKILL.md")).collect();
    assert_eq!(gaps(&v, "file_budget"), unread);
    // The same on a first run, where nobody is known: the first 25 of 30. Each folder
    // holds a link that leads nowhere, which is a gap only where the skill was read.
    std::fs::remove_dir_all(t.dir.join("state")).unwrap();
    for name in ["y", "z"] {
        std::fs::remove_dir_all(t.dir.join("skills").join(name)).unwrap();
        t.skill(&format!("skills/{name}"), 0);
    }
    for skill in std::fs::read_dir(t.dir.join("skills")).unwrap() {
        let link = skill.unwrap().path().join("link");
        std::os::unix::fs::symlink("/nonexistent", link).unwrap();
    }
    let v = t.run(files(26));
    let unread = gaps(&v, "file_budget");
    assert_eq!(v["items"].as_array().unwrap().len(), 25);
    assert_eq!((unread.len(), gaps(&v, "dangling").len()), (5, 25));
    assert!(unread.iter().all(|p| p.ends_with("SKILL.md")));
}

/// T6, T7 (guards): the share of one known skill falls because another one grows, and
/// rises when that one shrinks, in both orders.
/// Expected verdict: gaps that name the files, and no finding about the unchanged skill.
#[test]
fn a_changed_share_is_a_gap_and_never_a_finding() {
    for grows in [true, false] {
        let mut t = Case::new(if grows { "falls" } else { "rises" });
        t.root(Kind::Skills, "skills");
        let calm = t.skill("skills/calm", 40);
        let other = t.skill("skills/other", if grows { 3 } else { 100 });
        let first = t.run(files(60));
        if grows {
            t.skill("skills/other", 100);
        } else {
            for i in 3..100 {
                std::fs::remove_file(other.join(format!("f{i:04}"))).unwrap();
            }
        }
        let v = t.run(files(60));
        let (short, full) = if grows { (&v, &first) } else { (&first, &v) };
        let cut = |v: &Value| {
            let all = gaps(v, "file_budget").into_iter();
            all.filter(|p| p.starts_with(&calm)).collect::<Vec<_>>()
        };
        // 57 files for two skills: 29 for the first, `SKILL.md` and 28 others.
        let want: Vec<PathBuf> = (28..40).map(|i| calm.join(format!("f{i:04}"))).collect();
        assert_eq!((cut(short), cut(full)), (want.clone(), vec![]));
        let about = findings(&v)
            .into_iter()
            .filter(|(_, p)| p.starts_with(&calm));
        assert_eq!(about.collect::<Vec<_>>(), []);
        assert_eq!(gaps(&v, "not_in_baseline").starts_with(&want), !grows);
        // The skill that changed has findings for true changes only.
        let rule = if grows {
            "skill.file_added"
        } else {
            "skill.file_removed"
        };
        assert!(findings(&v).iter().all(|(r, _)| r == rule), "{v}");
    }
}

/// T8 (guard): a skill with nine files that are refused and not read, beside one of four
/// files, with files for exactly what is read.
/// Expected verdict: each is a gap with its own reason and takes no share, and the next
/// skill is read in full. The same for a folder with no `SKILL.md`, whose files nobody
/// needs.
#[test]
fn refused_files_take_no_share() {
    for reason in [
        "hard_linked",
        "dangling",
        "outside_roots",
        "missing_manifest",
    ] {
        let mut t = Case::new(reason);
        t.root(Kind::Skills, "skills");
        t.skill("skills/b", 4);
        t.skill("skills/a", 0);
        let one = t.file("one", "x");
        let refused: Vec<PathBuf> = (0..9)
            .map(|i| t.dir.join(format!("skills/a/l{i}")))
            .collect();
        for path in &refused {
            match reason {
                "hard_linked" => std::fs::hard_link(&one, path).unwrap(),
                "dangling" => std::os::unix::fs::symlink("/nonexistent", path).unwrap(),
                "outside_roots" => std::os::unix::fs::symlink(&one, path).unwrap(),
                _ => std::fs::write(path, "x").unwrap(),
            }
        }
        let (mut want, mut read) = (refused, 6);
        if reason == "missing_manifest" {
            let manifest = t.dir.join("skills/a/SKILL.md");
            std::fs::remove_file(&manifest).unwrap();
            (want, read) = (vec![manifest], 5);
        }
        let v = t.run(files(read));
        assert_eq!(gaps(&v, reason), want);
        assert_eq!(v["gaps"].as_array().unwrap().len(), want.len(), "{v}");
        assert_eq!(v["usage"]["files"], read);
    }
}

/// A file over the per-file cap is not read, so it takes a file and no bytes.
/// Expected verdict: one `over_size_cap` gap, and the other skill is read in full.
#[test]
fn a_file_over_the_cap_takes_no_bytes() {
    let mut t = Case::new("cap");
    t.root(Kind::Skills, "skills");
    t.skill("skills/a", 0);
    let big = t.file("skills/a/big", &"x".repeat(100));
    t.skill("skills/b", 8);
    let v = t.run(Limits {
        max_bytes: 10,
        max_file_bytes: 50,
        ..full()
    });
    assert_eq!(gaps(&v, "over_size_cap"), [big]);
    assert_eq!(v["gaps"].as_array().unwrap().len(), 1);
    assert_eq!(v["usage"]["bytes"], 10);
}

/// T12 (guard): more than the limits allow, unchanged between runs.
/// Expected verdict: the run that records the baseline and the next ones read the same
/// files, so the only gaps are the same `file_budget` gaps, and nothing is a finding.
#[test]
fn an_unchanged_tree_reads_the_same_files() {
    let mut t = Case::new("same");
    t.root(Kind::Skills, "skills");
    t.root(Kind::Config, "repo");
    for i in 0..6 {
        t.skill(&format!("skills/s{i}"), 4 * i);
    }
    for i in 0..30 {
        t.file(format!("repo/.claude/hooks/h{i:02}"), "x");
    }
    let first = t.run(files(60));
    let unread = gaps(&first, "file_budget");
    assert!(!unread.is_empty());
    assert!(unread.iter().any(|p| p.starts_with(t.dir.join("repo"))));
    for _ in 0..2 {
        let v = t.run(files(60));
        assert_eq!(
            (&v["gaps"], &v["usage"]["files"]),
            (&first["gaps"], &first["usage"]["files"])
        );
        assert_eq!(findings(&v), []);
    }
}

/// T13 (a, bytes): known skills that need more than their part, with and without new
/// skills that are many and large.
/// Expected verdict: exactly the same files of the known skills are read. A new
/// `SKILL.md` larger than what is left is a `byte_budget` gap, and the next is read.
#[test]
fn new_skills_change_nothing_for_known_ones() {
    let mut t = Case::new("shares");
    t.root(Kind::Skills, "new");
    t.root(Kind::Skills, "skills");
    std::fs::create_dir(t.dir.join("new")).unwrap();
    for i in 0..5 {
        let skill = t.skill(&format!("skills/s{i}"), 80);
        t.file(skill.join("f0000"), &"x".repeat(300));
    }
    let limits = Limits {
        max_bytes: 3_200,
        ..files(200)
    };
    let of_known = |v: &Value| -> Vec<Value> {
        let all = v["gaps"].as_array().unwrap().iter();
        let known = t.dir.join("skills");
        let of = all.filter(|g| Path::new(g["path"].as_str().unwrap()).starts_with(&known));
        of.cloned().collect()
    };
    let alone = t.run(limits);
    // 190 files for five skills: 38 each, of the 81 that each needs.
    assert_eq!(gaps(&alone, "file_budget").len(), 5 * (81 - 38));
    let before = of_known(&alone);
    let big = t.file("new/a00/SKILL.md", &"x".repeat(2_000));
    let new: Vec<PathBuf> = (1..100)
        .map(|i| t.skill(&format!("new/a{i:02}"), 3))
        .collect();
    for i in 0..5 {
        t.file(format!("skills/s{i}/f0036"), "two");
    }
    let v = t.run(limits);
    assert_eq!(of_known(&v), before);
    assert_eq!(named(&v, "skill.file_changed").len(), 5);
    assert_eq!(gaps(&v, "byte_budget"), [big]);
    // The large file counts as one of the ten files left.
    assert_eq!(named(&v, "skill.unknown_provenance"), new[..9]);
}

/// A known skill reached through a link, behind more new links than one root may hold
/// candidates, and one whose folder is in the root.
/// Expected verdict: a change in each is named, and the link is counted once.
#[test]
fn a_known_skill_behind_a_link_stays_known() {
    let mut t = Case::new("linked");
    t.root(Kind::Skills, "skills");
    t.root(Kind::Allow, "kept");
    let target = t.skill("kept/helper", 4);
    let plain = t.skill("skills/z", 2);
    std::os::unix::fs::symlink(&target, t.dir.join("skills/y")).unwrap();
    let limits = Limits {
        max_dir_candidates: 8,
        ..files(20)
    };
    let first = t.run(limits);
    assert_eq!(
        first["links"],
        json!({"entries": 1, "resolved": 1, "unresolved": {}})
    );
    for i in 0..12 {
        let new = t.skill(&format!("kept/a{i:02}"), 6);
        std::os::unix::fs::symlink(new, t.dir.join(format!("skills/a{i:02}"))).unwrap();
    }
    t.file("kept/helper/f0003", "two");
    t.file("skills/z/f0001", "two");
    let v = t.run(limits);
    let want = [target.join("f0003"), plain.join("f0001")];
    assert_eq!(named(&v, "skill.file_changed"), want);
    // The known link and the six new ones beside the two known skills.
    assert_eq!(v["links"]["entries"], 7);
    assert_eq!(gaps(&v, "dir_entry_cap").len(), 6);
}

/// T13: a known folder of 35 entries that sorts after 90 new folders of 10. All folders
/// may list 640 entries together.
/// Expected verdict: the known folder is listed whole and a change in it is named.
#[test]
fn new_folders_take_no_entries_from_a_known_one() {
    let mut t = Case::new("room");
    for root in ["new/0", "new/1", "new/2", "skills"] {
        t.root(Kind::Skills, root);
        std::fs::create_dir_all(t.dir.join(root)).unwrap();
    }
    t.skill("skills/z", 34);
    let limits = Limits {
        max_dir_raw: 40,
        ..full()
    };
    t.run(limits);
    for i in 0..90 {
        t.skill(&format!("new/{}/a{i:02}", i % 3), 9);
    }
    let script = t.file("skills/z/f0033", "two");
    let v = t.run(limits);
    assert_eq!(named(&v, "skill.file_changed"), [script]);
    let cut = gaps(&v, "dir_entry_cap");
    assert!(
        cut.iter().all(|p| p.starts_with(t.dir.join("new"))),
        "{cut:?}"
    );
}

/// #76 (f): 60 packages beside two skills, on a first run and later, when one known skill
/// needs all that known skills may use.
/// Expected verdict: no gap while the total lasts. After that each package past the
/// reserve is one named gap.
#[test]
fn packages_use_what_the_skills_leave() {
    let mut t = Case::new("npm");
    t.root(Kind::Skills, "skills");
    t.root(Kind::Npm, "npm");
    for i in 0..60 {
        let body = format!(r#"{{"name":"p{i:02}","version":"1.0.0"}}"#);
        t.file(format!("npm/p{i:02}/package.json"), &body);
    }
    t.skill("skills/a", 3);
    t.skill("skills/b", 3);
    for _ in 0..2 {
        let v = t.run(files(100));
        assert_eq!((&v["gaps"], &v["findings"]), (&json!([]), &json!([])));
        assert_eq!(v["items"].as_array().unwrap().len(), 62);
    }
    t.skill("skills/b", 200);
    let v = t.run(files(100));
    let unread = gaps(&v, "file_budget").into_iter();
    let unread: Vec<PathBuf> = unread
        .filter(|p| p.starts_with(t.dir.join("npm")))
        .collect();
    let want = (5..60).map(|i| t.dir.join(format!("npm/p{i:02}/package.json")));
    assert_eq!(unread, want.collect::<Vec<_>>());
}

/// T2, small limits: a repository with 30 hooks before one with two files, all known; then
/// new repositories and skills beside them.
/// Expected verdict: a change in the small repository is named both times, and each file
/// of the full one that is not read is a gap that names it.
#[test]
fn a_full_repository_costs_no_other() {
    let mut t = Case::new("repos");
    t.root(Kind::Config, "full");
    t.root(Kind::Config, "small");
    for i in 0..30 {
        t.file(format!("full/.claude/hooks/h{i:02}"), "x");
    }
    t.file("small/CLAUDE.md", "x");
    t.file("small/.mcp.json", "{}");
    let first = t.run(files(20));
    let unread: Vec<PathBuf> = (17..30)
        .map(|i| t.dir.join(format!("full/.claude/hooks/h{i:02}")))
        .collect();
    assert_eq!(gaps(&first, "file_budget"), unread);
    let rules = t.file("small/CLAUDE.md", "two");
    let v = t.run(files(20));
    assert_eq!(findings(&v), [found("config.changed", &rules)]);
    assert_eq!(gaps(&v, "file_budget"), unread);

    let known = std::mem::take(&mut t.opts.roots);
    for i in 0..4 {
        t.root(Kind::Config, &format!("new{i}"));
        t.file(format!("new{i}/CLAUDE.md"), "x");
    }
    t.root(Kind::Skills, "skills");
    t.skill("skills/a", 9);
    t.opts.roots.extend(known);
    let v = t.run(files(20));
    assert_eq!(named(&v, "config.changed"), [rules]);
    let cut = gaps(&v, "file_budget").into_iter();
    let cut: Vec<PathBuf> = cut.filter(|p| p.starts_with(t.dir.join("full"))).collect();
    assert_eq!(cut, unread);
    // One file is left for what is new: the first `SKILL.md`.
    assert_eq!(v["usage"]["files"], 20);
    assert_eq!(gaps(&v, "file_budget").len(), 13 + 9 + 4);
}

/// The text of a baseline file as v0.8.1 wrote it: `SKILL.md` hashes and nothing else.
fn v081(t: &Case, skills: &[(&Path, &str)]) -> Vec<u8> {
    let rows = skills.iter().map(|(p, body)| {
        let mut h = crate::sha256::Sha256::default();
        h.update(body.as_bytes());
        (
            p.to_str().unwrap().to_string(),
            json!(format!("sha256:{}", h.finish())),
        )
    });
    let skills: serde_json::Map<String, Value> = rows.collect();
    let text = json!({"schema_version": 1, "skills": skills}).to_string();
    let state = t.dir.join("state");
    std::fs::create_dir_all(&state).unwrap();
    std::fs::write(state.join(baseline::FILE_NAME), &text).unwrap();
    text.into_bytes()
}

/// T13 (d): a v0.8.1 baseline with two skills, one of them changed, and a flood of new
/// skills in the run that adds the other sections.
/// Expected verdict: the changed skill is named, its files are recorded, and the next run
/// names a change in one of them.
#[test]
fn skills_of_an_old_baseline_are_known_at_once() {
    let mut t = Case::new("old");
    t.root(Kind::Skills, "new");
    t.root(Kind::Skills, "skills");
    let skills = [t.skill("skills/y", 5), t.skill("skills/z", 5)];
    v081(&t, &[(&skills[0], "x"), (&skills[1], "before")]);
    for i in 0..40 {
        t.skill(&format!("new/a{i:02}"), 3);
    }
    let v = t.run(files(20));
    assert_eq!(v["skill_files"]["baseline"]["status"], "first_run");
    assert_eq!(v["skill_files"]["baseline"]["written"], true);
    assert_eq!(
        named(&v, "skill.changed_since_baseline"),
        [skills[1].clone()]
    );
    assert_eq!(named(&v, "skill.unknown_provenance").len(), 8);
    let script = t.file("skills/y/f0004", "two");
    // The eight new skills are in the baseline now, so these limits hold all ten.
    let v = t.run(files(60));
    assert_eq!(named(&v, "skill.file_changed"), [script]);
}

/// T13: adding a section would pass the size limit of the baseline.
/// Expected verdict: a `baseline_over_limit` gap, nothing written, the old file stays.
#[test]
fn a_section_over_the_size_limit_keeps_the_old_file() {
    let mut t = Case::new("over");
    t.root(Kind::Skills, "skills");
    let skill = t.skill("skills/z", 20);
    let old = v081(&t, &[(&skill, "x")]);
    baseline::LIMIT_IN_TEST.set(Some(old.len() as u64 + 200));
    let v = t.run(full());
    baseline::LIMIT_IN_TEST.set(None);
    let file = t.dir.join("state").join(baseline::FILE_NAME);
    assert_eq!(gaps(&v, "baseline_over_limit"), std::slice::from_ref(&file));
    assert_eq!(v["skill_files"]["baseline"]["written"], false);
    assert_eq!(std::fs::read(file).unwrap(), old);
}

/// T13: no baseline, and one that cannot be parsed.
/// Expected verdict: both read the same files. The second compares nothing, names the
/// baseline file, and leaves it as it is.
#[test]
fn an_unreadable_baseline_reads_like_a_first_run() {
    let mut t = Case::new("unreadable");
    t.root(Kind::Skills, "skills");
    for i in 0..3 {
        t.skill(&format!("skills/s{i}"), 30);
    }
    let first = t.run(files(40));
    let file = t.dir.join("state").join(baseline::FILE_NAME);
    std::fs::write(&file, "{").unwrap();
    let v = t.run(files(40));
    assert_eq!(gaps(&v, "invalid_manifest"), std::slice::from_ref(&file));
    assert_eq!(gaps(&v, "file_budget"), gaps(&first, "file_budget"));
    assert_eq!(
        (&v["findings"], &v["usage"]["files"]),
        (&json!([]), &json!(38))
    );
    assert_eq!(std::fs::read(&file).unwrap(), b"{");
}

/// Criterion 5 in the sampler's check: a small repository in the baseline, then four
/// newly enrolled ones with 60 config files, given before it, and 40 files per run.
/// Expected verdict: a change in the small one is named and none of its files is a gap;
/// the new ones have `file_budget` gaps.
#[test]
fn new_repositories_cost_the_sampler_no_known_one() {
    let t = Case::new("sampler");
    let home = t.dir.join("home").into_os_string();
    let env = move |v: &str| (v == "HOME").then(|| home.clone());
    let rules = t.file("small/CLAUDE.md", "one");
    let small = t.dir.join("small");
    let state = t.dir.join("state");
    config_check_in(files(40), &state, std::slice::from_ref(&small), &[], &env).unwrap();
    let mut repos = Vec::new();
    for r in 0..4 {
        full_repository(&t, &format!("new{r}"), 5);
        repos.push(t.dir.join(format!("new{r}")));
    }
    repos.push(small.clone());
    t.file("small/CLAUDE.md", "two");
    let check = config_check_in(files(40), &state, &repos, &[], &env).unwrap();
    let changed = check
        .findings
        .iter()
        .filter(|f| f["rule"] == "config.changed");
    let changed: Vec<&Value> = changed.map(|f| &f["path"]).collect();
    assert_eq!(changed, [&json!(rules.to_str().unwrap())]);
    let cut = check.gaps.iter().filter(|((_, r), _)| *r == "file_budget");
    let cut: Vec<(&str, u64)> = cut.map(|((p, _), n)| (p.as_str(), *n)).collect();
    assert!(
        cut.iter().all(|(p, _)| !Path::new(p).starts_with(&small)),
        "{cut:?}"
    );
    assert_eq!(cut.iter().map(|(_, n)| n).sum::<u64>(), 60 + 1 - 40);
}

/// T11 (guard): a baseline in the text that commit 295c1b5 writes, for more files than
/// one skill's share, so that this run reads fewer of them.
/// Expected verdict: it loads, its skill and its repository are known, the files not read
/// now are `file_budget` gaps, and nothing is a finding until a file changes.
#[test]
fn a_baseline_of_the_build_before_loads_without_findings() {
    let mut t = Case::new("before");
    t.root(Kind::Skills, "skills");
    t.root(Kind::Config, "repo");
    let skill = t.skill("skills/a", 30);
    let rules = t.file("repo/CLAUDE.md", "x");
    let id = |tag, p: &Path| {
        let digest = digest::of(tag, p);
        digest
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect::<String>()
    };
    let hash = "sha256:2d711642b726b04401627ca9fbac32f5c8530fb1903cc4db02258717921a4881";
    let rows: Vec<String> = (0..30).map(|i| format!(r#""f{i:04}":"{hash}""#)).collect();
    let text = concat!(
        r#"{"schema_version":2,"created_at":"2026-12-20T00:00:00Z","rest":false,"capped":[],"#,
        r#""config":{"<rules>":"<hash>"},"config_roots":[{"id":["<repo id>"],"unread":[]}],"#,
        r#""skills":{"<skill>":{"hash":"<hash>","files":{<files>},"roots":["<root id>"],"#,
        r#""unread":[]}},"skill_unread":[]}"#
    );
    let text = text
        .replace("<files>", &rows.join(","))
        .replace("<hash>", hash)
        .replace("<skill>", skill.to_str().unwrap())
        .replace("<rules>", rules.to_str().unwrap())
        .replace(
            "<repo id>",
            &id(digest::Tag::ConfigRoot, &t.dir.join("repo")),
        )
        .replace(
            "<root id>",
            &id(digest::Tag::SkillRoot, &t.dir.join("skills")),
        );
    std::fs::create_dir(t.dir.join("state")).unwrap();
    std::fs::write(t.dir.join("state").join(baseline::FILE_NAME), text).unwrap();
    for change in [false, true] {
        let mut want = Vec::new();
        if change {
            t.file("repo/CLAUDE.md", "two");
            want.push(found("config.changed", &rules));
            let script = t.file("skills/a/f0000", "two");
            want.push(found("skill.file_changed", &script));
        }
        let v = t.run(files(20));
        assert_eq!(v["baseline"]["status"], "loaded");
        assert_eq!(findings(&v), want);
        // 19 files for both owners: one for the repository, 18 for the skill.
        assert_eq!(gaps(&v, "file_budget").len(), 31 - 18);
        assert_eq!(v["gaps"].as_array().unwrap().len(), 31 - 18);
    }
}

/// T1, criterion 6, the fixed limits: 250 skill folders of 7 files beside one with 40.
/// Expected verdict: a changed file in the ordinary skill is named and nothing is a gap.
#[test]
fn many_small_skills_leave_a_normal_one_whole() {
    let mut t = Case::new("t1");
    t.root(Kind::Skills, "evil");
    t.root(Kind::Skills, "good");
    for i in 0..250 {
        t.skill(&format!("evil/s{i:03}"), 7);
    }
    t.skill("good/helper", 40);
    t.run(full());
    let script = t.file("good/helper/f0039", "two");
    let v = t.run(full());
    assert_eq!(findings(&v), [found("skill.file_changed", &script)]);
    assert_eq!(v["gaps"], json!([]));
}

/// T2, criterion 5, the fixed limits: four repositories with every table directory full,
/// before a small one.
/// Expected verdict: a change in the small one is named, and each file not read is a gap
/// that names it, in a full repository only.
#[test]
fn full_repositories_leave_a_small_one_whole() {
    let mut t = Case::new("t2");
    for r in 0..4 {
        t.root(Kind::Config, &format!("full{r}"));
        full_repository(&t, &format!("full{r}"), 256);
    }
    t.root(Kind::Config, "small");
    t.file("small/CLAUDE.md", "x");
    t.file("small/.claude/hooks/pre.sh", "one");
    t.run(full());
    let hook = t.file("small/.claude/hooks/pre.sh", "two");
    let v = t.run(full());
    assert_eq!(findings(&v), [found("config.changed", &hook)]);
    let unread = gaps(&v, "file_budget");
    assert_eq!(unread.len(), 4 * 768 + 2 - 2_432);
    assert!(unread.iter().all(|p| !p.starts_with(t.dir.join("small"))));
}

/// Fills the three table directories of `repo` with `files` files each.
fn full_repository(t: &Case, repo: &str, files: usize) {
    for dir in [".claude/hooks", ".cursor/rules", ".github/instructions"] {
        for i in 0..files {
            t.file(format!("{repo}/{dir}/f{i:03}"), "x");
        }
    }
}

/// B1: 101 files of one byte in one skill, beside two of 100 large bytes, where 107 files
/// and 200 of 300 bytes are enough for all; then large files beside many small owners.
/// Expected verdict: no gap, and a change in the last file of the large skill is named.
#[test]
fn files_fit_beside_bytes() {
    let mut t = Case::new("mixed");
    t.root(Kind::Skills, "skills");
    let tool = t.skill("skills/tool", 100);
    for name in ["b", "c"] {
        t.skill(&format!("skills/{name}"), 0);
        for i in 0..2 {
            t.file(format!("skills/{name}/big{i}"), &"x".repeat(5_000));
        }
    }
    let limits = Limits {
        max_bytes: 25_600,
        ..files(120)
    };
    assert_eq!(t.run(limits)["gaps"], json!([]));
    let last = t.file("skills/tool/f0099", "two");
    let v = t.run(limits);
    assert_eq!(findings(&v), [found("skill.file_changed", &last)]);
    assert_eq!(v["gaps"], json!([]));
    assert!(last.starts_with(tool));
}

/// B2, the fixed limits: 256 skills, the first with 300 files.
/// Expected verdict: no gap, and a change in its last file is named. New folders beside
/// them take no entries from it.
#[test]
fn a_folder_over_the_floor_is_listed_whole() {
    let mut t = Case::new("over-floor");
    for root in ["s", "t", "new"] {
        t.root(Kind::Skills, root);
        std::fs::create_dir(t.dir.join(root)).unwrap();
    }
    t.file("s/a/SKILL.md", "x");
    for i in 0..300 {
        t.file(format!("s/a/d{}/f{i:03}", i / 200), "x");
    }
    for i in 0..255 {
        let root = if i < 250 { "s" } else { "t" };
        t.skill(&format!("{root}/k{i:03}"), 0);
    }
    assert_eq!(t.run(full())["gaps"], json!([]));
    for i in 0..200 {
        t.skill(&format!("new/n{i:03}"), 1);
    }
    let last = t.file("s/a/d1/f299", "two");
    let v = t.run(full());
    assert_eq!(named(&v, "skill.file_changed"), [last]);
    assert_eq!(v["gaps"], json!([]));
}

/// A known skill with files that were counted and then refused, beside a new one.
/// Expected verdict: what they did not use goes to the new skill, which is read whole.
#[test]
fn files_refused_after_all_are_not_spent() {
    let mut t = Case::new("refused");
    t.root(Kind::Skills, "skills");
    t.skill("skills/a", 8);
    for i in 0..8 {
        t.root(Kind::Deny, &format!("skills/a/f{i:04}"));
    }
    let first = t.run(files(12));
    assert_eq!(gaps(&first, "sensitive_path").len(), 8);
    let new = t.skill("skills/b", 8);
    let v = t.run(files(12));
    assert_eq!(gaps(&v, "file_budget"), [] as [PathBuf; 0]);
    assert_eq!(findings(&v), [found("skill.unknown_provenance", &new)]);
}

/// T: skills whose `SKILL.md` the file limit cut when the baseline was recorded, read in
/// full later.
/// Expected verdict: each is a `not_in_baseline` gap and none is a new skill.
#[test]
fn skills_cut_at_baseline_are_gaps_not_new() {
    let mut t = Case::new("cut");
    t.root(Kind::Skills, "skills");
    for i in 0..30 {
        t.skill(&format!("skills/s{i:02}"), 0);
    }
    let cut = gaps(&t.run(files(26)), "file_budget");
    let cut: Vec<PathBuf> = cut.iter().map(|p| p.parent().unwrap().into()).collect();
    assert_eq!(cut.len(), 5);
    let v = t.run(full());
    assert_eq!(findings(&v), []);
    assert_eq!(gaps(&v, "not_in_baseline"), cut);
    assert_eq!(v["gaps"].as_array().unwrap().len(), 5);
}

/// The same in a repository: config files that are refused after they were counted, and
/// a new repository.
/// Expected verdict: the new repository is read whole.
#[test]
fn config_files_refused_after_all_are_not_spent() {
    let mut t = Case::new("refused-repo");
    t.root(Kind::Config, "old");
    for i in 0..8 {
        t.file(format!("old/.claude/hooks/h{i}"), "x");
        t.root(Kind::Deny, &format!("old/.claude/hooks/h{i}"));
    }
    assert_eq!(gaps(&t.run(files(10)), "sensitive_path").len(), 8);
    t.root(Kind::Config, "new");
    let new: Vec<PathBuf> = (0..8)
        .map(|i| t.file(format!("new/.claude/hooks/h{i}"), "x"))
        .collect();
    let v = t.run(files(10));
    assert_eq!(named(&v, "config.added"), new);
    assert_eq!(gaps(&v, "file_budget"), [] as [PathBuf; 0]);
}

/// B3, a whole run: 250 new links, each a chain of 7 with long targets, to one new skill.
/// Following them all takes more than the fixed amount of work.
/// Expected verdict: the change in the known skill is named, the new skill is named once,
/// and every link is listed as a way to it.
#[test]
fn links_past_the_fixed_work_are_still_followed() {
    use std::os::unix::fs::symlink;
    let mut t = Case::new("slow");
    t.root(Kind::Skills, "links");
    t.root(Kind::Skills, "skills");
    t.root(Kind::Allow, "kept");
    std::fs::create_dir_all(t.dir.join("links")).unwrap();
    t.skill("skills/z", 2);
    t.run(full());
    let target = t.skill("kept/new", 0);
    std::fs::create_dir(t.dir.join("kept/a")).unwrap();
    for i in 0..7 {
        let next = match i {
            6 => "new".to_string(),
            _ => format!("c{}", i + 1),
        };
        let path = t.dir.join(format!("kept/c{i}"));
        symlink(format!("{}{next}", "a/../".repeat(150)), path).unwrap();
    }
    for i in 0..250 {
        symlink("../kept/c0", t.dir.join(format!("links/l{i:03}"))).unwrap();
    }
    let script = t.file("skills/z/f0001", "two");
    let v = t.run(full());
    let want = [
        found("skill.file_changed", &script),
        found("skill.unknown_provenance", &target),
    ];
    assert_eq!(findings(&v), want);
    assert_eq!(
        (&v["gaps"], &v["links"]["resolved"]),
        (&json!([]), &json!(250))
    );
    let items = v["items"].as_array().unwrap();
    let new = items
        .iter()
        .find(|i| i["aliases"].as_array().unwrap().len() == 250);
    assert_eq!(new.unwrap()["path"], target.to_str().unwrap());
}

/// #80: 150 known skills of 10 files and one of 40 reached only through a link. Then
/// slow links that sort before it, and 250 new folders of 7 files. A slow link is a chain
/// of 7 with long targets; 50 of them take more than `LINK_WORK`. In the last case the
/// text of each slow link names a known skill, whose folder is now a link to the chain.
/// Expected verdict: the change in the linked skill is named, and no known skill has a gap.
#[test]
fn slow_links_cost_a_linked_known_skill_nothing() {
    use std::os::unix::fs::symlink;
    for (slow, moved) in [(50, false), (300, false), (300, true)] {
        let mut t = Case::new(&format!("linked-{slow}-{moved}"));
        t.root(Kind::Allow, "allow");
        t.root(Kind::Skills, "r0");
        t.root(Kind::Skills, "r1");
        std::fs::create_dir(t.dir.join("r1")).unwrap();
        let good = t.skill("allow/store/good", 40);
        let known = t.skill("allow/store/moved", 1);
        for i in 0..150 {
            t.skill(&format!("r0/p{i:03}"), 10);
        }
        for name in ["good", "moved"] {
            let target = format!("../allow/store/{name}");
            symlink(target, t.dir.join("r0").join(name)).unwrap();
        }
        assert_eq!(t.run(full())["gaps"], json!([]));

        // A long name, so that the work does not depend on the temp directory.
        let x = "x".repeat(250);
        std::fs::create_dir_all(t.dir.join("allow").join(&x).join("a")).unwrap();
        t.skill("allow/t", 3);
        for i in 0..7 {
            let next = match i {
                6 => "../t".to_string(),
                _ => format!("c{}", i + 1),
            };
            let target = format!("{}{next}", "a/../".repeat(60));
            symlink(target, t.dir.join(format!("allow/{x}/c{i}"))).unwrap();
        }
        let mut target = format!("../allow/{x}/c0");
        if moved {
            std::fs::remove_dir_all(&known).unwrap();
            symlink(format!("../{x}/c1"), &known).unwrap();
            target = "../allow/store/moved".to_string();
        }
        for i in 0..slow {
            symlink(&target, t.dir.join(format!("r0/a{i:04}"))).unwrap();
        }
        for i in 0..250 {
            t.skill(&format!("r1/n{i:04}"), 7);
        }
        let script = t.file("allow/store/good/f0039", "two");
        let v = t.run(full());
        assert_eq!(named(&v, "skill.file_changed"), [script]);
        let all = v["gaps"].as_array().unwrap().iter();
        let cut: Vec<PathBuf> = all
            .map(|g| PathBuf::from(g["path"].as_str().unwrap()))
            .filter(|p| p.starts_with(&good) || p.starts_with(t.dir.join("r0/good")))
            .collect();
        assert_eq!(cut, [] as [PathBuf; 0]);
        let plain = t.dir.join("r0/p");
        let plain = plain.to_str().unwrap();
        for g in v["gaps"].as_array().unwrap() {
            assert!(!g["path"].as_str().unwrap().starts_with(plain), "{g}");
        }
    }
}

/// #80 (a): a known skill, and then a known repository, with 100 files that cannot be
/// read, beside a known skill of 80 files. Known owners share 114 files.
/// Expected verdict: each unreadable file is a `permission_denied` gap that names it, the
/// other skill is read whole, and a change in its last file is named.
#[test]
fn unreadable_files_take_nothing_from_another_owner() {
    use std::os::unix::fs::PermissionsExt;
    for (kind, root, folder) in [
        (Kind::Skills, "other", "other/a"),
        (Kind::Config, "repo", "repo/.claude/hooks"),
    ] {
        let mut t = Case::new(&format!("unreadable-{root}"));
        t.root(kind, root);
        t.root(Kind::Skills, "skills");
        t.skill("skills/b", 80);
        if kind == Kind::Skills {
            t.file("other/a/SKILL.md", "x");
        } else {
            // Read, so that the repository is an owner in the baseline.
            t.file("repo/.claude/settings.json", "{}");
        }
        let shut: Vec<PathBuf> = (0..100)
            .map(|i| t.file(format!("{folder}/u{i:03}"), "x"))
            .collect();
        for path in &shut {
            let none = std::fs::Permissions::from_mode(0o0);
            std::fs::set_permissions(path, none).unwrap();
        }
        t.run(files(120));
        let script = t.file("skills/b/f0079", "two");
        let v = t.run(files(120));
        assert_eq!(named(&v, "skill.file_changed"), [script]);
        assert_eq!(gaps(&v, "permission_denied"), shut);
        assert_eq!(v["gaps"].as_array().unwrap().len(), shut.len());
    }
}

/// #80 (b, guard): the 16th of the bytes kept for new owners is not lent. Known owners
/// share 2,400 of 2,560 bytes here, as they share 240 of 256 MiB.
/// Expected verdict: three known skills of 800 bytes are read whole. At 820 bytes each,
/// which fits the total and not their part, one file is a `byte_budget` gap that names
/// it. A new skill changes nothing about that and is read from the reserve. A change in
/// the file that is not read stays a gap, and one in a file that is read is named.
#[test]
fn known_bytes_over_their_part_are_named_gaps() {
    let limits = Limits {
        max_bytes: 2_560,
        ..full()
    };
    for (size, cut) in [(799, false), (819, true)] {
        let mut t = Case::new(&format!("reserve-{size}"));
        t.root(Kind::Skills, "skills");
        for name in ["a", "b", "c"] {
            t.file(format!("skills/{name}/SKILL.md"), "x");
            t.file(format!("skills/{name}/tool"), &"x".repeat(size));
        }
        let path = |name: &str| t.dir.join(format!("skills/{name}/tool"));
        let want: Vec<PathBuf> = cut.then(|| path("a")).into_iter().collect();
        assert_eq!(gaps(&t.run(limits), "byte_budget"), want);
        let new = t.skill("skills/new", 9);
        for name in ["a", "b"] {
            std::fs::write(path(name), "y".repeat(size)).unwrap();
        }
        let v = t.run(limits);
        assert_eq!(gaps(&v, "byte_budget"), want);
        assert_eq!(v["gaps"].as_array().unwrap().len(), want.len());
        let read = if cut {
            vec![path("b")]
        } else {
            vec![path("a"), path("b")]
        };
        assert_eq!(named(&v, "skill.file_changed"), read);
        assert_eq!(named(&v, "skill.unknown_provenance"), [new]);
    }
}
