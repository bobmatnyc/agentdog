//! Unit tests of the baseline file: format, size bound, publishing and cleanup.
// See #75

use super::*;
use crate::inventory::digest::{Tag, of};
use crate::inventory::scan::Limits;
use crate::inventory::{MAX_CAPPED, config, skill_files};
use std::fs::{File, OpenOptions};
use std::os::unix::fs::{PermissionsExt, symlink};
use std::path::PathBuf;
use std::time::{Duration, SystemTime};

/// An empty temp directory, removed on drop.
struct Dir(PathBuf);

impl Dir {
    fn new(tag: &str) -> Dir {
        let d = std::env::temp_dir().join(format!("agentdog-bl-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        Dir(std::fs::canonicalize(d).unwrap())
    }

    /// Names in the directory, sorted.
    fn names(&self) -> Vec<String> {
        let entries = std::fs::read_dir(&self.0).unwrap();
        let mut out: Vec<String> = entries
            .map(|e| e.unwrap().file_name().into_string().unwrap())
            .collect();
        out.sort();
        out
    }
}

impl Drop for Dir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn digests(tag: Tag, paths: &[&str]) -> Vec<Digest> {
    let mut out: Vec<Digest> = paths.iter().map(|p| of(tag, Path::new(p))).collect();
    out.sort_unstable();
    out
}

fn map(rows: &[(&str, &str)]) -> Hashes {
    let rows = rows.iter().map(|(a, b)| (a.to_string(), b.to_string()));
    rows.collect()
}

/// A baseline that uses every field.
fn full() -> Stored {
    let skill = Skill {
        hash: Some("sha256:00".into()),
        files: Some(map(&[("run \"1\"\n.sh", "sha256:22"), ("b", "h")])),
        unread: digests(Tag::Skill, &["/x/skill/big", "/x/skill/c"]),
        roots: Some(digests(Tag::SkillRoot, &["/x"])),
    };
    let older = Skill {
        hash: Some("sha256:01".into()),
        ..Skill::default()
    };
    let root = ConfigRoot {
        id: vec![of(Tag::ConfigRoot, Path::new("/r"))],
        unread: digests(Tag::Config, &["/r/.claude/hooks"]),
    };
    Stored {
        created_at: Some("2026-01-01T00:00:00Z".into()),
        rest: true,
        capped: digests(Tag::ConfigRoot, &["/c1", "/c2"]),
        config: Some(Config {
            files: map(&[("/r/.mcp.json", "sha256:11")]),
            roots: Some(vec![root, ConfigRoot::default()]),
            all_unread: false,
        }),
        skills: BTreeMap::from([("/x/skill".into(), skill), ("/x/\u{1}".into(), older)]),
        skill_files: true,
        skill_unread: digests(Tag::Skill, &["/x/link"]),
        skills_unread: false,
    }
}

fn loaded(dir: &Path) -> (Stored, Stamp) {
    match load(dir) {
        Loaded::Present(stored, stamp) => (stored, stamp),
        other => panic!("{other:?}"),
    }
}

#[test]
fn baseline_round_trips_and_rejects_garbage() {
    let d = Dir::new("round");
    let state = d.0.join("state");
    assert_eq!(load(&state), Loaded::FirstRun);
    assert_eq!(write(&state, &full(), None), Ok(Published::Written));
    assert_eq!(loaded(&state).0, full());
    let file = state.join(FILE_NAME);
    let mode = std::fs::metadata(&file).unwrap().permissions().mode();
    assert_eq!(mode & 0o777, 0o600);
    // The same object with its keys in another order loads too.
    let v: Value = serde_json::from_slice(&std::fs::read(&file).unwrap()).unwrap();
    std::fs::write(&file, serde_json::to_string_pretty(&v).unwrap()).unwrap();
    assert_eq!(loaded(&state).0, full());
    // #17: a baseline from before config tracking loads with no config section.
    let old = r#"{"schema_version":1,"created_at":"x","skills":{"/x/skill":"sha256:00"}}"#;
    std::fs::write(&file, old).unwrap();
    let old = loaded(&state).0;
    assert_eq!(old.skills["/x/skill"].hash.as_deref(), Some("sha256:00"));
    assert!(old.skills["/x/skill"].files.is_none());
    assert_eq!((old.config, old.skill_files), (None, false));
    // #73: a baseline from before unread config paths were recorded says so.
    let old = r#"{"schema_version":1,"skills":{},"config":{"/x":"h"}}"#;
    std::fs::write(&file, old).unwrap();
    assert_eq!(loaded(&state).0.config.unwrap().roots, None);
    let v2 = |rest: &str| {
        format!(
            r#"{{"schema_version":2,"capped":[],"config":{{}},"skill_unread":[],"rest":{rest}}}"#
        )
    };
    let bad = [
        r#"{"schema_version":1,"skills":{},"config":{"/x":1}}"#.to_string(),
        r#"{"schema_version":1,"skills":{},"config":{},"config_unread":[1]}"#.into(),
        r#"{"schema_version":1,"skills":{},"skill_files":{"/x":{"files":{}}}}"#.into(),
        r#"{"schema_version":3,"skills":{}}"#.into(),
        "{".into(),
        // Schema 2: a missing field, an unknown one, a bad digest, a wrong type.
        v2("false"),
        v2(r#"false,"skills":{},"more":1"#),
        v2(r#"false,"skills":{"/x":{"unread":["zz"]}}"#),
        v2(r#"0,"skills":{}"#),
    ];
    for bad in bad {
        std::fs::write(&file, &bad).unwrap();
        let got = load(&state);
        assert_eq!(got, Loaded::Unreadable(Reason::InvalidManifest), "{bad}");
    }
    std::fs::write(&file, v2(r#"false,"skills":{}"#)).unwrap();
    assert_eq!(loaded(&state).0.skills.len(), 0);
    std::fs::remove_file(&file).unwrap();
    symlink("/dev/null", &file).unwrap();
    assert_eq!(load(&state), Loaded::Unreadable(Reason::NotRegularFile));
}

/// A file cut short by a crash or a full disk, at any byte, is never a smaller baseline.
#[test]
fn every_cut_of_a_baseline_is_refused() {
    let d = Dir::new("cut");
    write(&d.0, &full(), None).unwrap();
    let text = std::fs::read(d.0.join(FILE_NAME)).unwrap();
    assert_eq!(reader::read(text.as_slice()), Some(full()));
    for n in 0..text.len() - 1 {
        assert_eq!(reader::read(&text[..n]), None, "{n}");
    }
    let more = [text.as_slice(), b"{}"].concat();
    assert_eq!(reader::read(more.as_slice()), None);
}

/// Over the limits of either schema the file is refused before it is parsed.
#[test]
fn oversize_files_are_refused() {
    let d = Dir::new("size");
    let sparse = |len: u64, start: &str| {
        std::fs::write(d.0.join(FILE_NAME), start).unwrap();
        let f = OpenOptions::new().write(true).open(d.0.join(FILE_NAME));
        f.unwrap().set_len(len).unwrap();
        load(&d.0)
    };
    let refused = Loaded::Unreadable(Reason::OverSizeCap);
    assert_eq!(sparse(MAX_BYTES + 1, writer::START), refused);
    assert_eq!(
        sparse(schema1::MAX_BYTES + 1, r#"{"schema_version":1,"#),
        refused
    );
    let garbage = Loaded::Unreadable(Reason::InvalidManifest);
    assert_eq!(sparse(schema1::MAX_BYTES + 1, writer::START), garbage);
}

/// #75: the marks of a schema 1 file for what did not fit.
#[test]
fn marks_of_schema_1_are_kept() {
    let d = Dir::new("marks");
    let text = r#"{"schema_version":1,"skills":{},"config":{},
        "config_unread":["/","/r/.claude/hooks/l0","/h"],
        "skill_files":{"/":{"files":{},"unread":[""]},"/s/":{"files":{},"unread":[""]},
            "/t/one":{"files":{"a":"h"},"unread":["","b\\\\c"]}}}"#;
    std::fs::write(d.0.join(FILE_NAME), text).unwrap();
    let got = loaded(&d.0).0;
    assert!(got.skills_unread && got.config.as_ref().unwrap().all_unread);
    assert_eq!(got.skill_unread, digests(Tag::Skill, &["/s"]));
    let one = &got.skills["/t/one"];
    assert_eq!(one.unread, digests(Tag::Skill, &["/t/one", "/t/one/b\\c"]));
    let roots = got.config.unwrap().roots.unwrap();
    let hook = digests(Tag::Config, &["/r/.claude/hooks/l0"]);
    let entry = roots.iter().find(|r| r.unread == hook).unwrap();
    for id in digests(Tag::ConfigRoot, &["/r", "/r/.claude/hooks/l0"]) {
        assert!(entry.id.contains(&id));
    }
    assert_eq!(entry.id.len(), 2);
}

/// #75 (T9): the most a scan under `Limits::default()` can put in a baseline, computed
/// from the limits. A raised limit fails here before a baseline can be refused.
#[test]
fn the_scan_limits_cannot_reach_the_size_limit() {
    const PATH_MAX: u64 = 4_095; // Linux; 1,024 on macOS
    const ESCAPE: u64 = 6; // a control byte in JSON
    const HASH: u64 = 80; // `"sha256:<64 hex>"` with separators
    const DIGEST: u64 = 35; // `"<32 hex>",`
    let l = Limits::default();
    let (files, raw, roots) = (l.max_files as u64, l.max_dir_raw as u64, l.max_roots as u64);
    let (dirs, fixed) = config::table_size();
    let names = files * (PATH_MAX * ESCAPE + HASH);
    // One digest per raw entry and per listing cut off; a skill root lists one directory.
    let listings = roots * (dirs * (raw + 1) + fixed);
    // It adds a path per linked candidate: the `SKILL.md` that could not be read.
    assert!(raw + 1 + l.max_dir_candidates as u64 <= dirs * (raw + 1));
    let folders = raw * skill_files::MAX_FULL_FOLDERS as u64 + files;
    // Two digests of identity per config root, and per skill and root that reached it.
    // #76: a root reaches at most one skill per candidate, so all skills together hold
    // at most two digests per candidate of every root, however many files are read.
    let reached = 2 * roots * l.max_dir_candidates as u64;
    let entries = roots * (2 * DIGEST + 30) + files * 100 + reached * DIGEST;
    let total = names + (listings + folders + MAX_CAPPED as u64) * DIGEST + entries + 200;
    assert!(dirs == 3 && fixed <= 50, "{dirs} {fixed}");
    assert!(total < MAX_BYTES, "{total}");
    // The converted part of a schema 1 file fits beside it.
    assert!(total + schema1::MAX_BYTES < MAX_BYTES, "{total}");
}

/// #75: a schema 1 mark that anything missing was not read is kept as `rest`.
#[test]
fn every_mark_for_the_rest_is_written() {
    let d = Dir::new("rest");
    let (mut config, mut skills, mut roots) = (small("a"), small("a"), small("a"));
    config.config.as_mut().unwrap().all_unread = true;
    skills.skills_unread = true;
    roots.rest = true;
    for (stored, rest) in [
        (config, true),
        (skills, true),
        (roots, true),
        (small("a"), false),
    ] {
        let _ = std::fs::remove_file(d.0.join(FILE_NAME));
        assert_eq!(write(&d.0, &stored, None), Ok(Published::Written));
        assert_eq!(loaded(&d.0).0.rest, rest);
    }
}

fn small(hash: &str) -> Stored {
    let skill = Skill {
        hash: Some(hash.into()),
        ..Skill::default()
    };
    Stored {
        skills: BTreeMap::from([("/x".into(), skill)]),
        skill_files: true,
        config: Some(Config::default()),
        ..Stored::default()
    }
}

/// #75 (T13): the writer refuses, removes its temp file, and the old file stays.
#[test]
fn over_the_limit_nothing_is_published() {
    let d = Dir::new("limit");
    write(&d.0, &small("old"), None).unwrap();
    let (old, stamp) = loaded(&d.0);
    let len = std::fs::metadata(d.0.join(FILE_NAME)).unwrap().len();
    LIMIT_IN_TEST.set(Some(len));
    let refused = write(&d.0, &full(), Some(stamp));
    let fits = write(&d.0, &small("new"), Some(stamp));
    LIMIT_IN_TEST.set(None);
    assert_eq!(refused, Err(Reason::BaselineOverLimit));
    assert_eq!(old, small("old"));
    // A file of exactly the limit is written.
    assert_eq!(fits, Ok(Published::Written));
    assert_eq!(d.names(), [FILE_NAME]);
}

/// #75: a file changed, replaced or removed since it was loaded is not written over.
#[test]
fn a_rewrite_replaces_only_the_file_it_loaded() {
    let d = Dir::new("rewrite");
    let file = d.0.join(FILE_NAME);
    let new = |stamp| write(&d.0, &small("new"), Some(stamp));
    write(&d.0, &small("old"), None).unwrap();
    let stamp = loaded(&d.0).1;
    assert_eq!(new(stamp), Ok(Published::Written));
    assert_eq!(loaded(&d.0).0, small("new"));
    // The same text in another file.
    let stamp = loaded(&d.0).1;
    std::fs::copy(&file, d.0.join("copy")).unwrap();
    std::fs::rename(d.0.join("copy"), &file).unwrap();
    assert_eq!(new(stamp), Ok(Published::Overtaken));
    // The same file and length, written again.
    let stamp = loaded(&d.0).1;
    let f = OpenOptions::new().write(true).open(&file).unwrap();
    f.set_modified(SystemTime::now() + Duration::from_nanos(1_000))
        .unwrap();
    assert_eq!(new(stamp), Ok(Published::Overtaken));
    let stamp = loaded(&d.0).1;
    std::fs::remove_file(&file).unwrap();
    assert_eq!(new(stamp), Ok(Published::Overtaken));
    assert!(d.names().is_empty(), "{:?}", d.names());
}

/// #75: two first runs; the second finds a file and leaves it.
#[test]
fn a_second_first_run_publishes_nothing() {
    let d = Dir::new("second");
    assert_eq!(write(&d.0, &small("one"), None), Ok(Published::Written));
    assert_eq!(write(&d.0, &small("two"), None), Ok(Published::Overtaken));
    assert_eq!(loaded(&d.0).0, small("one"));
    assert_eq!(d.names(), [FILE_NAME]);
}

/// #75 (T16): only an old regular file with the exact prefix is removed. A young one, a
/// link, a directory and another name stay, and so does what the link names.
#[test]
fn old_temp_files_are_removed_and_nothing_else() {
    let d = Dir::new("stale");
    let tmp = |name: &str| d.0.join(format!(".{FILE_NAME}.tmp-{name}"));
    let old = SystemTime::now() - Duration::from_secs(3_600);
    let put = |path: &Path, at: SystemTime| {
        let f = File::create(path).unwrap();
        f.set_modified(at).unwrap();
    };
    put(&tmp("1-1"), old);
    put(&tmp("1-2"), SystemTime::now());
    put(&d.0.join("keep"), old);
    put(&d.0.join(format!("x.{FILE_NAME}.tmp-1-3")), old);
    put(&d.0.join(format!(".{FILE_NAME}.tmp")), old);
    symlink(d.0.join("keep"), tmp("1-4")).unwrap();
    std::fs::create_dir(tmp("1-5")).unwrap();
    put(&tmp("1-5").join("inside"), old);
    File::open(tmp("1-5")).unwrap().set_modified(old).unwrap();
    let mut want = d.names();
    want.retain(|n| !n.ends_with("tmp-1-1"));
    want.push(FILE_NAME.into());
    want.sort();
    assert_eq!(write(&d.0, &small("a"), None), Ok(Published::Written));
    assert_eq!(d.names(), want);
    assert!(tmp("1-5").join("inside").exists());
}

/// #75 (T16): a file or a link planted at the temp name is refused and left alone.
#[test]
fn a_planted_temp_name_is_refused() {
    let d = Dir::new("planted");
    let (target, tmp) = (d.0.join("target"), d.0.join("tmp"));
    std::fs::write(&target, "mine").unwrap();
    symlink(&target, &tmp).unwrap();
    assert!(writer::create(&tmp).is_err());
    symlink(d.0.join("nowhere"), d.0.join("dangling")).unwrap();
    assert!(writer::create(&d.0.join("dangling")).is_err());
    assert!(writer::create(&target).is_err());
    assert_eq!(std::fs::read(&target).unwrap(), b"mine");
    assert_eq!(d.names(), ["dangling", "target", "tmp"]);
}

/// #75: each step that can fail is an error, not a baseline reported as written.
#[test]
fn a_failed_write_sync_or_publish_is_an_error() {
    use std::os::fd::FromRawFd;
    // A pipe takes the text and cannot be synced.
    let mut fds = [0; 2];
    // SAFETY: `fds` has room for the two descriptors; each is owned once below.
    assert_eq!(unsafe { libc::pipe(fds.as_mut_ptr()) }, 0);
    let (_read, pipe) = unsafe { (File::from_raw_fd(fds[0]), File::from_raw_fd(fds[1])) };
    assert!(writer::fill(pipe, &small("a")).is_err());
    if cfg!(target_os = "linux") {
        let full = OpenOptions::new().write(true).open("/dev/full").unwrap();
        assert_eq!(writer::fill(full, &small("a")), Err(Reason::IoError));
    }
    let d = Dir::new("fail");
    let gone = write(&d.0.join("none"), &small("a"), None);
    assert_eq!(gone, Err(Reason::Dangling));
    // A directory in the file's place cannot be replaced.
    std::fs::create_dir(d.0.join(FILE_NAME)).unwrap();
    let m = std::fs::symlink_metadata(d.0.join(FILE_NAME)).unwrap();
    assert!(write(&d.0, &small("a"), Some(Stamp::of(&m))).is_err());
    assert_eq!(d.names(), [FILE_NAME]);
    // SAFETY: geteuid has no precondition. Root passes every mode check.
    if unsafe { libc::geteuid() } == 0 {
        return;
    }
    // The directory takes a file but cannot be opened to be synced.
    let blind = Dir::new("blind");
    let mode = |m| std::fs::set_permissions(&blind.0, PermissionsExt::from_mode(m)).unwrap();
    mode(0o300);
    let unsynced = write(&blind.0, &small("a"), None);
    mode(0o700);
    assert_eq!(unsynced, Err(Reason::PermissionDenied));
    assert_eq!(blind.names(), [FILE_NAME]);
}
