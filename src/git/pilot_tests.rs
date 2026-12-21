//! Tests for the Git pilot command, one per guard. A test that needs real Git takes it
//! from `Git::system` and prints why it is skipped when there is none.
// See #9

use super::*;
use crate::git::tests::{NO_BACKGROUND, Tmp, setup, system_git, write_exec};
use crate::git::{ENV, Git};
use std::collections::BTreeMap;
use std::ffi::OsString;
use std::fs;
use std::os::unix::ffi::OsStringExt;
use std::os::unix::fs::{MetadataExt, symlink};
use std::process::{Command, Output};
use std::time::Duration;

/// Every entry under `root` (not following links): kind, mode and bytes or link target.
fn snapshot(root: &Path) -> BTreeMap<PathBuf, (char, u32, Vec<u8>)> {
    let mut out = BTreeMap::new();
    let mut stack = vec![root.to_path_buf()];
    while let Some(d) = stack.pop() {
        for e in fs::read_dir(&d).unwrap() {
            let p = e.unwrap().path();
            let m = fs::symlink_metadata(&p).unwrap();
            let rel = p.strip_prefix(root).unwrap().to_path_buf();
            let v = if m.file_type().is_symlink() {
                (
                    'l',
                    0,
                    fs::read_link(&p).unwrap().into_os_string().into_vec(),
                )
            } else if m.is_dir() {
                stack.push(p.clone());
                ('d', m.mode(), Vec::new())
            } else {
                ('f', m.mode(), fs::read(&p).unwrap())
            };
            out.insert(rel, v);
        }
    }
    out
}

/// A repository with one commit and an empty `.git/hooks`.
fn repo(git: &Git, t: &Tmp, name: &str) -> PathBuf {
    let r = t.p(name);
    fs::create_dir_all(&r).unwrap();
    setup(git, &r, &["init", "-q", "--template="]);
    fs::write(r.join("a.txt"), "one\n").unwrap();
    setup(git, &r, &["add", "a.txt"]);
    setup(git, &r, &["commit", "-q", "-m", "one"]);
    fs::create_dir_all(r.join(".git/hooks")).unwrap();
    r
}

/// A directory shaped like a repository's hooks, with no Git needed.
fn bare_hooks(t: &Tmp, name: &str) -> PathBuf {
    let r = t.p(name);
    fs::create_dir_all(r.join(".git/hooks")).unwrap();
    r
}

fn pilot(repo: &Path) -> Options {
    Options {
        pilot: true,
        repo: repo.to_path_buf(),
    }
}

fn dir_fd(p: &Path) -> OwnedFd {
    OwnedFd::from(File::open(p).unwrap())
}

fn hook_path(repo: &Path, name: &str) -> PathBuf {
    repo.join(".git/hooks").join(name)
}

/// `git commit` with hooks on. Retried on ETXTBSY: a child another test thread forked
/// while this process wrote the hook can hold the write handle until its exec (see
/// `write_exec`); the installer itself runs in a process that has exited by then.
fn commit(git: &Git, repo: &Path, msg: &str) -> Output {
    for _ in 0..5 {
        let out = Command::new(&git.program)
            .env_clear()
            .envs(ENV)
            .args(NO_BACKGROUND)
            .args(["-c", "user.name=t", "-c", "user.email=t@example.invalid"])
            .args(["-c", "commit.gpgsign=false"])
            .arg("-C")
            .arg(repo)
            .args(["commit", "-q", "-m", msg])
            .output()
            .unwrap();
        if !String::from_utf8_lossy(&out.stderr).contains("Text file busy") {
            return out;
        }
        std::thread::sleep(Duration::from_millis(200));
    }
    panic!("the hook stayed busy");
}

/// #9: the command takes exactly one explicit repository; undo needs `--pilot`.
#[test]
fn parse_needs_one_explicit_repo() {
    let w = |s: &[&str]| s.iter().map(|x| x.to_string()).collect::<Vec<_>>();
    assert_eq!(parse_enroll(&w(&[])), Err(()));
    assert_eq!(parse_enroll(&w(&["--pilot"])), Err(()));
    assert_eq!(
        parse_enroll(&w(&["--pilot", "--repo", "a", "--repo", "b"])),
        Err(())
    );
    assert_eq!(parse_enroll(&w(&["--pilot", "--repo", ""])), Err(()));
    let general = parse_enroll(&w(&["--repo", "a"])).unwrap();
    assert!(!general.pilot);
    let p = parse_enroll(&w(&["--repo", "a", "--pilot"])).unwrap();
    assert!(p.pilot && p.repo == Path::new("a"));
    // The lock is per user: no flag moves it.
    assert_eq!(
        parse_enroll(&w(&["--pilot", "--repo", "a", "--state-dir", "s"])),
        Err(())
    );
    assert_eq!(parse_undo(&w(&["--pilot", "--state-dir", "s"])), Err(()));
    assert_eq!(parse_undo(&w(&[])), Err(()));
    assert_eq!(parse_undo(&w(&["--pilot", "--pilot"])), Err(()));
    assert_eq!(parse_undo(&w(&["--pilot"])), Ok(UndoOptions));
}

/// #9: enroll installs the hook and a record, both marked pilot only, and the report says
/// so and names the scan as not built.
#[test]
fn pilot_enroll_installs_one_marked_hook_and_record() {
    let Some(git) = system_git("pilot_enroll_installs_one_marked_hook_and_record") else {
        return;
    };
    let t = Tmp::new("pilot-enroll");
    let r = repo(&git, &t, "repo");
    let state = t.p("state");
    let v = enroll(&pilot(&r), &state, Git::system).unwrap();
    assert_eq!(v["pilot_only"], true);
    assert_eq!(v["status"], "enrolled");
    assert_eq!(v["prior_hook_chained"], false);
    assert_eq!(v["gaps"], json!(["scan_not_built"]));
    assert!(v["note"].as_str().unwrap().starts_with("pilot only"));

    let hook = hook_path(&r, HOOK_NAME);
    assert_eq!(fs::read(&hook).unwrap(), HOOK.as_bytes());
    assert!(HOOK.contains(MARKER) && HOOK.contains("PILOT ONLY"));
    assert_eq!(fs::metadata(&hook).unwrap().mode() & 0o777, 0o755);

    let rec_path = state.join(RECORD_FILE);
    assert_eq!(fs::metadata(&rec_path).unwrap().mode() & 0o777, 0o600);
    let rec: Value = serde_json::from_slice(&fs::read(&rec_path).unwrap()).unwrap();
    let head = String::from_utf8(setup(&git, &r, &["rev-parse", "HEAD"])).unwrap();
    assert_eq!(rec["pilot_only"], true);
    assert_eq!(rec["note"], PILOT_NOTE);
    assert_eq!(rec["state"], "enrolled");
    assert_eq!(rec["scan"], "not_built");
    assert_eq!(rec["repo"], fs::canonicalize(&r).unwrap().to_str().unwrap());
    assert_eq!(rec["head_at_enroll"], head.trim());
    assert_eq!(rec["hook"]["prior"], Value::Null);
    assert_eq!(rec["hook"]["sha256"], digest(HOOK.as_bytes()));
}

/// #9: without `--pilot` (the general feature) enroll refuses before it runs Git or
/// writes anything.
#[test]
fn general_enroll_refuses_without_the_unlock() {
    let t = Tmp::new("pilot-unlock");
    let r = bare_hooks(&t, "repo");
    let state = t.p("state");
    fs::create_dir(&state).unwrap();
    let before = (snapshot(&r), snapshot(&state));
    let o = Options {
        pilot: false,
        ..pilot(&r)
    };
    let got = enroll(&o, &state, || -> Result<Git, Gap> {
        panic!("Git ran without the unlock")
    });
    assert_eq!(got, Err(Refusal::UnlockRequired));
    assert_eq!((snapshot(&r), snapshot(&state)), before);
    assert!(
        Refusal::UnlockRequired
            .message()
            .contains("settings unlock")
    );
}

/// #9: a second repository is refused and left untouched; the record keeps the first.
#[test]
fn a_second_repository_is_refused() {
    let Some(git) = system_git("a_second_repository_is_refused") else {
        return;
    };
    let t = Tmp::new("pilot-second");
    let (a, b) = (repo(&git, &t, "a"), repo(&git, &t, "b"));
    let state = t.p("state");
    enroll(&pilot(&a), &state, Git::system).unwrap();
    let before = snapshot(&b);
    let rec = fs::read(state.join(RECORD_FILE)).unwrap();
    assert_eq!(
        enroll(&pilot(&b), &state, Git::system),
        Err(Refusal::AlreadyEnrolled)
    );
    assert_eq!(snapshot(&b), before);
    assert_eq!(fs::read(state.join(RECORD_FILE)).unwrap(), rec);
}

/// #9: enroll then undo leaves the repository and the state directory byte-identical,
/// with and without a hook that was there before.
#[test]
fn enroll_then_undo_is_byte_identical() {
    let Some(git) = system_git("enroll_then_undo_is_byte_identical") else {
        return;
    };
    let t = Tmp::new("pilot-roundtrip");
    for chained in [false, true] {
        let r = repo(&git, &t, &format!("repo-{chained}"));
        if chained {
            write_exec(&hook_path(&r, HOOK_NAME), "#!/bin/sh\necho mine\nexit 0\n");
            fs::write(hook_path(&r, "commit-msg.sample"), "sample\n").unwrap();
        }
        let state = t.p(&format!("state-{chained}"));
        fs::create_dir(&state).unwrap();
        fs::write(state.join("other.json"), "{}\n").unwrap();
        let before = (snapshot(&r), snapshot(&state));

        let v = enroll(&pilot(&r), &state, Git::system).unwrap();
        assert_eq!(v["prior_hook_chained"], chained);
        assert_ne!(snapshot(&r), before.0, "enroll changed nothing");
        if chained {
            assert_eq!(
                fs::read(hook_path(&r, PRIOR)).unwrap(),
                b"#!/bin/sh\necho mine\nexit 0\n"
            );
        }
        let (v, clean) = undo(&state).unwrap();
        assert!(clean, "{v}");
        assert_eq!(v["status"], "restored");
        assert_eq!(
            (snapshot(&r), snapshot(&state)),
            before,
            "chained={chained}"
        );
    }
}

/// #9: undo with nothing enrolled does nothing; an undo or enroll that stopped part way
/// is finished by the next undo; a leftover that is not agentdog's is a gap and stays.
#[test]
fn undo_is_idempotent_and_finishes_a_stopped_undo() {
    let t = Tmp::new("pilot-idem");
    let state = t.p("state");
    fs::create_dir(&state).unwrap();
    let (v, clean) = undo(&state).unwrap();
    assert!(clean);
    assert_eq!(v["status"], "not_enrolled");
    assert!(snapshot(&state).is_empty());

    // A partial new hook that is not a prefix of HOOK is not agentdog's.
    let r = bare_hooks(&t, "foreign");
    fs::write(hook_path(&r, NEW), "#!/bin/sh\nexit 1\n").unwrap();
    let out = restore(&dir_fd(&r.join(".git/hooks")), false);
    assert_eq!(out.gaps, vec!["new_hook_changed"]);
    assert!(hook_path(&r, NEW).exists());

    let Some(git) = system_git("undo_is_idempotent_and_finishes_a_stopped_undo") else {
        return;
    };
    let r = repo(&git, &t, "repo");
    write_exec(&hook_path(&r, HOOK_NAME), "#!/bin/sh\nexit 0\n");
    let before = snapshot(&r);
    enroll(&pilot(&r), &state, Git::system).unwrap();
    // An undo that stopped after its repository steps, and a partial new hook.
    fs::remove_file(hook_path(&r, HOOK_NAME)).unwrap();
    fs::rename(hook_path(&r, PRIOR), hook_path(&r, HOOK_NAME)).unwrap();
    fs::write(hook_path(&r, NEW), &HOOK.as_bytes()[..20]).unwrap();
    let (v, clean) = undo(&state).unwrap();
    assert!(clean, "{v}");
    assert_eq!(v["done"], json!(["partial_hook_removed"]));
    assert_eq!(snapshot(&r), before);
    assert!(!state.join(RECORD_FILE).exists());
    let (v, clean) = undo(&state).unwrap();
    assert!(clean && v["status"] == "not_enrolled");
    assert_eq!(snapshot(&r), before);
}

/// A named change to the installed hook and the gap undo must report for it.
type Case<'a> = (&'a str, &'a dyn Fn(&Path), &'a str);

/// #9: undo never removes or overwrites a hook that changed after enroll; it names the
/// gap, leaves the prior hook where it is, and keeps the record.
#[test]
fn undo_leaves_what_changed_and_names_it() {
    let Some(git) = system_git("undo_leaves_what_changed_and_names_it") else {
        return;
    };
    let t = Tmp::new("pilot-changed");
    let outside = t.p("outside.sh");
    fs::write(&outside, "keep\n").unwrap();
    let edited = format!("{HOOK}# edited by the user\n");
    let cases: [Case; 2] = [
        (
            "edited",
            &|p: &Path| fs::write(p, edited.as_bytes()).unwrap(),
            "hook_changed",
        ),
        (
            "link",
            &|p: &Path| {
                fs::remove_file(p).unwrap();
                symlink(&outside, p).unwrap();
            },
            "hook_not_regular",
        ),
    ];
    for (name, change, gap) in cases {
        let r = repo(&git, &t, name);
        write_exec(&hook_path(&r, HOOK_NAME), "#!/bin/sh\nexit 0\n");
        let state = t.p(&format!("state-{name}"));
        enroll(&pilot(&r), &state, Git::system).unwrap();
        change(&hook_path(&r, HOOK_NAME));
        let after_change = snapshot(&r);
        let (v, clean) = undo(&state).unwrap();
        assert!(!clean, "{name}");
        assert_eq!(v["status"], "incomplete");
        assert_eq!(v["gaps"], json!([gap]), "{name}");
        assert_eq!(
            snapshot(&r),
            after_change,
            "{name}: undo touched the repository"
        );
        assert!(state.join(RECORD_FILE).exists(), "{name}: record removed");
        assert_eq!(fs::read(&outside).unwrap(), b"keep\n");
    }
}

/// #9: hostile hook layouts are refused before any write, and no write goes through a
/// link.
#[test]
fn hostile_hooks_are_refused_without_writes() {
    let t = Tmp::new("pilot-hostile");
    let outside = t.p("outside");
    fs::create_dir(&outside).unwrap();
    fs::write(outside.join("target"), "keep\n").unwrap();
    let kept = snapshot(&outside);

    // `.git/hooks` is a link to a directory outside the repository.
    let r = t.p("linked-dir");
    fs::create_dir_all(r.join(".git")).unwrap();
    symlink(&outside, r.join(".git/hooks")).unwrap();
    assert_eq!(open_hooks(&r).err(), Some(Refusal::HooksDirNotDir));

    // `.git/hooks` is missing.
    let r = t.p("no-hooks");
    fs::create_dir_all(r.join(".git")).unwrap();
    assert_eq!(open_hooks(&r).err(), Some(Refusal::HooksDirMissing));

    // `pre-commit` is a link to a file outside the repository.
    let r = bare_hooks(&t, "linked-hook");
    symlink(outside.join("target"), hook_path(&r, HOOK_NAME)).unwrap();
    let hooks = dir_fd(&r.join(".git/hooks"));
    assert_eq!(check_hooks(&hooks), Err(Refusal::HookNotRegular));

    // The pilot hook is already there (a record lost by hand): chaining it would loop.
    let r = bare_hooks(&t, "own-hook");
    fs::write(hook_path(&r, HOOK_NAME), HOOK).unwrap();
    let hooks = dir_fd(&r.join(".git/hooks"));
    assert_eq!(check_hooks(&hooks), Err(Refusal::HookAlreadyInstalled));

    // The name the prior hook moves to is taken.
    let r = bare_hooks(&t, "taken");
    fs::write(hook_path(&r, HOOK_NAME), "#!/bin/sh\n").unwrap();
    fs::write(hook_path(&r, PRIOR), "theirs\n").unwrap();
    let hooks = dir_fd(&r.join(".git/hooks"));
    assert_eq!(check_hooks(&hooks), Err(Refusal::NameTaken(PRIOR)));

    // An existing hook that reads its own name would run as PRIOR and could pass silently.
    for (i, body) in [
        "#!/bin/sh\nhook=$(basename \"$0\")\nexec run \"$hook\"\n",
        "#!/bin/sh\nexec run \"${0##*/}\"\n",
    ]
    .iter()
    .enumerate()
    {
        let r = bare_hooks(&t, &format!("own-name-{i}"));
        fs::write(hook_path(&r, HOOK_NAME), body).unwrap();
        let hooks = dir_fd(&r.join(".git/hooks"));
        assert_eq!(
            check_hooks(&hooks),
            Err(Refusal::PriorReadsOwnName),
            "{body}"
        );
    }

    // The config sends Git to another hooks directory.
    for name in ["config", "config.worktree"] {
        let r = bare_hooks(&t, &format!("hookspath-{name}"));
        fs::write(r.join(".git").join(name), "[core]\n\tHooksPath = /x\n").unwrap();
        let git_dir = dir_fd(&r.join(".git"));
        assert_eq!(
            check_hooks_path(&git_dir),
            Err(Refusal::HooksPathSet),
            "{name}"
        );
    }
    assert_eq!(snapshot(&outside), kept);

    // Through the command: a linked hook is refused by the Git preflight, nothing written.
    let Some(git) = system_git("hostile_hooks_are_refused_without_writes") else {
        return;
    };
    let r = repo(&git, &t, "repo");
    symlink(outside.join("target"), hook_path(&r, HOOK_NAME)).unwrap();
    let before = snapshot(&r);
    let state = t.p("state");
    assert_eq!(
        enroll(&pilot(&r), &state, Git::system),
        Err(Refusal::Git(Gap::GitDirLink))
    );
    assert_eq!(snapshot(&r), before);
    assert!(!state.join(RECORD_FILE).exists());
    assert_eq!(snapshot(&outside), kept);
}

/// #9: the hook joins the chain: an earlier hook that rejects still stops the commit, and
/// one that accepts lets it through; with no earlier hook the commit proceeds.
#[test]
fn foreign_hook_keeps_its_decision() {
    let Some(git) = system_git("foreign_hook_keeps_its_decision") else {
        return;
    };
    let t = Tmp::new("pilot-chain");
    let r = repo(&git, &t, "repo");
    let ran = t.p("ran");
    let reject = format!(
        "#!/bin/sh\necho prior >> '{}'\necho prior rejects >&2\nexit 1\n",
        ran.display()
    );
    write_exec(&hook_path(&r, HOOK_NAME), &reject);
    let state = t.p("state");
    enroll(&pilot(&r), &state, Git::system).unwrap();

    fs::write(r.join("b.txt"), "two\n").unwrap();
    setup(&git, &r, &["add", "b.txt"]);
    let out = commit(&git, &r, "two");
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(!out.status.success(), "the prior hook's rejection was lost");
    assert!(err.contains("prior rejects"), "{err}");
    assert_eq!(fs::read_to_string(&ran).unwrap(), "prior\n");

    write_exec(&hook_path(&r, PRIOR), "#!/bin/sh\nexit 0\n");
    let out = commit(&git, &r, "two");
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(out.status.success(), "{err}");

    let (v, clean) = undo(&state).unwrap();
    assert!(clean, "{v}");
    let r2 = repo(&git, &t, "plain");
    enroll(&pilot(&r2), &state, Git::system).unwrap();
    fs::write(r2.join("b.txt"), "two\n").unwrap();
    setup(&git, &r2, &["add", "b.txt"]);
    let out = commit(&git, &r2, "two");
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
}

/// #9: a rename never replaces an existing name.
#[test]
fn renames_never_replace() {
    let t = Tmp::new("pilot-rename");
    let d = t.p("d");
    fs::create_dir(&d).unwrap();
    fs::write(d.join("a"), "a\n").unwrap();
    fs::write(d.join("b"), "b\n").unwrap();
    let fd = dir_fd(&d);
    let e = rename_noreplace(&fd, "a", "b").unwrap_err();
    assert_eq!(e.kind(), ErrorKind::AlreadyExists);
    assert_eq!(fs::read(d.join("a")).unwrap(), b"a\n");
    assert_eq!(fs::read(d.join("b")).unwrap(), b"b\n");
    rename_noreplace(&fd, "a", "c").unwrap();
    assert_eq!(fs::read(d.join("c")).unwrap(), b"a\n");
}

/// #9: when the state directory cannot hold the record, enroll is a named refusal and
/// the repository is untouched.
#[test]
fn state_failure_is_named_and_writes_nothing_in_the_repo() {
    let Some(git) = system_git("state_failure_is_named_and_writes_nothing_in_the_repo") else {
        return;
    };
    let t = Tmp::new("pilot-state");
    let r = repo(&git, &t, "repo");
    let state = t.p("state-is-a-file");
    fs::write(&state, "x").unwrap();
    let before = snapshot(&r);
    assert_eq!(enroll(&pilot(&r), &state, Git::system), Err(Refusal::State));
    assert_eq!(snapshot(&r), before);
}

/// The lock directory for `HOME` = `home`.
fn want_lock(home: &Path) -> PathBuf {
    if cfg!(target_os = "macos") {
        home.join("Library/Application Support/agentdog")
    } else {
        home.join(".local/state/agentdog")
    }
}

/// An environment with `HOME`, `AGENTDOG_STATE_DIR` and `XDG_STATE_HOME` set.
fn env_with(home: &Path, state: &Path, xdg: &Path) -> impl Fn(&str) -> Option<OsString> {
    let vars = [
        ("HOME", home.as_os_str().to_owned()),
        ("AGENTDOG_STATE_DIR", state.as_os_str().to_owned()),
        ("XDG_STATE_HOME", xdg.as_os_str().to_owned()),
    ];
    move |k: &str| vars.iter().find(|(n, _)| *n == k).map(|(_, v)| v.clone())
}

/// #9: the one-repository lock is per user: two state directories (the variable or the
/// XDG one) give the same lock, so the second repository is refused.
#[test]
fn the_lock_is_per_user_not_per_state_dir() {
    let t = Tmp::new("pilot-lock");
    let home = t.p("home");
    let (s1, s2, xdg) = (t.p("s1"), t.p("s2"), t.p("xdg"));
    let e1 = env_with(&home, &s1, &xdg);
    let xdg2 = t.p("xdg2");
    let e2 = env_with(&home, &s2, &xdg2);
    assert_eq!(lock_dir(&e1), Some(want_lock(&home)));
    assert_eq!(lock_dir(&e2), Some(want_lock(&home)));
    let none = |_: &str| -> Option<OsString> { None };
    assert_eq!(lock_dir(&none), None);
    let relative = |k: &str| match k {
        "HOME" => Some(OsString::from("rel")),
        _ => None,
    };
    assert_eq!(lock_dir(&relative), None);
    assert_eq!(run_undo(&none), Err(Refusal::LockDir));

    let Some(git) = system_git("the_lock_is_per_user_not_per_state_dir") else {
        return;
    };
    let (a, b) = (repo(&git, &t, "a"), repo(&git, &t, "b"));
    run_enroll(&pilot(&a), &e1).unwrap();
    let before = snapshot(&b);
    assert_eq!(run_enroll(&pilot(&b), &e2), Err(Refusal::AlreadyEnrolled));
    assert_eq!(snapshot(&b), before);
    assert!(want_lock(&home).join(RECORD_FILE).exists());
    assert!(!s1.exists() && !s2.exists() && !xdg.exists());
    let (v, clean) = run_undo(&e2).unwrap();
    assert!(clean, "{v}");
    assert!(!want_lock(&home).join(RECORD_FILE).exists());
}

/// #9: a failed install rolls back: the mid-install layout goes back to the exact
/// earlier one, a missing prior hook is a named gap, and an enroll whose record write
/// fails leaves the repository as it was and no record.
#[test]
fn a_failed_install_rolls_back_to_the_exact_layout() {
    let t = Tmp::new("pilot-rollback");
    // Mid-install: NEW written, the prior hook moved aside, pre-commit not placed yet.
    let r = bare_hooks(&t, "mid");
    write_exec(&hook_path(&r, HOOK_NAME), "#!/bin/sh\nexit 0\n");
    let before = snapshot(&r);
    fs::rename(hook_path(&r, HOOK_NAME), hook_path(&r, PRIOR)).unwrap();
    fs::write(hook_path(&r, NEW), HOOK).unwrap();
    let out = restore(&dir_fd(&r.join(".git/hooks")), true);
    assert!(out.gaps.is_empty(), "{:?}", out.gaps);
    assert_eq!(
        out.done,
        vec!["partial_hook_removed", "prior_hook_restored"]
    );
    assert_eq!(snapshot(&r), before);

    // The pilot hook is in place but the prior hook it chains is gone.
    let r = bare_hooks(&t, "missing");
    fs::write(hook_path(&r, HOOK_NAME), HOOK).unwrap();
    let out = restore(&dir_fd(&r.join(".git/hooks")), true);
    assert_eq!(out.done, vec!["hook_removed"]);
    assert_eq!(out.gaps, vec!["prior_hook_missing"]);

    let Some(git) = system_git("a_failed_install_rolls_back_to_the_exact_layout") else {
        return;
    };
    let r = repo(&git, &t, "repo");
    write_exec(&hook_path(&r, HOOK_NAME), "#!/bin/sh\nexit 0\n");
    let lock = t.p("lock");
    // The final record write goes through `<record>.tmp`; a directory there fails it
    // after the hook is placed and the prior hook moved.
    fs::create_dir_all(lock.join(format!("{RECORD_FILE}.tmp"))).unwrap();
    let before = snapshot(&r);
    let got = enroll(&pilot(&r), &lock, Git::system);
    assert_eq!(
        got,
        Err(Refusal::Install {
            step: "record",
            gaps: Vec::new()
        })
    );
    assert_eq!(snapshot(&r), before);
    assert!(!lock.join(RECORD_FILE).exists());
}
