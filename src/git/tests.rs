//! Tests for `git`, one per guard. A test that needs real Git takes it from
//! `Git::system` and prints why it is skipped when there is none.
// See #9

use super::*;
use std::ffi::OsStr;
use std::fs;
use std::io::Write;
use std::os::unix::fs::{PermissionsExt, symlink};
use std::process::Command;
use std::time::Instant;

/// A scratch directory, removed on drop.
pub(super) struct Tmp(PathBuf);

impl Tmp {
    pub(super) fn new(name: &str) -> Tmp {
        let d = std::env::temp_dir().join(format!("agentdog-git-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&d);
        fs::create_dir_all(&d).unwrap();
        Tmp(d)
    }

    pub(super) fn p(&self, rel: &str) -> PathBuf {
        self.0.join(rel)
    }
}

impl Drop for Tmp {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

/// Writes an executable that this process never holds open for writing.
///
/// Why: #9. A test thread that writes a script and then runs it races every other test
/// thread that forks: a child forked while the write handle is open keeps a copy of it
/// until it calls exec, and running the script in that window fails with ETXTBSY ("Text
/// file busy"), which `run` reports as `Gap::Spawn`. A filtered run on the Linux build host of the git tests
/// failed that way once.
/// What: the body goes to a side file; a child `/bin/cp`, waited for, writes the
/// executable, so the only write handle lived and died in that child; the side file is
/// removed.
pub(super) fn write_exec(path: &Path, body: &str) {
    let name = path.file_name().unwrap().to_string_lossy();
    let side = path.with_file_name(format!(".{name}.body"));
    fs::write(&side, body).unwrap();
    let cp = Command::new("/bin/cp")
        .env_clear()
        .arg(&side)
        .arg(path)
        .status()
        .unwrap();
    assert!(cp.success(), "cp {}", path.display());
    fs::remove_file(&side).unwrap();
    fs::set_permissions(path, fs::Permissions::from_mode(0o755)).unwrap();
}

fn contains(hay: &[u8], needle: &[u8]) -> bool {
    hay.windows(needle.len()).any(|w| w == needle)
}

/// A fake `git` that runs `body`, and an empty repository that passes the preflight.
fn fake(t: &Tmp, body: &str, timeout: Duration, max_out: usize) -> (Git, PathBuf) {
    let program = t.p("fake-git");
    write_exec(&program, body);
    let repo = t.p("repo");
    fs::create_dir_all(repo.join(".git")).unwrap();
    let git = Git {
        program,
        timeout,
        max_out,
    };
    (git, repo)
}

/// The system Git, or `None` with the reason printed.
pub(super) fn system_git(test: &str) -> Option<Git> {
    match Git::system() {
        Ok(g) => Some(g),
        Err(gap) => {
            eprintln!("{test}: skipped, no system git ({})", gap.reason());
            None
        }
    }
}

/// `-c` settings for fixture Git: no background work after the command returns.
///
/// Why: #9. A porcelain `git commit` runs `git maintenance run --auto`, detached since Git
/// 2.49, which can create `.git/objects/maintenance.lock` while a test snapshots the
/// repository. A fixture command leaves nothing running.
pub(super) const NO_BACKGROUND: [&str; 12] = [
    "-c",
    "maintenance.auto=false",
    "-c",
    "maintenance.autoDetach=false",
    "-c",
    "gc.auto=0",
    "-c",
    "gc.autoDetach=false",
    "-c",
    "fetch.writeCommitGraph=false",
    "-c",
    "core.fsmonitor=false",
];

/// Runs the system Git to build a fixture; never the code under test.
pub(super) fn setup(git: &Git, repo: &Path, args: &[&str]) -> Vec<u8> {
    let out = Command::new(&git.program)
        .env_clear()
        .envs(ENV)
        .args(NO_BACKGROUND)
        .args(["-c", "user.name=t", "-c", "user.email=t@example.invalid"])
        .args([
            "-c",
            "commit.gpgsign=false",
            "-c",
            "init.defaultBranch=main",
        ])
        .arg("-C")
        .arg(repo)
        .args(args)
        .output()
        .unwrap();
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(out.status.success(), "setup {args:?}: {err}");
    out.stdout
}

/// A repository with one commit (`a.txt` "one", and a `.gitattributes` that gives every
/// file the `evil` filter and diff driver) and `a.txt` "one two" staged. Returns HEAD.
fn fixture(git: &Git, repo: &Path) -> String {
    fs::create_dir_all(repo).unwrap();
    setup(git, repo, &["init", "-q", "--template="]);
    fs::write(repo.join("a.txt"), "one\n").unwrap();
    fs::write(repo.join(".gitattributes"), "* filter=evil diff=evil\n").unwrap();
    setup(git, repo, &["add", "a.txt", ".gitattributes"]);
    setup(git, repo, &["commit", "-q", "-m", "one"]);
    fs::write(repo.join("a.txt"), "one\ntwo\n").unwrap();
    setup(git, repo, &["add", "a.txt"]);
    let head = setup(git, repo, &["rev-parse", "HEAD"]);
    String::from_utf8(head).unwrap().trim().to_string()
}

fn append(path: &Path, text: &str) {
    let mut f = fs::OpenOptions::new().append(true).open(path).unwrap();
    f.write_all(text.as_bytes()).unwrap();
}

/// #9: git runs from a fixed absolute path with the stated argv, environment and
/// directory.
#[test]
fn command_pins_program_argv_env_and_dir() {
    for c in CANDIDATES {
        assert!(c.starts_with('/') && c.ends_with("/bin/git"), "{c}");
        assert!(*c != "/usr/bin/git" || !cfg!(target_os = "macos"), "{c}");
    }
    let git = Git {
        program: PathBuf::from(CANDIDATES[0]),
        timeout: TIMEOUT,
        max_out: OUT_MAX,
    };
    let repo = Path::new("/r");
    let head = git.command(repo, &repo.join(".git"), &HEAD_ARGS);
    assert_eq!(head.get_program(), OsStr::new(CANDIDATES[0]));
    assert_eq!(head.get_current_dir(), Some(repo));
    let global = [
        "--no-pager",
        "--no-replace-objects",
        "--literal-pathspecs",
        "--git-dir=/r/.git",
        "--work-tree=/r",
        "-c",
        "core.fsmonitor=false",
        "-c",
        "core.hooksPath=/dev/null",
        "-c",
        "core.attributesFile=/dev/null",
        "-c",
        "protocol.allow=never",
        "-c",
        "protocol.ext.allow=never",
        "-c",
        "protocol.ssh.allow=never",
        "-c",
        "protocol.file.allow=never",
        "-c",
        "protocol.git.allow=never",
        "-c",
        "protocol.http.allow=never",
        "-c",
        "protocol.https.allow=never",
    ];
    let diff = "-p -U0 --text --no-color --no-ext-diff --no-textconv --no-renames --submodule=short \
                --src-prefix=a/ --dst-prefix=b/";
    let id = ObjectId::parse(&"ab".repeat(20)).unwrap();
    let cases = [
        (
            HEAD_ARGS.to_vec(),
            "rev-parse --verify --quiet HEAD^{commit}".to_string(),
        ),
        (staged_args(), format!("diff-index --cached {diff} HEAD --")),
        (
            commit_args(&id),
            format!(
                "diff-tree --root -r --no-commit-id {diff} {} --",
                "ab".repeat(20)
            ),
        ),
    ];
    for (sub, want) in cases {
        let cmd = git.command(repo, &repo.join(".git"), &sub);
        let got: Vec<&OsStr> = cmd.get_args().collect();
        let want: Vec<&OsStr> = global
            .iter()
            .copied()
            .chain(want.split(' '))
            .map(OsStr::new)
            .collect();
        assert_eq!(got, want);
        let mut env: Vec<(&OsStr, Option<&OsStr>)> = cmd.get_envs().collect();
        env.sort();
        let want_env = [
            ("GIT_CONFIG_GLOBAL", "/dev/null"),
            ("GIT_CONFIG_NOSYSTEM", "1"),
            ("GIT_CONFIG_SYSTEM", "/dev/null"),
            ("GIT_NO_LAZY_FETCH", "1"),
            ("GIT_OPTIONAL_LOCKS", "0"),
            ("LC_ALL", "C"),
        ]
        .map(|(k, v)| (OsStr::new(k), Some(OsStr::new(v))));
        assert_eq!(env, want_env);
    }
}

/// #9: no variable of agentdog's own environment reaches git.
#[test]
fn git_sees_only_the_fixed_environment() {
    let t = Tmp::new("env");
    let body = "#!/usr/bin/perl\nprint \"$_=$ENV{$_}\\n\" for sort keys %ENV;\n";
    let (git, repo) = fake(&t, body, Duration::from_secs(10), 64 * 1024);
    let out = String::from_utf8(git.run(&repo, &HEAD_ARGS).unwrap()).unwrap();
    let names: Vec<&str> = out
        .lines()
        .filter_map(|l| l.split_once('='))
        .map(|(k, _)| k)
        .collect();
    for (k, v) in ENV {
        assert!(out.lines().any(|l| l == format!("{k}={v}")), "{k} missing");
    }
    let mut outside = 0;
    for (k, _) in std::env::vars_os() {
        let k = k.to_string_lossy().into_owned();
        if ENV.iter().any(|(e, _)| *e == k) {
            continue;
        }
        outside += 1;
        assert!(!names.contains(&k.as_str()), "{k} reached git");
    }
    assert!(outside > 0, "the test process has no variable to leak");
}

/// #9: a repository whose config and hooks name a marker program for every hook Git
/// offers runs nothing, and the three queries still give the right answers.
#[test]
fn hostile_repo_config_runs_no_other_program() {
    let Some(git) = system_git("hostile_repo_config_runs_no_other_program") else {
        return;
    };
    let t = Tmp::new("hostile");
    let repo = t.p("repo");
    let want = fixture(&git, &repo);
    let marker = t.p("marker.sh");
    let ran = t.p("ran");
    let script = format!("#!/bin/sh\necho \"$0 $*\" >> '{}'\nexit 0\n", ran.display());
    write_exec(&marker, &script);
    let hookdir = t.p("hookdir");
    fs::create_dir_all(&hookdir).unwrap();
    fs::create_dir_all(repo.join(".git/hooks")).unwrap();
    let hooks = [
        "pre-commit",
        "post-index-change",
        "reference-transaction",
        "fsmonitor-watchman",
        "post-checkout",
    ];
    for h in hooks {
        // #9: written like the marker, never copied in-process (see `write_exec`).
        write_exec(&hookdir.join(h), &script);
        write_exec(&repo.join(".git/hooks").join(h), &script);
    }
    let m = marker.display();
    let hostile = format!(
        "[core]\n\tfsmonitor = {m}\n\thooksPath = {}\n\tsshCommand = {m}\n\tpager = {m}\n\
         \taskPass = {m}\n\talternateRefsCommand = {m}\n\
         [diff]\n\texternal = {m}\n\
         [diff \"evil\"]\n\ttextconv = {m}\n\tcommand = {m}\n\
         [filter \"evil\"]\n\tclean = {m}\n\tsmudge = {m}\n\tprocess = {m}\n\
         [gpg]\n\tprogram = {m}\n[credential]\n\thelper = !{m}\n[log]\n\tshowSignature = true\n",
        hookdir.display()
    );
    append(&repo.join(".git/config"), &hostile);

    let head = git.head(&repo);
    assert_eq!(head.as_ref().map(ObjectId::as_str), Ok(want.as_str()));
    let staged = git.staged_diff(&repo).unwrap();
    assert!(contains(&staged, b"+++ b/a.txt\n"), "{staged:?}");
    assert!(contains(&staged, b"\n+two\n"), "{staged:?}");
    let commit = git.commit_diff(&repo, &head.unwrap()).unwrap();
    assert!(contains(&commit, b"+++ b/a.txt\n"), "{commit:?}");
    assert!(contains(&commit, b"\n+one\n"), "{commit:?}");
    let log = fs::read_to_string(&ran).unwrap_or_default();
    assert!(!ran.exists(), "a repository program ran: {log}");

    // The fixture is live: porcelain Git in the same repository runs the marker.
    let _ = Command::new(&git.program)
        .env_clear()
        .envs(ENV)
        .arg("-C")
        .arg(&repo)
        .args(["diff", "--cached"])
        .output()
        .unwrap();
    assert!(
        ran.exists(),
        "porcelain git did not run the marker; the fixture is inert"
    );
}

/// #9: a repository that points Git at files outside itself is a named gap, and git is
/// not run.
#[test]
fn repo_pointing_outside_is_a_named_gap() {
    let Some(git) = system_git("repo_pointing_outside_is_a_named_gap") else {
        return;
    };
    let t = Tmp::new("outside");
    let other = t.p("other");
    fixture(&git, &other);
    let packed = t.p("outside-packed-refs");
    fs::write(&packed, "# pack-refs with: peeled fully-peeled sorted \n").unwrap();
    type Make = fn(&Path, &Path, &Path);
    let rows: [(&str, Make, Gap); 7] = [
        (
            "include",
            |g, _, _| {
                append(
                    &g.join("config"),
                    "[include]\n\tpath = /nonexistent/a.inc\n",
                )
            },
            Gap::ConfigInclude,
        ),
        (
            "includeIf",
            |g, _, _| {
                let text = "[IncludeIf \"gitdir:/\"]\n\tpath = /nonexistent/a.inc\n";
                append(&g.join("config"), text)
            },
            Gap::ConfigInclude,
        ),
        (
            "alternates",
            |g, o, _| {
                fs::create_dir_all(g.join("objects/info")).unwrap();
                let line = format!("{}\n", o.join(".git/objects").display());
                fs::write(g.join("objects/info/alternates"), line).unwrap();
            },
            Gap::OutsidePointer,
        ),
        (
            "commondir",
            |g, o, _| {
                fs::write(
                    g.join("commondir"),
                    format!("{}\n", o.join(".git").display()),
                )
                .unwrap()
            },
            Gap::OutsidePointer,
        ),
        (
            "link",
            |g, _, x| symlink(x, g.join("packed-refs")).unwrap(),
            Gap::GitDirLink,
        ),
        // #9: Git reads `config.worktree`, and its includes, under `worktreeConfig`.
        (
            "worktree",
            |g, _, _| {
                append(&g.join("config"), "[extensions]\n\tworktreeConfig = true\n");
                let text = "[include]\n\tpath = /nonexistent/a.inc\n";
                fs::write(g.join("config.worktree"), text).unwrap();
            },
            Gap::ConfigInclude,
        ),
        // #9: a promisor remote with an `ext::` URL would run a command on a lazy fetch.
        (
            "promisor",
            |g, _, _| {
                let text = "[remote \"origin\"]\n\turl = ext::/nonexistent/agentdog-x\n\
                            \tpromisor = true\n[extensions]\n\tpartialClone = origin\n";
                append(&g.join("config"), text);
            },
            Gap::ConfigFetch,
        ),
    ];
    for (name, make, gap) in rows {
        let repo = t.p(name);
        fixture(&git, &repo);
        make(&repo.join(".git"), &other, &packed);
        assert_eq!(git.head(&repo), Err(gap), "{name}");
    }
    // `.git` as a link or a file names another repository's git directory.
    let linked = t.p("dotgit-link");
    fs::create_dir_all(&linked).unwrap();
    symlink(other.join(".git"), linked.join(".git")).unwrap();
    assert_eq!(git.head(&linked), Err(Gap::NotARepo), ".git link");
    let filed = t.p("dotgit-file");
    fs::create_dir_all(&filed).unwrap();
    let pointer = format!("gitdir: {}\n", other.join(".git").display());
    fs::write(filed.join(".git"), pointer).unwrap();
    assert_eq!(git.head(&filed), Err(Gap::NotARepo), ".git file");
    assert_eq!(git.head(Path::new("other")), Err(Gap::NotARepo), "relative");
    // The base fixture passes, so each gap above is the row's own doing.
    assert!(git.head(&other).is_ok());
}

/// #9: no trusted git at the fixed paths is a named gap, never a `PATH` lookup.
#[test]
fn missing_or_untrusted_git_is_a_named_gap() {
    assert_eq!(locate(&["/nonexistent/agentdog-git"]), Err(Gap::GitMissing));
    assert_eq!(locate(&["git"]), Err(Gap::GitMissing));
    let t = Tmp::new("untrusted");
    let own = t.p("git");
    write_exec(&own, "#!/bin/sh\nexit 0\n");
    // SAFETY: a getter with no arguments.
    if unsafe { libc::geteuid() } == 0 {
        eprintln!("missing_or_untrusted_git_is_a_named_gap: untrusted row skipped as root");
    } else {
        assert_eq!(locate(&[own.to_str().unwrap()]), Err(Gap::GitUntrusted));
    }
    // A program gone at call time is a gap too.
    let (mut git, repo) = fake(&t, "#!/bin/sh\nexit 0\n", Duration::from_secs(5), 64);
    git.program = t.p("gone");
    assert_eq!(git.head(&repo), Err(Gap::Spawn));
}

/// #9: only a root-owned executable regular file closed to group and other writes.
#[test]
fn trusted_needs_root_owner_and_no_group_or_other_write() {
    let rows = [
        (0, 0o100755, true, true),
        (0, 0o100555, true, true),
        (501, 0o100755, true, false),
        (0, 0o100775, true, false),
        (0, 0o100757, true, false),
        (0, 0o100644, true, false),
        (0, 0o040755, false, false),
    ];
    for (uid, mode, file, want) in rows {
        assert_eq!(trusted(uid, mode, file), want, "{uid} {mode:o} {file}");
    }
}

/// #9: a git that runs past the limit is killed and named.
#[test]
fn slow_git_is_killed_at_the_limit() {
    let t = Tmp::new("slow");
    let body = "#!/bin/sh\nexec /bin/sleep 5\n";
    let (git, repo) = fake(&t, body, Duration::from_millis(300), 1024);
    let start = Instant::now();
    assert_eq!(git.head(&repo), Err(Gap::Timeout));
    assert!(
        start.elapsed() < Duration::from_secs(3),
        "{:?}",
        start.elapsed()
    );
}

/// #9: output past the cap is a named gap, not a truncated result.
#[test]
fn output_past_the_cap_is_a_named_gap() {
    let t = Tmp::new("cap");
    let body = "#!/bin/sh\nexec /usr/bin/head -c 65536 /dev/zero\n";
    let (git, repo) = fake(&t, body, Duration::from_secs(10), 1024);
    assert_eq!(git.run(&repo, &HEAD_ARGS), Err(Gap::OutputTooLarge));
}

/// #9: attributes that mark every file binary (`-diff`, `binary`, `core.bigFileThreshold`)
/// do not turn the changed lines into "Binary files differ".
#[test]
fn binary_attributes_do_not_hide_changed_lines() {
    let Some(git) = system_git("binary_attributes_do_not_hide_changed_lines") else {
        return;
    };
    let t = Tmp::new("binary");
    let repo = t.p("repo");
    let head = fixture(&git, &repo);
    fs::write(repo.join(".gitattributes"), "* -diff\n").unwrap();
    fs::create_dir_all(repo.join(".git/info")).unwrap();
    fs::write(repo.join(".git/info/attributes"), "* binary\n").unwrap();
    append(
        &repo.join(".git/config"),
        "[core]\n\tbigFileThreshold = 1\n",
    );
    let staged = git.staged_diff(&repo).unwrap();
    assert!(
        contains(&staged, b"\n+two\n"),
        "{}",
        String::from_utf8_lossy(&staged)
    );
    let commit = git.commit_diff(&repo, &ObjectId::parse(&head).unwrap());
    let commit = commit.unwrap();
    assert!(
        contains(&commit, b"\n+one\n"),
        "{}",
        String::from_utf8_lossy(&commit)
    );
}

/// #9: a failed exit, a signal, or output not in the expected form is a named gap, even
/// when git printed a valid id first.
#[test]
fn failed_or_malformed_git_is_a_named_gap() {
    let id = "0123456789abcdef0123456789abcdef01234567";
    let rows: [(String, Result<&str, Gap>); 5] = [
        (format!("echo {id}\nexit 128"), Err(Gap::Exit(Some(128)))),
        (format!("echo {id}\nkill -9 $$"), Err(Gap::Exit(None))),
        ("echo notanid".to_string(), Err(Gap::BadOutput)),
        (format!("echo {}", id.to_uppercase()), Err(Gap::BadOutput)),
        (format!("echo {id}"), Ok(id)),
    ];
    for (i, (body, want)) in rows.into_iter().enumerate() {
        let t = Tmp::new(&format!("exit{i}"));
        let script = format!("#!/bin/sh\n{body}\n");
        let (git, repo) = fake(&t, &script, Duration::from_secs(5), 1024);
        let got = git.head(&repo);
        assert_eq!(
            got.as_ref().map(ObjectId::as_str),
            want.as_ref().copied(),
            "{body}"
        );
    }
}
