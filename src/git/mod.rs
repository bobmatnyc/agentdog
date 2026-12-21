//! Read-only Git queries through the system `git`, at a fixed path, that the repository
//! cannot steer.
//!
//! Why: issue #9 lets the Git pilot run system Git. A repository's own
//! config can name programs (`core.fsmonitor`, hooks, diff and filter drivers, `ssh`) and
//! files outside it (`include.path`, alternates, `commondir`, links), and the environment
//! can redirect Git (`GIT_*`). None of that may make agentdog run another program or read
//! outside the repository.
//! What: `git` comes only from [`CANDIDATES`], and only when it is a root-owned regular
//! file that group and other cannot write; it is never looked up on `PATH`. Before each
//! call, `<repo>/.git` must be a real directory with no link anywhere in it, no
//! `commondir` or `objects/info/alternates` file, and no include, promisor or partial-clone
//! setting in `config` or `config.worktree`. The call runs in its own process group with
//! an empty environment plus [`ENV`], the global options and overrides in `Git::command`,
//! and one of three plumbing commands (HEAD, staged diff, commit diff) with external diff
//! and textconv off and every file diffed as text. It is killed at [`TIMEOUT`] or past
//! [`OUT_MAX`] bytes of stdout. Every failure is a named [`Gap`]; no failure becomes an
//! empty or default result. Of the working tree, Git reads only `.gitattributes` files
//! (for diff attributes); no working-tree file content is read and no filter runs.
//! Limits: only the git binary itself is trust-checked, not its parent directories, which
//! are root-owned system directories on both hosts with one exception:
//! `/Applications/Xcode.app` is owned by the user when Xcode was installed from a `.xip`.
//! Its git then usually fails the owner check; if root owns that binary anyway, the user
//! can still replace it through the user-owned bundle. The checks that keep reads inside the
//! repository run before the call, so a process that can edit the repository while
//! agentdog reads it (an agent that can edit files but not run commands, for one) can race
//! them. The guards that stop Git from running another program are in the call itself
//! (environment and `-c` overrides) and hold under such a race.
//! Test: see `tests.rs`, one test per guard.
// See #9
// #9: the pilot command calls `head`; the diff calls wait for the scan, so only tests call them.
#![cfg_attr(not(test), allow(dead_code))]

use std::ffi::OsString;
use std::fs::File;
use std::io::{ErrorKind, Read};
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Duration;

use crate::explain::{ChildError, run_bounded};

// #9: `agentdog git enroll --pilot` and `agentdog git undo --pilot`.
mod at;
pub mod pilot;
#[cfg(test)]
mod tests;

/// The only places `git` is taken from, tried in order.
///
/// macOS: the Command Line Tools git, then the Xcode one, both called directly.
/// `/usr/bin/git` there is a shim that picks a developer directory from `DEVELOPER_DIR` or
/// `xcode-select`, and asks to install the tools when there are none. Linux: the distro
/// package. Homebrew, `/usr/local` and other user-writable places are never used.
#[cfg(target_os = "macos")]
pub const CANDIDATES: &[&str] = &[
    "/Library/Developer/CommandLineTools/usr/bin/git",
    "/Applications/Xcode.app/Contents/Developer/usr/bin/git",
];
#[cfg(not(target_os = "macos"))]
pub const CANDIDATES: &[&str] = &["/usr/bin/git"];

/// The whole environment `git` gets: no system or global config, no optional locks
/// (so a read never writes the index), no lazy fetch of missing objects, C locale.
pub const ENV: [(&str, &str); 6] = [
    ("GIT_CONFIG_NOSYSTEM", "1"),
    ("GIT_CONFIG_SYSTEM", "/dev/null"),
    ("GIT_CONFIG_GLOBAL", "/dev/null"),
    ("GIT_OPTIONAL_LOCKS", "0"),
    ("GIT_NO_LAZY_FETCH", "1"),
    ("LC_ALL", "C"),
];

/// `-c` values that win over the repository's config: no fsmonitor program, no hooks, no
/// attributes file outside the repository, and no transport (so neither `ssh` nor a remote
/// helper can start).
// #9: a repository's `protocol.<name>.allow` is checked before `protocol.allow`, so each
// transport is closed by name too.
const OVERRIDES: [&str; 10] = [
    "core.fsmonitor=false",
    "core.hooksPath=/dev/null",
    // #9: `core.attributesFile` can name any file on the host.
    "core.attributesFile=/dev/null",
    "protocol.allow=never",
    "protocol.ext.allow=never",
    "protocol.ssh.allow=never",
    "protocol.file.allow=never",
    "protocol.git.allow=never",
    "protocol.http.allow=never",
    "protocol.https.allow=never",
];

/// The commit HEAD names; exit 1 with no output when there is none.
const HEAD_ARGS: [&str; 4] = ["rev-parse", "--verify", "--quiet", "HEAD^{commit}"];

/// Options every diff takes: patch with no context, every file as text, fixed prefixes,
/// no colour, and no external diff, textconv or rename detection.
const DIFF_OPTS: [&str; 10] = [
    "-p",
    "-U0",
    // #9: without it `-diff`, `binary` or `core.bigFileThreshold` turn the patch into
    // "Binary files differ", and the scanner would miss the lines silently.
    "--text",
    "--no-color",
    "--no-ext-diff",
    "--no-textconv",
    "--no-renames",
    "--submodule=short",
    "--src-prefix=a/",
    "--dst-prefix=b/",
];

/// Most bytes of stdout kept from one call.
pub const OUT_MAX: usize = 8 * 1024 * 1024;
/// Wall-clock limit of one call.
pub const TIMEOUT: Duration = Duration::from_secs(10);
/// Most entries the link check walks in a git directory.
const WALK_MAX: usize = 100_000;
/// Largest `config` or `config.worktree` read for the config check.
const CONFIG_MAX: u64 = 1024 * 1024;

/// Why a query gave no result. Each is a named gap, never an empty result.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Gap {
    /// No candidate path holds a file.
    GitMissing,
    /// A candidate exists, but none is a root-owned regular file closed to group and
    /// other writes.
    GitUntrusted,
    /// The path is not absolute, or its `.git` is not a real directory.
    NotARepo,
    /// A link inside the git directory.
    GitDirLink,
    /// The git directory holds more than `WALK_MAX` entries.
    GitDirTooLarge,
    /// The git directory or its config could not be read.
    Unreadable,
    /// The config names an include, which can read a file outside the repository.
    ConfigInclude,
    /// The config names a promisor remote or a partial clone, which can make Git fetch.
    ConfigFetch,
    /// The config is larger than `CONFIG_MAX`.
    ConfigTooLarge,
    /// `commondir` or `objects/info/alternates` points Git outside the repository.
    OutsidePointer,
    /// `git` could not be started.
    Spawn,
    /// The time limit passed; the process group was killed.
    Timeout,
    /// Stdout passed the cap; the process group was killed.
    OutputTooLarge,
    /// `git` exited non-zero, or a signal (`None`) ended it.
    Exit(Option<i32>),
    /// `git` exited 0 with output not in the expected form.
    BadOutput,
}

impl Gap {
    /// Stable reason id.
    pub fn reason(self) -> &'static str {
        match self {
            Gap::GitMissing => "git_missing",
            Gap::GitUntrusted => "git_untrusted",
            Gap::NotARepo => "not_a_repository",
            Gap::GitDirLink => "git_dir_link",
            Gap::GitDirTooLarge => "git_dir_too_large",
            Gap::Unreadable => "git_dir_unreadable",
            Gap::ConfigInclude => "git_config_include",
            Gap::ConfigFetch => "git_config_fetch",
            Gap::ConfigTooLarge => "git_config_too_large",
            Gap::OutsidePointer => "git_outside_pointer",
            Gap::Spawn => "git_spawn_failed",
            Gap::Timeout => "git_timeout",
            Gap::OutputTooLarge => "git_output_too_large",
            Gap::Exit(_) => "git_failed",
            Gap::BadOutput => "git_bad_output",
        }
    }
}

/// A full commit id in the form Git prints: 40 or 64 lowercase hex digits.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ObjectId(String);

impl ObjectId {
    /// `s` as an id, or `None` when it is not one.
    pub fn parse(s: &str) -> Option<ObjectId> {
        let hex = s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'));
        (matches!(s.len(), 40 | 64) && hex).then(|| ObjectId(s.to_string()))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// The system `git` and the limits of each call.
#[derive(Debug)]
pub struct Git {
    program: PathBuf,
    timeout: Duration,
    max_out: usize,
}

impl Git {
    /// The first trusted [`CANDIDATES`] path, with the default limits.
    ///
    /// Test: `missing_or_untrusted_git_is_a_named_gap`.
    pub fn system() -> Result<Git, Gap> {
        Ok(Git {
            program: locate(CANDIDATES)?,
            timeout: TIMEOUT,
            max_out: OUT_MAX,
        })
    }

    /// The commit HEAD names in the repository at `repo`.
    ///
    /// Test: `hostile_repo_config_runs_no_other_program`,
    /// `failed_or_malformed_git_is_a_named_gap`.
    pub fn head(&self, repo: &Path) -> Result<ObjectId, Gap> {
        let out = self.run(repo, &HEAD_ARGS)?;
        let text = out.strip_suffix(b"\n").unwrap_or(&out);
        // #9: the id is taken only from what Git printed, and only in the full form.
        std::str::from_utf8(text)
            .ok()
            .and_then(ObjectId::parse)
            .ok_or(Gap::BadOutput)
    }

    /// The staged changes: the index against HEAD, as a patch with no context.
    ///
    /// Test: `hostile_repo_config_runs_no_other_program`.
    pub fn staged_diff(&self, repo: &Path) -> Result<Vec<u8>, Gap> {
        self.run(repo, &staged_args())
    }

    /// The changes `commit` made against its first parent (all of it for a root commit).
    ///
    /// Test: `hostile_repo_config_runs_no_other_program`.
    pub fn commit_diff(&self, repo: &Path, commit: &ObjectId) -> Result<Vec<u8>, Gap> {
        self.run(repo, &commit_args(commit))
    }

    /// Checks `repo`, then runs one bounded `git` call; stdout on exit 0.
    fn run(&self, repo: &Path, sub: &[&str]) -> Result<Vec<u8>, Gap> {
        let git_dir = preflight(repo)?;
        let cmd = self.command(repo, &git_dir, sub);
        let done = run_bounded(cmd, b"", self.timeout, self.max_out).map_err(|e| match e {
            ChildError::Timeout => Gap::Timeout,
            ChildError::OutputTooLarge => Gap::OutputTooLarge,
            // `Stopped` comes only from a line callback, which `run_bounded` has not.
            ChildError::Spawn(_) | ChildError::Stopped => Gap::Spawn,
        })?;
        // #9: a failed call is a gap even when it printed something.
        if done.code != Some(0) {
            return Err(Gap::Exit(done.code));
        }
        Ok(done.stdout)
    }

    /// The exact call: `<program> --no-pager --no-replace-objects --literal-pathspecs
    /// --git-dir=<repo>/.git --work-tree=<repo> -c <OVERRIDES>... <sub>...`, in `repo`, with
    /// only [`ENV`] set.
    ///
    /// Test: `command_pins_program_argv_env_and_dir`, `git_sees_only_the_fixed_environment`.
    fn command(&self, repo: &Path, git_dir: &Path, sub: &[&str]) -> Command {
        // #9: an absolute path, so `PATH` is never searched.
        let mut cmd = Command::new(&self.program);
        cmd.env_clear().envs(ENV).current_dir(repo);
        cmd.args(["--no-pager", "--no-replace-objects", "--literal-pathspecs"]);
        cmd.arg(joined("--git-dir=", git_dir));
        cmd.arg(joined("--work-tree=", repo));
        for o in OVERRIDES {
            cmd.arg("-c").arg(o);
        }
        cmd.args(sub);
        cmd
    }
}

/// `diff-index --cached <DIFF_OPTS> HEAD --`: plumbing that reads the index and objects,
/// never the working tree.
fn staged_args() -> Vec<&'static str> {
    let mut args = vec!["diff-index", "--cached"];
    args.extend(DIFF_OPTS);
    args.extend(["HEAD", "--"]);
    args
}

/// `diff-tree --root -r --no-commit-id <DIFF_OPTS> <commit> --`.
fn commit_args(commit: &ObjectId) -> Vec<&str> {
    let mut args = vec!["diff-tree", "--root", "-r", "--no-commit-id"];
    args.extend(DIFF_OPTS);
    args.extend([commit.as_str(), "--"]);
    args
}

/// `flag` followed by `path`, kept as OS bytes.
fn joined(flag: &str, path: &Path) -> OsString {
    let mut s = OsString::from(flag);
    s.push(path.as_os_str());
    s
}

/// The first trusted candidate; never a `PATH` lookup and never a default.
///
/// Test: `missing_or_untrusted_git_is_a_named_gap`.
fn locate(candidates: &[&str]) -> Result<PathBuf, Gap> {
    let mut seen = false;
    for c in candidates {
        let p = Path::new(c);
        if !p.is_absolute() {
            continue;
        }
        if let Ok(m) = std::fs::metadata(p) {
            seen = true;
            if trusted(m.uid(), m.mode(), m.is_file()) {
                return Ok(p.to_path_buf());
            }
        }
    }
    // #9: no trusted git is a named gap, never a fallback to `PATH`.
    Err(if seen {
        Gap::GitUntrusted
    } else {
        Gap::GitMissing
    })
}

/// True for an executable regular file owned by root that group and other cannot write.
///
/// Test: `trusted_needs_root_owner_and_no_group_or_other_write`.
fn trusted(uid: u32, mode: u32, is_file: bool) -> bool {
    is_file && uid == 0 && mode & 0o022 == 0 && mode & 0o111 != 0
}

/// `<repo>/.git` when the repository cannot point Git outside itself.
///
/// What: `repo` is absolute; `.git` is a real directory (a `.git` file or link names
/// another one); no entry under it is a link; it has no `commondir` or
/// `objects/info/alternates`; `config` and `config.worktree` are each a regular file of
/// at most `CONFIG_MAX` bytes, or absent, with no include, promisor or partial clone.
/// Test: `repo_pointing_outside_is_a_named_gap`.
fn preflight(repo: &Path) -> Result<PathBuf, Gap> {
    if !repo.is_absolute() {
        return Err(Gap::NotARepo);
    }
    let git_dir = repo.join(".git");
    match std::fs::symlink_metadata(&git_dir) {
        Ok(m) if m.is_dir() => {}
        _ => return Err(Gap::NotARepo),
    }
    walk(&git_dir)?;
    for name in ["commondir", "objects/info/alternates"] {
        match std::fs::symlink_metadata(git_dir.join(name)) {
            Err(e) if e.kind() == ErrorKind::NotFound => {}
            Err(_) => return Err(Gap::Unreadable),
            Ok(_) => return Err(Gap::OutsidePointer),
        }
    }
    // #9: with `extensions.worktreeConfig` Git also reads `config.worktree`.
    for name in ["config", "config.worktree"] {
        check_config(&git_dir.join(name))?;
    }
    Ok(git_dir)
}

/// Fails on the first link under `dir`, or past `WALK_MAX` entries.
fn walk(dir: &Path) -> Result<(), Gap> {
    let mut stack = vec![dir.to_path_buf()];
    let mut seen = 0usize;
    while let Some(d) = stack.pop() {
        for e in std::fs::read_dir(&d).map_err(|_| Gap::Unreadable)? {
            let e = e.map_err(|_| Gap::Unreadable)?;
            seen += 1;
            if seen > WALK_MAX {
                return Err(Gap::GitDirTooLarge);
            }
            let t = e.file_type().map_err(|_| Gap::Unreadable)?;
            // #9: a link can name any file on the host; Git would read through it.
            if t.is_symlink() {
                return Err(Gap::GitDirLink);
            }
            if t.is_dir() {
                stack.push(e.path());
            }
        }
    }
    Ok(())
}

/// Fails when the config names an include, a promisor or a partial clone, or cannot be
/// read; no config is fine.
///
/// What: section and key names match without regard to case and hold no escapes, so any
/// `include`, `promisor` or `partialclone` in the lowered bytes is treated as one; a value
/// that merely contains the word is a gap too, never a pass.
fn check_config(path: &Path) -> Result<(), Gap> {
    match std::fs::symlink_metadata(path) {
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(()),
        Ok(m) if m.is_file() => {}
        _ => return Err(Gap::Unreadable),
    }
    let f = File::open(path).map_err(|_| Gap::Unreadable)?;
    let mut text = Vec::new();
    f.take(CONFIG_MAX + 1)
        .read_to_end(&mut text)
        .map_err(|_| Gap::Unreadable)?;
    if text.len() as u64 > CONFIG_MAX {
        return Err(Gap::ConfigTooLarge);
    }
    text.make_ascii_lowercase();
    // #9: an include can read any file on the host into Git's config.
    if text.windows(7).any(|w| w == b"include") {
        return Err(Gap::ConfigInclude);
    }
    // #9: a promisor remote fetches a missing object on demand, and its URL can be
    // `ext::<command>`; `GIT_NO_LAZY_FETCH` stops that only in Git 2.44 and later.
    if [&b"promisor"[..], b"partialclone"]
        .iter()
        .any(|k| text.windows(k.len()).any(|w| w == *k))
    {
        return Err(Gap::ConfigFetch);
    }
    Ok(())
}
