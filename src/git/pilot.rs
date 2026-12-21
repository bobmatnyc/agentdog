//! The one-repository Git pilot: `agentdog git enroll --pilot` and `agentdog git undo
//! --pilot`.
//!
//! Why: issue #9. The owner allowed one operator command that enrolls exactly one
//! repository for the pilot, marked pilot only, with an undo that puts the repository and
//! agentdog's state back as they were. Enrolling outside the pilot (the general feature)
//! stays behind the settings unlock, which this build does not have.
//! What: `enroll` refuses without `--pilot`, checks the repository with the fixed-path
//! Git call (`Git::head`), and refuses a repository whose config sets `core.hooksPath`
//! (the hook would never run). It then creates the record [`RECORD_FILE`] in the state
//! directory exclusively, so a second repository is refused, and installs [`HOOK`] as
//! `.git/hooks/pre-commit`. An existing hook is renamed to [`PRIOR`], never rewritten,
//! and [`HOOK`] hands over to it, so its decision stands. `undo` removes a hook only while
//! its bytes are still [`HOOK`], renames the prior hook back, and removes the record last;
//! anything else it finds is a named gap and is left in place. Every file operation in the
//! repository goes through directory handles opened without following links, and no
//! rename replaces an existing name.
//! Limits: the scan is not built, so the hook only runs the prior hook (`scan_not_built`).
//! Between renaming the prior hook away and renaming [`HOOK`] in, a commit in another
//! process runs no pre-commit hook. A `core.hooksPath` in the user's global config is not
//! read and also skips the hook.
//! Test: see `pilot_tests.rs`, one test per guard.
// See #9

use std::fs::{File, OpenOptions};
use std::io::{self, ErrorKind, Read, Write};
use std::os::fd::OwnedFd;
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};

use serde_json::{Value, json};

use super::at::{
    Entry, exists, inspect, open_dir_at, rename_noreplace, sync, unlink_same, write_new,
};
use super::{Gap, Git};
use crate::sha256::Sha256;
use crate::state;

#[cfg(test)]
#[path = "pilot_tests.rs"]
mod tests;

/// The pilot record in the state directory.
const RECORD_FILE: &str = "git-pilot.json";
/// The hook Git runs before a commit.
const HOOK_NAME: &str = "pre-commit";
/// The name an existing `pre-commit` moves to while the pilot hook is installed.
const PRIOR: &str = "pre-commit.agentdog-prior";
/// The pilot hook while it is being written.
const NEW: &str = "pre-commit.agentdog-new";
/// The line that marks a file as the pilot hook.
const MARKER: &str = "# agentdog git pilot hook";
/// Shown in the record and every report.
const PILOT_NOTE: &str = "pilot only: one repository; enrolling more needs the settings \
                              unlock, which this build does not have";
/// Largest `config` read for the `core.hooksPath` check.
const CONFIG_MAX: usize = 1024 * 1024;
/// Largest record read by `undo`.
const RECORD_MAX: u64 = 64 * 1024;

/// The pilot hook. It never rejects a commit itself; it runs the prior hook, if Git would
/// have run it (executable), with the same arguments and input, so that hook decides.
// #9: shell built-ins only, so it works with the empty `PATH` Git may pass.
const HOOK: &str = "#!/bin/sh
# agentdog git pilot hook (issue #9). PILOT ONLY: one repository, warn-only.
# It never rejects a commit itself. The scan is not built yet, so it only runs
# the hook that was here before, if any; that hook's decision stands.
# Remove it with: agentdog git undo --pilot
prior=\"${0%/*}/pre-commit.agentdog-prior\"
if [ -x \"$prior\" ]; then
\texec \"$prior\" \"$@\"
fi
exit 0
";

/// `git enroll` options.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Options {
    /// `--pilot` was given.
    pub pilot: bool,
    pub repo: PathBuf,
    pub state_dir: Option<PathBuf>,
}

/// `git undo` options; `--pilot` is required to parse.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct UndoOptions {
    pub state_dir: Option<PathBuf>,
}

/// Parses the words after `git enroll`; exactly one `--repo` is required.
///
/// Test: `parse_needs_one_explicit_repo`.
pub fn parse_enroll(args: &[String]) -> Result<Options, ()> {
    let mut o = Options::default();
    let mut repo = None;
    let mut it = args.iter();
    while let Some(flag) = it.next() {
        match flag.as_str() {
            "--pilot" if !o.pilot => o.pilot = true,
            // #9: one repository; a second `--repo` is a usage error, never the last wins.
            "--repo" if repo.is_none() => {
                repo = Some(PathBuf::from(
                    it.next().filter(|v| !v.is_empty()).ok_or(())?,
                ));
            }
            "--state-dir" if o.state_dir.is_none() => {
                o.state_dir = Some(PathBuf::from(
                    it.next().filter(|v| !v.is_empty()).ok_or(())?,
                ));
            }
            _ => return Err(()),
        }
    }
    o.repo = repo.ok_or(())?;
    Ok(o)
}

/// Parses the words after `git undo`; `--pilot` is required.
///
/// Test: `parse_needs_one_explicit_repo`.
pub fn parse_undo(args: &[String]) -> Result<UndoOptions, ()> {
    let mut o = UndoOptions::default();
    let mut pilot = false;
    let mut it = args.iter();
    while let Some(flag) = it.next() {
        match flag.as_str() {
            "--pilot" if !pilot => pilot = true,
            "--state-dir" if o.state_dir.is_none() => {
                o.state_dir = Some(PathBuf::from(
                    it.next().filter(|v| !v.is_empty()).ok_or(())?,
                ));
            }
            _ => return Err(()),
        }
    }
    if !pilot {
        return Err(());
    }
    Ok(o)
}

/// Why `enroll` did nothing (or rolled back). Each is named; none is a silent success.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Refusal {
    /// Not `--pilot`: the general feature needs the settings unlock.
    UnlockRequired,
    /// A pilot record exists: one repository only.
    AlreadyEnrolled,
    /// The repository path is missing, not a directory, or not UTF-8.
    RepoPath,
    /// The fixed-path Git call gave a gap.
    Git(Gap),
    /// `config` or `config.worktree` names `core.hooksPath`; the hook would not run.
    HooksPathSet,
    /// `.git/hooks` is missing.
    HooksDirMissing,
    /// `.git` or `.git/hooks` is a link or not a directory.
    HooksDirNotDir,
    /// `pre-commit` is a link, a directory or another non-regular file.
    HookNotRegular,
    /// `pre-commit` already holds the pilot hook.
    HookAlreadyInstalled,
    /// A name the pilot needs (`PRIOR`, `NEW`) already exists.
    NameTaken(&'static str),
    /// The state directory or the record could not be written or read.
    State,
    /// A write in the repository failed at `step`; the rollback left `gaps`.
    Install {
        step: &'static str,
        gaps: Vec<&'static str>,
    },
}

impl Refusal {
    /// Stable reason id.
    pub fn reason(&self) -> &'static str {
        match self {
            Refusal::UnlockRequired => "unlock_required",
            Refusal::AlreadyEnrolled => "pilot_already_enrolled",
            Refusal::RepoPath => "repo_path_invalid",
            Refusal::Git(g) => g.reason(),
            Refusal::HooksPathSet => "hooks_path_set",
            Refusal::HooksDirMissing => "hooks_dir_missing",
            Refusal::HooksDirNotDir => "hooks_dir_not_a_directory",
            Refusal::HookNotRegular => "hook_not_regular",
            Refusal::HookAlreadyInstalled => "hook_already_installed",
            Refusal::NameTaken(_) => "hook_name_taken",
            Refusal::State => "state_unavailable",
            Refusal::Install { .. } => "install_failed",
        }
    }

    /// One line for stderr.
    pub fn message(&self) -> String {
        let why = match self {
            Refusal::UnlockRequired => "enrolling outside the pilot needs the settings unlock, \
                                        which this build does not have; the one-repository \
                                        pilot needs --pilot"
                .to_string(),
            Refusal::AlreadyEnrolled => {
                "a repository is already enrolled in the pilot; run `agentdog git undo --pilot` \
                 first"
                    .to_string()
            }
            Refusal::NameTaken(n) => format!("{n} already exists in the hooks directory"),
            Refusal::Install { step, gaps } => {
                format!("{step} failed; rollback gaps: {}", gaps_text(gaps))
            }
            _ => "nothing was changed".to_string(),
        };
        format!("pilot only: refused ({}): {why}", self.reason())
    }
}

fn gaps_text(gaps: &[&str]) -> String {
    if gaps.is_empty() {
        "none".to_string()
    } else {
        gaps.join(", ")
    }
}

/// `enroll` with the state directory and Git resolved the default way.
pub fn run_enroll(o: &Options) -> Result<Value, Refusal> {
    let dir = state::resolve_dir(o.state_dir.as_deref()).ok_or(Refusal::State)?;
    enroll(o, &dir, Git::system)
}

/// `undo` with the state directory resolved the default way.
pub fn run_undo(o: &UndoOptions) -> Result<(Value, bool), Refusal> {
    let dir = state::resolve_dir(o.state_dir.as_deref()).ok_or(Refusal::State)?;
    undo(&dir)
}

/// Enrolls `o.repo` for the pilot; returns the report.
///
/// What: nothing is written before every check passes; the record is created before the
/// first write in the repository and marked `enrolled` after the last; a failed write
/// rolls back with [`restore`].
/// Test: `pilot_enroll_installs_one_marked_hook_and_record`,
/// `general_enroll_refuses_without_the_unlock`, `a_second_repository_is_refused`.
pub fn enroll(
    o: &Options,
    state_dir: &Path,
    git: impl FnOnce() -> Result<Git, Gap>,
) -> Result<Value, Refusal> {
    // #9: outside the pilot, enrolling needs the settings unlock, which this build lacks.
    if !o.pilot {
        return Err(Refusal::UnlockRequired);
    }
    let repo = std::fs::canonicalize(&o.repo).map_err(|_| Refusal::RepoPath)?;
    let repo_text = repo.to_str().ok_or(Refusal::RepoPath)?.to_string();
    // #9: the merged fixed-path call; its preflight refuses links and outside pointers.
    let head = git().and_then(|g| g.head(&repo)).map_err(Refusal::Git)?;
    let (git_dir, hooks) = open_hooks(&repo)?;
    check_hooks_path(&git_dir)?;
    let chained = check_hooks(&hooks)?;

    let at = crate::time::rfc3339(std::time::SystemTime::now());
    let rec = |state: &str| {
        json!({
            "pilot_only": true,
            "note": PILOT_NOTE,
            "state": state,
            "repo": repo_text,
            "alias": repo.file_name().map(|n| n.to_string_lossy().into_owned()),
            "head_at_enroll": head.as_str(),
            "enrolled_at": at,
            "hook": {
                "name": HOOK_NAME,
                "sha256": digest(HOOK.as_bytes()),
                "prior": chained.then_some(PRIOR),
            },
            "scan": "not_built",
        })
    };
    create_record(state_dir, &rec("installing"))?;
    let record = state_dir.join(RECORD_FILE);
    let installed = install(&hooks, chained).and_then(|()| {
        let bytes = serde_json::to_vec_pretty(&rec("enrolled")).map_err(|_| "record")?;
        state::write_atomic(&record, &bytes).map_err(|_| "record")
    });
    if let Err(step) = installed {
        let mut out = restore(&hooks, chained);
        let removed = if out.gaps.is_empty() {
            remove_record(state_dir)
        } else {
            Ok(())
        };
        if let Err(g) = removed {
            out.gaps.push(g);
        }
        return Err(Refusal::Install {
            step,
            gaps: out.gaps,
        });
    }
    Ok(json!({
        "pilot_only": true,
        "note": PILOT_NOTE,
        "action": "enroll",
        "status": "enrolled",
        "repo": repo_text,
        "hook": HOOK_NAME,
        "prior_hook_chained": chained,
        "gaps": ["scan_not_built"],
        "undo": "agentdog git undo --pilot",
    }))
}

/// Undoes the pilot; returns the report and whether nothing is left to undo.
///
/// What: no record is `not_enrolled` and clean. Otherwise [`restore`] runs in the
/// recorded repository, and the record is removed only when it left no gap.
/// Test: `enroll_then_undo_is_byte_identical`, `undo_is_idempotent_and_finishes_a_stopped_undo`,
/// `undo_leaves_what_changed_and_names_it`.
pub fn undo(state_dir: &Path) -> Result<(Value, bool), Refusal> {
    let mut text = Vec::new();
    match File::open(state_dir.join(RECORD_FILE)) {
        Err(e) if e.kind() == ErrorKind::NotFound => {
            let v = json!({"pilot_only": true, "action": "undo", "status": "not_enrolled",
                           "done": [], "gaps": []});
            return Ok((v, true));
        }
        Err(_) => return Err(Refusal::State),
        Ok(f) => {
            f.take(RECORD_MAX)
                .read_to_end(&mut text)
                .map_err(|_| Refusal::State)?;
        }
    }
    let rec: Value = serde_json::from_slice(&text).map_err(|_| Refusal::State)?;
    let repo = rec["repo"].as_str().ok_or(Refusal::State)?;
    let hook_sha = rec["hook"]["sha256"].as_str().ok_or(Refusal::State)?;
    let chained = match &rec["hook"]["prior"] {
        Value::Null => false,
        Value::String(p) if p == PRIOR => true,
        _ => return Err(Refusal::State),
    };
    let mut out = Outcome::default();
    if hook_sha != digest(HOOK.as_bytes()) {
        // #9: another build's hook; its bytes cannot be checked here, so nothing is removed.
        out.gaps.push("hook_version_differs");
    } else {
        match open_hooks(Path::new(repo)) {
            Ok((_, hooks)) => out = restore(&hooks, chained),
            Err(Refusal::RepoPath) => out.gaps.push("repo_unavailable"),
            Err(_) => out.gaps.push("hooks_dir_changed"),
        }
    }
    // #9: the record goes last, and only when the repository is back as it was.
    let removed = if out.gaps.is_empty() {
        remove_record(state_dir)
    } else {
        Ok(())
    };
    if let Err(g) = removed {
        out.gaps.push(g);
    }
    let clean = out.gaps.is_empty();
    let v = json!({
        "pilot_only": true,
        "action": "undo",
        "status": if clean { "restored" } else { "incomplete" },
        "repo": repo,
        "done": out.done,
        "gaps": out.gaps,
    });
    Ok((v, clean))
}

/// What [`restore`] did and what it left.
#[derive(Debug, Default, PartialEq, Eq)]
struct Outcome {
    done: Vec<&'static str>,
    gaps: Vec<&'static str>,
}

/// Puts the hooks directory back as it was before `install`.
///
/// What: a leftover [`NEW`] that is a prefix of [`HOOK`] is removed; `pre-commit` is
/// removed only when it is a regular file holding exactly [`HOOK`]; [`PRIOR`] is renamed
/// back only when `pre-commit` is gone, and never over an existing name. Anything else
/// is a gap and stays where it is. Running it again after it finished does nothing.
/// Test: `undo_is_idempotent_and_finishes_a_stopped_undo`, `undo_leaves_what_changed_and_names_it`.
fn restore(hooks: &OwnedFd, chained: bool) -> Outcome {
    let mut o = Outcome::default();
    let hook = HOOK.as_bytes();
    match inspect(hooks, NEW, hook.len()) {
        Ok(Entry::Absent) => {}
        // #9: an enroll stopped mid-write leaves a prefix of the hook; anything else is not ours.
        Ok(Entry::File(b, id)) if hook.starts_with(&b) => {
            remove_same(hooks, NEW, id, "partial_hook_removed", &mut o);
        }
        Ok(_) => o.gaps.push("new_hook_changed"),
        Err(_) => o.gaps.push("hooks_dir_unreadable"),
    }
    let ours_gone = match inspect(hooks, HOOK_NAME, hook.len()) {
        Ok(Entry::Absent) => true,
        // #9: only the exact bytes agentdog wrote are removed.
        Ok(Entry::File(b, id)) if b == hook => {
            remove_same(hooks, HOOK_NAME, id, "hook_removed", &mut o)
        }
        // The prior hook is back already (an earlier undo stopped before the record).
        Ok(Entry::File(..)) if chained && exists(hooks, PRIOR).ok() == Some(false) => true,
        Ok(Entry::File(..)) => {
            o.gaps.push("hook_changed");
            false
        }
        Ok(Entry::Other) => {
            o.gaps.push("hook_not_regular");
            false
        }
        Err(_) => {
            o.gaps.push("hooks_dir_unreadable");
            false
        }
    };
    if chained && ours_gone {
        match exists(hooks, PRIOR) {
            Ok(true) => match rename_noreplace(hooks, PRIOR, HOOK_NAME) {
                Ok(()) => o.done.push("prior_hook_restored"),
                Err(e) if e.kind() == ErrorKind::AlreadyExists => o.gaps.push("prior_hook_blocked"),
                Err(_) => o.gaps.push("prior_hook_rename_failed"),
            },
            Ok(false) if exists(hooks, HOOK_NAME).ok() != Some(true) => {
                o.gaps.push("prior_hook_missing");
            }
            Ok(false) => {}
            Err(_) => o.gaps.push("hooks_dir_unreadable"),
        }
    }
    if !o.done.is_empty() && sync(hooks).is_err() {
        o.gaps.push("hooks_dir_sync_failed");
    }
    o
}

/// Removes `name` when it is still the file `id` names; false (and a gap) otherwise.
fn remove_same(
    dir: &OwnedFd,
    name: &str,
    id: (u64, u64),
    done: &'static str,
    o: &mut Outcome,
) -> bool {
    match unlink_same(dir, name, id) {
        Ok(true) => {
            o.done.push(done);
            true
        }
        Ok(false) => {
            o.gaps.push("hook_changed");
            false
        }
        Err(_) => {
            o.gaps.push("hook_remove_failed");
            false
        }
    }
}

/// Writes [`NEW`], moves an existing hook to [`PRIOR`], then moves [`NEW`] to
/// `pre-commit`; `Err` names the step that failed.
fn install(hooks: &OwnedFd, chained: bool) -> Result<(), &'static str> {
    write_new(hooks, NEW, HOOK.as_bytes()).map_err(|_| "write_hook")?;
    if chained {
        rename_noreplace(hooks, HOOK_NAME, PRIOR).map_err(|_| "move_prior_hook")?;
    }
    rename_noreplace(hooks, NEW, HOOK_NAME).map_err(|_| "place_hook")?;
    sync(hooks).map_err(|_| "sync_hooks_dir")
}

/// The repository's `.git` and `.git/hooks`, each opened without following a link.
///
/// Test: `hostile_hooks_are_refused_without_writes`.
fn open_hooks(repo: &Path) -> Result<(OwnedFd, OwnedFd), Refusal> {
    let root = OpenOptions::new()
        .read(true)
        // #9: the canonical path has no link; one there now is not followed.
        .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(repo)
        .map_err(|_| Refusal::RepoPath)?;
    let root = OwnedFd::from(root);
    let git_dir = open_dir_at(&root, ".git").map_err(|e| dir_refusal(&e, Refusal::RepoPath))?;
    let hooks =
        open_dir_at(&git_dir, "hooks").map_err(|e| dir_refusal(&e, Refusal::HooksDirMissing))?;
    Ok((git_dir, hooks))
}

fn dir_refusal(e: &io::Error, missing: Refusal) -> Refusal {
    if e.kind() == ErrorKind::NotFound {
        missing
    } else {
        Refusal::HooksDirNotDir
    }
}

/// Refuses when `config` or `config.worktree` mentions `hookspath` in any case.
fn check_hooks_path(git_dir: &OwnedFd) -> Result<(), Refusal> {
    for name in ["config", "config.worktree"] {
        match inspect(git_dir, name, CONFIG_MAX) {
            Ok(Entry::Absent) => {}
            Ok(Entry::File(mut b, _)) if b.len() <= CONFIG_MAX => {
                b.make_ascii_lowercase();
                // #9: Git would run the hooks from there, never the one installed here.
                if b.windows(9).any(|w| w == b"hookspath") {
                    return Err(Refusal::HooksPathSet);
                }
            }
            _ => return Err(Refusal::Git(Gap::Unreadable)),
        }
    }
    Ok(())
}

/// Whether an existing hook will be chained; refuses names the pilot cannot use.
///
/// Test: `hostile_hooks_are_refused_without_writes`.
fn check_hooks(hooks: &OwnedFd) -> Result<bool, Refusal> {
    let chained = match inspect(hooks, HOOK_NAME, CONFIG_MAX) {
        Ok(Entry::Absent) => false,
        Ok(Entry::File(b, _)) => {
            // #9: chaining the pilot hook to itself would loop on every commit.
            if b.windows(MARKER.len()).any(|w| w == MARKER.as_bytes()) {
                return Err(Refusal::HookAlreadyInstalled);
            }
            true
        }
        Ok(Entry::Other) => return Err(Refusal::HookNotRegular),
        Err(_) => return Err(Refusal::HooksDirNotDir),
    };
    for name in [PRIOR, NEW] {
        match exists(hooks, name) {
            Ok(false) => {}
            // #9: an existing name is never replaced or removed.
            Ok(true) => return Err(Refusal::NameTaken(name)),
            Err(_) => return Err(Refusal::HooksDirNotDir),
        }
    }
    Ok(chained)
}

/// Creates the record exclusively (mode 0600); an existing record is `AlreadyEnrolled`.
fn create_record(dir: &Path, rec: &Value) -> Result<(), Refusal> {
    let bytes = serde_json::to_vec_pretty(rec).map_err(|_| Refusal::State)?;
    state::ensure_private_dir(dir).map_err(|_| Refusal::State)?;
    let path = dir.join(RECORD_FILE);
    // #9: `create_new` is the one-repository lock: a second enroll cannot pass it.
    let mut f = match OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(&path)
    {
        Ok(f) => f,
        Err(e) if e.kind() == ErrorKind::AlreadyExists => return Err(Refusal::AlreadyEnrolled),
        Err(_) => return Err(Refusal::State),
    };
    let written = f.write_all(&bytes).and_then(|()| f.sync_all());
    drop(f);
    if written.and_then(|()| state::sync_dir(dir)).is_err() {
        let _ = std::fs::remove_file(&path);
        return Err(Refusal::State);
    }
    Ok(())
}

/// Removes the record and syncs the directory.
fn remove_record(dir: &Path) -> Result<(), &'static str> {
    match std::fs::remove_file(dir.join(RECORD_FILE)) {
        Ok(()) => state::sync_dir(dir).map_err(|_| "record_remove_failed"),
        Err(e) if e.kind() == ErrorKind::NotFound => Ok(()),
        Err(_) => Err("record_remove_failed"),
    }
}

/// Lowercase hex SHA-256 of `bytes`.
fn digest(bytes: &[u8]) -> String {
    let mut h = Sha256::default();
    h.update(bytes);
    h.finish()
}
