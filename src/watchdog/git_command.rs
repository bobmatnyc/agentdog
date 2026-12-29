//! The git subcommand of a process, as a word from a fixed list (#91).
//!
//! Why: an alert on a runaway git has to say which command it was, but an argument can
//! hold a secret, also before the subcommand (`git -c key=value fetch`).
//! What: [`git_command`] skips git's global options and matches the next word against
//! [`BUILTINS`]. It returns the list's own `&'static str`, never a slice of the
//! arguments, so no argument byte can reach a record. An alias, a script command, an
//! option it does not know, a missing value or unreadable arguments give [`UNKNOWN`].
//! Test: `git_command_is_a_listed_word_or_unknown`, `git_word_list_is_sorted`,
//! `git_markers_reach_no_record`.
// See #91

use super::Proc;
use super::protect::base;

/// Git, but no word from the list.
pub const UNKNOWN: &str = "unknown";

/// `git --list-cmds=builtins` of git 2.54.0, sorted.
#[rustfmt::skip]
pub const BUILTINS: [&str; 147] = [
    "add", "am", "annotate", "apply", "archive", "backfill", "bisect", "blame", "branch",
    "bugreport", "bundle", "cat-file", "check-attr", "check-ignore", "check-mailmap",
    "check-ref-format", "checkout", "checkout--worker", "checkout-index", "cherry",
    "cherry-pick", "clean", "clone", "column", "commit", "commit-graph", "commit-tree",
    "config", "count-objects", "credential", "credential-cache", "credential-cache--daemon",
    "credential-store", "describe", "diagnose", "diff", "diff-files", "diff-index",
    "diff-pairs", "diff-tree", "difftool", "fast-export", "fast-import", "fetch",
    "fetch-pack", "fmt-merge-msg", "for-each-ref", "for-each-repo", "format-patch", "fsck",
    "fsck-objects", "fsmonitor--daemon", "gc", "get-tar-commit-id", "grep", "hash-object",
    "help", "history", "hook", "index-pack", "init", "init-db", "interpret-trailers",
    "last-modified", "log", "ls-files", "ls-remote", "ls-tree", "mailinfo", "mailsplit",
    "maintenance", "merge", "merge-base", "merge-file", "merge-index", "merge-ours",
    "merge-recursive", "merge-recursive-ours", "merge-recursive-theirs", "merge-subtree",
    "merge-tree", "mktag", "mktree", "multi-pack-index", "mv", "name-rev", "notes",
    "pack-objects", "pack-redundant", "pack-refs", "patch-id", "pickaxe", "prune",
    "prune-packed", "pull", "push", "range-diff", "read-tree", "rebase", "receive-pack",
    "reflog", "refs", "remote", "remote-ext", "remote-fd", "repack", "replace", "replay",
    "repo", "rerere", "reset", "restore", "rev-list", "rev-parse", "revert", "rm",
    "send-pack", "shortlog", "show", "show-branch", "show-index", "show-ref",
    "sparse-checkout", "stage", "stash", "status", "stripspace", "submodule--helper",
    "switch", "symbolic-ref", "tag", "unpack-file", "unpack-objects", "update-index",
    "update-ref", "update-server-info", "upload-archive", "upload-archive--writer",
    "upload-pack", "var", "verify-commit", "verify-pack", "verify-tag", "version",
    "whatchanged", "worktree", "write-tree",
];

/// Global options whose value is the next word.
const TAKES_VALUE: [&str; 8] = [
    "-C",
    "-c",
    "--git-dir",
    "--work-tree",
    "--namespace",
    "--config-env",
    "--attr-source",
    "--shallow-file",
];

/// Global options of one word. One that prints and exits (`--version`) is not here.
const FLAGS: [&str; 14] = [
    "-p",
    "--paginate",
    "-P",
    "--no-pager",
    "--bare",
    "--no-replace-objects",
    "--no-lazy-fetch",
    "--no-optional-locks",
    "--no-advice",
    "--literal-pathspecs",
    "--no-literal-pathspecs",
    "--glob-pathspecs",
    "--noglob-pathspecs",
    "--icase-pathspecs",
];

/// `--name=value` forms.
const WITH_EQUALS: [&str; 6] = [
    "--git-dir",
    "--work-tree",
    "--namespace",
    "--config-env",
    "--attr-source",
    "--exec-path",
];

/// The subcommand when `p` is git: a word of [`BUILTINS`] or [`UNKNOWN`]; `None` for any
/// other program.
pub fn git_command(p: &Proc) -> Option<&'static str> {
    let is_git = base(&p.comm) == "git" || p.exe.as_deref().is_some_and(|e| base(e) == "git");
    is_git.then(|| p.argv.as_deref().and_then(word).unwrap_or(UNKNOWN))
}

/// The listed subcommand in `argv`, whose first word is the program.
fn word(argv: &[String]) -> Option<&'static str> {
    let mut it = argv.iter().skip(1).map(String::as_str);
    while let Some(w) = it.next() {
        if TAKES_VALUE.contains(&w) {
            it.next()?;
        } else if w.starts_with('-') {
            let name = w.split_once('=').map(|(n, _)| n);
            if !FLAGS.contains(&w) && !name.is_some_and(|n| WITH_EQUALS.contains(&n)) {
                return None;
            }
        } else {
            return BUILTINS.iter().find(|b| **b == w).copied();
        }
    }
    None
}
