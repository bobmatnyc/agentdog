//! First-run detection of Claude Code and Codex from local metadata only.
//!
//! Why: #38 decides whether to offer assistance before any call, so detection must not
//! run a program, open a socket or read a credential.
//! What: `detect` collects four signals per client: launchers and npm packages from the
//! inventory scan (stat and hash only), session directories from `models::session_dirs`
//! (listing only), and an `lstat` of each config directory (existence only, nothing
//! inside opened).
//! Test: `config_dirs_follow_env_and_dedupe`, and the state goldens in `tests/first_run.rs`.
// #38: docs/agent/first-run.md section 1.

use std::ffi::OsString;
use std::path::PathBuf;

use crate::inventory::{self, Kind};
use crate::models;

/// One signal that fired: `launcher`, `npm_package`, `session_dir` or `config_dir`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Signal {
    pub kind: &'static str,
    pub path: PathBuf,
    /// The `models` status (`read`, `unreadable`) for a session directory.
    pub status: Option<&'static str>,
}

/// What detection found.
#[derive(Debug, Default)]
pub struct Found {
    pub claude: Vec<Signal>,
    pub codex: Vec<Signal>,
    /// Every agent harness the inventory scan found, for the payload.
    pub harnesses: Vec<&'static str>,
    /// Launcher and package scan gaps as `(path, reason)`: a client behind one may be
    /// missed, so an empty signal list is not a clean negative.
    pub gaps: Vec<(PathBuf, &'static str)>,
    /// At least one launcher or package root was scanned (inventory exit 0).
    pub scanned: bool,
}

impl Found {
    fn push(&mut self, harness: &str, signal: Signal) {
        let list = match harness {
            "claude_code" => &mut self.claude,
            "codex" => &mut self.codex,
            _ => return,
        };
        if !list.contains(&signal) {
            list.push(signal);
        }
    }
}

/// Claude Code config directories (`$CLAUDE_CONFIG_DIR` and `~/.claude`, deduplicated)
/// and the Codex one (`$CODEX_HOME`, else `~/.codex`). Relative values are ignored.
fn config_dirs(env: &dyn Fn(&str) -> Option<OsString>) -> Vec<(&'static str, PathBuf)> {
    let abs = |k: &str| env(k).map(PathBuf::from).filter(|p| p.is_absolute());
    let mut out: Vec<(&'static str, PathBuf)> = Vec::new();
    for p in [
        abs("CLAUDE_CONFIG_DIR"),
        abs("HOME").map(|h| h.join(".claude")),
    ]
    .into_iter()
    .flatten()
    {
        if !out.iter().any(|(_, q)| *q == p) {
            out.push(("claude_code", p));
        }
    }
    if let Some(p) = abs("CODEX_HOME").or_else(|| abs("HOME").map(|h| h.join(".codex"))) {
        out.push(("codex", p));
    }
    out
}

/// Runs detection. `roots` replaces the default bin and npm roots when non-empty.
/// `Err` when the inventory refuses to run (an unset or relative `HOME`).
pub fn detect(
    roots: &[(Kind, PathBuf)],
    env: &dyn Fn(&str) -> Option<OsString>,
) -> Result<Found, String> {
    let roots = if roots.is_empty() {
        // #38: a default root that does not exist is absent, not a gap, as in
        // `inventory`; if none exists, scan them all so each shows as a gap.
        let all = inventory::default_roots(env, &[Kind::Bin, Kind::Npm]);
        let present: Vec<_> = all
            .iter()
            .filter(|(_, p)| std::fs::symlink_metadata(p).is_ok())
            .cloned()
            .collect();
        if present.is_empty() { all } else { present }
    } else {
        roots.to_vec()
    };
    // No state dir: the inventory then writes nothing.
    let inv = inventory::Options {
        text: false,
        roots,
        state_dir: None,
    };
    let report = inventory::run(&inv, inventory::Limits::default(), env)?;
    let mut found = Found {
        harnesses: report.harnesses().into_iter().collect(),
        gaps: report.gap_list(),
        scanned: report.exit_code() == 0,
        ..Found::default()
    };
    for (kind, harness, path) in report.agent_entries() {
        let status = None;
        found.push(harness, Signal { kind, path, status });
    }
    for (harness, path, status) in models::session_dirs(env) {
        if status != "absent" {
            let (kind, status) = ("session_dir", Some(status));
            found.push(harness, Signal { kind, path, status });
        }
    }
    for (harness, path) in config_dirs(env) {
        // Existence only: lstat, so a link is not followed and nothing inside is opened.
        if std::fs::symlink_metadata(&path).is_ok() {
            let (kind, status) = ("config_dir", None);
            found.push(harness, Signal { kind, path, status });
        }
    }
    Ok(found)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn config_dirs_follow_env_and_dedupe() {
        let env = |vars: &'static [(&'static str, &'static str)]| {
            move |k: &str| {
                vars.iter()
                    .find(|(n, _)| *n == k)
                    .map(|(_, v)| OsString::from(v))
            }
        };
        let p = PathBuf::from;
        assert_eq!(
            config_dirs(&env(&[("HOME", "/h")])),
            [("claude_code", p("/h/.claude")), ("codex", p("/h/.codex"))]
        );
        assert_eq!(
            config_dirs(&env(&[
                ("HOME", "/h"),
                ("CLAUDE_CONFIG_DIR", "/c"),
                ("CODEX_HOME", "/x")
            ])),
            [
                ("claude_code", p("/c")),
                ("claude_code", p("/h/.claude")),
                ("codex", p("/x"))
            ]
        );
        assert_eq!(
            config_dirs(&env(&[("HOME", "/h"), ("CLAUDE_CONFIG_DIR", "/h/.claude")])).len(),
            2
        );
        assert!(config_dirs(&env(&[("HOME", "rel")])).is_empty());
    }
}
