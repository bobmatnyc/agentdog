//! Session-directory presence for `agentdog first-run`, without reading a session file.
//!
//! Why: #38 detects Claude Code and Codex from local metadata only. The session
//! directories `models` reads are one signal; first-run needs only whether each one is
//! there, not its contents.
//! What: `session_dirs` lists the Claude Code projects directories (`claude_dirs`) and
//! Codex's `sessions` and `archived_sessions` (`codex::home`) with the status `models`
//! reports: `read` when the directory could be listed, `unreadable` when it exists but
//! could not, `absent` when it does not exist. It lists directory entries only; it opens
//! no file and makes no network call.
//! Test: `session_dirs_report_status_without_reading_files`.
// #38: docs/agent/first-run.md section 1, signal "Session directory".

use std::ffi::OsString;
use std::path::{Path, PathBuf};

use super::{Options, claude_dirs, codex};

/// Status of one directory: `read`, `unreadable` or `absent`.
fn status(dir: &Path) -> &'static str {
    match std::fs::symlink_metadata(dir) {
        Ok(m) if m.is_dir() => match std::fs::read_dir(dir) {
            Ok(_) => "read",
            Err(_) => "unreadable",
        },
        Ok(_) => "unreadable",
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => "absent",
        Err(_) => "unreadable",
    }
}

/// Session directories as `(harness, path, status)`, Claude Code first. Codex reports
/// one row for `CODEX_HOME`: `read` if either subdirectory listed, else `unreadable` if
/// either exists, else `absent`, as `models` does.
pub fn session_dirs(
    env: &dyn Fn(&str) -> Option<OsString>,
) -> Vec<(&'static str, PathBuf, &'static str)> {
    let mut out: Vec<(&'static str, PathBuf, &'static str)> = claude_dirs(&Options::default(), env)
        .into_iter()
        .map(|d| {
            let s = status(&d);
            ("claude_code", d, s)
        })
        .collect();
    if let Some(home) = codex::home(env) {
        let subs = ["sessions", "archived_sessions"].map(|s| status(&home.join(s)));
        let s = if subs.contains(&"read") {
            "read"
        } else if subs.contains(&"unreadable") {
            "unreadable"
        } else {
            "absent"
        };
        out.push(("codex", home, s));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn session_dirs_report_status_without_reading_files() {
        let d = std::env::temp_dir().join(format!("agentdog-sess-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(d.join(".claude/projects")).unwrap();
        // A regular file where a directory belongs is unreadable, never read.
        std::fs::create_dir_all(d.join(".codex")).unwrap();
        std::fs::write(d.join(".codex/sessions"), "not a dir").unwrap();
        let d = std::fs::canonicalize(&d).unwrap();
        let home = d.clone().into_os_string();
        let env = move |k: &str| (k == "HOME").then(|| home.clone());
        let got = session_dirs(&env);
        assert_eq!(
            got,
            vec![
                ("claude_code", d.join(".claude/projects"), "read"),
                ("codex", d.join(".codex"), "unreadable"),
            ]
        );
        std::fs::remove_file(d.join(".codex/sessions")).unwrap();
        assert_eq!(session_dirs(&env)[1].2, "absent");
        assert!(session_dirs(&|_: &str| None).is_empty());
        let _ = std::fs::remove_dir_all(&d);
    }
}
