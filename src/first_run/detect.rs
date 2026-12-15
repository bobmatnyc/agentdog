//! First-run detection of Claude Code and Codex from local metadata only.
//!
//! Why: #38 decides whether to offer assistance before any call, so detection must not
//! run a program, open a socket or read a credential.
//! What: `detect` collects four signals per client: launchers and npm packages from the
//! inventory scan (stat and hash only), session directories from `models::session_dirs`
//! (listing only), and an `lstat` of each config directory (existence only, nothing
//! inside opened).
//! Test: `config_dirs_follow_env_and_dedupe`, `default_roots_find_launchers_linked_into_allow_roots`,
//! `default_roots_still_refuse_a_target_outside_every_root`, and the state goldens in
//! `tests/first_run.rs`.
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
    /// #48: launchers found but over the inventory size cap, as `(entry path, bytes)`.
    /// They are listed apart and are not in `gaps`: the launcher was found, only its
    /// hash is missing, so no client can hide behind one.
    pub oversize: Vec<(PathBuf, u64)>,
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
    // #41: the default Allow rows come with the default bin and npm roots.
    let defaults = inventory::default_roots(env, &[Kind::Bin, Kind::Npm, Kind::Allow]);
    detect_with(roots, defaults, env)
}

/// The roots of a default run: the bin and npm rows that exist (all of them when none
/// does, so each shows as a gap), then every Allow row.
fn default_scan(defaults: Vec<(Kind, PathBuf)>) -> Vec<(Kind, PathBuf)> {
    let (allow, all): (Vec<_>, Vec<_>) = defaults.into_iter().partition(|(k, _)| *k == Kind::Allow);
    // #38: a default root that does not exist is absent, not a gap, as in
    // `inventory`; if none exists, scan them all so each shows as a gap.
    let present: Vec<_> = all
        .iter()
        .filter(|(_, p)| std::fs::symlink_metadata(p).is_ok())
        .cloned()
        .collect();
    let mut out = if present.is_empty() { all } else { present };
    // #41: passing roots makes the inventory run explicit, which drops the default
    // Allow rows; keep them so a launcher linked into ~/.local or a Homebrew prefix is
    // found, as plain `inventory` finds it. An absent allow root allows nothing.
    out.extend(allow);
    out
}

/// `detect` with the default root table given, so a test can place it in a fixture.
fn detect_with(
    roots: &[(Kind, PathBuf)],
    defaults: Vec<(Kind, PathBuf)>,
    env: &dyn Fn(&str) -> Option<OsString>,
) -> Result<Found, String> {
    let roots = if roots.is_empty() {
        default_scan(defaults)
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
    // #48: an `over_size_cap` gap left by a found launcher does not degrade coverage.
    let oversize = report.oversize_launchers();
    let gaps = report
        .gap_list()
        .into_iter()
        .filter(|(p, r)| *r != "over_size_cap" || !oversize.iter().any(|(g, _, _)| g == p));
    let mut found = Found {
        harnesses: report.harnesses().into_iter().collect(),
        gaps: gaps.collect(),
        oversize: oversize.into_iter().map(|(_, e, n)| (e, n)).collect(),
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
    use std::os::unix::fs::{PermissionsExt, symlink};
    use std::path::Path;

    /// #41: a Studio-like fixture. `home` is `HOME`; `sys` stands in for `/`, so the
    /// absolute default rows (`/opt/homebrew`, `/usr/local`, `/usr/bin`) land in the
    /// fixture and no host path is read.
    struct Studio {
        home: PathBuf,
        sys: PathBuf,
    }

    impl Studio {
        fn new(tag: &str) -> Studio {
            let d = std::env::temp_dir().join(format!("agentdog-det-{tag}-{}", std::process::id()));
            let _ = std::fs::remove_dir_all(&d);
            for sub in ["home", "sys"] {
                std::fs::create_dir_all(d.join(sub)).unwrap();
            }
            let d = std::fs::canonicalize(&d).unwrap();
            let studio = Studio {
                home: d.join("home"),
                sys: d.join("sys"),
            };
            // Native installer: ~/.local/bin/claude -> ~/.local/share/claude/versions/<v>.
            studio.exe("home/.local/share/claude/versions/2.1.0");
            studio.link(
                "home/.local/bin/claude",
                "home/.local/share/claude/versions/2.1.0",
            );
            // Homebrew: /opt/homebrew/bin/codex -> /opt/homebrew/Cellar/codex/<v>/bin/codex.
            studio.exe("sys/opt/homebrew/Cellar/codex/0.1.0/bin/codex");
            studio.link(
                "sys/opt/homebrew/bin/codex",
                "sys/opt/homebrew/Cellar/codex/0.1.0/bin/codex",
            );
            studio
        }

        fn root(&self) -> &Path {
            self.home.parent().unwrap()
        }

        /// A small executable file at `rel`.
        fn exe(&self, rel: &str) {
            let p = self.root().join(rel);
            std::fs::create_dir_all(p.parent().unwrap()).unwrap();
            std::fs::write(&p, "#!/bin/sh\nexit 0\n").unwrap();
            std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o755)).unwrap();
        }

        fn link(&self, rel: &str, target: &str) {
            let p = self.root().join(rel);
            std::fs::create_dir_all(p.parent().unwrap()).unwrap();
            symlink(self.root().join(target), p).unwrap();
        }

        /// The real default table for this `HOME`, absolute rows moved under `sys`.
        fn detect(&self) -> Found {
            let home = self.home.clone().into_os_string();
            let env = move |v: &str| (v == "HOME").then(|| home.clone());
            let defaults = inventory::default_roots(&env, &[Kind::Bin, Kind::Npm, Kind::Allow])
                .into_iter()
                .map(|(k, p)| match p.strip_prefix(&self.home) {
                    Ok(_) => (k, p),
                    Err(_) => (k, self.sys.join(p.strip_prefix("/").unwrap())),
                })
                .collect();
            detect_with(&[], defaults, &env).unwrap()
        }

        fn report(&self, found: Found) -> super::super::Report {
            super::super::Report {
                found,
                offer: None,
                consent: super::super::Consent::NotAsked,
                homes: vec![self.home.clone()],
                config: None,
                assisted: None,
            }
        }
    }

    impl Drop for Studio {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(self.root());
        }
    }

    fn launchers(signals: &[Signal]) -> Vec<&Path> {
        let l = signals.iter().filter(|s| s.kind == "launcher");
        l.map(|s| s.path.as_path()).collect()
    }

    // #41: with the default roots, a launcher linked into a default allow root is found.
    #[test]
    fn default_roots_find_launchers_linked_into_allow_roots() {
        let studio = Studio::new("found");
        let found = studio.detect();
        assert_eq!(found.gaps, [], "no gap on a Studio-like home");
        assert!(found.scanned);
        assert_eq!(
            launchers(&found.claude),
            [studio.home.join(".local/bin/claude")]
        );
        assert_eq!(
            launchers(&found.codex),
            [studio.sys.join("opt/homebrew/bin/codex")]
        );
        let report = studio.report(found);
        assert_eq!(report.coverage(), "ok");
        assert_eq!(report.state(), "both");
    }

    // #41: spec rule 2 still holds in a default run: a target outside every scan and
    // allow root is refused, and coverage says so.
    #[test]
    fn default_roots_still_refuse_a_target_outside_every_root() {
        let studio = Studio::new("outside");
        studio.exe("elsewhere/claude-real");
        std::fs::remove_file(studio.home.join(".local/bin/claude")).unwrap();
        studio.link("home/.local/bin/claude", "elsewhere/claude-real");
        let found = studio.detect();
        let outside = (studio.home.join(".local/bin/claude"), "outside_roots");
        assert_eq!(found.gaps, [outside]);
        assert!(launchers(&found.claude).is_empty());
        assert_eq!(launchers(&found.codex).len(), 1);
        assert_eq!(studio.report(found).coverage(), "degraded");
    }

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
