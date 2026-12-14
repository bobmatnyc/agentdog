//! Static pre-flight over Claude Code's admin-managed policy files.
//!
//! Why: `claude --help` (2.1.346) says admin-managed (policy) settings and the hooks of
//! managed plugins still apply under `--safe-mode`, so Agentdog cannot switch them off.
//! A managed file that names hooks, plugins, marketplaces or MCP servers, or that cannot
//! be read, makes the adapter `unavailable` before `claude` is ever started. See #3.
//! What: the paths come from strings in the installed 2.1.346 binary (see
//! [`system_files`]); each is checked with lstat and a bounded read, never written.

use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Duration;

use serde_json::Value;

use super::child;

/// Keys whose presence anywhere in a managed document can start code under `-p`.
/// `managedMcpServers` is the binary's name for organization-delivered MCP servers.
pub const BLOCKING_KEYS: [&str; 5] = [
    "hooks",
    "enabledPlugins",
    "extraKnownMarketplaces",
    "mcpServers",
    "managedMcpServers",
];

/// The failure reason when any managed file blocks.
pub const REASON: &str = "managed policy may run hooks/plugins";

/// Largest managed file read; a larger one blocks.
const FILE_MAX: u64 = 1024 * 1024;

/// How a managed path is read.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Format {
    /// A JSON settings document.
    Json,
    /// A macOS property list, converted with `/usr/bin/plutil -convert json`.
    Plist,
    /// A drop-in directory whose `*.json` entries are JSON settings documents.
    DropInDir,
}

/// One managed-policy path to inspect.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PolicyFile {
    pub path: PathBuf,
    pub format: Format,
}

/// What the pre-flight found at one path.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum State {
    Absent,
    Clean,
    /// Present and blocking, with a short reason (key names or read error; no contents).
    Blocking(String),
}

/// One receipt row: a checked path and its state.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Check {
    pub path: String,
    pub state: State,
}

impl Check {
    /// `absent`, `present_clean` or `present_blocking`.
    pub fn state_str(&self) -> &'static str {
        match self.state {
            State::Absent => "absent",
            State::Clean => "present_clean",
            State::Blocking(_) => "present_blocking",
        }
    }
}

/// The managed-policy paths Claude Code reads on this OS.
///
/// What: macOS `/Library/Application Support/ClaudeCode/` (`managed-settings.json`,
/// `managed-mcp.json`, `managed-settings.d`) and the device-level
/// `/Library/Managed Preferences/com.anthropic.claudecode.plist`, all strings in the
/// 2.1.346 binary; plus the per-user `/Library/Managed Preferences/<user>/` plist, inferred
/// from the binary's "per-user managed preferences" source label and the standard
/// managed-preferences layout, not from a literal path. Elsewhere `/etc/claude-code/` with
/// the same three names.
/// Test: `system_files_cover_documented_paths`.
pub fn system_files(user: Option<&str>) -> Vec<PolicyFile> {
    let f = |p: String, format| PolicyFile {
        path: PathBuf::from(p),
        format,
    };
    let dir = if cfg!(target_os = "macos") {
        "/Library/Application Support/ClaudeCode"
    } else {
        "/etc/claude-code"
    };
    let mut files = vec![
        f(format!("{dir}/managed-settings.json"), Format::Json),
        f(format!("{dir}/managed-mcp.json"), Format::Json),
        f(format!("{dir}/managed-settings.d"), Format::DropInDir),
    ];
    if cfg!(target_os = "macos") {
        let prefs = "/Library/Managed Preferences";
        files.push(f(
            format!("{prefs}/com.anthropic.claudecode.plist"),
            Format::Plist,
        ));
        if let Some(u) = user.filter(|u| !u.is_empty() && !u.contains('/') && *u != "..") {
            files.push(f(
                format!("{prefs}/{u}/com.anthropic.claudecode.plist"),
                Format::Plist,
            ));
        }
    }
    files
}

/// Collects every blocking key name found at any depth of `v`.
fn blocking_keys(v: &Value, found: &mut Vec<&'static str>) {
    match v {
        Value::Object(m) => {
            for (k, inner) in m {
                if let Some(b) = BLOCKING_KEYS.iter().find(|b| **b == k.as_str()) {
                    if !found.contains(b) {
                        found.push(b);
                    }
                }
                blocking_keys(inner, found);
            }
        }
        Value::Array(a) => a.iter().for_each(|x| blocking_keys(x, found)),
        _ => {}
    }
}

/// The state of one parsed document.
fn judge(doc: Result<Value, String>) -> State {
    match doc {
        Err(e) => State::Blocking(e),
        Ok(v) => {
            let mut found = Vec::new();
            blocking_keys(&v, &mut found);
            if found.is_empty() {
                State::Clean
            } else {
                State::Blocking(format!("names {}", found.join(", ")))
            }
        }
    }
}

fn read_json(path: &Path) -> Result<Value, String> {
    let f = std::fs::File::open(path).map_err(|e| format!("unreadable: {}", e.kind()))?;
    let mut text = Vec::new();
    f.take(FILE_MAX + 1)
        .read_to_end(&mut text)
        .map_err(|e| format!("unreadable: {}", e.kind()))?;
    if text.len() as u64 > FILE_MAX {
        return Err("larger than 1 MiB".into());
    }
    serde_json::from_slice(&text).map_err(|_| "not parseable as JSON".into())
}

fn read_plist(path: &Path) -> Result<Value, String> {
    let mut cmd = Command::new("/usr/bin/plutil");
    cmd.args(["-convert", "json", "-o", "-"])
        .arg(path)
        .env_clear();
    let done = child::run(cmd, b"", Duration::from_secs(10), FILE_MAX as usize)
        .map_err(|e| format!("plutil failed: {e:?}"))?;
    if done.code != Some(0) {
        return Err("plutil could not convert it to JSON".into());
    }
    serde_json::from_slice(&done.stdout).map_err(|_| "not parseable as JSON".into())
}

fn read_dir(path: &Path) -> State {
    let entries = match std::fs::read_dir(path) {
        Ok(e) => e,
        Err(e) => return State::Blocking(format!("unreadable: {}", e.kind())),
    };
    let mut names: Vec<PathBuf> = Vec::new();
    for e in entries {
        match e {
            Ok(e) if e.file_name().to_string_lossy().ends_with(".json") => names.push(e.path()),
            Ok(_) => {}
            Err(e) => return State::Blocking(format!("unreadable: {}", e.kind())),
        }
    }
    names.sort();
    for p in names {
        if let State::Blocking(why) = judge(read_json(&p)) {
            let name = p.file_name().map(|n| n.to_string_lossy().into_owned());
            return State::Blocking(format!("{}: {why}", name.unwrap_or_default()));
        }
    }
    State::Clean
}

/// Inspects each path: lstat, then a bounded read of a present one.
///
/// What: a missing path is `Absent`; one that names a [`BLOCKING_KEYS`] key at any depth,
/// or cannot be read or parsed, is `Blocking`; otherwise `Clean`. Never writes.
/// Test: `check_reports_absent_clean_and_blocking`.
pub fn check(files: &[PolicyFile]) -> Vec<Check> {
    files
        .iter()
        .map(|f| {
            let state = match std::fs::symlink_metadata(&f.path) {
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => State::Absent,
                Err(e) => State::Blocking(format!("unreadable: {}", e.kind())),
                Ok(_) => match f.format {
                    Format::Json => judge(read_json(&f.path)),
                    Format::Plist => judge(read_plist(&f.path)),
                    Format::DropInDir => read_dir(&f.path),
                },
            };
            Check {
                path: f.path.display().to_string(),
                state,
            }
        })
        .collect()
}

/// The paths that block, joined for a failure detail; `None` when nothing blocks.
pub fn blocked(checks: &[Check]) -> Option<String> {
    let bad: Vec<String> = checks
        .iter()
        .filter_map(|c| match &c.state {
            State::Blocking(why) => Some(format!("{} ({why})", c.path)),
            _ => None,
        })
        .collect();
    (!bad.is_empty()).then(|| format!("{REASON}: {}", bad.join("; ")))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn system_files_cover_documented_paths() {
        let files = system_files(Some("someone"));
        let paths: Vec<String> = files.iter().map(|f| f.path.display().to_string()).collect();
        if cfg!(target_os = "macos") {
            for p in [
                "/Library/Application Support/ClaudeCode/managed-settings.json",
                "/Library/Application Support/ClaudeCode/managed-mcp.json",
                "/Library/Application Support/ClaudeCode/managed-settings.d",
                "/Library/Managed Preferences/com.anthropic.claudecode.plist",
                "/Library/Managed Preferences/someone/com.anthropic.claudecode.plist",
            ] {
                assert!(paths.iter().any(|x| x == p), "missing {p}");
            }
            assert_eq!(system_files(Some("../x")).len(), 4);
        } else {
            for p in [
                "/etc/claude-code/managed-settings.json",
                "/etc/claude-code/managed-mcp.json",
                "/etc/claude-code/managed-settings.d",
            ] {
                assert!(paths.iter().any(|x| x == p), "missing {p}");
            }
        }
    }

    #[test]
    fn check_reports_absent_clean_and_blocking() {
        let dir = std::env::temp_dir().join(format!("agentdog-policy-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("d")).unwrap();
        let put = |name: &str, text: &str| {
            let p = dir.join(name);
            std::fs::write(&p, text).unwrap();
            PolicyFile {
                path: p,
                format: Format::Json,
            }
        };
        let absent = PolicyFile {
            path: dir.join("absent.json"),
            format: Format::Json,
        };
        let clean = put("clean.json", r#"{"permissions":{"deny":["Bash"]}}"#);
        let hooks = put("hooks.json", r#"{"hooks":{"PreToolUse":[]}}"#);
        let nested = put("nested.json", r#"{"x":{"enabledPlugins":{"p@m":true}}}"#);
        let mcp = put("mcp.json", r#"{"mcpServers":{}}"#);
        let bad = put("bad.json", "{not json");
        std::fs::write(dir.join("d/10.json"), r#"{"extraKnownMarketplaces":{}}"#).unwrap();
        std::fs::write(dir.join("d/notes.txt"), "hooks").unwrap();
        let drop_in = PolicyFile {
            path: dir.join("d"),
            format: Format::DropInDir,
        };
        let checks = check(&[absent, clean, hooks, nested, mcp, bad, drop_in]);
        let states: Vec<&str> = checks.iter().map(Check::state_str).collect();
        assert_eq!(
            states,
            [
                "absent",
                "present_clean",
                "present_blocking",
                "present_blocking",
                "present_blocking",
                "present_blocking",
                "present_blocking",
            ]
        );
        assert_eq!(checks[2].state, State::Blocking("names hooks".into()));
        assert_eq!(
            checks[3].state,
            State::Blocking("names enabledPlugins".into())
        );
        let detail = blocked(&checks).unwrap();
        assert!(detail.starts_with(REASON), "{detail}");
        assert!(blocked(&checks[..2]).is_none());
        std::fs::remove_file(dir.join("d/10.json")).unwrap();
        let only_txt = check(&[PolicyFile {
            path: dir.join("d"),
            format: Format::DropInDir,
        }]);
        assert_eq!(only_txt[0].state, State::Clean);
        if cfg!(target_os = "macos") {
            let plist = dir.join("p.plist");
            std::fs::write(
                &plist,
                r#"<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0"><dict><key>hooks</key><dict/></dict></plist>"#,
            )
            .unwrap();
            let got = check(&[PolicyFile {
                path: plist,
                format: Format::Plist,
            }]);
            assert_eq!(got[0].state, State::Blocking("names hooks".into()));
        }
        let _ = std::fs::remove_dir_all(&dir);
    }
}
