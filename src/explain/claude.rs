//! Claude Code headless adapter: `claude -p` as a one-shot, tool-less explanation worker.
//!
//! Why: the CLI uses its own login, so Agentdog handles no credential, but the CLI is an
//! agent and must be conditioned: no tools, no MCP servers, no settings sources, no
//! customizations, no session file, an empty working directory, a scrubbed environment,
//! the prompt on stdin, and a killed process group on timeout. Any sign of tool activity
//! fails the call. Flags were checked against `claude --help` 2.1.346.
// See #3

use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use serde_json::Value;

use super::child::{self, ChildError};
use super::config::Config;
use super::incident::{self, Incident};
use super::prompt::Prompt;
use super::{Call, Failure, Host, Kind, Transport, scrub};

/// Variables copied from the host; everything else is cleared. The CLI needs these to
/// find its own login and locale; no Agentdog credential is among them.
const KEEP_ENV: [&str; 9] = [
    "PATH",
    "HOME",
    "LANG",
    "LC_ALL",
    "TERM",
    "USER",
    "LOGNAME",
    "TMPDIR",
    "CLAUDE_CONFIG_DIR",
];
/// Fixed variables that turn off background traffic unrelated to the call.
const SET_ENV: [(&str, &str); 2] = [
    ("DISABLE_AUTOUPDATER", "1"),
    ("CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC", "1"),
];
const OUTPUT_MAX: usize = 1024 * 1024;

/// The conditioning flags, in order. Every flag appears in `claude --help` 2.1.346.
pub fn base_args() -> Vec<String> {
    [
        "-p",
        "--output-format",
        "json",
        "--tools",
        "",
        "--strict-mcp-config",
        "--mcp-config",
        r#"{"mcpServers":{}}"#,
        "--setting-sources",
        "",
        "--no-session-persistence",
        "--safe-mode",
        "--disable-slash-commands",
        "--permission-mode",
        "dontAsk",
    ]
    .iter()
    .map(|s| s.to_string())
    .collect()
}

fn executable(p: &Path) -> bool {
    use std::os::unix::fs::PermissionsExt;
    std::fs::metadata(p).is_ok_and(|m| m.is_file() && m.permissions().mode() & 0o111 != 0)
}

/// `claude_path` if configured, else the first absolute `PATH` entry holding `claude`.
fn discover(cfg: &Config, host: &dyn Host) -> Option<PathBuf> {
    if let Some(p) = &cfg.claude_path {
        return executable(p).then(|| p.clone());
    }
    host.env("PATH")?
        .split(':')
        .filter(|d| d.starts_with('/'))
        .map(|d| Path::new(d).join("claude"))
        .find(|p| executable(p))
}

/// A fresh, empty, private working directory removed on drop.
struct WorkDir(PathBuf);

impl WorkDir {
    fn new() -> std::io::Result<WorkDir> {
        use std::os::unix::fs::DirBuilderExt;
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos());
        let p =
            std::env::temp_dir().join(format!("agentdog-explain-{}-{nanos}", std::process::id()));
        std::fs::DirBuilder::new().mode(0o700).create(&p)?;
        Ok(WorkDir(p))
    }
}

impl Drop for WorkDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// A command for `exe` with a cleared environment rebuilt from the allow list.
fn scrubbed(exe: &Path, dir: &Path, cfg: &Config, host: &dyn Host) -> Command {
    let mut cmd = Command::new(exe);
    cmd.current_dir(dir).env_clear();
    let names = KEEP_ENV
        .iter()
        .map(|s| s.to_string())
        .chain(cfg.claude_pass_env.iter().cloned());
    for name in names {
        if let Some(v) = host.env(&name) {
            cmd.env(&name, v);
        }
    }
    cmd.envs(SET_ENV);
    cmd
}

/// Maps an error result's text to a failure kind.
fn error_kind(text: &str) -> Kind {
    let t = text.to_ascii_lowercase();
    if [
        "/login",
        "api key",
        "authentication",
        "unauthorized",
        "not logged in",
    ]
    .iter()
    .any(|w| t.contains(w))
    {
        Kind::AuthDenied
    } else if t.contains("rate limit") || t.contains("usage limit") {
        Kind::RateLimited
    } else if t.contains("model") && (t.contains("not found") || t.contains("invalid")) {
        Kind::UnknownModel
    } else {
        Kind::ProviderError
    }
}

/// Parses the `--output-format json` result object.
///
/// What: any `tool_use` token, more than one turn, or a permission denial is
/// `tool_activity`; an error result is classified; otherwise the `result` text is
/// schema-checked. Returns the reported model when `modelUsage` names one.
/// Test: `parse_result_detects_tool_activity_and_errors`.
fn parse_result(
    raw: &str,
    incident: &Incident,
) -> (Option<String>, Result<incident::Explanation, Failure>) {
    let Ok(v) = serde_json::from_str::<Value>(raw.trim()) else {
        return (
            None,
            Err(Failure::new(
                Kind::InvalidResponse,
                "output is not one JSON object",
            )),
        );
    };
    let model = v["modelUsage"]
        .as_object()
        .and_then(|m| m.keys().next())
        .map(|k| scrub(k, None));
    let turns = v["num_turns"].as_u64().unwrap_or(1);
    let denials = v["permission_denials"]
        .as_array()
        .is_some_and(|a| !a.is_empty());
    if raw.contains("\"tool_use\"") || turns > 1 || denials {
        let detail =
            format!("tool activity in a tool-less call (turns {turns}, denials {denials})");
        return (model, Err(Failure::new(Kind::ToolActivity, detail)));
    }
    let text = v["result"].as_str().unwrap_or_default();
    if v["is_error"].as_bool() != Some(false) || v["subtype"].as_str() != Some("success") {
        let detail = format!("claude error: {text}");
        return (model, Err(Failure::new(error_kind(text), detail)));
    }
    let checked =
        incident::validate(text, incident).map_err(|e| Failure::new(Kind::InvalidResponse, e));
    (model, checked)
}

/// One explanation call through `claude -p`.
///
/// What: finds the executable, records `claude --version`, then runs it with the
/// conditioning flags, the fixed system prompt, and the user prompt on stdin, in a new
/// empty directory with a scrubbed environment, killing the process group at `timeout_s`.
/// Test: (src/explain/tests.rs) `claude_runs_conditioned_and_records_version`,
/// `claude_tool_activity_and_timeout_are_typed`.
pub fn explain(cfg: &Config, prompt: &Prompt, incident: &Incident, host: &dyn Host) -> Call {
    let mut call = Call {
        model: cfg.model.clone(),
        transport: None,
        result: Err(Failure::new(Kind::ProviderError, "not attempted")),
    };
    let Some(exe) = discover(cfg, host) else {
        call.result = Err(Failure::new(
            Kind::TransportUnavailable,
            "claude executable not found (set claude_path)",
        ));
        return call;
    };
    let dir = match WorkDir::new() {
        Ok(d) => d,
        Err(e) => {
            call.result = Err(Failure::new(
                Kind::ProviderError,
                format!("work dir: {}", e.kind()),
            ));
            return call;
        }
    };
    let mut version_cmd = scrubbed(&exe, &dir.0, cfg, host);
    version_cmd.arg("--version");
    let version = child::run(version_cmd, b"", Duration::from_secs(15), 64 * 1024)
        .ok()
        .filter(|d| d.code == Some(0))
        .and_then(|d| String::from_utf8(d.stdout).ok())
        .and_then(|s| s.lines().next().map(|l| scrub(l, None)))
        .unwrap_or_else(|| "unknown".into());
    call.transport = Some(Transport {
        path: exe.display().to_string(),
        version,
    });

    let mut cmd = scrubbed(&exe, &dir.0, cfg, host);
    cmd.args(base_args())
        .arg("--system-prompt")
        .arg(&prompt.system);
    if let Some(m) = &cfg.model {
        cmd.arg("--model").arg(m);
    }
    if let Some(b) = &cfg.claude_max_budget_usd {
        cmd.arg("--max-budget-usd").arg(b);
    }
    let timeout = Duration::from_secs(cfg.timeout_s);
    call.result = match child::run(cmd, prompt.user.as_bytes(), timeout, OUTPUT_MAX) {
        Err(ChildError::Timeout) => Err(Failure::new(
            Kind::Timeout,
            "claude exceeded the time limit; process group killed",
        )),
        Err(ChildError::OutputTooLarge) => Err(Failure::new(
            Kind::InvalidResponse,
            "claude output larger than 1 MiB; process group killed",
        )),
        Err(ChildError::Spawn(k)) => Err(Failure::new(
            Kind::TransportUnavailable,
            format!("claude did not start: {k}"),
        )),
        Ok(done) => {
            let raw = String::from_utf8_lossy(&done.stdout);
            if done.code != Some(0) && serde_json::from_str::<Value>(raw.trim()).is_err() {
                let err = String::from_utf8_lossy(&done.stderr);
                Err(Failure::new(
                    error_kind(&err),
                    format!("claude exit {}: {}", done.code.unwrap_or(-1), err),
                ))
            } else {
                let (model, result) = parse_result(&raw, incident);
                if model.is_some() {
                    call.model = model;
                }
                result
            }
        }
    };
    call
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::explain::incident::tests::sample;

    #[test]
    fn parse_result_detects_tool_activity_and_errors() {
        let inc = sample();
        let answer = r#"{\"summary\":\"s\",\"likely_cause\":\"c\",\"suggested_checks\":[],\"confidence\":\"low\",\"evidence_refs\":[\"ev1\"]}"#;
        let ok = format!(
            r#"{{"type":"result","subtype":"success","is_error":false,"num_turns":1,"result":"{answer}","permission_denials":[],"modelUsage":{{"claude-test":{{}}}}}}"#
        );
        let (model, r) = parse_result(&ok, &inc);
        assert_eq!(model.as_deref(), Some("claude-test"));
        assert!(r.is_ok(), "{r:?}");
        let cases = [
            (ok.replace("\"num_turns\":1", "\"num_turns\":3"), Kind::ToolActivity),
            (
                ok.replace("\"permission_denials\":[]", "\"permission_denials\":[{\"tool_name\":\"Bash\"}]"),
                Kind::ToolActivity,
            ),
            (
                r#"{"type":"assistant","content":[{"type":"tool_use","name":"Bash"}]}"#.to_string(),
                Kind::ToolActivity,
            ),
            (
                r#"{"type":"result","subtype":"success","is_error":true,"num_turns":1,"result":"Invalid API key. Please run /login"}"#.to_string(),
                Kind::AuthDenied,
            ),
            (ok.replace(answer, "not json"), Kind::InvalidResponse),
            ("garbage".to_string(), Kind::InvalidResponse),
        ];
        for (raw, want) in cases {
            assert_eq!(parse_result(&raw, &inc).1.unwrap_err().kind, want, "{raw}");
        }
    }

    #[test]
    fn base_args_disable_tools_and_customizations() {
        let a = base_args();
        let after = |flag: &str| a.iter().position(|x| x == flag).map(|i| a[i + 1].as_str());
        assert_eq!(after("--tools"), Some(""));
        assert_eq!(after("--setting-sources"), Some(""));
        assert_eq!(after("--mcp-config"), Some(r#"{"mcpServers":{}}"#));
        for flag in [
            "--strict-mcp-config",
            "--no-session-persistence",
            "--safe-mode",
        ] {
            assert!(a.iter().any(|x| x == flag), "{flag}");
        }
    }
}
