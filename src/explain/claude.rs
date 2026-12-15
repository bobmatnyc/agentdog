//! Claude Code headless adapter: `claude -p` as a one-shot, tool-less explanation worker.
//!
//! Why: the CLI uses its own login, so Agentdog handles no credential, but the CLI is an
//! agent and must be conditioned: no tools, no MCP servers, no settings sources, no
//! customizations, no session file, an empty working directory, a scrubbed environment,
//! the prompt on stdin, and a killed process group on timeout. Admin-managed policy and
//! managed-plugin hooks survive `--safe-mode`, so the call fails closed: a static policy
//! pre-flight runs before any spawn, the stream must prove a tool-less session, and a
//! hook or tool event kills the group at once. Flags were checked against `claude --help`
//! 2.1.346.
// See #3

use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use serde_json::Value;

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use super::child::{self, ChildError};
use super::config::Config;
use super::incident::{self, Incident};
use super::prompt::Prompt;
use super::stream::Monitor;
use super::{Call, Failure, Host, Kind, Transport, policy, scrub};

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

/// The conditioning flags, in order. Every flag appears in `claude --help` 2.1.346,
/// including `--include-hook-events` and `--include-partial-messages`. See #3.
pub fn base_args() -> Vec<String> {
    [
        "-p",
        "--output-format",
        "stream-json",
        "--verbose",
        "--include-hook-events",
        "--include-partial-messages",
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
        // #50: a process-wide sequence number keeps names distinct when threads read one clock value.
        static SEQ: AtomicU64 = AtomicU64::new(0);
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos());
        WorkDir::create(WorkDir::path(nanos, SEQ.fetch_add(1, Ordering::Relaxed)))
    }

    /// The directory name for one clock reading and sequence number.
    fn path(nanos: u128, seq: u64) -> PathBuf {
        let pid = std::process::id();
        std::env::temp_dir().join(format!("agentdog-explain-{pid}-{nanos}-{seq}"))
    }

    /// Creates `p` with mode 0700; an existing path is an error, never adopted.
    fn create(p: PathBuf) -> std::io::Result<WorkDir> {
        use std::os::unix::fs::DirBuilderExt;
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

/// Token counts a `result` event reports in `usage`; `None` where it reports none.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Usage {
    pub input: Option<u64>,
    pub output: Option<u64>,
}

/// What [`parse_result`] read: the reported model, usage, and the checked answer.
type Parsed<T> = (Option<String>, Usage, Result<T, Failure>);

/// Parses the stream's final `result` event.
///
/// What: a missing `num_turns` is `invalid_response`; any `tool_use` token, more than one
/// turn, or a permission denial is `tool_activity`; an error result is classified;
/// otherwise the `result` text goes to `check`, whose `Err` is `invalid_response`.
/// Returns the reported model when `modelUsage` names one, and `usage` token counts.
/// Test: `parse_result_detects_tool_activity_and_errors`.
fn parse_result<T>(raw: &str, check: &dyn Fn(&str) -> Result<T, String>) -> Parsed<T> {
    let Ok(v) = serde_json::from_str::<Value>(raw.trim()) else {
        return (
            None,
            Usage::default(),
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
    // #38: first-run records the tokens a call used when the CLI reports them.
    let usage = Usage {
        input: v["usage"]["input_tokens"].as_u64(),
        output: v["usage"]["output_tokens"].as_u64(),
    };
    let turns = v["num_turns"].as_u64();
    let denials = v["permission_denials"]
        .as_array()
        .is_some_and(|a| !a.is_empty());
    if raw.contains("\"tool_use\"") || turns.is_some_and(|t| t > 1) || denials {
        let detail = format!(
            "tool activity in a tool-less call (turns {}, denials {denials})",
            turns.map_or("?".into(), |t| t.to_string())
        );
        return (model, usage, Err(Failure::new(Kind::ToolActivity, detail)));
    }
    // See #3: no default; a result without a turn count is not trusted.
    if turns.is_none() {
        let f = Failure::new(Kind::InvalidResponse, "result has no num_turns");
        return (model, usage, Err(f));
    }
    let text = v["result"].as_str().unwrap_or_default();
    if v["is_error"].as_bool() != Some(false) || v["subtype"].as_str() != Some("success") {
        let detail = format!("claude error: {text}");
        return (model, usage, Err(Failure::new(error_kind(text), detail)));
    }
    let checked = check(text).map_err(|e| Failure::new(Kind::InvalidResponse, e));
    (model, usage, checked)
}

/// One explanation call through `claude -p`: [`run`] with the incident schema check.
/// Test: see [`run`].
// See #3
pub fn explain(cfg: &Config, prompt: &Prompt, incident: &Incident, host: &dyn Host) -> Call {
    let check = |text: &str| incident::validate(text, incident);
    run(cfg, &prompt.system, &prompt.user, host, &check).call
}

/// What [`run`] did: the call, whether a `claude -p` process was started, and the
/// token counts its result reported.
#[derive(Debug)]
pub struct Outcome<T> {
    pub call: Call<T>,
    /// `true` once the one `claude -p` process was spawned; the `--version` probe and a
    /// policy refusal do not count.
    pub started: bool,
    pub usage: Usage,
}

/// One call through `claude -p`, its answer text checked by `check`.
///
/// What: finds the executable, then checks the managed-policy files and returns
/// `unavailable` without starting `claude` when one blocks. Otherwise records
/// `claude --version` and runs it with the conditioning flags, the fixed system prompt,
/// and the user prompt on stdin, in a new empty directory with a scrubbed environment.
/// Each stream line goes through [`Monitor`]: a missing or non-empty init, a hook event or
/// tool activity kills the process group at once; so does `timeout_s`. No retry: one
/// `--version` probe, then at most one `claude -p` process.
/// Test: (src/explain/tests.rs) `claude_runs_conditioned_and_records_version`,
/// `claude_tool_activity_and_timeout_are_typed`, `claude_stream_fails_closed`,
/// `claude_managed_policy_preflight`.
// See #3
// #38: generic over the answer check so first-run's setup call reuses every safeguard.
pub fn run<T>(
    cfg: &Config,
    system: &str,
    user: &str,
    host: &dyn Host,
    check: &dyn Fn(&str) -> Result<T, String>,
) -> Outcome<T> {
    let mut call = Call {
        model: cfg.model.clone(),
        transport: None,
        policy: None,
        result: Err(Failure::new(Kind::ProviderError, "not attempted")),
    };
    let Some(exe) = discover(cfg, host) else {
        call.result = Err(Failure::new(
            Kind::TransportUnavailable,
            "claude executable not found (set claude_path)",
        ));
        return Outcome {
            call,
            started: false,
            usage: Usage::default(),
        };
    };
    let checks = policy::check(&host.managed_policy());
    let blocked = policy::blocked(&checks);
    call.policy = Some(checks);
    if let Some(detail) = blocked {
        call.result = Err(Failure::new(Kind::Unavailable, detail));
        return Outcome {
            call,
            started: false,
            usage: Usage::default(),
        };
    }
    let dir = match WorkDir::new() {
        Ok(d) => d,
        Err(e) => {
            call.result = Err(Failure::new(
                Kind::ProviderError,
                format!("work dir: {}", e.kind()),
            ));
            return Outcome {
                call,
                started: false,
                usage: Usage::default(),
            };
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
    cmd.args(base_args()).arg("--system-prompt").arg(system);
    if let Some(m) = &cfg.model {
        cmd.arg("--model").arg(m);
    }
    if let Some(b) = &cfg.claude_max_budget_usd {
        cmd.arg("--max-budget-usd").arg(b);
    }
    let timeout = Duration::from_secs(cfg.timeout_s);
    let monitor = Arc::new(Mutex::new(Monitor::default()));
    let watch = monitor.clone();
    let on_line: child::LineFn =
        Box::new(move |l| watch.lock().map(|mut m| m.line(l)).unwrap_or(false));
    let ran = child::run_lines(cmd, user.as_bytes(), timeout, OUTPUT_MAX, on_line);
    // A spawn error means no process ran; any other outcome had one.
    let started = !matches!(ran, Err(ChildError::Spawn(_)));
    let mut usage = Usage::default();
    let Ok(monitor) = monitor.lock() else {
        call.result = Err(Failure::new(Kind::ProviderError, "stream monitor poisoned"));
        return Outcome {
            call,
            started,
            usage,
        };
    };
    call.result = match ran {
        Err(ChildError::Stopped) => Err(monitor.stop.clone().unwrap_or_else(|| {
            Failure::new(Kind::Unavailable, "stream stopped; isolation unproven")
        })),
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
        Ok(done) => match monitor.finish() {
            Ok(raw) => {
                let (model, used, result) = parse_result(raw, check);
                usage = used;
                if model.is_some() {
                    call.model = model;
                }
                result
            }
            Err(_) if done.code != Some(0) => {
                let err = String::from_utf8_lossy(&done.stderr);
                Err(Failure::new(
                    error_kind(&err),
                    format!("claude exit {}: {}", done.code.unwrap_or(-1), err),
                ))
            }
            Err(f) => Err(f),
        },
    };
    Outcome {
        call,
        started,
        usage,
    }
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
        let check = |t: &str| incident::validate(t, &inc);
        let (model, usage, r) = parse_result(&ok, &check);
        assert_eq!(model.as_deref(), Some("claude-test"));
        assert!(r.is_ok(), "{r:?}");
        // #38: usage is read when reported, and unknown (not 0) when not.
        assert_eq!(usage, Usage::default());
        let used = ok.replace(
            "\"num_turns\":1",
            "\"num_turns\":1,\"usage\":{\"input_tokens\":7,\"output_tokens\":3}",
        );
        let (_, usage, _) = parse_result(&used, &check);
        assert_eq!((usage.input, usage.output), (Some(7), Some(3)));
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
            (ok.replace("\"num_turns\":1,", ""), Kind::InvalidResponse),
            ("garbage".to_string(), Kind::InvalidResponse),
        ];
        for (raw, want) in cases {
            assert_eq!(
                parse_result(&raw, &check).2.unwrap_err().kind,
                want,
                "{raw}"
            );
        }
    }

    /// #50: same-process threads reading one clock value must still get distinct dirs.
    #[test]
    fn work_dirs_are_unique_under_concurrency() {
        let n = 64;
        let gate = Arc::new(std::sync::Barrier::new(n));
        let handles: Vec<_> = (0..n)
            .map(|_| {
                let gate = Arc::clone(&gate);
                std::thread::spawn(move || {
                    gate.wait();
                    WorkDir::new()
                })
            })
            .collect();
        let dirs: Vec<WorkDir> = handles
            .into_iter()
            .map(|h| h.join().unwrap().expect("work dir"))
            .collect();
        let paths: std::collections::HashSet<_> = dirs.iter().map(|d| d.0.clone()).collect();
        assert_eq!(paths.len(), n);
    }

    /// #50: one clock value with distinct sequence numbers names distinct dirs, and a
    /// pre-created path fails closed with mode 0700 kept on what we do create.
    #[test]
    fn work_dir_name_is_unique_per_seq_and_never_adopts() {
        use std::os::unix::fs::PermissionsExt;
        assert_ne!(WorkDir::path(7, 0), WorkDir::path(7, 1));
        let p = WorkDir::path(7, u64::MAX);
        let d = WorkDir::create(p.clone()).expect("fresh dir");
        let mode = std::fs::metadata(&p).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o700);
        let err = WorkDir::create(p.clone())
            .err()
            .expect("existing dir adopted");
        assert_eq!(err.kind(), std::io::ErrorKind::AlreadyExists);
        drop(d);
        assert!(!p.exists());
    }

    #[test]
    fn base_args_disable_tools_and_customizations() {
        let a = base_args();
        let after = |flag: &str| a.iter().position(|x| x == flag).map(|i| a[i + 1].as_str());
        assert_eq!(after("--tools"), Some(""));
        assert_eq!(after("--output-format"), Some("stream-json"));
        assert_eq!(after("--setting-sources"), Some(""));
        assert_eq!(after("--mcp-config"), Some(r#"{"mcpServers":{}}"#));
        for flag in [
            "--verbose",
            "--include-hook-events",
            "--include-partial-messages",
            "--strict-mcp-config",
            "--no-session-persistence",
            "--safe-mode",
        ] {
            assert!(a.iter().any(|x| x == flag), "{flag}");
        }
    }
}
