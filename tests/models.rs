//! End-to-end tests of `agentdog models` and of the local-only build boundary.
//!
//! Runtime mocks listen on 127.0.0.1 ephemeral ports. No test reaches a non-loopback
//! host or reads the real Claude Code logs: every run names its own projects directory,
//! bin root, `HOME` and `XDG_STATE_HOME`.
// #32: local-only V1, criteria (a) to (e).

use std::collections::BTreeMap;
use std::io::{Read, Write};
use std::net::TcpListener;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{Duration, Instant, SystemTime};

use serde_json::Value;

// #44: the shared real-curl resolver, also used by tests/explain.rs.
#[path = "common/curl.rs"]
#[allow(dead_code)]
mod curl;

struct Tmp(PathBuf);

impl Tmp {
    fn new(tag: &str) -> Tmp {
        let nanos = SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let p = std::env::temp_dir().join(format!(
            "agentdog-models-{tag}-{}-{nanos}",
            std::process::id()
        ));
        for d in ["home", "state", "bin", "projects"] {
            std::fs::create_dir_all(p.join(d)).unwrap();
        }
        Tmp(std::fs::canonicalize(&p).unwrap())
    }

    /// Copies the shared fixture to `projects/fixture/claude.jsonl`.
    fn with_fixture(self) -> Tmp {
        let src = Path::new(env!("CARGO_MANIFEST_DIR")).join("fixtures/local-usage/claude.jsonl");
        let dir = self.0.join("projects/fixture");
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::copy(src, dir.join("claude.jsonl")).unwrap();
        self
    }

    /// Copies the Codex fixture to `home/.codex/sessions/2026/12/14/`.
    // #33: the default CODEX_HOME under the test's HOME.
    fn with_codex_fixture(self) -> Tmp {
        let src = Path::new(env!("CARGO_MANIFEST_DIR")).join("fixtures/local-usage/codex.jsonl");
        let dir = self.0.join("home/.codex/sessions/2026/12/14");
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::copy(src, dir.join("rollout-fixture.jsonl")).unwrap();
        self
    }

    fn path(&self, rel: &str) -> String {
        self.0.join(rel).to_str().unwrap().to_string()
    }
}

impl Drop for Tmp {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// A loopback port with nothing listening.
fn dead_port() -> u16 {
    TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

/// Runs the binary with only `HOME` and `XDG_STATE_HOME` from `t` in its environment.
fn agentdog(t: &Tmp, args: &[&str]) -> (i32, String, String) {
    let out = Command::new(env!("CARGO_BIN_EXE_agentdog"))
        .env_clear()
        .env("HOME", t.path("home"))
        .env("XDG_STATE_HOME", t.path("state"))
        .args(args)
        .output()
        .unwrap();
    (
        out.status.code().unwrap_or(-1),
        String::from_utf8_lossy(&out.stdout).into_owned(),
        String::from_utf8_lossy(&out.stderr).into_owned(),
    )
}

/// `models` over `t`'s projects and bin root, with the given runtime ports.
fn models(t: &Tmp, ollama: u16, llama: u16, extra: &[&str]) -> (i32, String, String) {
    let (projects, bin) = (t.path("projects"), t.path("bin"));
    let (o, l) = (ollama.to_string(), llama.to_string());
    let mut args = vec![
        "models",
        "--claude-projects",
        &projects,
        "--bin-root",
        &bin,
        "--ollama-port",
        &o,
        "--llama-server-port",
        &l,
    ];
    args.extend_from_slice(extra);
    agentdog(t, &args)
}

fn json(out: &str) -> Value {
    serde_json::from_str(out).unwrap_or_else(|e| panic!("{e}: {out}"))
}

fn source<'a>(v: &'a Value, name: &str) -> &'a Value {
    v["sources"]
        .as_array()
        .unwrap()
        .iter()
        .find(|s| s["source"] == name)
        .unwrap_or_else(|| panic!("no source {name}: {v}"))
}

fn rows<'a>(v: &'a Value, src: &str) -> Vec<&'a Value> {
    v["models"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|m| m["source"] == src)
        .collect()
}

/// Every file under `dir` with its size and modification time.
fn snapshot(dir: &Path) -> BTreeMap<PathBuf, (u64, SystemTime)> {
    let mut out = BTreeMap::new();
    let mut stack = vec![dir.to_path_buf()];
    while let Some(d) = stack.pop() {
        for e in std::fs::read_dir(&d).unwrap().flatten() {
            let m = e.metadata().unwrap();
            if m.is_dir() {
                stack.push(e.path());
            }
            out.insert(e.path(), (m.len(), m.modified().unwrap()));
        }
    }
    out
}

/// (b) The fixture's totals: one human prompt, two requests, 24 in, 8 out; the tool
/// result, meta record, harness tag, streaming duplicate and synthetic record do not
/// count; the cut-short line is skipped and counted. Runtimes absent, exit 0.
#[test]
fn fixture_totals_and_absent_runtimes() {
    let t = Tmp::new("totals").with_fixture();
    let (code, out, err) = models(&t, dead_port(), dead_port(), &[]);
    assert_eq!(code, 0, "{err}");
    let v = json(&out);
    let claude = source(&v, "claude-code");
    assert_eq!(claude["status"], "read");
    assert_eq!(claude["files"], 1);
    assert_eq!(claude["malformed_lines"], 1);
    let r = rows(&v, "claude-code");
    assert_eq!(r.len(), 1, "{v}");
    let m = r[0];
    assert_eq!(m["model"], "fixture-model");
    assert_eq!(m["prompts"], 1);
    assert_eq!(m["requests"], 2);
    assert_eq!(m["input_tokens"], 24);
    assert_eq!(m["output_tokens"], 8);
    assert!(m["cache_read_input_tokens"].is_null() && m["cache_creation_input_tokens"].is_null());
    // The cut-short line may have held a request, so the row is not complete.
    assert_eq!(m["counts"], "partial");
    assert_eq!(m["first_seen"], "2026-12-14T12:00:00Z");
    assert_eq!(m["last_seen"], "2026-12-14T12:00:03Z");
    // (c) nothing listening: absent, not an error, and no runtime rows.
    assert_eq!(source(&v, "ollama")["status"], "absent");
    assert_eq!(source(&v, "llama-server")["status"], "absent");
    assert_eq!(v["models"].as_array().unwrap().len(), 1);
}

/// Writes `lines` as `projects/p/<name>` under `t`.
fn transcript(t: &Tmp, name: &str, lines: &[&str]) -> PathBuf {
    let dir = t.0.join("projects/p");
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join(name);
    std::fs::write(&path, lines.join("\n")).unwrap();
    path
}

const CLEAN_REQUEST: &str = r#"{"type":"assistant","timestamp":"2026-12-14T12:00:01Z","requestId":"r1","message":{"id":"m1","model":"clean-model","usage":{"input_tokens":3,"output_tokens":2}}}"#;

/// #32 critic 1: with every line read the row is `reported`; an unreadable transcript
/// makes it `partial`, because the dropped file may have held requests.
#[test]
fn dropped_input_makes_counts_partial() {
    let t = Tmp::new("dropped");
    transcript(&t, "a.jsonl", &[CLEAN_REQUEST]);
    let (_, out, _) = models(&t, dead_port(), dead_port(), &[]);
    assert_eq!(rows(&json(&out), "claude-code")[0]["counts"], "reported");
    let locked = transcript(&t, "b.jsonl", &[CLEAN_REQUEST]);
    std::fs::set_permissions(&locked, std::fs::Permissions::from_mode(0o000)).unwrap();
    let (code, out, _) = models(&t, dead_port(), dead_port(), &[]);
    std::fs::set_permissions(&locked, std::fs::Permissions::from_mode(0o600)).unwrap();
    assert_eq!(code, 0);
    let v = json(&out);
    assert_eq!(source(&v, "claude-code")["unreadable_files"], 1);
    let m = rows(&v, "claude-code")[0];
    assert_eq!(
        (m["requests"].as_u64(), m["input_tokens"].as_u64()),
        (Some(1), Some(3))
    );
    assert_eq!(m["counts"], "partial");
}

/// #32 critic 2: a prompt with no request in its file lands in the row whose model is
/// null; its token counts are null and `counts` is `unknown`, never 0.
#[test]
fn unanswered_prompt_row_has_unknown_tokens() {
    let t = Tmp::new("unanswered");
    transcript(
        &t,
        "a.jsonl",
        &[
            r#"{"type":"user","uuid":"u1","timestamp":"2026-12-14T12:00:00Z","message":{"role":"user","content":"PRIVATE_UNANSWERED_452"}}"#,
        ],
    );
    let (_, out, _) = models(&t, dead_port(), dead_port(), &[]);
    let v = json(&out);
    let m = rows(&v, "claude-code")[0];
    assert!(m["model"].is_null());
    assert_eq!(
        (m["prompts"].as_u64(), m["requests"].as_u64()),
        (Some(1), Some(0))
    );
    for k in ["input_tokens", "output_tokens", "requests_without_usage"] {
        assert!(m[k].is_null(), "{k}: {m}");
    }
    assert_eq!(m["counts"], "unknown");
    assert!(!out.contains("PRIVATE_UNANSWERED"));
}

/// A missing projects directory is `absent`, still exit 0.
#[test]
fn missing_claude_dir_is_absent() {
    let t = Tmp::new("nodir");
    std::fs::remove_dir(t.0.join("projects")).unwrap();
    let (code, out, _) = models(&t, dead_port(), dead_port(), &[]);
    assert_eq!(code, 0);
    assert_eq!(source(&json(&out), "claude-code")["status"], "absent");
}

/// Rescan: two runs over unchanged input print identical output, and `models` writes
/// no file anywhere under the test home, state dir or input tree.
#[test]
fn rescan_is_identical_and_writes_nothing() {
    // #33: with the Codex fixture too.
    let t = Tmp::new("rescan").with_fixture().with_codex_fixture();
    let before = snapshot(&t.0);
    let (o, l) = (dead_port(), dead_port());
    let (_, first, _) = models(&t, o, l, &[]);
    let (_, second, _) = models(&t, o, l, &[]);
    assert_eq!(first, second);
    let (_, text1, _) = models(&t, o, l, &["--text"]);
    let (_, text2, _) = models(&t, o, l, &["--text"]);
    assert_eq!(text1, text2);
    assert_eq!(snapshot(&t.0), before, "models wrote or changed a file");
}

/// (d) No fixture canary (prompt, tool result, response, meta or notification text)
/// appears on stdout or stderr, in JSON or text form.
#[test]
fn no_prompt_text_in_output() {
    let t = Tmp::new("privacy").with_fixture().with_codex_fixture();
    let fixture = std::fs::read_to_string(t.0.join("projects/fixture/claude.jsonl")).unwrap();
    assert!(
        fixture.contains("PRIVATE_FIXTURE_PROMPT_452"),
        "canary moved"
    );
    // #33: the Codex prompt canary, written twice in the fixture.
    let codex =
        std::fs::read_to_string(t.0.join("home/.codex/sessions/2026/12/14/rollout-fixture.jsonl"))
            .unwrap();
    assert_eq!(codex.matches("PRIVATE_FIXTURE_CODEX_452").count(), 2);
    for extra in [&[][..], &["--text"]] {
        let (code, out, err) = models(&t, dead_port(), dead_port(), extra);
        assert_eq!(code, 0);
        for stream in [&out, &err] {
            assert!(!stream.contains("PRIVATE_FIXTURE"), "leak: {stream}");
            assert!(!stream.contains("_452"), "leak: {stream}");
        }
    }
}

/// Serves `routes` (path to status and body) on a loopback port until dropped.
/// `chunked` sends the body with chunked transfer encoding.
struct MockRuntime {
    port: u16,
    hits: std::sync::mpsc::Receiver<String>,
}

impl MockRuntime {
    fn start(routes: Vec<(&'static str, u16, String)>, chunked: bool) -> MockRuntime {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let (tx, hits) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            for stream in listener.incoming() {
                let Ok(mut s) = stream else { return };
                s.set_read_timeout(Some(Duration::from_secs(5))).ok();
                let mut buf = Vec::new();
                let mut chunk = [0u8; 4096];
                while !buf.windows(4).any(|w| w == b"\r\n\r\n") {
                    match s.read(&mut chunk) {
                        Ok(n) if n > 0 => buf.extend_from_slice(&chunk[..n]),
                        _ => break,
                    }
                }
                let head = String::from_utf8_lossy(&buf).into_owned();
                let path = head.split(' ').nth(1).unwrap_or("").to_string();
                let _ = tx.send(head.lines().next().unwrap_or("").to_string());
                let (status, body) = routes
                    .iter()
                    .find(|(p, _, _)| *p == path)
                    .map(|(_, s, b)| (*s, b.clone()))
                    .unwrap_or((404, "{}".to_string()));
                let resp = if chunked {
                    let mid = body.len() / 2;
                    format!(
                        "HTTP/1.1 {status} X\r\nTransfer-Encoding: chunked\r\n\r\n{:x}\r\n{}\r\n{:x}\r\n{}\r\n0\r\n\r\n",
                        mid,
                        &body[..mid],
                        body.len() - mid,
                        &body[mid..]
                    )
                } else {
                    format!(
                        "HTTP/1.1 {status} X\r\nContent-Length: {}\r\n\r\n{body}",
                        body.len()
                    )
                };
                let _ = s.write_all(resp.as_bytes());
            }
        });
        MockRuntime { port, hits }
    }

    fn requests(&self) -> Vec<String> {
        let deadline = Instant::now() + Duration::from_millis(200);
        let mut out = Vec::new();
        while let Ok(r) = self
            .hits
            .recv_timeout(deadline.saturating_duration_since(Instant::now()))
        {
            out.push(r);
        }
        out
    }
}

/// (c) A mock Ollama: the loaded model from /api/ps, the installed rest from
/// /api/tags (chunked), source `ollama`, every count unknown (null), never 0.
#[test]
fn mock_ollama_lists_models_with_unknown_counts() {
    let t = Tmp::new("ollama");
    let mock = MockRuntime::start(
        vec![
            (
                "/api/ps",
                200,
                r#"{"models":[{"name":"llama3.2:3b","size":1}]}"#.into(),
            ),
            (
                "/api/tags",
                200,
                r#"{"models":[{"name":"llama3.2:3b"},{"name":"qwen2.5:7b"}]}"#.into(),
            ),
        ],
        true,
    );
    let (code, out, err) = models(&t, mock.port, dead_port(), &[]);
    assert_eq!(code, 0, "{err}");
    let v = json(&out);
    assert_eq!(source(&v, "ollama")["status"], "running");
    assert_eq!(
        source(&v, "ollama")["endpoint"],
        format!("127.0.0.1:{}", mock.port)
    );
    let r = rows(&v, "ollama");
    let states: Vec<(&str, &str)> = r
        .iter()
        .map(|m| (m["model"].as_str().unwrap(), m["state"].as_str().unwrap()))
        .collect();
    assert_eq!(
        states,
        [("llama3.2:3b", "loaded"), ("qwen2.5:7b", "installed")]
    );
    for m in &r {
        assert_eq!(m["counts"], "unknown");
        for k in ["prompts", "requests", "input_tokens", "output_tokens"] {
            assert!(m[k].is_null(), "{k} must be unknown: {m}");
        }
    }
    let reqs = mock.requests();
    assert!(reqs.iter().all(|r| r.starts_with("GET /api/")), "{reqs:?}");
    let (_, text, _) = models(&t, mock.port, dead_port(), &["--text"]);
    let line = text.lines().find(|l| l.starts_with("llama3.2:3b")).unwrap();
    assert!(
        line.contains("ollama") && line.contains("unknown"),
        "{line}"
    );
    assert!(!line.contains(" 0 "), "{line}");
}

/// (c) A mock llama-server with no /v1/models: /props names the model file; only its
/// base name is reported. A listener that is not a runtime is `unrecognized`.
#[test]
fn mock_llama_server_falls_back_to_props() {
    let t = Tmp::new("llama");
    let mock = MockRuntime::start(
        vec![(
            "/props",
            200,
            r#"{"model_path":"/srv/models/tiny-q4.gguf"}"#.into(),
        )],
        false,
    );
    let other = MockRuntime::start(vec![], false);
    let (code, out, _) = models(&t, other.port, mock.port, &[]);
    assert_eq!(code, 0);
    let v = json(&out);
    assert_eq!(source(&v, "llama-server")["status"], "running");
    let r = rows(&v, "llama-server");
    assert_eq!(r.len(), 1);
    assert_eq!(r[0]["model"], "tiny-q4.gguf");
    assert_eq!(r[0]["state"], "loaded");
    assert_eq!(r[0]["counts"], "unknown");
    assert_eq!(source(&v, "ollama")["status"], "unrecognized");
    assert!(!out.contains("/srv/models"));
}

/// A Codex launcher in the bin root is listed as discovered with unknown usage, and
/// produces no model row (so no count can read as 0). Claude Code has a reader and is
/// not listed as a client.
#[test]
fn discovered_client_has_unknown_usage() {
    let t = Tmp::new("clients");
    for name in ["codex", "claude"] {
        let p = t.0.join("bin").join(name);
        std::fs::write(&p, "#!/bin/sh\nexit 0\n").unwrap();
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o755)).unwrap();
    }
    let (code, out, _) = models(&t, dead_port(), dead_port(), &[]);
    assert_eq!(code, 0);
    let v = json(&out);
    let codex = source(&v, "codex");
    assert_eq!(codex["status"], "discovered");
    assert_eq!(codex["usage"], "unknown");
    assert!(rows(&v, "codex").is_empty());
    let names: Vec<&str> = v["sources"]
        .as_array()
        .unwrap()
        .iter()
        .map(|s| s["source"].as_str().unwrap())
        .collect();
    assert_eq!(names, ["claude-code", "ollama", "llama-server", "codex"]);
}

/// (a) `account` exists only with `cloud-account`; the help text matches the build;
/// `health`, `inventory` and `explain` with inference off work in both builds.
#[test]
fn account_command_matches_the_build() {
    let t = Tmp::new("build");
    let (code, out, err) = agentdog(&t, &["account", "openrouter"]);
    let (_, help, _) = agentdog(&t, &["help"]);
    if cfg!(feature = "cloud-account") {
        assert_ne!(code, 2, "{err}");
        assert!(help.contains("account bedrock"));
    } else {
        assert_eq!(code, 2);
        assert!(out.is_empty() && err.contains("Usage: agentdog"));
        assert!(!help.contains("account"), "{help}");
    }
    assert!(help.contains("models"));
    let (code, out, _) = agentdog(&t, &["health"]);
    assert!(code == 0 || code == 1);
    assert!(json(&out).is_object());
    let bin = t.path("bin");
    let (code, out, _) = agentdog(&t, &["inventory", "--bin-root", &bin]);
    assert_eq!(code, 0);
    assert!(json(&out).is_object());
    let incident = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/fixtures/incidents/build-oom.json"
    );
    let (code, out, _) = agentdog(&t, &["explain", "--incident", incident]);
    assert_eq!(code, 0);
    assert_eq!(json(&out)["status"], "off");
}

/// (e) The local-only build refuses a hosted explain provider with exit 2 and a clear
/// reason; the cloud build accepts the name and fails later without a credential.
#[test]
fn explain_hosted_provider_matches_the_build() {
    let t = Tmp::new("explain");
    let incident = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/fixtures/incidents/build-oom.json"
    );
    // #44: name a curl the test resolved itself (env, PATH, fixed paths); product discovery
    // checks only /usr/bin and /bin, which a host such as EVO lacks.
    let config = t.0.join("agentdog.toml");
    std::fs::write(
        &config,
        format!(
            "[explain]\ncurl_path = \"{}\"\n",
            curl::real_curl(&t.0.join("no-shim"))
        ),
    )
    .unwrap();
    let (code, out, err) = agentdog(
        &t,
        &[
            "explain",
            "--incident",
            incident,
            "--provider",
            "openrouter",
            "--config",
            config.to_str().unwrap(),
        ],
    );
    if cfg!(feature = "hosted-explain") {
        assert_eq!(code, 0, "{err}");
        assert_eq!(json(&out)["status"], "credential_missing");
    } else {
        assert_eq!(code, 2);
        assert!(out.is_empty());
        assert!(err.contains("local-only build"), "{err}");
    }
}

/// (e) The local-only binary carries no hosted endpoint; the cloud binary does, which
/// shows the check can fail.
#[test]
fn local_binary_has_no_hosted_path() {
    let bin = std::fs::read(env!("CARGO_BIN_EXE_agentdog")).unwrap();
    let has = |needle: &str| bin.windows(needle.len()).any(|w| w == needle.as_bytes());
    let hosted_explain = [
        "openrouter.ai/api/v1/chat",
        "api.fireworks.ai",
        "bedrock-runtime.",
    ];
    let cloud_account = ["openrouter.ai/api/v1/activity", "monitoring.googleapis.com"];
    for n in hosted_explain {
        assert_eq!(has(n), cfg!(feature = "hosted-explain"), "{n}");
    }
    for n in cloud_account {
        assert_eq!(has(n), cfg!(feature = "cloud-account"), "{n}");
    }
}

/// Runs `models` with no `--claude-projects`, so the defaults apply, plus `vars`.
fn models_default_dirs(t: &Tmp, vars: &[(&str, String)]) -> Value {
    let (bin, o, l) = (
        t.path("bin"),
        dead_port().to_string(),
        dead_port().to_string(),
    );
    let out = Command::new(env!("CARGO_BIN_EXE_agentdog"))
        .env_clear()
        .env("HOME", t.path("home"))
        .envs(vars.iter().map(|(k, v)| (*k, v.as_str())))
        .args([
            "models",
            "--bin-root",
            &bin,
            "--ollama-port",
            &o,
            "--llama-server-port",
            &l,
        ])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(0));
    json(&String::from_utf8_lossy(&out.stdout))
}

fn claude_sources(v: &Value) -> Vec<&Value> {
    v["sources"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|s| s["source"] == "claude-code")
        .collect()
}

/// #32 ruling 5: both `CLAUDE_CONFIG_DIR` and `~/.claude` are read, one source entry
/// each; a copy of the same transcript in both counts once; a config dir that links to
/// `~/.claude` is read once.
#[test]
fn reads_config_dir_and_home_dir_once_each() {
    let t = Tmp::new("dirs");
    let fixture = Path::new(env!("CARGO_MANIFEST_DIR")).join("fixtures/local-usage/claude.jsonl");
    for root in ["home/.claude/projects/a", "cfg/projects/b"] {
        std::fs::create_dir_all(t.0.join(root)).unwrap();
        std::fs::copy(&fixture, t.0.join(root).join("s.jsonl")).unwrap();
    }
    let v = models_default_dirs(&t, &[("CLAUDE_CONFIG_DIR", t.path("cfg"))]);
    let dirs: Vec<&str> = claude_sources(&v)
        .iter()
        .map(|s| s["path"].as_str().unwrap())
        .collect();
    assert_eq!(
        dirs,
        [t.path("cfg/projects"), t.path("home/.claude/projects")]
    );
    let m = rows(&v, "claude-code");
    assert_eq!(m.len(), 1);
    assert_eq!(
        (m[0]["prompts"].as_u64(), m[0]["requests"].as_u64()),
        (Some(1), Some(2))
    );
    assert_eq!(m[0]["input_tokens"], 24);

    std::os::unix::fs::symlink(t.0.join("home/.claude"), t.0.join("link")).unwrap();
    let v = models_default_dirs(&t, &[("CLAUDE_CONFIG_DIR", t.path("link"))]);
    let dirs: Vec<&str> = claude_sources(&v)
        .iter()
        .map(|s| s["path"].as_str().unwrap())
        .collect();
    assert_eq!(dirs, [t.path("home/.claude/projects")]);
}

/// #32 ruling 6: by default only transcripts modified in the last 7 days are read; an
/// older one is skipped and counted, and `--all` reads it. The window is in the output.
#[test]
fn default_window_skips_old_transcripts() {
    let t = Tmp::new("window").with_fixture();
    let old = std::fs::File::options()
        .write(true)
        .open(t.0.join("projects/fixture/claude.jsonl"))
        .unwrap();
    old.set_modified(SystemTime::now() - Duration::from_secs(8 * 86_400))
        .unwrap();
    drop(old);
    let (code, out, _) = models(&t, dead_port(), dead_port(), &[]);
    assert_eq!(code, 0);
    let v = json(&out);
    assert_eq!(v["window"], "7d");
    let src = source(&v, "claude-code");
    assert_eq!(
        (src["files"].as_u64(), src["files_outside_window"].as_u64()),
        (Some(0), Some(1))
    );
    assert!(rows(&v, "claude-code").is_empty());
    let (_, text, _) = models(&t, dead_port(), dead_port(), &["--text"]);
    assert!(
        text.starts_with("WINDOW  transcripts modified in the last 7 days"),
        "{text}"
    );

    let (_, out, _) = models(&t, dead_port(), dead_port(), &["--all"]);
    let v = json(&out);
    assert_eq!(v["window"], "all");
    assert_eq!(source(&v, "claude-code")["files"], 1);
    assert_eq!(rows(&v, "claude-code")[0]["requests"], 2);
}

/// #32 critic 3: a runtime that accepts and never replies is `unresponsive`, and the
/// whole run stays inside a wall-clock bound (2 s read timeout, 3 s total per probe).
#[test]
fn silent_runtime_is_unresponsive_within_bound() {
    let t = Tmp::new("silent");
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    std::thread::spawn(move || {
        let mut held = Vec::new();
        for s in listener.incoming().flatten() {
            held.push(s); // accept, read nothing, write nothing
        }
    });
    let start = Instant::now();
    let (code, out, _) = models(&t, port, dead_port(), &[]);
    let elapsed = start.elapsed();
    assert_eq!(code, 0);
    assert_eq!(source(&json(&out), "ollama")["status"], "unresponsive");
    assert!(elapsed < Duration::from_secs(8), "took {elapsed:?}");
}

/// #32 critic 3: a response over the 1 MiB cap is not parsed: the runtime reads as
/// `unrecognized` with no model rows.
#[test]
fn oversized_runtime_response_is_unrecognized() {
    let t = Tmp::new("huge");
    let name = "m".repeat(2 * 1024 * 1024);
    let body = format!(r#"{{"models":[{{"name":"{name}"}}]}}"#);
    let mock = MockRuntime::start(vec![("/api/ps", 200, body)], false);
    let (code, out, _) = models(&t, mock.port, dead_port(), &[]);
    assert_eq!(code, 0);
    let v = json(&out);
    assert_eq!(source(&v, "ollama")["status"], "unrecognized");
    assert!(rows(&v, "ollama").is_empty());
}

/// #32 critic 3: requests that report no usage leave the token counts null (not 0),
/// with `requests_without_usage` and `counts: partial`.
#[test]
fn requests_without_usage_have_null_tokens() {
    let t = Tmp::new("nousage");
    transcript(
        &t,
        "a.jsonl",
        &[
            r#"{"type":"assistant","requestId":"r1","message":{"id":"m1","model":"bare-model"}}"#,
            r#"{"type":"assistant","requestId":"r2","message":{"id":"m2","model":"bare-model","usage":{}}}"#,
        ],
    );
    let (_, out, _) = models(&t, dead_port(), dead_port(), &[]);
    let v = json(&out);
    let m = rows(&v, "claude-code")[0];
    assert_eq!(m["requests"], 2);
    assert!(
        m["input_tokens"].is_null() && m["output_tokens"].is_null(),
        "{m}"
    );
    assert_eq!(m["requests_without_usage"], 2);
    assert_eq!(m["counts"], "partial");
}

/// #33 (b): the Codex fixture's exact totals. The prompt written as a message and as an
/// event counts once; the cumulative `token_count` samples give 24 in and 8 out, not the
/// 35 and 11 that adding them gives. The log names no request, so `requests` is null
/// and the row `partial`. With the binary present, Codex is read, not discovered.
#[test]
fn codex_fixture_totals() {
    let t = Tmp::new("codex").with_codex_fixture();
    let p = t.0.join("bin/codex");
    std::fs::write(&p, "#!/bin/sh\nexit 0\n").unwrap();
    std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o755)).unwrap();
    let (code, out, err) = models(&t, dead_port(), dead_port(), &[]);
    assert_eq!(code, 0, "{err}");
    let v = json(&out);
    let src = source(&v, "codex");
    assert_eq!(src["status"], "read");
    assert_eq!(src["path"], t.path("home/.codex"));
    assert_eq!(
        (src["files"].as_u64(), src["compressed_files"].as_u64()),
        (Some(1), Some(0))
    );
    let codex_sources = v["sources"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|s| s["source"] == "codex")
        .count();
    assert_eq!(codex_sources, 1, "{v}");
    let r = rows(&v, "codex");
    assert_eq!(r.len(), 1, "{v}");
    let m = r[0];
    assert_eq!(m["model"], "fixture-model");
    assert_eq!(m["prompts"], 1);
    assert_eq!(
        (m["input_tokens"].as_u64(), m["output_tokens"].as_u64()),
        (Some(24), Some(8))
    );
    assert!(m["requests"].is_null(), "{m}");
    assert_eq!(m["counts"], "partial");
    for k in [
        "cache_read_input_tokens",
        "cache_creation_input_tokens",
        "reasoning_output_tokens",
    ] {
        assert!(m[k].is_null(), "{k}: {m}");
    }
    assert_eq!(m["first_seen"], "2026-12-14T12:00:01Z");
    assert_eq!(m["last_seen"], "2026-12-14T12:00:03Z");
    let (_, text, _) = models(&t, dead_port(), dead_port(), &["--text"]);
    let line = text
        .lines()
        .find(|l| l.contains(" codex ") && l.starts_with("fixture-model"))
        .unwrap();
    assert!(line.contains("unknown") && line.contains(" 24 "), "{line}");
}

/// #33: `CODEX_HOME` replaces `~/.codex`.
#[test]
fn codex_home_env_is_honoured() {
    let t = Tmp::new("codexhome").with_codex_fixture();
    std::fs::rename(t.0.join("home/.codex"), t.0.join("cx")).unwrap();
    let v = models_default_dirs(&t, &[("CODEX_HOME", t.path("cx"))]);
    assert_eq!(source(&v, "codex")["path"], t.path("cx"));
    assert_eq!(rows(&v, "codex")[0]["input_tokens"], 24);
}

/// #33: a compressed session in the window is counted, not read, and makes the rows
/// `partial`; an old session is outside the default window, yet Codex still reads as
/// found; an empty sessions directory leaves Codex discovered.
#[test]
fn codex_compressed_window_and_empty() {
    let t = Tmp::new("codexzst").with_codex_fixture();
    let day = t.0.join("home/.codex/sessions/2026/12/14");
    std::fs::write(day.join("rollout-old.jsonl.zst"), b"\x28\xb5\x2f\xfd").unwrap();
    let v = json(&models(&t, dead_port(), dead_port(), &[]).1);
    assert_eq!(source(&v, "codex")["compressed_files"], 1);
    // #33 ruling A: the source names the reason the rows are partial.
    assert_eq!(
        source(&v, "codex")["partial_reason"],
        serde_json::json!(["compressed sessions not read: 1"])
    );
    assert_eq!(rows(&v, "codex")[0]["counts"], "partial");
    let (_, text, _) = models(&t, dead_port(), dead_port(), &["--text"]);
    assert!(
        text.contains("rows partial: compressed sessions not read: 1\n"),
        "{text}"
    );
    std::fs::remove_file(day.join("rollout-old.jsonl.zst")).unwrap();
    let v = json(&models(&t, dead_port(), dead_port(), &[]).1);
    assert!(source(&v, "codex")["partial_reason"].is_null(), "{v}");

    let f = std::fs::File::options()
        .write(true)
        .open(day.join("rollout-fixture.jsonl"))
        .unwrap();
    f.set_modified(SystemTime::now() - Duration::from_secs(8 * 86_400))
        .unwrap();
    drop(f);
    let v = json(&models(&t, dead_port(), dead_port(), &[]).1);
    let src = source(&v, "codex");
    assert_eq!(
        (src["files"].as_u64(), src["files_outside_window"].as_u64()),
        (Some(0), Some(1))
    );
    assert!(rows(&v, "codex").is_empty());
    let v = json(&models(&t, dead_port(), dead_port(), &["--all"]).1);
    assert_eq!(rows(&v, "codex")[0]["output_tokens"], 8);

    std::fs::remove_file(day.join("rollout-fixture.jsonl")).unwrap();
    let p = t.0.join("bin/codex");
    std::fs::write(&p, "#!/bin/sh\nexit 0\n").unwrap();
    std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o755)).unwrap();
    let v = json(&models(&t, dead_port(), dead_port(), &[]).1);
    assert_eq!(source(&v, "codex")["status"], "discovered");
}

/// #33 ruling A: usage with no model is the only cause; the rows are `partial` and
/// `partial_reason` names it.
#[test]
fn codex_unattributed_only_is_named() {
    let t = Tmp::new("codexunattr").with_codex_fixture();
    let day = t.0.join("home/.codex/sessions/2026/12/14");
    std::fs::write(
        day.join("rollout-nomodel.jsonl"),
        r#"{"timestamp":"2026-12-14T12:00:00Z","type":"token_usage_record","payload":{"response_id":"r9","usage":{"input_tokens":1,"output_tokens":1}}}"#,
    )
    .unwrap();
    let v = json(&models(&t, dead_port(), dead_port(), &[]).1);
    let src = source(&v, "codex");
    assert_eq!(src["unattributed_usage"], 1);
    assert_eq!(
        src["partial_reason"],
        serde_json::json!(["usage records with no model: 1"])
    );
    assert_eq!(rows(&v, "codex")[0]["counts"], "partial");
}

/// #33 ruling A: compressed sessions and a malformed line are both named, in order,
/// in JSON and in `--text`.
#[test]
fn codex_compressed_and_malformed_both_named() {
    let t = Tmp::new("codexboth").with_codex_fixture();
    let day = t.0.join("home/.codex/sessions/2026/12/14");
    std::fs::write(day.join("rollout-old.jsonl.zst"), b"\x28\xb5\x2f\xfd").unwrap();
    std::fs::write(
        day.join("rollout-cut.jsonl"),
        r#"{"timestamp":"2026-12-14T12:00:00Z","type":"turn_context","payload":{"model":"#,
    )
    .unwrap();
    let v = json(&models(&t, dead_port(), dead_port(), &[]).1);
    assert_eq!(
        source(&v, "codex")["partial_reason"],
        serde_json::json!(["compressed sessions not read: 1", "malformed lines: 1"])
    );
    let (_, text, _) = models(&t, dead_port(), dead_port(), &["--text"]);
    assert!(
        text.contains("rows partial: compressed sessions not read: 1; malformed lines: 1\n"),
        "{text}"
    );
}
