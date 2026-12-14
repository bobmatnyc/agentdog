//! Contract tests for `agentdog explain` with fake `curl` and `claude` executables.
//!
//! The fakes record their argv, stdin, working directory and environment to files and
//! replay canned responses, so they double as the mock server: no test touches the
//! network or runs a real model. A counting `Host` proves which variables are read.
// See #3

use std::cell::RefCell;
use std::collections::HashMap;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};

use serde_json::{Value, json};

use super::*;

/// A canary credential, assembled so no contiguous copy sits in the repo.
fn canary() -> String {
    ["sk-or-v1-", "CANARY", "0123456789abcdefghij"].concat()
}

/// Host with fixed variables that records every read.
struct TestHost {
    vars: HashMap<String, String>,
    keychain: Option<String>,
    reads: RefCell<Vec<String>>,
}

impl TestHost {
    fn new(vars: &[(&str, &str)]) -> TestHost {
        TestHost {
            vars: vars
                .iter()
                .map(|(k, v)| (k.to_string(), v.to_string()))
                .collect(),
            keychain: None,
            reads: RefCell::new(Vec::new()),
        }
    }

    /// Every credential-bearing variable set to the canary.
    fn with_canary() -> TestHost {
        let c = canary();
        TestHost::new(&[
            ("OPENROUTER_API_KEY", &c),
            ("FIREWORKS_API_KEY", &c),
            ("AWS_BEARER_TOKEN_BEDROCK", &c),
            ("PATH", "/usr/bin:/bin"),
            ("HOME", "/nonexistent-home"),
        ])
    }

    fn reads(&self) -> Vec<String> {
        self.reads.borrow().clone()
    }
}

impl Host for TestHost {
    fn env(&self, name: &str) -> Option<String> {
        self.reads.borrow_mut().push(format!("env:{name}"));
        self.vars.get(name).cloned()
    }

    fn keychain(&self, service: &str) -> Result<String, String> {
        self.reads.borrow_mut().push(format!("keychain:{service}"));
        self.keychain.clone().ok_or_else(|| "no item".into())
    }
}

/// A temp directory removed on drop.
struct Tmp(PathBuf);

impl Tmp {
    fn new(tag: &str) -> Tmp {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let p =
            std::env::temp_dir().join(format!("agentdog-xt-{tag}-{}-{nanos}", std::process::id()));
        std::fs::create_dir_all(&p).unwrap();
        Tmp(std::fs::canonicalize(&p).unwrap())
    }

    fn write(&self, name: &str, text: &str) -> PathBuf {
        let p = self.0.join(name);
        std::fs::write(&p, text).unwrap();
        p
    }

    fn script(&self, name: &str, body: &str) -> PathBuf {
        let p = self.write(name, &format!("#!/bin/sh\n{body}\n"));
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o755)).unwrap();
        p
    }

    fn read(&self, name: &str) -> String {
        std::fs::read_to_string(self.0.join(name)).unwrap_or_default()
    }
}

impl Drop for Tmp {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

const INCIDENT: &str = include_str!("../../fixtures/incidents/disk-reserve.json");

/// Fake curl: records argv and stdin per call, replays `response`, `status`, `exit`.
fn fake_curl(t: &Tmp) -> PathBuf {
    let d = t.0.display();
    t.script(
        "curl",
        &format!(
            r#"printf '%s\n' "--- call" "$@" >> {d}/argv
if [ "$1" = "--version" ]; then echo "curl 0.0-fake"; exit 0; fi
/bin/cat >> {d}/stdin
/bin/cat {d}/response
printf '\n@@agentdog-http-status:%s' "$(/bin/cat {d}/status)"
exit "$(/bin/cat {d}/exit)""#
        ),
    )
}

/// Arranges one fake HTTP response.
fn respond(t: &Tmp, status: u16, body: &str, exit: i32) {
    t.write("response", body);
    t.write("status", &status.to_string());
    t.write("exit", &exit.to_string());
}

fn good_answer() -> String {
    json!({"summary":"The root volume is below its reserve.","likely_cause":"Build cache growth.",
        "suggested_checks":["Inspect the cache size."],"confidence":"medium","evidence_refs":["ev1","ev2"]})
    .to_string()
}

fn openai_body(answer: &str) -> String {
    json!({"model":"vendor/model-x","choices":[{"message":{"role":"assistant","content":answer}}]})
        .to_string()
}

fn bedrock_body(answer: &str) -> String {
    json!({"output":{"message":{"role":"assistant","content":[{"text":answer}]}},"stopReason":"end_turn"})
        .to_string()
}

/// Runs explain with `config` text against the fixture incident.
fn explain_with(t: &Tmp, config: &str, host: &TestHost, provider: Option<&str>) -> Receipt {
    let opts = Options {
        incident: t.write("incident.json", INCIDENT),
        provider: provider.map(str::to_string),
        config: Some(t.write("agentdog.toml", config)),
        text: false,
    };
    run(&opts, host, &Limiter::default()).unwrap()
}

fn http_config(provider: &str, curl: &Path) -> String {
    format!(
        "provider = \"{provider}\"\ncurl_path = \"{}\"\ntimeout_s = 5\n",
        curl.display()
    )
}

fn receipt_json(r: &Receipt) -> Value {
    serde_json::from_str(&r.to_json()).unwrap()
}

/// Item 2: off by default reads no variable or keychain item and starts no process.
#[test]
fn off_reads_nothing_and_spawns_nothing() {
    let t = Tmp::new("off");
    let curl = fake_curl(&t);
    respond(&t, 200, &openai_body(&good_answer()), 0);
    for config in [
        String::new(),
        format!("provider = \"off\"\ncurl_path = \"{}\"", curl.display()),
    ] {
        let host = TestHost::with_canary();
        let r = explain_with(&t, &config, &host, None);
        assert_eq!(r.status(), "off");
        assert!(host.reads().is_empty(), "read {:?}", host.reads());
        assert!(!t.0.join("argv").exists(), "a process was started");
        let v = receipt_json(&r);
        assert_eq!(v["evidence"].as_array().unwrap().len(), 2);
        assert!(v["latency_ms"].is_null() && v["transport"].is_null());
    }
    // No config file at all is also off.
    let host = TestHost::with_canary();
    let opts = Options {
        incident: t.write("incident.json", INCIDENT),
        ..Options::default()
    };
    assert_eq!(
        run(&opts, &host, &Limiter::default()).unwrap().status(),
        "off"
    );
    assert!(host.reads().is_empty());
}

/// Item 6: a configured Codex provider is unavailable with its reason, touching nothing.
#[test]
fn codex_is_unavailable_without_host_access() {
    let t = Tmp::new("codex");
    let host = TestHost::with_canary();
    let r = explain_with(&t, "provider = \"codex\"", &host, None);
    assert_eq!(r.status(), "unavailable");
    let detail = &receipt_json(&r)["error"]["detail"];
    assert!(detail.as_str().unwrap().contains("shell tool"), "{detail}");
    assert!(host.reads().is_empty());
}

/// Bedrock is bearer-only: a config asking for the AWS credential chain is unavailable
/// without any host access, and every Bedrock receipt states the limit.
#[test]
fn bedrock_credential_chain_is_unavailable() {
    let t = Tmp::new("bedrock-chain");
    let curl = fake_curl(&t);
    respond(&t, 200, &bedrock_body(&good_answer()), 0);
    for extra in ["aws_profile = \"default\"", "bedrock_auth = \"sigv4\""] {
        let host = TestHost::with_canary();
        let r = explain_with(
            &t,
            &format!("{}{extra}\n", http_config("bedrock", &curl)),
            &host,
            None,
        );
        let v = receipt_json(&r);
        assert_eq!(v["status"], "unavailable", "{extra}");
        assert_eq!(v["error"]["detail"], config::AWS_CHAIN_UNSUPPORTED);
        assert_eq!(v["auth"], "bedrock_api_key");
        assert_eq!(v["limits"], json!([config::AWS_CHAIN_UNSUPPORTED]));
        assert!(host.reads().is_empty() && !t.0.join("argv").exists());
    }
    let config = http_config("bedrock", &curl) + "bedrock_auth = \"api_key\"\n";
    let v = receipt_json(&explain_with(&t, &config, &TestHost::with_canary(), None));
    assert_eq!(v["status"], "ok");
    assert_eq!(v["auth"], "bedrock_api_key");
    assert_eq!(v["limits"], json!([config::AWS_CHAIN_UNSUPPORTED]));
    let v = receipt_json(&explain_with(&t, "", &TestHost::with_canary(), None));
    assert!(v["auth"].is_null() && v["limits"] == json!([]));
}

/// Item 4: each HTTP provider returns a schema-checked explanation through curl.
#[test]
fn http_providers_return_schema_checked_explanation() {
    let cases = [
        (
            "openrouter",
            openai_body(&good_answer()),
            "https://openrouter.ai/api/v1/chat/completions",
        ),
        (
            "fireworks",
            openai_body(&good_answer()),
            "https://api.fireworks.ai/inference/v1/chat/completions",
        ),
        (
            "bedrock",
            bedrock_body(&good_answer()),
            "https://bedrock-runtime.us-east-1.amazonaws.com/model/us.anthropic.claude-haiku-4-5-20251001-v1:0/converse",
        ),
    ];
    for (provider, body, url) in cases {
        let t = Tmp::new(provider);
        let curl = fake_curl(&t);
        respond(&t, 200, &body, 0);
        let host = TestHost::with_canary();
        let r = explain_with(&t, &http_config(provider, &curl), &host, None);
        let v = receipt_json(&r);
        assert_eq!(v["status"], "ok", "{provider}: {v}");
        assert_eq!(v["explanation"]["evidence_refs"], json!(["ev1", "ev2"]));
        assert_eq!(v["transport"]["version"], "curl 0.0-fake");
        assert_eq!(v["transport"]["path"], curl.display().to_string());
        assert!(v["latency_ms"].is_u64());
        let stdin = t.read("stdin");
        assert!(
            stdin.contains(&format!("url = \"{url}\"")),
            "{provider}: {stdin}"
        );
        assert!(stdin.contains("header = \"Authorization: Bearer "));
        assert!(stdin.contains("data-binary = \"{"));
        let argv = t.read("argv");
        for flag in [
            "--disable",
            "--config\n-",
            "--max-time\n5",
            "--proto\n=https",
        ] {
            assert!(argv.contains(flag), "{provider} argv lacks {flag}: {argv}");
        }
        assert!(!argv.contains("-v\n") && !argv.contains("--verbose"));
        let key_var = config::Provider::parse(provider)
            .unwrap()
            .default_key_env()
            .unwrap();
        assert!(host.reads().contains(&format!("env:{key_var}")));
        if provider == "openrouter" {
            assert!(stdin.contains(r#"\"provider\":{\"zdr\":true}"#), "{stdin}");
            assert_eq!(v["model"], "vendor/model-x");
        }
    }
}

/// Items 6 and 3: every HTTP failure is typed, keeps the evidence and leaks no secret.
#[test]
fn http_status_codes_map_to_typed_errors() {
    let bad_ref = good_answer().replace("ev2", "ev9");
    let c = canary();
    let cases: Vec<(u16, String, i32, &str)> = vec![
        (
            401,
            format!(r#"{{"error":"invalid key {c}"}}"#),
            0,
            "auth_denied",
        ),
        (403, "forbidden".into(), 0, "auth_denied"),
        (429, "slow down".into(), 0, "rate_limited"),
        (404, "no such model".into(), 0, "unknown_model"),
        (
            400,
            r#"{"message":"The provided model identifier is invalid."}"#.into(),
            0,
            "unknown_model",
        ),
        (400, "bad request".into(), 0, "provider_error"),
        (500, "upstream exploded".into(), 0, "provider_error"),
        (200, "not json".into(), 0, "invalid_response"),
        (
            200,
            openai_body("prose, not an object"),
            0,
            "invalid_response",
        ),
        (200, openai_body(&bad_ref), 0, "invalid_response"),
        (0, String::new(), 28, "timeout"),
        (0, String::new(), 6, "provider_error"),
    ];
    for (status, body, exit, want) in cases {
        let t = Tmp::new("status");
        let curl = fake_curl(&t);
        respond(&t, status, &body, exit);
        let r = explain_with(
            &t,
            &http_config("openrouter", &curl),
            &TestHost::with_canary(),
            None,
        );
        let text = r.to_json() + &r.to_text();
        assert_eq!(r.status(), want, "status {status} exit {exit}: {text}");
        assert_eq!(receipt_json(&r)["evidence"].as_array().unwrap().len(), 2);
        assert!(!text.contains(&c), "canary leaked for {status}");
    }
    // Missing credential, then missing transport.
    let t = Tmp::new("missing");
    let curl = fake_curl(&t);
    let host = TestHost::new(&[]);
    let r = explain_with(&t, &http_config("fireworks", &curl), &host, None);
    assert_eq!(r.status(), "credential_missing");
    assert!(!t.read("stdin").contains("Authorization"));
    let r = explain_with(
        &t,
        "provider = \"bedrock\"\ncurl_path = \"/nonexistent/curl\"",
        &host,
        None,
    );
    assert_eq!(r.status(), "transport_unavailable");
    assert!(
        !host
            .reads()
            .contains(&"env:AWS_BEARER_TOKEN_BEDROCK".to_string())
    );
}

/// Item 3: the canary reaches curl only through its stdin config, never argv or output.
#[test]
fn canary_secret_never_on_argv_or_receipt() {
    let c = canary();
    for keychain in [false, true] {
        let t = Tmp::new("canary");
        let curl = fake_curl(&t);
        respond(&t, 401, &format!("bad key: {c}"), 0);
        let mut host = TestHost::with_canary();
        let mut config = http_config("openrouter", &curl);
        if keychain {
            host = TestHost::new(&[]);
            host.keychain = Some(c.clone());
            config.push_str("api_key_keychain = \"agentdog-test-service\"\n");
        }
        let r = explain_with(&t, &config, &host, None);
        assert_eq!(r.status(), "auth_denied");
        assert!(!t.read("argv").contains(&c), "canary on argv");
        assert_eq!(t.read("stdin").matches(&c).count(), 1);
        assert!(!(r.to_json() + &r.to_text()).contains(&c));
        assert!(!t.read("agentdog.toml").contains(&c));
        if keychain {
            assert_eq!(
                host.reads(),
                vec!["keychain:agentdog-test-service".to_string()]
            );
        }
    }
}

/// Item 8: a credential-shaped string planted in evidence never reaches curl's stdin.
#[test]
fn planted_credential_never_reaches_curl_stdin() {
    let planted = ["gh", "p_", "Q7xK2mP9vL4nR8sT1wY6zA3bC5dE0fG"].concat();
    let t = Tmp::new("planted");
    let curl = fake_curl(&t);
    respond(&t, 200, &openai_body(&good_answer()), 0);
    let incident = INCIDENT.replacen(
        "\"excerpt\": \"",
        &format!("\"excerpt\": \"token {planted} "),
        1,
    );
    assert!(incident.contains(&planted));
    let opts = Options {
        incident: t.write("incident.json", &incident),
        provider: None,
        config: Some(t.write("agentdog.toml", &http_config("openrouter", &curl))),
        text: false,
    };
    let r = run(&opts, &TestHost::with_canary(), &Limiter::default()).unwrap();
    assert_eq!(r.status(), "ok");
    let stdin = t.read("stdin");
    assert!(!stdin.contains(&planted) && stdin.contains("[REDACTED:github_token]"));
    assert!(!r.to_json().contains(&planted));
    assert_eq!(
        receipt_json(&r)["incident"]["redactions"],
        json!(["github_token"])
    );
}

/// Item 7: the per-run budget and single-flight lock refuse a call before any spawn.
#[test]
fn limiter_refuses_over_budget_and_concurrent_calls() {
    let t = Tmp::new("limit");
    let curl = fake_curl(&t);
    respond(&t, 200, &openai_body(&good_answer()), 0);
    let config = http_config("openrouter", &curl) + "max_calls_per_run = 0\n";
    let r = explain_with(&t, &config, &TestHost::with_canary(), None);
    assert_eq!(r.status(), "rate_limited");
    assert!(!t.0.join("argv").exists());

    let limiter = Limiter::default();
    let _held = limiter.busy.lock().unwrap();
    let opts = Options {
        incident: t.write("incident.json", INCIDENT),
        provider: None,
        config: Some(t.write("c2.toml", &http_config("openrouter", &curl))),
        text: false,
    };
    let r = run(&opts, &TestHost::with_canary(), &limiter).unwrap();
    assert_eq!(r.status(), "rate_limited");
    assert!(!t.0.join("argv").exists());
}

/// Fake claude: `--version` prints a version; otherwise records argv, cwd, its listing,
/// environment and stdin, then runs `tail`.
fn fake_claude(t: &Tmp, tail: &str) -> PathBuf {
    let d = t.0.display();
    t.script(
        "claude",
        &format!(
            r#"if [ "$1" = "--version" ]; then echo "9.9.9 (Claude Code)"; exit 0; fi
printf '%s\n' "$@" > {d}/argv
pwd > {d}/pwd
/bin/ls -A > {d}/ls
/usr/bin/env > {d}/env
/bin/cat > {d}/stdin
{tail}"#
        ),
    )
}

fn claude_result(answer: &str) -> String {
    json!({"type":"result","subtype":"success","is_error":false,"num_turns":1,"result":answer,
        "permission_denials":[],"modelUsage":{"claude-fake-1":{}}})
    .to_string()
}

/// Item 5: claude runs with the conditioning flags, in an empty temp dir, with a
/// scrubbed environment and the prompt on stdin; its version is recorded.
#[test]
fn claude_runs_conditioned_and_records_version() {
    let t = Tmp::new("claude");
    t.write("response", &claude_result(&good_answer()));
    let exe = fake_claude(&t, &format!("/bin/cat {}/response", t.0.display()));
    let config = format!(
        "provider = \"claude-code\"\nclaude_path = \"{}\"\ntimeout_s = 10\nclaude_pass_env = [\"EXTRA_OK\"]\n",
        exe.display()
    );
    let mut host = TestHost::with_canary();
    host.vars.insert("EXTRA_OK".into(), "1".into());
    let r = explain_with(&t, &config, &host, None);
    let v = receipt_json(&r);
    assert_eq!(v["status"], "ok", "{v}");
    assert_eq!(v["transport"]["version"], "9.9.9 (Claude Code)");
    assert_eq!(v["model"], "claude-fake-1");

    let argv: Vec<String> = t.read("argv").lines().map(str::to_string).collect();
    let after = |f: &str| {
        argv.iter()
            .position(|x| x == f)
            .map(|i| argv[i + 1].clone())
    };
    assert_eq!(after("--tools").as_deref(), Some(""));
    assert_eq!(after("--output-format").as_deref(), Some("json"));
    assert!(argv.iter().any(|a| a == "--system-prompt"));
    for flag in claude::base_args().iter().filter(|a| a.starts_with('-')) {
        assert!(argv.contains(flag), "missing {flag}");
    }
    let pwd = t.read("pwd");
    assert!(pwd.contains("agentdog-explain-"), "{pwd}");
    assert!(t.read("ls").is_empty(), "work dir not empty");
    assert!(!Path::new(pwd.trim()).exists(), "work dir not removed");
    assert!(t.read("stdin").contains("\"ev1\""));
    let allowed = [
        "PATH",
        "HOME",
        "EXTRA_OK",
        "DISABLE_AUTOUPDATER",
        "CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC",
        "PWD",
        "SHLVL",
        "_",
        "OLDPWD",
        "__CF_USER_TEXT_ENCODING",
    ];
    for line in t.read("env").lines() {
        let name = line.split('=').next().unwrap();
        assert!(allowed.contains(&name), "unexpected variable {name}");
    }
    assert!(!(t.read("env") + &t.read("argv")).contains(&canary()));
}

/// Items 5 and 6: tool activity, timeout (with group kill), and a missing executable.
#[test]
fn claude_tool_activity_and_timeout_are_typed() {
    let t = Tmp::new("claude-bad");
    let tool = json!({"type":"result","subtype":"success","is_error":false,"num_turns":2,
        "result":good_answer(),"permission_denials":[{"tool_name":"Bash"}]})
    .to_string();
    t.write("response", &tool);
    let exe = fake_claude(&t, &format!("/bin/cat {}/response", t.0.display()));
    let config = format!(
        "provider = \"claude-code\"\nclaude_path = \"{}\"\ntimeout_s = 1\n",
        exe.display()
    );
    let r = explain_with(&t, &config, &TestHost::with_canary(), None);
    assert_eq!(r.status(), "tool_activity");

    let gc = t.0.join("grandchild");
    fake_claude(
        &t,
        &format!("/bin/sleep 30 & echo $! > {}\nwait", gc.display()),
    );
    let start = std::time::Instant::now();
    let r = explain_with(&t, &config, &TestHost::with_canary(), None);
    assert_eq!(r.status(), "timeout");
    assert!(start.elapsed() < std::time::Duration::from_secs(8));
    let pid: libc::pid_t = t.read("grandchild").trim().parse().unwrap();
    let mut alive = true;
    for _ in 0..100 {
        // SAFETY: signal 0 only probes for existence.
        alive = unsafe { libc::kill(pid, 0) } == 0;
        if !alive {
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(20));
    }
    assert!(!alive, "claude grandchild survived the timeout");
    assert_eq!(receipt_json(&r)["evidence"].as_array().unwrap().len(), 2);

    let r = explain_with(
        &t,
        "provider = \"claude-code\"\nclaude_path = \"/nonexistent/claude\"",
        &TestHost::with_canary(),
        None,
    );
    assert_eq!(r.status(), "transport_unavailable");
}

/// The `--provider` flag overrides the config and an unknown name is a usage error.
#[test]
fn provider_flag_overrides_config() {
    let t = Tmp::new("flag");
    let host = TestHost::with_canary();
    let r = explain_with(&t, "provider = \"openrouter\"", &host, Some("off"));
    assert_eq!(r.status(), "off");
    assert!(host.reads().is_empty());
    let opts = Options {
        incident: t.write("incident.json", INCIDENT),
        provider: Some("gpt".into()),
        ..Options::default()
    };
    assert!(run(&opts, &host, &Limiter::default()).is_err());
}

#[test]
fn parse_accepts_documented_forms_only() {
    let a = |s: &[&str]| s.iter().map(|x| x.to_string()).collect::<Vec<_>>();
    let o = parse(&a(&[
        "--incident",
        "i.json",
        "--provider",
        "bedrock",
        "--config",
        "c",
        "--text",
    ]))
    .unwrap();
    assert_eq!(o.provider.as_deref(), Some("bedrock"));
    assert!(o.text);
    for bad in [
        &["--provider", "x"][..],
        &["--incident"],
        &["--incident", "a", "--incident", "b"],
        &["--bogus"],
    ] {
        assert!(parse(&a(bad)).is_err(), "{bad:?}");
    }
}
