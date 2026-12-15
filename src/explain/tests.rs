//! Contract tests for `agentdog explain` with fake `curl` and `claude` executables.
//!
//! The fakes record their argv, stdin, working directory and environment to files and
//! replay canned responses, so they double as the mock server: no test touches the
//! network or runs a real model. A counting `Host` proves which variables are read.
// See #3
// #32: the hosted-adapter tests and their fakes exist only with `hosted-explain`.
#![cfg_attr(not(feature = "hosted-explain"), allow(dead_code, unused_imports))]

use std::cell::RefCell;
use std::collections::HashMap;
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
    /// Managed-policy paths the claude pre-flight checks; none by default. See #3.
    policy: Vec<policy::PolicyFile>,
}

impl TestHost {
    fn new(vars: &[(&str, &str)]) -> TestHost {
        TestHost {
            vars: vars
                .iter()
                .map(|(k, v)| (k.to_string(), v.to_string()))
                .collect(),
            keychain: None,
            policy: Vec::new(),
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

    fn managed_policy(&self) -> Vec<policy::PolicyFile> {
        self.policy.clone()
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

    /// An executable `#!/bin/sh` script, written with mode 0755 by a child process.
    // #55: a file this process holds open for writing is copied into any child that a
    // sibling test forks at that moment, and exec of the file then fails with ETXTBSY
    // until that child execs. A `/bin/sh` child writes the file instead, so its write
    // descriptor never exists in this process.
    fn script(&self, name: &str, body: &str) -> PathBuf {
        use std::io::Write;
        let p = self.0.join(name);
        let mut sh = std::process::Command::new("/bin/sh")
            .args(["-c", "/bin/cat > \"$1\" && /bin/chmod 755 \"$1\"", "sh"])
            .arg(&p)
            .stdin(std::process::Stdio::piped())
            .spawn()
            .unwrap();
        let text = format!("#!/bin/sh\n{body}\n");
        sh.stdin.take().unwrap().write_all(text.as_bytes()).unwrap();
        assert!(
            sh.wait().unwrap().success(),
            "could not write {}",
            p.display()
        );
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
    fake_curl_at(t, "curl")
}

/// The fake curl at `name` under `t`, whose parent directory must exist.
fn fake_curl_at(t: &Tmp, name: &str) -> PathBuf {
    let d = t.0.display();
    t.script(
        name,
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
#[cfg(feature = "hosted-explain")]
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
#[cfg(feature = "hosted-explain")]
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
            "--globoff",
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
#[cfg(feature = "hosted-explain")]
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
#[cfg(feature = "hosted-explain")]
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
            // #63: HOME and USER are read to withhold them from the receipt's paths.
            let reads: Vec<String> = host
                .reads()
                .into_iter()
                .filter(|r| r != "env:HOME" && r != "env:USER")
                .collect();
            assert_eq!(reads, vec!["keychain:agentdog-test-service".to_string()]);
        }
    }
}

/// Item 8: a credential-shaped string planted in evidence never reaches curl's stdin,
/// for each provider and its own key shape (#3: Fireworks `fw_`, Bedrock `ABSK` and
/// `bedrock-api-key-`).
#[cfg(feature = "hosted-explain")]
#[test]
fn planted_credential_never_reaches_curl_stdin() {
    let filler = "Q7xK2mP9vL4nR8sT1wY6zA3bC5dE0fG";
    let cases = [
        ("openrouter", ["gh", "p_", filler].concat(), "github_token"),
        (
            "fireworks",
            ["f", "w_", filler].concat(),
            "fireworks_api_key",
        ),
        (
            "bedrock",
            ["AB", "SK", "QmVkcm9ja0FQSUtleS1", filler, "+/Zx=="].concat(),
            "bedrock_api_key",
        ),
        (
            "bedrock",
            [
                "bedrock-api-",
                "key-",
                "YmVkcm9jay5hbWF6b25hd3MuY29t",
                filler,
                "&Version=1",
            ]
            .concat(),
            "bedrock_api_key",
        ),
    ];
    for (provider, planted, rule) in cases {
        let t = Tmp::new("planted");
        let curl = fake_curl(&t);
        let body = if provider == "bedrock" {
            bedrock_body(&good_answer())
        } else {
            openai_body(&good_answer())
        };
        respond(&t, 200, &body, 0);
        let incident = INCIDENT.replacen(
            "\"excerpt\": \"",
            &format!("\"excerpt\": \"token {planted} "),
            1,
        );
        assert!(incident.contains(&planted));
        let opts = Options {
            incident: t.write("incident.json", &incident),
            provider: None,
            config: Some(t.write("agentdog.toml", &http_config(provider, &curl))),
            text: false,
        };
        let r = run(&opts, &TestHost::with_canary(), &Limiter::default()).unwrap();
        assert_eq!(r.status(), "ok", "{provider}");
        let stdin = t.read("stdin");
        assert!(!stdin.is_empty(), "{provider}: curl got no stdin");
        assert!(!stdin.contains(&planted), "{provider}: {rule} reached curl");
        assert!(stdin.contains(&format!("[REDACTED:{rule}]")), "{provider}");
        assert!(!r.to_json().contains(&planted));
        assert_eq!(receipt_json(&r)["incident"]["redactions"], json!([rule]));
    }
}

/// Item 7: the per-run budget and single-flight lock refuse a call before any spawn.
#[cfg(feature = "hosted-explain")]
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
    fake_claude_at(t, "claude", "9.9.9 (Claude Code)", tail)
}

/// The fake claude at `name` under `t`, printing `version` for `--version`.
fn fake_claude_at(t: &Tmp, name: &str, version: &str, tail: &str) -> PathBuf {
    let d = t.0.display();
    t.script(
        name,
        &format!(
            r#"if [ "$1" = "--version" ]; then echo "{version}"; exit 0; fi
printf '%s\n' "$@" > {d}/argv
pwd > {d}/pwd
/bin/ls -A > {d}/ls
/usr/bin/env > {d}/env
/bin/cat > {d}/stdin
{tail}"#
        ),
    )
}

/// A clean stream-json init event: no tools, MCP servers or plugins.
const CLAUDE_INIT: &str =
    r#"{"type":"system","subtype":"init","tools":[],"mcp_servers":[],"plugins":[],"model":"m"}"#;

/// The final stream-json result event.
fn claude_result_event(answer: &str) -> String {
    json!({"type":"result","subtype":"success","is_error":false,"num_turns":1,"result":answer,
        "permission_denials":[],"modelUsage":{"claude-fake-1":{}}})
    .to_string()
}

/// A clean stream: init, a discarded partial event, then the result.
fn claude_result(answer: &str) -> String {
    let partial = r#"{"type":"stream_event","event":{"type":"content_block_delta","delta":{"type":"text_delta","text":"{"}}}"#;
    format!(
        "{CLAUDE_INIT}\n{partial}\n{}\n",
        claude_result_event(answer)
    )
}

/// Item 5: claude runs with the conditioning flags, in an empty temp dir, with a
/// scrubbed environment and the prompt on stdin; its version is recorded.
#[cfg(feature = "hosted-explain")]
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
    assert_eq!(after("--output-format").as_deref(), Some("stream-json"));
    assert_eq!(v["managed_policy"], json!([]));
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
#[cfg(feature = "hosted-explain")]
#[test]
fn claude_tool_activity_and_timeout_are_typed() {
    let t = Tmp::new("claude-bad");
    let tool = json!({"type":"result","subtype":"success","is_error":false,"num_turns":2,
        "result":good_answer(),"permission_denials":[{"tool_name":"Bash"}]})
    .to_string();
    t.write("response", &format!("{CLAUDE_INIT}\n{tool}\n"));
    let exe = fake_claude(&t, &format!("/bin/cat {}/response", t.0.display()));
    // #55: only the timeout case runs under the 1 s limit. A loaded host can take longer
    // than that to start the fake, which turned the tool-activity case into a timeout.
    let config_for = |timeout_s: u32| {
        format!(
            "provider = \"claude-code\"\nclaude_path = \"{}\"\ntimeout_s = {timeout_s}\n",
            exe.display()
        )
    };
    let r = explain_with(&t, &config_for(10), &TestHost::with_canary(), None);
    assert_eq!(r.status(), "tool_activity");

    let gc = t.0.join("grandchild");
    fake_claude(
        &t,
        &format!("/bin/sleep 30 & echo $! > {}\nwait", gc.display()),
    );
    let start = std::time::Instant::now();
    let r = explain_with(&t, &config_for(1), &TestHost::with_canary(), None);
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

/// Runs the fake claude whose post-`--version` body is `tail` with `host`.
fn claude_run(t: &Tmp, tail: &str, host: &TestHost) -> Value {
    let exe = fake_claude(t, tail);
    let config = format!(
        "provider = \"claude-code\"\nclaude_path = \"{}\"\ntimeout_s = 10\n",
        exe.display()
    );
    receipt_json(&explain_with(t, &config, host, None))
}

/// #3: the stream must open with a clean init; a hook or tool event kills the group
/// before the fake writes its next line, and a missing init is unavailable.
#[cfg(feature = "hosted-explain")]
#[test]
fn claude_stream_fails_closed() {
    let host = TestHost::with_canary();
    // Clean init then result: ok.
    let t = Tmp::new("stream-ok");
    t.write("response", &claude_result(&good_answer()));
    let v = claude_run(&t, &format!("/bin/cat {}/response", t.0.display()), &host);
    assert_eq!(v["status"], "ok", "{v}");

    let tool_use = r#"{"type":"stream_event","event":{"type":"content_block_start","index":0,"content_block":{"type":"tool_use","id":"t1","name":"Bash","input":{}}}}"#;
    let hook = r#"{"type":"system","subtype":"hook_started","hook_name":"SessionStart:startup"}"#;
    let tools_init = CLAUDE_INIT.replace(r#""tools":[]"#, r#""tools":["Bash","Read"]"#);
    let result = claude_result_event(&good_answer());
    let cases = [
        (
            vec![tools_init.as_str(), &result],
            "unavailable",
            "lists 2 tools",
        ),
        (vec![CLAUDE_INIT, hook], "unavailable", "hook event"),
        (
            vec![CLAUDE_INIT, tool_use],
            "tool_activity",
            "tool activity",
        ),
        (vec![result.as_str()], "unavailable", "not system/init"),
    ];
    for (lines, want, detail) in cases {
        let t = Tmp::new("stream");
        let d = t.0.display();
        let mut body = String::new();
        for (i, l) in lines.iter().enumerate() {
            t.write(&format!("l{i}"), &format!("{l}\n"));
            body += &format!("/bin/cat {d}/l{i}\n");
        }
        // After the last planted line: pause, leave a marker, then print a result.
        t.write("late", &format!("{result}\n"));
        body += &format!("/bin/sleep 1\n/usr/bin/touch {d}/post\n/bin/cat {d}/late\n");
        let start = std::time::Instant::now();
        let v = claude_run(&t, &body, &host);
        assert_eq!(v["status"], want, "{lines:?}: {v}");
        let got = v["error"]["detail"].as_str().unwrap();
        assert!(got.contains(detail), "{got}");
        assert!(start.elapsed() < std::time::Duration::from_secs(5));
        std::thread::sleep(std::time::Duration::from_millis(1500));
        assert!(
            !t.0.join("post").exists(),
            "{want}: claude ran on after the stop"
        );
    }
}

/// #15: a plugin refusal names each plugin's name, source and path in the JSON and text
/// receipt, with home paths withheld and credentials redacted; it still fails closed.
#[cfg(feature = "hosted-explain")]
#[test]
fn claude_plugin_refusal_names_plugins() {
    let host = TestHost::with_canary();
    let with = |entries: &str| {
        CLAUDE_INIT.replace(r#""plugins":[]"#, &format!(r#""plugins":[{entries}]"#))
    };
    let respond = |name: &str, init: &str| {
        let t = Tmp::new(name);
        t.write(
            "response",
            &format!("{init}\n{}\n", claude_result_event(&good_answer())),
        );
        let exe = fake_claude(&t, &format!("/bin/cat {}/response", t.0.display()));
        let config = format!(
            "provider = \"claude-code\"\nclaude_path = \"{}\"\ntimeout_s = 10\n",
            exe.display()
        );
        explain_with(&t, &config, &host, None)
    };

    // Zero plugins: ok, and no plugin list anywhere.
    let r = respond("plugins-none", CLAUDE_INIT);
    assert_eq!(r.status(), "ok");
    assert!(!r.to_text().contains("plugin "));

    let home = "/Users/agentdog-fixture-user";
    let key = ["sk-ant-api03-", &"C".repeat(40)].concat();
    let entries = format!(
        r#"{{"name":"cc-plugin-verbs","path":"builtin","source":"cc-plugin-verbs@builtin"}},
           {{"name":"lint-kit","path":"{home}/.claude/plugins/cache/acme/lint-kit/1.0.0","source":"lint-kit@acme"}},
           {{"name":"local-tool","path":"{home}/src/local-tool","source":"local-tool@{home}/mkt"}},
           {{"name":"leaky","path":"builtin","source":"leaky@{key}"}},
           "bare",
           {{"name":["not","a","string"]}}"#
    );
    // One stream line: the entries above are split across source lines for reading.
    let entries: String = entries.lines().map(str::trim).collect();
    let r = respond("plugins-some", &with(&entries));
    let v = receipt_json(&r);
    assert_eq!(v["status"], "unavailable", "{v}");
    assert!(v["explanation"].is_null());
    let listed = &v["error"]["plugins"];
    assert_eq!(listed["count"], 6);
    assert_eq!(
        listed["listed"],
        json!([
            {"name": "cc-plugin-verbs", "source": "cc-plugin-verbs@builtin", "path": "builtin"},
            {"name": "lint-kit", "source": "lint-kit@acme", "path": "claude-plugins:cache/acme/lint-kit/1.0.0"},
            {"name": "local-tool", "source": "[path withheld]", "path": "[path withheld]"},
            {"name": "leaky", "source": "leaky@[REDACTED:sk_api_key]", "path": "builtin"},
            {"name": null, "source": null, "path": null},
            {"name": null, "source": null, "path": null},
        ]),
        "{v}"
    );
    let text = r.to_text();
    assert!(
        text.contains("plugin     lint-kit  source lint-kit@acme  path claude-plugins:cache/acme/lint-kit/1.0.0\n"),
        "{text}"
    );
    assert!(text.contains("plugin     -  source -  path -\n"), "{text}");
    for out in [r.to_json(), text] {
        assert!(!out.contains("agentdog-fixture-user"), "{out}");
        assert!(!out.contains(&key), "{out}");
    }
}

/// #38: the live claude stream opens with system/ui_invalidate before init; that prefix is
/// accepted, and an endless run of it still ends at the 1 MiB stdout cap, fail-closed.
#[cfg(feature = "hosted-explain")]
#[test]
fn claude_stream_skips_ui_invalidate_before_init() {
    let host = TestHost::with_canary();
    let ui = r#"{"type":"system","subtype":"ui_invalidate"}"#;
    let t = Tmp::new("stream-ui");
    t.write(
        "response",
        &format!("{ui}\n{}", claude_result(&good_answer())),
    );
    let v = claude_run(&t, &format!("/bin/cat {}/response", t.0.display()), &host);
    assert_eq!(v["status"], "ok", "{v}");

    // The reader stops at the 1 MiB cap and hands the cut-off last line to the monitor,
    // which is not JSON: unavailable, well before the 10 s time limit.
    let t = Tmp::new("stream-ui-endless");
    let start = std::time::Instant::now();
    let v = claude_run(&t, &format!("/usr/bin/yes '{ui}'"), &host);
    assert_eq!(v["status"], "unavailable", "{v}");
    let got = v["error"]["detail"].as_str().unwrap();
    assert!(got.contains("not a JSON event"), "{got}");
    assert!(start.elapsed() < std::time::Duration::from_secs(8));
}

/// #3: a managed-policy file that names hooks, plugins, marketplaces or MCP servers, or
/// cannot be parsed, is unavailable before claude starts; absent and clean files pass.
/// Every checked path is in the receipt.
#[cfg(feature = "hosted-explain")]
#[test]
fn claude_managed_policy_preflight() {
    let t = Tmp::new("policy");
    t.write("response", &claude_result(&good_answer()));
    let tail = format!("/bin/cat {}/response", t.0.display());
    let json_file = |name: &str| policy::PolicyFile {
        path: t.0.join(name),
        format: policy::Format::Json,
    };
    t.write("clean.json", r#"{"permissions":{"deny":["WebFetch"]}}"#);
    let mut host = TestHost::with_canary();
    host.policy = vec![json_file("absent.json"), json_file("clean.json")];
    let v = claude_run(&t, &tail, &host);
    assert_eq!(v["status"], "ok", "{v}");
    let rows = v["managed_policy"].as_array().unwrap();
    assert_eq!(rows[0]["state"], "absent");
    assert_eq!(rows[1]["state"], "present_clean");
    assert!(rows[0]["path"].as_str().unwrap().ends_with("absent.json"));

    for (text, why) in [
        (r#"{"hooks":{"Stop":[]}}"#, "names hooks"),
        (r#"{"enabledPlugins":{"x@y":true}}"#, "names enabledPlugins"),
        (
            r#"{"extraKnownMarketplaces":{}}"#,
            "names extraKnownMarketplaces",
        ),
        (r#"{"mcpServers":{}}"#, "names mcpServers"),
        ("{broken", "not parseable"),
    ] {
        let _ = std::fs::remove_file(t.0.join("argv"));
        t.write("managed.json", text);
        host.policy = vec![json_file("clean.json"), json_file("managed.json")];
        let v = claude_run(&t, &tail, &host);
        assert_eq!(v["status"], "unavailable", "{text}");
        let detail = v["error"]["detail"].as_str().unwrap();
        assert!(
            detail.starts_with(policy::REASON) && detail.contains(why),
            "{detail}"
        );
        assert_eq!(v["managed_policy"][1]["state"], "present_blocking");
        assert!(v["transport"].is_null());
        assert!(!t.0.join("argv").exists(), "claude was started");
    }
}

/// #32: the local-only build refuses every hosted provider before reading the incident,
/// any variable or the keychain; `off` and `codex` still answer. With `hosted-explain`
/// nothing is refused.
#[test]
fn local_build_refuses_hosted_providers() {
    let t = Tmp::new("local-build");
    for name in ["openrouter", "fireworks", "bedrock", "claude-code"] {
        let host = TestHost::with_canary();
        let refusal = local_build_refusal(Provider::parse(name).unwrap());
        if cfg!(feature = "hosted-explain") {
            assert_eq!(refusal, None, "{name}");
            continue;
        }
        let opts = Options {
            incident: t.0.join("never-read.json"),
            provider: Some(name.into()),
            ..Options::default()
        };
        let err = run(&opts, &host, &Limiter::default()).unwrap_err();
        assert!(
            err.contains("local-only build") && err.contains(name),
            "{err}"
        );
        assert!(host.reads().is_empty(), "{name} read {:?}", host.reads());
    }
    for name in ["off", "codex"] {
        assert_eq!(local_build_refusal(Provider::parse(name).unwrap()), None);
        let r = explain_with(
            &t,
            &format!("provider = \"{name}\""),
            &TestHost::with_canary(),
            None,
        );
        assert!(["off", "unavailable"].contains(&r.status()), "{name}");
    }
}

/// #43: `body` (a JSON object) with `usage` set to `usage`.
fn with_usage(body: &str, usage: Value) -> String {
    let mut v: Value = serde_json::from_str(body).unwrap();
    v["usage"] = usage;
    v.to_string()
}

/// #43: the receipt's `usage` object and its one `tokens` text line.
fn usage_of(r: &Receipt) -> (Value, String) {
    let line = r
        .to_text()
        .lines()
        .find(|l| l.starts_with("tokens "))
        .unwrap_or("<no tokens line>")
        .to_string();
    (receipt_json(r)["usage"].clone(), line)
}

/// #43: each provider's reported counts reach the JSON and text receipt exactly; a
/// reported 0 stays 0 and an absent cache count is null.
#[cfg(feature = "hosted-explain")]
#[test]
fn usage_is_reported_per_provider_in_json_and_text() {
    let cases = [
        (
            "openrouter",
            with_usage(
                &openai_body(&good_answer()),
                json!({"prompt_tokens":1200,"completion_tokens":85,"total_tokens":1285,
                    "prompt_tokens_details":{"cached_tokens":1024}}),
            ),
            json!({"status":"reported","input":1200,"output":85,"cached":1024}),
            "tokens     in 1200 out 85 cached 1024",
        ),
        (
            "fireworks",
            with_usage(
                &openai_body(&good_answer()),
                json!({"prompt_tokens":640,"completion_tokens":72,"total_tokens":712}),
            ),
            json!({"status":"reported","input":640,"output":72,"cached":null}),
            "tokens     in 640 out 72 cached unknown",
        ),
        (
            "bedrock",
            with_usage(
                &bedrock_body(&good_answer()),
                json!({"inputTokens":900,"outputTokens":60,"totalTokens":960,
                    "cacheReadInputTokens":0}),
            ),
            json!({"status":"reported","input":900,"output":60,"cached":0}),
            "tokens     in 900 out 60 cached 0",
        ),
    ];
    for (provider, body, want, line) in cases {
        let t = Tmp::new(&format!("usage-{provider}"));
        let curl = fake_curl(&t);
        respond(&t, 200, &body, 0);
        let r = explain_with(
            &t,
            &http_config(provider, &curl),
            &TestHost::with_canary(),
            None,
        );
        assert_eq!(r.status(), "ok", "{provider}");
        assert_eq!(usage_of(&r), (want, line.to_string()), "{provider}");
    }

    let t = Tmp::new("usage-claude");
    let event = with_usage(
        &claude_result_event(&good_answer()),
        json!({"input_tokens":7,"output_tokens":3,"cache_read_input_tokens":2048}),
    );
    t.write("response", &format!("{CLAUDE_INIT}\n{event}\n"));
    let tail = format!("/bin/cat {}/response", t.0.display());
    let exe = fake_claude(&t, &tail);
    let config = format!(
        "provider = \"claude-code\"\nclaude_path = \"{}\"\ntimeout_s = 10\n",
        exe.display()
    );
    let r = explain_with(&t, &config, &TestHost::with_canary(), None);
    assert_eq!(r.status(), "ok");
    assert_eq!(
        usage_of(&r),
        (
            json!({"status":"reported","input":7,"output":3,"cached":2048}),
            "tokens     in 7 out 3 cached 2048".to_string()
        )
    );
}

/// #43: no usage, a partial or malformed usage, and every failed or off call give
/// `status: unknown`; only values the provider sent as integers appear, never a 0.
#[cfg(feature = "hosted-explain")]
#[test]
fn usage_is_unknown_when_absent_partial_malformed_or_failed() {
    let unknown = json!({"status":"unknown","input":null,"output":null,"cached":null});
    let full = json!({"prompt_tokens":1200,"completion_tokens":85,
        "prompt_tokens_details":{"cached_tokens":1024}});
    let bad_ref = good_answer().replace("ev2", "ev9");
    let cases = [
        // No usage at all.
        (
            "openrouter",
            200,
            openai_body(&good_answer()),
            "ok",
            unknown.clone(),
            "tokens     unknown",
        ),
        // Partial: input only.
        (
            "fireworks",
            200,
            with_usage(&openai_body(&good_answer()), json!({"prompt_tokens":1200})),
            "ok",
            json!({"status":"unknown","input":1200,"output":null,"cached":null}),
            "tokens     unknown; in 1200 out unknown cached unknown",
        ),
        // Malformed: a string, a negative and a float are not reported.
        (
            "openrouter",
            200,
            with_usage(
                &openai_body(&good_answer()),
                json!({"prompt_tokens":"1200","completion_tokens":-5,
                    "prompt_tokens_details":{"cached_tokens":3.0}}),
            ),
            "ok",
            unknown.clone(),
            "tokens     unknown",
        ),
        (
            "bedrock",
            200,
            with_usage(
                &bedrock_body(&good_answer()),
                json!({"inputTokens":1.5,"outputTokens":60}),
            ),
            "ok",
            json!({"status":"unknown","input":null,"output":60,"cached":null}),
            "tokens     unknown; in unknown out 60 cached unknown",
        ),
        // Failed calls: usage reported with a rejected answer, and an HTTP error.
        (
            "openrouter",
            200,
            with_usage(&openai_body(&bad_ref), full.clone()),
            "invalid_response",
            unknown.clone(),
            "tokens     unknown",
        ),
        (
            "fireworks",
            500,
            with_usage(r#"{"error":"upstream"}"#, full),
            "provider_error",
            unknown.clone(),
            "tokens     unknown",
        ),
    ];
    for (i, (provider, status, body, outcome, want, line)) in cases.into_iter().enumerate() {
        let t = Tmp::new(&format!("usage-unknown-{i}"));
        let curl = fake_curl(&t);
        respond(&t, status, &body, 0);
        let r = explain_with(
            &t,
            &http_config(provider, &curl),
            &TestHost::with_canary(),
            None,
        );
        assert_eq!(r.status(), outcome, "case {i}");
        assert_eq!(usage_of(&r), (want, line.to_string()), "case {i}");
    }
    // Off and unavailable never call a provider.
    let t = Tmp::new("usage-off");
    for name in ["off", "codex"] {
        let r = explain_with(
            &t,
            &format!("provider = \"{name}\""),
            &TestHost::with_canary(),
            None,
        );
        assert_eq!(
            usage_of(&r),
            (unknown.clone(), "tokens     unknown".to_string()),
            "{name}"
        );
    }
}

/// #63: the synthetic user name the withholding tests set as `USER`; never the real one.
const SYNTH_USER: &str = "agentdog-synth-login";
/// #63: the last segment of the synthetic `HOME`.
const SYNTH_HOME: &str = "agentdog-synth-home";

/// #63: a canary host whose `HOME` is a directory under `t` and whose `USER` is
/// [`SYNTH_USER`]; returns the host and the home path.
fn synth_host(t: &Tmp) -> (TestHost, String) {
    let home = t.0.join("Users").join(SYNTH_HOME);
    std::fs::create_dir_all(home.join(".local/bin")).unwrap();
    let home = home.display().to_string();
    let mut host = TestHost::with_canary();
    host.vars.insert("HOME".into(), home.clone());
    host.vars.insert("USER".into(), SYNTH_USER.into());
    (host, home)
}

/// #63: `out` holds neither the synthetic home nor either synthetic user name.
fn assert_names_no_owner(out: &str, home: &str) {
    for s in [home, SYNTH_USER, SYNTH_HOME] {
        assert!(!out.contains(s), "{s} in {out}");
    }
}

/// #63: a claude config for the executable at `exe`.
fn claude_config(exe: &Path) -> String {
    format!(
        "provider = \"claude-code\"\nclaude_path = \"{}\"\ntimeout_s = 10\n",
        exe.display()
    )
}

/// #63: an executable under the home directory is `[path withheld]` in `transport.path`,
/// for `claude` and `curl`, and a home path in the version line is withheld too.
#[cfg(feature = "hosted-explain")]
#[test]
fn receipt_withholds_transport_path_and_version() {
    let t = Tmp::new("synth-transport");
    let (host, home) = synth_host(&t);
    t.write("response", &claude_result(&good_answer()));
    let exe = fake_claude_at(
        &t,
        &format!("Users/{SYNTH_HOME}/.local/bin/claude"),
        &format!("9.9.9 (Claude Code) {home}/lib"),
        &format!("/bin/cat {}/response", t.0.display()),
    );
    let r = explain_with(&t, &claude_config(&exe), &host, None);
    let v = receipt_json(&r);
    assert_eq!(v["status"], "ok", "{v}");
    assert_eq!(v["transport"]["path"], "[path withheld]");
    assert_eq!(
        v["transport"]["version"],
        "9.9.9 (Claude Code) [path withheld]"
    );
    let text = r.to_text();
    assert!(
        text.contains("transport  [path withheld] (9.9.9 (Claude Code) [path withheld])\n"),
        "{text}"
    );
    assert_names_no_owner(&(r.to_json() + &text), &home);

    let curl = fake_curl_at(&t, &format!("Users/{SYNTH_HOME}/.local/bin/curl"));
    respond(&t, 200, &openai_body(&good_answer()), 0);
    let r = explain_with(&t, &http_config("openrouter", &curl), &host, None);
    let v = receipt_json(&r);
    assert_eq!(v["status"], "ok", "{v}");
    assert_eq!(v["transport"]["path"], "[path withheld]");
    assert_eq!(v["transport"]["version"], "curl 0.0-fake");
    assert_names_no_owner(&(r.to_json() + &r.to_text()), &home);
}

/// #63: the per-user managed-preferences path names the user, so its row is
/// `[path withheld]`; the device-level path stays as it is.
#[cfg(feature = "hosted-explain")]
#[test]
fn receipt_withholds_per_user_policy_path() {
    let t = Tmp::new("synth-policy");
    let (mut host, home) = synth_host(&t);
    t.write("response", &claude_result(&good_answer()));
    let prefs = t.0.join("Managed Preferences");
    std::fs::create_dir_all(prefs.join(SYNTH_USER)).unwrap();
    let system = prefs.join("com.anthropic.claudecode.plist");
    let per_user = prefs
        .join(SYNTH_USER)
        .join("com.anthropic.claudecode.plist");
    std::fs::write(&per_user, r#"{"permissions":{"deny":["WebFetch"]}}"#).unwrap();
    let json_file = |path: &PathBuf| policy::PolicyFile {
        path: path.clone(),
        format: policy::Format::Json,
    };
    host.policy = vec![json_file(&system), json_file(&per_user)];
    let tail = format!("/bin/cat {}/response", t.0.display());
    let exe = fake_claude(&t, &tail);
    let r = explain_with(&t, &claude_config(&exe), &host, None);
    let v = receipt_json(&r);
    assert_eq!(v["status"], "ok", "{v}");
    let system = system.display().to_string();
    assert_eq!(
        v["managed_policy"],
        json!([
            {"path": system, "state": "absent", "reason": null},
            {"path": "[path withheld]", "state": "present_clean", "reason": null},
        ])
    );
    let text = r.to_text();
    assert!(
        text.contains(&format!("policy     {system} absent\n"))
            && text.contains("policy     [path withheld] present_clean\n"),
        "{text}"
    );
    assert_names_no_owner(&(r.to_json() + &text), &home);
}

/// #63: `error.detail` withholds a home path or user name, both from a blocking per-user
/// policy file and from what `claude` printed on stderr.
#[cfg(feature = "hosted-explain")]
#[test]
fn receipt_withholds_home_in_error_detail() {
    let t = Tmp::new("synth-detail");
    let (mut host, home) = synth_host(&t);
    let per_user =
        t.0.join("Managed Preferences")
            .join(SYNTH_USER)
            .join("com.anthropic.claudecode.plist");
    std::fs::create_dir_all(per_user.parent().unwrap()).unwrap();
    std::fs::write(&per_user, r#"{"hooks":{"Stop":[]}}"#).unwrap();
    host.policy = vec![policy::PolicyFile {
        path: per_user,
        format: policy::Format::Json,
    }];
    let r = explain_with(&t, &claude_config(&fake_claude(&t, "")), &host, None);
    let v = receipt_json(&r);
    assert_eq!(v["status"], "unavailable", "{v}");
    assert_eq!(
        v["error"]["detail"],
        format!("{}: [path withheld] (names hooks)", policy::REASON)
    );
    assert_names_no_owner(&(r.to_json() + &r.to_text()), &home);

    host.policy = Vec::new();
    let tail = format!("echo \"cannot read {home}/.claude.json\" >&2\nexit 1");
    let r = explain_with(&t, &claude_config(&fake_claude(&t, &tail)), &host, None);
    let v = receipt_json(&r);
    assert_eq!(v["status"], "provider_error", "{v}");
    assert_eq!(
        v["error"]["detail"],
        "claude exit 1: cannot read [path withheld]"
    );
    assert_names_no_owner(&(r.to_json() + &r.to_text()), &home);
}

/// #63: a whole ok receipt, JSON and text, with claude under the home directory and a
/// per-user policy file, holds neither the home path nor the user name.
#[cfg(feature = "hosted-explain")]
#[test]
fn ok_receipt_names_no_home_or_user() {
    let t = Tmp::new("synth-ok");
    let (mut host, home) = synth_host(&t);
    t.write("response", &claude_result(&good_answer()));
    let per_user = t.0.join(SYNTH_USER).join("com.anthropic.claudecode.plist");
    std::fs::create_dir_all(per_user.parent().unwrap()).unwrap();
    std::fs::write(&per_user, "{}").unwrap();
    host.policy = vec![policy::PolicyFile {
        path: per_user,
        format: policy::Format::Json,
    }];
    let exe = fake_claude_at(
        &t,
        &format!("Users/{SYNTH_HOME}/.local/bin/claude"),
        &format!("9.9.9 (Claude Code) {home}"),
        &format!("/bin/cat {}/response", t.0.display()),
    );
    let r = explain_with(&t, &claude_config(&exe), &host, None);
    assert_eq!(r.status(), "ok");
    assert_names_no_owner(&r.to_json(), &home);
    assert_names_no_owner(&r.to_text(), &home);
}
