//! End-to-end tests of the `agentdog explain` command line, with fake transports only.
//!
//! No test makes a network request or runs a model: the only real executable started is
//! the system `curl --version`, in `path_curl_is_never_used`.
// See #3
// #32: tests that reach a hosted adapter run only with `hosted-explain`.
#![cfg_attr(not(feature = "hosted-explain"), allow(dead_code, unused_imports))]

use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::Command;

use serde_json::Value;

struct Tmp(PathBuf);

impl Tmp {
    fn new(tag: &str) -> Tmp {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let p =
            std::env::temp_dir().join(format!("agentdog-xit-{tag}-{}-{nanos}", std::process::id()));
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
}

impl Drop for Tmp {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn fixture() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("fixtures/incidents/disk-reserve.json")
}

/// Runs `agentdog explain <args>` with only `vars` in its environment.
fn explain(args: &[&str], vars: &[(&str, &str)]) -> (i32, String, String) {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_agentdog"));
    cmd.env_clear()
        .envs(vars.iter().copied())
        .arg("explain")
        .args(args);
    let out = cmd.output().unwrap();
    (
        out.status.code().unwrap_or(-1),
        String::from_utf8_lossy(&out.stdout).into_owned(),
        String::from_utf8_lossy(&out.stderr).into_owned(),
    )
}

#[test]
fn off_by_default_exits_zero_with_evidence() {
    let f = fixture();
    let (code, out, _) = explain(&["--incident", f.to_str().unwrap()], &[]);
    assert_eq!(code, 0);
    let v: Value = serde_json::from_str(&out).unwrap();
    assert_eq!(v["status"], "off");
    assert_eq!(v["provider"], "off");
    assert_eq!(v["evidence"].as_array().unwrap().len(), 2);
    assert_eq!(v["agentdog"]["version"], env!("CARGO_PKG_VERSION"));
    let (code, text, _) = explain(&["--incident", f.to_str().unwrap(), "--text"], &[]);
    assert_eq!(code, 0);
    assert!(
        text.contains("provider is off") && text.contains("statvfs:/"),
        "{text}"
    );
}

#[test]
fn usage_and_config_errors_exit_two() {
    let t = Tmp::new("usage");
    let f = fixture();
    let f = f.to_str().unwrap();
    let bad_incident = t.write("bad.json", r#"{"v":1}"#);
    let bad_config = t.write("bad.toml", "api_key = \"inline\"\n");
    let cases: Vec<Vec<&str>> = vec![
        vec![],
        vec!["--provider", "openrouter"],
        vec!["--incident", "/nonexistent/incident.json"],
        vec!["--incident", bad_incident.to_str().unwrap()],
        vec!["--incident", f, "--config", bad_config.to_str().unwrap()],
        vec!["--incident", f, "--provider", "gpt"],
        vec!["--incident", f, "--bogus"],
    ];
    for args in cases {
        let (code, out, _) = explain(&args, &[]);
        assert_eq!(code, 2, "args {args:?}");
        assert!(out.is_empty(), "args {args:?} printed {out}");
    }
}

/// A fake `curl` first on PATH is not used: discovery checks /usr/bin/curl, then /bin/curl.
#[cfg(feature = "hosted-explain")]
#[test]
fn path_curl_is_never_used() {
    let t = Tmp::new("pathcurl");
    let marker = t.0.join("fake-curl-ran");
    t.script("curl", &format!("echo ran > {}\nexit 0", marker.display()));
    let path = format!("{}:/usr/bin:/bin", t.0.display());
    let f = fixture();
    // No credential is set, so the call stops at credential_missing after discovery.
    let (code, out, _) = explain(
        &[
            "--incident",
            f.to_str().unwrap(),
            "--provider",
            "openrouter",
        ],
        &[("PATH", &path)],
    );
    assert_eq!(code, 0);
    let v: Value = serde_json::from_str(&out).unwrap();
    assert!(!marker.exists(), "the PATH curl was executed");
    let system = ["/usr/bin/curl", "/bin/curl"];
    let found = system.iter().find(|p| Path::new(p).exists());
    match found {
        Some(p) => {
            assert_eq!(v["status"], "credential_missing", "{v}");
            assert_eq!(v["transport"]["path"], *p);
            assert!(
                v["transport"]["version"]
                    .as_str()
                    .unwrap()
                    .starts_with("curl ")
            );
        }
        None => assert_eq!(v["status"], "transport_unavailable"),
    }
}

#[cfg(feature = "hosted-explain")]
#[test]
fn configured_fake_curl_end_to_end_text() {
    let t = Tmp::new("e2e");
    let d = t.0.display();
    let answer = r#"{\"summary\":\"Root volume below reserve.\",\"likely_cause\":\"Cache growth.\",\"suggested_checks\":[],\"confidence\":\"high\",\"evidence_refs\":[\"ev2\"]}"#;
    t.write(
        "response",
        &format!(r#"{{"model":"m","choices":[{{"message":{{"content":"{answer}"}}}}]}}"#),
    );
    let curl = t.script(
        "curl",
        &format!(
            "if [ \"$1\" = \"--version\" ]; then echo 'curl 0.0-fake'; exit 0; fi\n\
             printf '%s\\n' \"$@\" > {d}/argv\n/bin/cat > {d}/stdin\n/bin/cat {d}/response\n\
             printf '\\n@@agentdog-http-status:200'"
        ),
    );
    let config = t.write(
        "agentdog.toml",
        &format!(
            "[explain]\nprovider = \"fireworks\"\ncurl_path = \"{}\"\n",
            curl.display()
        ),
    );
    let canary = ["fw_", "CANARY", "0123456789abcdef"].concat();
    let f = fixture();
    let (code, out, err) = explain(
        &[
            "--incident",
            f.to_str().unwrap(),
            "--config",
            config.to_str().unwrap(),
            "--text",
        ],
        &[("FIREWORKS_API_KEY", &canary)],
    );
    assert_eq!(code, 0, "{err}");
    assert!(
        out.contains("status     ok") && out.contains("Root volume below reserve."),
        "{out}"
    );
    assert!(
        out.contains("transport  ") && out.contains("curl 0.0-fake"),
        "{out}"
    );
    assert!(!out.contains(&canary) && !err.contains(&canary));
    let argv = std::fs::read_to_string(t.0.join("argv")).unwrap();
    assert!(!argv.contains(&canary));
    let stdin = std::fs::read_to_string(t.0.join("stdin")).unwrap();
    assert!(
        stdin.contains(&canary),
        "credential did not travel via stdin"
    );
}

// #3: mock-server tests. The adapters run through the real system curl against a std
// `TcpListener` on 127.0.0.1. Production curl is https-only (`--proto =https`), and the
// Bedrock URL has no override, so `curl_path` names a shim that rewrites only the scheme
// and host of the `url =` line in curl's stdin config and the `=https` proto values to
// `=http`, then execs the real curl. Every other flag, the header and the body pass
// through unchanged.

/// One HTTP request as the mock server received it.
struct Seen {
    request_line: String,
    headers: Vec<(String, String)>,
    body: String,
}

impl Seen {
    fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }
}

/// A one-request mock server on 127.0.0.1; `finish` joins its thread.
struct Mock {
    port: u16,
    thread: std::thread::JoinHandle<Option<Seen>>,
}

impl Mock {
    /// Serves one request with `status` and `body`, or gives up after 20 s.
    fn start(status: u16, body: String) -> Mock {
        use std::net::TcpListener;
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        listener.set_nonblocking(true).unwrap();
        let thread = std::thread::spawn(move || {
            let deadline = std::time::Instant::now() + std::time::Duration::from_secs(20);
            let stream = loop {
                match listener.accept() {
                    Ok((s, _)) => break s,
                    Err(_) if std::time::Instant::now() < deadline => {
                        std::thread::sleep(std::time::Duration::from_millis(10));
                    }
                    Err(_) => return None,
                }
            };
            serve(stream, status, &body)
        });
        Mock { port, thread }
    }

    fn finish(self) -> Seen {
        self.thread
            .join()
            .unwrap()
            .expect("mock server got no request")
    }
}

/// Reads one request (honouring `Expect: 100-continue`) and writes one response.
fn serve(mut s: std::net::TcpStream, status: u16, body: &str) -> Option<Seen> {
    use std::io::{Read, Write};
    s.set_nonblocking(false).ok()?;
    s.set_read_timeout(Some(std::time::Duration::from_secs(10)))
        .ok()?;
    let mut buf = Vec::new();
    let mut chunk = [0u8; 8192];
    let head_end = loop {
        if let Some(i) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break i;
        }
        let n = s.read(&mut chunk).ok().filter(|&n| n > 0)?;
        buf.extend_from_slice(&chunk[..n]);
    };
    let head = String::from_utf8_lossy(&buf[..head_end]).into_owned();
    let mut lines = head.split("\r\n");
    let request_line = lines.next()?.to_string();
    let headers: Vec<(String, String)> = lines
        .filter_map(|l| l.split_once(':'))
        .map(|(k, v)| (k.trim().to_string(), v.trim().to_string()))
        .collect();
    let mut seen = Seen {
        request_line,
        headers,
        body: String::new(),
    };
    let len: usize = seen.header("content-length")?.parse().ok()?;
    if seen
        .header("expect")
        .is_some_and(|v| v.eq_ignore_ascii_case("100-continue"))
    {
        s.write_all(b"HTTP/1.1 100 Continue\r\n\r\n").ok()?;
    }
    let mut payload = buf[head_end + 4..].to_vec();
    while payload.len() < len {
        let n = s.read(&mut chunk).ok().filter(|&n| n > 0)?;
        payload.extend_from_slice(&chunk[..n]);
    }
    seen.body = String::from_utf8_lossy(&payload).into_owned();
    let response = format!(
        "HTTP/1.1 {status} Mock\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    s.write_all(response.as_bytes()).ok()?;
    let _ = s.flush();
    let _ = s.shutdown(std::net::Shutdown::Both);
    Some(seen)
}

/// The first of `names` that exists; the mock tests use it to find sed.
fn system_tool(names: &[&str]) -> String {
    names
        .iter()
        .find(|p| Path::new(p).exists())
        .unwrap_or_else(|| panic!("none of {names:?} exists"))
        .to_string()
}

/// True when `p` is a regular file (after symlinks) with an execute bit set.
fn is_executable(p: &Path) -> bool {
    std::fs::metadata(p).is_ok_and(|m| m.is_file() && m.permissions().mode() & 0o111 != 0)
}

// #3: a Linux host may have curl only on PATH (e.g. ~/.local/bin), not in /usr/bin or /bin.
/// The real curl the shim execs: `AGENTDOG_TEST_CURL` if executable, then the first
/// executable `curl` on this process's PATH other than `shim`, then /usr/bin/curl, /bin/curl.
fn real_curl(shim: &Path) -> String {
    if let Some(v) = std::env::var_os("AGENTDOG_TEST_CURL") {
        let p = PathBuf::from(v);
        if is_executable(&p) {
            return p.to_string_lossy().into_owned();
        }
    }
    let shim_canon = std::fs::canonicalize(shim).unwrap_or_else(|_| shim.to_path_buf());
    let on_path = std::env::var_os("PATH").and_then(|path| {
        std::env::split_paths(&path)
            .filter(|d| !d.as_os_str().is_empty())
            .map(|d| d.join("curl"))
            .find(|c| {
                is_executable(c) && std::fs::canonicalize(c).is_ok_and(|canon| canon != shim_canon)
            })
    });
    if let Some(c) = on_path {
        return c.to_string_lossy().into_owned();
    }
    ["/usr/bin/curl", "/bin/curl"]
        .into_iter()
        .find(|p| is_executable(Path::new(p)))
        .map(str::to_string)
        .unwrap_or_else(|| {
            panic!(
                "no real curl found: AGENTDOG_TEST_CURL is unset or not executable, \
                 no executable `curl` on PATH, and neither /usr/bin/curl nor /bin/curl exists"
            )
        })
}

/// Writes a curl shim that forwards the request to `127.0.0.1:port` over plain HTTP.
fn curl_shim(t: &Tmp, port: u16) -> PathBuf {
    let curl = real_curl(&t.0.join("curl-shim"));
    let sed = system_tool(&["/usr/bin/sed", "/bin/sed"]);
    t.script(
        "curl-shim",
        &format!(
            r#"if [ "$1" = "--version" ]; then exec {curl} --version; fi
for a in "$@"; do
  shift
  if [ "$a" = "=https" ]; then a="=http"; fi
  set -- "$@" "$a"
done
{sed} 's#^url = "https://[^/"]*#url = "http://127.0.0.1:{port}#' | exec {curl} "$@""#
        ),
    )
}

const ANSWER: &str = r#"{"summary":"Root volume below reserve.","likely_cause":"Cache growth.","suggested_checks":[],"confidence":"high","evidence_refs":["ev2"]}"#;

/// Provider-shaped 200 body carrying `ANSWER`.
fn success_body(provider: &str) -> String {
    if provider == "bedrock" {
        serde_json::json!({"output":{"message":{"role":"assistant","content":[{"text":ANSWER}]}},"stopReason":"end_turn"}).to_string()
    } else {
        serde_json::json!({"model":"mock/model-1","choices":[{"message":{"role":"assistant","content":ANSWER}}]}).to_string()
    }
}

fn key_var(provider: &str) -> &'static str {
    match provider {
        "openrouter" => "OPENROUTER_API_KEY",
        "fireworks" => "FIREWORKS_API_KEY",
        _ => "AWS_BEARER_TOKEN_BEDROCK",
    }
}

/// A fake key, assembled so no contiguous copy sits in the repo.
fn fake_key() -> String {
    ["mock", "-value-", "for", "-agentdog-", "tests"].concat()
}

/// Runs `agentdog explain` for `provider` against a mock answering `status`/`body`.
/// Returns exit code, stdout, stderr and the request the mock saw.
fn explain_via_mock(
    provider: &str,
    incident: &Path,
    status: u16,
    body: String,
) -> (i32, String, String, Seen) {
    let t = Tmp::new(&format!("mock-{provider}"));
    let mock = Mock::start(status, body);
    let shim = curl_shim(&t, mock.port);
    let config = t.write(
        "agentdog.toml",
        &format!(
            "provider = \"{provider}\"\ncurl_path = \"{}\"\ntimeout_s = 10\n",
            shim.display()
        ),
    );
    let key = fake_key();
    let (code, out, err) = explain(
        &[
            "--incident",
            incident.to_str().unwrap(),
            "--config",
            config.to_str().unwrap(),
        ],
        &[(key_var(provider), &key)],
    );
    let seen = mock.finish();
    (code, out, err, seen)
}

/// #3 criterion 2: each HTTP adapter reaches an `ok` receipt through the real curl
/// against a 127.0.0.1 mock server, sending its own path, bearer header and body shape.
#[cfg(feature = "hosted-explain")]
#[test]
fn mock_server_adapters_reach_ok_receipt_over_real_curl() {
    let cases = [
        ("openrouter", "POST /api/v1/chat/completions HTTP/1.1"),
        ("fireworks", "POST /inference/v1/chat/completions HTTP/1.1"),
        (
            "bedrock",
            "POST /model/us.anthropic.claude-haiku-4-5-20251001-v1:0/converse HTTP/1.1",
        ),
    ];
    for (provider, request_line) in cases {
        let (code, out, err, seen) =
            explain_via_mock(provider, &fixture(), 200, success_body(provider));
        assert_eq!(code, 0, "{provider}: {err}");
        let v: Value = serde_json::from_str(&out).unwrap();
        assert_eq!(v["status"], "ok", "{provider}: {v}");
        assert_eq!(v["provider"], provider);
        assert_eq!(
            v["explanation"]["evidence_refs"],
            serde_json::json!(["ev2"])
        );
        let version = v["transport"]["version"].as_str().unwrap();
        assert!(version.starts_with("curl "), "{provider}: {version}");
        assert_eq!(seen.request_line, request_line, "{provider}");
        let bearer = format!("Bearer {}", fake_key());
        assert_eq!(seen.header("authorization"), Some(bearer.as_str()));
        let sent: Value = serde_json::from_str(&seen.body).unwrap();
        if provider == "bedrock" {
            assert_eq!(v["auth"], "bedrock_api_key");
            assert!(sent["messages"][0]["content"][0]["text"].is_string());
        } else {
            assert_eq!(v["model"], "mock/model-1");
            assert_eq!(sent["messages"][1]["role"], "user");
        }
        assert!(!out.contains(&fake_key()) && !err.contains(&fake_key()));
        println!(
            "mock {provider}: {request_line} -> status {} via {version}",
            v["status"]
        );
    }
}

/// #3 criterion 2: a non-2xx from the mock maps to its documented status for each
/// adapter, and the receipt still carries the evidence.
#[cfg(feature = "hosted-explain")]
#[test]
fn mock_server_non_2xx_maps_to_documented_status() {
    let cases = [
        ("openrouter", 401, "auth_denied"),
        ("fireworks", 429, "rate_limited"),
        ("bedrock", 404, "unknown_model"),
        ("openrouter", 500, "provider_error"),
    ];
    for (provider, http, want) in cases {
        let body = format!(r#"{{"error":"mock {http}"}}"#);
        let (code, out, err, _) = explain_via_mock(provider, &fixture(), http, body);
        assert_eq!(code, 0, "{provider} {http}: {err}");
        let v: Value = serde_json::from_str(&out).unwrap();
        assert_eq!(v["status"], want, "{provider} {http}: {v}");
        assert_eq!(v["evidence"].as_array().unwrap().len(), 2);
        assert!(!out.contains(&fake_key()) && !err.contains(&fake_key()));
        println!("mock {provider}: HTTP {http} -> status {}", v["status"]);
    }
}

/// #3 criterion 3b: a credential-shaped string planted in the incident is redacted in
/// the HTTP body the mock server receives, and absent from the receipt and stderr.
#[cfg(feature = "hosted-explain")]
#[test]
fn mock_server_body_has_planted_credential_redacted() {
    let t = Tmp::new("mock-planted");
    let planted = ["gh", "p_", "Q7xK2mP9vL4nR8sT1wY6zA3bC5dE0fG"].concat();
    let incident = std::fs::read_to_string(fixture()).unwrap().replacen(
        "\"excerpt\": \"",
        &format!("\"excerpt\": \"token {planted} "),
        1,
    );
    assert!(incident.contains(&planted));
    let incident = t.write("incident.json", &incident);
    for provider in ["openrouter", "fireworks", "bedrock"] {
        let (code, out, err, seen) =
            explain_via_mock(provider, &incident, 200, success_body(provider));
        assert_eq!(code, 0, "{provider}: {err}");
        let v: Value = serde_json::from_str(&out).unwrap();
        assert_eq!(v["status"], "ok", "{provider}: {v}");
        assert!(!seen.body.is_empty(), "{provider}: empty body");
        assert!(
            !seen.body.contains(&planted),
            "{provider}: planted credential reached the server"
        );
        assert!(seen.body.contains("[REDACTED:github_token]"), "{provider}");
        assert!(!out.contains(&planted), "{provider}: planted in receipt");
        assert!(!err.contains(&planted), "{provider}: planted on stderr");
        assert_eq!(
            v["incident"]["redactions"],
            serde_json::json!(["github_token"])
        );
        println!(
            "mock {provider}: request body redacted [REDACTED:github_token]; receipt and stderr clean"
        );
    }
}
