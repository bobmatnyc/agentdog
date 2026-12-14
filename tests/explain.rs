//! End-to-end tests of the `agentdog explain` command line, with fake transports only.
//!
//! No test makes a network request or runs a model: the only real executable started is
//! the system `curl --version`, in `path_curl_is_never_used`.
// See #3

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
