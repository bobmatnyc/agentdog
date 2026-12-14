//! End-to-end tests of `agentdog first-run` in both builds.
//!
//! Every run uses a temp `HOME`, `XDG_*` dirs, `PATH`, and explicit bin and npm roots,
//! so no test reads the real home directory or the system bin roots. Fake `claude` and
//! `codex` executables on `PATH` (and, where a state needs one, in the bin root) write a
//! marker file if anything runs them; every test asserts no marker appears. A pseudo
//! terminal stands in for the user's terminal in the prompt tests.
// #38: criteria (a), (b), (c); docs/agent/first-run.md section 7.

use std::collections::BTreeMap;
use std::io::{Read, Write};
use std::os::fd::FromRawFd;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::SystemTime;

use serde_json::Value;

// The crate's own SHA-256, to check the printed payload hash.
#[path = "../src/sha256.rs"]
#[allow(dead_code)]
mod sha256;

const HOSTED: bool = cfg!(feature = "hosted-explain");

/// A canonical temp root removed on drop, holding `home`, `xdg`, `path` and `npm`.
struct Tmp(PathBuf);

impl Tmp {
    fn new(tag: &str) -> Tmp {
        let nanos = SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let p =
            std::env::temp_dir().join(format!("agentdog-fr-{tag}-{}-{nanos}", std::process::id()));
        for d in [
            "home/bin",
            "home/npm",
            "xdg/state",
            "xdg/config",
            "xdg/data",
            "path",
        ] {
            std::fs::create_dir_all(p.join(d)).unwrap();
        }
        let t = Tmp(std::fs::canonicalize(&p).unwrap());
        // Fakes on PATH only, never in a scanned root: detection must not find or run them.
        t.fake("path/claude", "claude");
        t.fake("path/codex", "codex");
        t
    }

    fn p(&self, rel: &str) -> PathBuf {
        self.0.join(rel)
    }

    /// An executable that records any execution in `MARK.<name>`.
    fn fake(&self, rel: &str, name: &str) {
        let mark = self.p(&format!("MARK.{name}"));
        let body = format!("#!/bin/sh\n: > '{}'\necho ran\n", mark.display());
        std::fs::write(self.p(rel), body).unwrap();
        std::fs::set_permissions(self.p(rel), std::fs::Permissions::from_mode(0o755)).unwrap();
    }

    fn dir(&self, rel: &str) {
        std::fs::create_dir_all(self.p(rel)).unwrap();
    }

    fn package(&self, name: &str) {
        let d = self.p(&format!("home/npm/{name}"));
        std::fs::create_dir_all(&d).unwrap();
        let manifest = format!(r#"{{"name":"{name}","version":"1.0.0","bin":"cli.js"}}"#);
        std::fs::write(d.join("package.json"), manifest).unwrap();
    }

    /// Claude Code: a launcher in the bin root, a projects dir and its config dir.
    fn claude(&self) {
        self.fake("home/bin/claude", "claude");
        self.dir("home/.claude/projects");
    }

    /// Codex: an npm package, a sessions dir and its config dir.
    fn codex(&self) {
        self.package("@openai/codex");
        self.dir("home/.codex/sessions");
    }

    fn markers(&self) -> Vec<String> {
        std::fs::read_dir(&self.0)
            .unwrap()
            .filter_map(|e| e.ok()?.file_name().into_string().ok())
            .filter(|n| n.starts_with("MARK."))
            .collect()
    }

    /// Every path under the root with its size and modification time.
    fn tree(&self) -> BTreeMap<PathBuf, (u64, SystemTime)> {
        fn walk(d: &Path, out: &mut BTreeMap<PathBuf, (u64, SystemTime)>) {
            for e in std::fs::read_dir(d).unwrap().flatten() {
                let m = std::fs::symlink_metadata(e.path()).unwrap();
                out.insert(e.path(), (m.len(), m.modified().unwrap()));
                if m.is_dir() {
                    walk(&e.path(), out);
                }
            }
        }
        let mut out = BTreeMap::new();
        walk(&self.0, &mut out);
        out
    }

    fn command(&self, args: &[&str]) -> Command {
        let mut c = Command::new(env!("CARGO_BIN_EXE_agentdog"));
        let path = format!(
            "{}:{}:/usr/bin:/bin",
            self.p("path").display(),
            self.p("home/bin").display()
        );
        c.env_clear()
            .env("HOME", self.p("home"))
            .env("XDG_STATE_HOME", self.p("xdg/state"))
            .env("XDG_CONFIG_HOME", self.p("xdg/config"))
            .env("XDG_DATA_HOME", self.p("xdg/data"))
            .env("PATH", path)
            .arg("first-run")
            .arg("--bin-root")
            .arg(self.p("home/bin"))
            .arg("--npm-root")
            .arg(self.p("home/npm"))
            .args(args);
        c
    }

    /// Runs with stdin from /dev/null and stdout a pipe: no TTY.
    fn run(&self, args: &[&str]) -> (i32, String, String) {
        let out = self.command(args).stdin(Stdio::null()).output().unwrap();
        (
            out.status.code().unwrap_or(-1),
            String::from_utf8_lossy(&out.stdout).into_owned(),
            String::from_utf8_lossy(&out.stderr).into_owned(),
        )
    }

    /// Runs with stdin, stdout and stderr on a pseudo terminal; `input` is typed first.
    /// Returns exit code, the terminal output (with echo) and stderr (empty here).
    fn run_tty(&self, args: &[&str], input: &[u8]) -> (i32, String, String) {
        self.run_pty(args, input, true)
    }

    /// As `run_tty`; with `stderr_tty` false, stderr is a pipe instead.
    fn run_pty(&self, args: &[&str], input: &[u8], stderr_tty: bool) -> (i32, String, String) {
        let (master, slave) = pty();
        let mut cmd = self.command(args);
        let stderr = if stderr_tty {
            Stdio::from(slave.try_clone().unwrap())
        } else {
            Stdio::piped()
        };
        cmd.stdin(Stdio::from(slave.try_clone().unwrap()))
            .stdout(Stdio::from(slave))
            .stderr(stderr);
        let child = cmd.spawn().unwrap();
        // Close the parent's slave copies so the terminal hangs up when the child exits.
        drop(cmd);
        let mut w = master.try_clone().unwrap();
        w.write_all(input).unwrap();
        let mut r = master;
        let reader = std::thread::spawn(move || {
            let mut buf = Vec::new();
            let mut chunk = [0u8; 4096];
            while let Ok(n) = r.read(&mut chunk) {
                if n == 0 {
                    break;
                }
                buf.extend_from_slice(&chunk[..n]);
            }
            buf
        });
        let out = child.wait_with_output().unwrap();
        drop(w);
        let tty = reader.join().unwrap();
        (
            out.status.code().unwrap_or(-1),
            String::from_utf8_lossy(&tty).replace("\r\n", "\n"),
            String::from_utf8_lossy(&out.stderr).into_owned(),
        )
    }
}

impl Drop for Tmp {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// A pseudo terminal pair: (master, slave), in canonical mode with echo.
fn pty() -> (std::fs::File, std::fs::File) {
    // SAFETY: plain libc calls on descriptors this function owns; each result is checked
    // before use, and each descriptor is wrapped in exactly one File.
    unsafe {
        let m = libc::posix_openpt(libc::O_RDWR | libc::O_NOCTTY);
        assert!(m >= 0, "posix_openpt");
        assert_eq!(libc::grantpt(m), 0, "grantpt");
        assert_eq!(libc::unlockpt(m), 0, "unlockpt");
        let name = libc::ptsname(m);
        assert!(!name.is_null(), "ptsname");
        let s = libc::open(name, libc::O_RDWR | libc::O_NOCTTY);
        assert!(s >= 0, "open slave");
        (std::fs::File::from_raw_fd(m), std::fs::File::from_raw_fd(s))
    }
}

fn json(out: &str) -> Value {
    serde_json::from_str(out).unwrap_or_else(|e| panic!("{e}: {out}"))
}

/// The pretty JSON report inside terminal output that also holds the prompt (whose
/// payload is compact JSON) and the typed echo.
fn json_in(tty: &str) -> Value {
    let (a, b) = (tty.find("{\n").unwrap(), tty.rfind('}').unwrap());
    json(&tty[a..=b])
}

/// Checks the build- and host-dependent fields, then replaces them with placeholders so
/// the rest compares to a golden file byte for byte.
fn normalize(mut v: Value) -> Value {
    assert_eq!(v["schema"], "agentdog.first-run/v1");
    assert_eq!(v["version"], env!("CARGO_PKG_VERSION"));
    assert!(v["build_sha"].is_string() || v["build_sha"].is_null());
    v["version"] = "@VERSION@".into();
    v["build_sha"] = "@BUILD_SHA@".into();
    if !v["payload"].is_null() {
        let payload = v["payload"].to_string();
        let mut h = sha256::Sha256::default();
        h.update(payload.as_bytes());
        assert_eq!(
            v["payload_sha256"],
            h.finish(),
            "hash of the printed payload"
        );
        assert_eq!(v["payload"]["agentdog_version"], env!("CARGO_PKG_VERSION"));
        assert_eq!(v["payload"]["os"], std::env::consts::OS);
        let e = &v["estimate"];
        let i = &e["inputs"];
        assert_eq!(i["payload_bytes"], payload.len());
        let bytes = ["instructions_bytes", "schema_bytes", "payload_bytes"]
            .iter()
            .map(|k| i[k].as_u64().unwrap())
            .sum::<u64>();
        assert_eq!(e["input_tokens"], bytes.div_ceil(3), "ceil(bytes / 3)");
        v["payload"]["agentdog_version"] = "@VERSION@".into();
        v["payload"]["os"] = "@OS@".into();
        v["payload_sha256"] = "@SHA256@".into();
        v["estimate"]["input_tokens"] = "@N@".into();
        v["estimate"]["inputs"]["payload_bytes"] = "@N@".into();
    }
    v
}

fn golden(name: &str) -> Value {
    let p = Path::new(env!("CARGO_MANIFEST_DIR")).join(format!("fixtures/first-run/{name}.json"));
    json(&std::fs::read_to_string(&p).unwrap_or_else(|e| panic!("{}: {e}", p.display())))
}

/// (a): each state against its golden JSON, with no TTY, in this build.
#[test]
fn golden_json_for_each_state() {
    let local = if HOSTED { "" } else { ".local" };
    let cases: [(&str, bool, bool, String); 4] = [
        ("neither", false, false, "neither".into()),
        ("claude_only", true, false, format!("claude_only{local}")),
        ("codex_only", false, true, "codex_only".into()),
        ("both", true, true, format!("both{local}")),
    ];
    for (state, claude, codex, file) in cases {
        let t = Tmp::new(state);
        if claude {
            t.claude();
        }
        if codex {
            t.codex();
        }
        let before = t.tree();
        let (code, out, err) = t.run(&[]);
        assert_eq!(code, 0, "{state}: {err}");
        let v = json(&out);
        assert_eq!(v["state"], state);
        assert_eq!(normalize(v), golden(&file), "{state}: {out}");
        assert_eq!(t.tree(), before, "{state}: a file was written");
        assert!(t.markers().is_empty(), "{state}: ran {:?}", t.markers());
    }
}

/// (b): no TTY and `--no-prompt` on a TTY both settle on the non-interactive default.
#[test]
fn non_interactive_default_calls_nothing_and_writes_nothing() {
    let t = Tmp::new("noninteractive");
    t.claude();
    t.codex();
    let want = if HOSTED {
        "non_interactive_default"
    } else {
        "not_asked"
    };
    let before = t.tree();
    let (code, out, err) = t.run(&[]);
    assert_eq!(code, 0);
    assert_eq!(json(&out)["consent"], want);
    assert!(err.is_empty(), "no prompt without a TTY: {err}");
    let (code, tty, err) = t.run_tty(&["--no-prompt", "--json"], b"y\n");
    assert_eq!(code, 0);
    assert_eq!(json_in(&tty)["consent"], want);
    assert!(err.is_empty(), "--no-prompt prompts: {err}");
    assert_eq!(t.tree(), before);
    assert!(t.markers().is_empty(), "ran {:?}", t.markers());
}

/// (b): `n`, Enter and end of input decline; `y` records `accepted_pending` and calls
/// nothing. The local-only build never prompts.
#[test]
fn prompt_answers_call_nothing_and_write_nothing() {
    let t = Tmp::new("prompt");
    t.claude();
    let before = t.tree();
    // 0x04 is the terminal's end-of-file character: closed input.
    for (input, want) in [
        (&b"n\n"[..], "declined"),
        (b"\n", "declined"),
        (b"\x04", "declined"),
        (b"y\n", "accepted_pending"),
    ] {
        let (code, tty, err) = t.run_tty(&["--json"], input);
        assert_eq!(code, 0, "{input:?}: {err}");
        let v = json_in(&tty);
        assert!(err.is_empty(), "{err}");
        if HOSTED {
            assert_eq!(v["consent"], want, "{input:?}");
            assert!(
                tty.contains("[y/N]") && tty.contains("Price: unknown"),
                "{tty}"
            );
            let sha = v["payload_sha256"].as_str().unwrap();
            assert!(tty.contains(sha), "the prompt prints the payload hash");
            let payload = v["payload"].to_string();
            assert!(tty.contains(&payload), "the prompt prints the payload");
        } else {
            assert_eq!(v["consent"], "not_asked");
            assert!(!tty.contains("[y/N]"), "the local build prompted: {tty}");
        }
        let detail = &v["assist"]["detail"];
        assert_eq!(v["assist"]["status"], "not_attempted");
        assert_eq!(detail.is_string(), HOSTED && want == "accepted_pending");
        assert_eq!(t.tree(), before, "{input:?}: a file was written");
        assert!(t.markers().is_empty(), "{input:?}: ran {:?}", t.markers());
    }
    // Text is the default on a terminal.
    let (code, tty, _) = t.run_tty(&[], b"n\n");
    assert_eq!(code, 0);
    assert!(
        tty.contains("state: claude_only") && tty.contains("agentdog health"),
        "{tty}"
    );
}

/// #38: with stderr off the terminal the prompt would not be seen, so there is none,
/// and a typed `y` is not consent.
#[test]
fn no_prompt_unless_stderr_is_a_terminal() {
    let t = Tmp::new("stderr");
    t.claude();
    let (code, tty, err) = t.run_pty(&["--json"], b"y\n", false);
    assert_eq!(code, 0);
    assert!(
        !err.contains("[y/N]") && !tty.contains("[y/N]"),
        "{err}{tty}"
    );
    let want = if HOSTED {
        "non_interactive_default"
    } else {
        "not_asked"
    };
    assert_eq!(json_in(&tty)["consent"], want);
    assert!(t.markers().is_empty(), "ran {:?}", t.markers());
}

/// #38: unreadable launcher and package roots show as a degraded scan, never as a
/// clean `neither`; with no root scanned at all the exit code is 1, as `inventory`.
#[test]
fn unreadable_roots_degrade_coverage() {
    let t = Tmp::new("unreadable");
    let mode = |rel: &str, m: u32| {
        std::fs::set_permissions(t.p(rel), std::fs::Permissions::from_mode(m)).unwrap();
    };
    mode("home/bin", 0o000);
    let (code, out, err) = t.run(&[]);
    assert_eq!(code, 0, "{err}");
    let v = json(&out);
    assert_eq!(v["coverage"], "degraded");
    assert_eq!(
        v["gaps"],
        serde_json::json!([{"path": "~/bin", "reason": "permission_denied"}])
    );
    mode("home/npm", 0o000);
    let (code, out, _) = t.run(&[]);
    assert_eq!(code, 1);
    let v = json(&out);
    assert_eq!(
        (&v["state"], &v["coverage"]),
        (&"neither".into(), &"degraded".into())
    );
    assert_eq!(v["gaps"].as_array().unwrap().len(), 2);
    let (_, text, _) = t.run(&["--text"]);
    assert!(text.contains("coverage: degraded") && text.contains("GAP permission_denied"));
    mode("home/bin", 0o755);
    mode("home/npm", 0o755);
    assert!(t.markers().is_empty(), "ran {:?}", t.markers());
}

/// #38: a config error names the offending key or value; a credential-shaped one is
/// redacted on stderr, for `first-run` and `explain` alike.
#[test]
fn config_errors_are_redacted() {
    let t = Tmp::new("cfgerr");
    let key = format!("sk-ant-api03-{}", "A".repeat(40));
    let incident =
        Path::new(env!("CARGO_MANIFEST_DIR")).join("fixtures/incidents/disk-reserve.json");
    for (name, text) in [
        ("value.toml", format!("provider = \"{key}\"\n")),
        ("key.toml", format!("{key} = 1\n")),
    ] {
        std::fs::write(t.p(name), text).unwrap();
        let cfg = t.p(name);
        let cfg = cfg.to_str().unwrap();
        let (code, _, err) = t.run(&["--config", cfg]);
        assert_eq!(code, 2, "{name}");
        assert!(
            !err.contains(&key) && err.contains("config"),
            "{name}: {err}"
        );
        let out = Command::new(env!("CARGO_BIN_EXE_agentdog"))
            .env_clear()
            .args([
                "explain",
                "--incident",
                incident.to_str().unwrap(),
                "--config",
                cfg,
            ])
            .output()
            .unwrap();
        let err = String::from_utf8_lossy(&out.stderr);
        assert_eq!(out.status.code(), Some(2), "{name}");
        assert!(
            !err.contains(&key) && err.contains("config"),
            "explain {name}: {err}"
        );
    }
}

/// `--assist` binds consent to the printed hash: a wrong hash is exit 2 and calls nothing;
/// the right one is `accepted_pending` and still calls nothing in V1.
#[test]
fn assist_flag_needs_the_matching_payload_hash() {
    let t = Tmp::new("assist");
    t.claude();
    let zeros = "0".repeat(64);
    let args = ["--assist", "claude-code", "--payload-sha256", &zeros];
    let (code, _, _) = t.run(&args);
    assert_eq!(code, 2);
    if HOSTED {
        let (_, out, _) = t.run(&[]);
        let sha = json(&out)["payload_sha256"].as_str().unwrap().to_string();
        let (code, out, err) = t.run(&["--assist", "claude-code", "--payload-sha256", &sha]);
        assert_eq!(code, 0, "{err}");
        assert_eq!(json(&out)["consent"], "accepted_pending");
    }
    let (code, _, _) = t.run(&["--assist", "claude-code"]);
    assert_eq!(code, 2);
    assert!(t.markers().is_empty(), "ran {:?}", t.markers());
}

/// The marker and tree checks above can fail: running a fake leaves a marker, and a
/// written file changes the tree.
#[test]
fn marker_and_tree_checks_can_fail() {
    let t = Tmp::new("canfail");
    let before = t.tree();
    let out = Command::new(t.p("path/claude")).output().unwrap();
    assert!(out.status.success());
    assert_eq!(t.markers(), vec!["MARK.claude".to_string()]);
    assert_ne!(t.tree(), before);
}

/// Exit codes: 1 when detection cannot run (HOME unset), 2 for a usage or config error.
#[test]
fn exit_codes_follow_the_contract() {
    let t = Tmp::new("exit");
    let out = t.command(&[]).env_remove("HOME").output().unwrap();
    assert_eq!(out.status.code(), Some(1));
    assert_eq!(t.run(&["--bogus"]).0, 2);
    std::fs::write(t.p("bad.toml"), "frobnicate = 1\n").unwrap();
    let bad = t.p("bad.toml");
    assert_eq!(t.run(&["--config", bad.to_str().unwrap()]).0, 2);
    std::fs::write(
        t.p("ok.toml"),
        "[explain]\nprovider = \"off\"\ntimeout_s = 20\n",
    )
    .unwrap();
    t.claude();
    let ok = t.p("ok.toml");
    let (code, out, _) = t.run(&["--config", ok.to_str().unwrap()]);
    assert_eq!(code, 0);
    if HOSTED {
        let keys = &json(&out)["payload"]["explain_keys_set"];
        assert_eq!(keys, &serde_json::json!(["provider", "timeout_s"]));
    }
}

/// (c), static half: no code path reachable from `first-run` opens a socket or starts a
/// process. The first-run sources may call only the listed crate items, and those
/// items' source files contain none of the network or exec entry points.
#[test]
fn first_run_reaches_no_network_or_exec_code() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
    let code = |rel: &str| -> String {
        std::fs::read_to_string(root.join(rel))
            .unwrap()
            .lines()
            .filter(|l| !l.trim_start().starts_with("//"))
            .collect::<Vec<_>>()
            .join("\n")
    };
    let own = [
        "first_run/mod.rs",
        "first_run/detect.rs",
        "first_run/offer.rs",
    ];
    let allowed = [
        "crate::inventory",
        "crate::models",
        "crate::redact",
        "crate::sha256",
        "crate::explain::keys_set",
    ];
    for f in own {
        let text = code(f);
        for (i, _) in text.match_indices("crate::") {
            let rest = &text[i..];
            assert!(
                allowed.iter().any(|a| rest.starts_with(a)),
                "{f}: unexpected crate path {}",
                &rest[..rest.len().min(40)]
            );
        }
        assert!(
            !text.contains("explain::run") && !text.contains("models::run"),
            "{f}"
        );
    }
    // The only models item first-run uses lives in its own file.
    assert!(code("first_run/detect.rs").contains("models::session_dirs"));
    let reached = [
        "inventory/mod.rs",
        "inventory/baseline.rs",
        "inventory/catalog.rs",
        "inventory/fsx.rs",
        "inventory/manifest.rs",
        "inventory/roots.rs",
        "inventory/scan.rs",
        "models/sessions.rs",
        "models/claude.rs",
        "models/codex.rs",
        "redact.rs",
        "sha256.rs",
        "explain/config.rs",
    ];
    let banned = [
        "std::net",
        "TcpStream",
        "UdpSocket",
        "TcpListener",
        "process::Command",
        "Command::new",
        "Stdio",
        "libc::socket",
        "libc::connect",
        "libc::exec",
        "libc::fork",
        "posix_spawn",
        "probe::",
        "run_bounded",
        "UnixStream",
        "UnixDatagram",
        "os::unix::net",
    ];
    for f in own.iter().chain(reached.iter()) {
        let text = code(f);
        for b in banned {
            assert!(!text.contains(b), "{f} contains {b}");
        }
    }
    // models/mod.rs holds `claude_dirs`, which `session_dirs` calls, beside the loopback
    // probe that only `models::run` reaches. Scan it without exactly these lines.
    let probe_sites = [
        "mod probe;",
        "runtimes: Vec<probe::Runtime>,",
        "probe::ollama(opts.ollama_port),",
        "probe::llama_server(opts.llama_server_port),",
    ];
    let models = code("models/mod.rs");
    let lines: Vec<&str> = models.lines().map(str::trim).collect();
    for site in probe_sites {
        assert!(lines.contains(&site), "probe site moved: {site}");
    }
    let rest: Vec<&str> = lines
        .into_iter()
        .filter(|l| !probe_sites.contains(l))
        .collect();
    let rest = rest.join("\n");
    for b in banned {
        assert!(
            !rest.contains(b),
            "models/mod.rs contains {b} outside the probe sites"
        );
    }
}
