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

/// Writes an executable script at `path` with mode 0755, from a child process.
// #55: a file this process holds open for writing is copied into any child that a
// sibling test forks at that moment, and exec of the file then fails with ETXTBSY
// until that child execs. A `/bin/sh` child writes the file instead, so its write
// descriptor never exists in this process.
fn install_exec(path: &Path, body: &str) {
    let mut sh = Command::new("/bin/sh")
        .args(["-c", "/bin/cat > \"$1\" && /bin/chmod 755 \"$1\"", "sh"])
        .arg(path)
        .stdin(Stdio::piped())
        .spawn()
        .unwrap();
    sh.stdin.take().unwrap().write_all(body.as_bytes()).unwrap();
    assert!(
        sh.wait().unwrap().success(),
        "could not write {}",
        path.display()
    );
}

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
        install_exec(&self.p(rel), &body);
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

    fn write(&self, rel: &str, text: &str) {
        std::fs::write(self.p(rel), text).unwrap();
    }

    /// #38 (d): a fake `claude` at `rel` that records each invocation's argv in
    /// `rec/calls`, one record each (args end in 0x1f, records in 0x1e); `--version` prints a version; any other invocation
    /// saves argv and stdin in `rec/` and then runs `tail`.
    fn recording_claude_with(&self, rel: &str, tail: &str) {
        self.dir("rec");
        let rec = self.p("rec");
        let r = rec.display();
        let body = format!(
            "#!/bin/sh\nprintf '%s\\037' \"$@\" >> '{r}/calls'\nprintf '\\036' >> '{r}/calls'\n\
             if [ \"$1\" = \"--version\" ]; then echo '9.9.9 (Claude Code)'; exit 0; fi\n\
             /bin/cat > '{r}/stdin'\nprintf '%s\\n' \"$@\" > '{r}/argv'\n{tail}\n"
        );
        if let Some(d) = Path::new(rel).parent() {
            self.dir(&d.to_string_lossy());
        }
        install_exec(&self.p(rel), &body);
    }

    /// A recording fake whose `-p` run prints `stream`.
    fn recording_claude(&self, rel: &str, stream: &str) {
        self.dir("rec");
        self.write("rec/response", stream);
        let tail = format!("/bin/cat '{}'", self.p("rec/response").display());
        self.recording_claude_with(rel, &tail);
    }

    /// Every recorded invocation's argv.
    fn calls(&self) -> Vec<Vec<String>> {
        std::fs::read_to_string(self.p("rec/calls"))
            .unwrap_or_default()
            .split('\x1e')
            .filter(|l| !l.is_empty())
            .map(|l| {
                l.split('\x1f')
                    .filter(|a| !a.is_empty())
                    .map(String::from)
                    .collect()
            })
            .collect()
    }

    /// Recorded `claude -p` invocations: model calls, not the `--version` probe.
    fn setup_calls(&self) -> usize {
        self.calls()
            .iter()
            .filter(|c| c.first().is_some_and(|a| a == "-p"))
            .count()
    }

    /// `tree` without the fake's own records.
    fn tree_outside_rec(&self) -> BTreeMap<PathBuf, (u64, SystemTime)> {
        let rec = self.p("rec");
        let mut t = self.tree();
        t.retain(|p, _| !p.starts_with(&rec));
        t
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
        self.dialog(args, &[Step::now(input)], stderr_tty)
    }

    /// #38: a terminal session where each step waits for its condition, runs its hook,
    /// then types its input. Returns as `run_tty`.
    fn dialog(&self, args: &[&str], steps: &[Step], stderr_tty: bool) -> (i32, String, String) {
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
        let mut r = master;
        let (tx, rx) = std::sync::mpsc::channel::<Vec<u8>>();
        let reader = std::thread::spawn(move || {
            let mut chunk = [0u8; 4096];
            while let Ok(n) = r.read(&mut chunk) {
                if n == 0 || tx.send(chunk[..n].to_vec()).is_err() {
                    break;
                }
            }
        });
        let mut tty = Vec::new();
        for step in steps {
            let start = std::time::Instant::now();
            loop {
                while let Ok(c) = rx.try_recv() {
                    tty.extend_from_slice(&c);
                }
                let ready = match step.wait {
                    Wait::Now => true,
                    Wait::Prompts(n) => String::from_utf8_lossy(&tty).matches("[y/N]").count() >= n,
                    Wait::File(p) => p.exists(),
                };
                if ready {
                    break;
                }
                assert!(
                    start.elapsed() < std::time::Duration::from_secs(30),
                    "dialog step never became ready: {}",
                    String::from_utf8_lossy(&tty)
                );
                std::thread::sleep(std::time::Duration::from_millis(20));
            }
            if let Some(hook) = step.before {
                hook();
            }
            w.write_all(step.input).unwrap();
        }
        let out = child.wait_with_output().unwrap();
        drop(w);
        reader.join().unwrap();
        while let Ok(c) = rx.try_recv() {
            tty.extend_from_slice(&c);
        }
        (
            out.status.code().unwrap_or(-1),
            String::from_utf8_lossy(&tty).replace("\r\n", "\n"),
            String::from_utf8_lossy(&out.stderr).into_owned(),
        )
    }
}

/// What a dialog step waits for before it types.
#[derive(Clone, Copy)]
#[cfg_attr(not(feature = "hosted-explain"), allow(dead_code))]
enum Wait<'a> {
    Now,
    /// At least this many `[y/N]` prompts were shown.
    Prompts(usize),
    /// The file exists.
    File(&'a Path),
}

/// One dialog step: wait, run the hook, type the input.
#[derive(Clone, Copy)]
struct Step<'a> {
    wait: Wait<'a>,
    before: Option<&'a dyn Fn()>,
    input: &'a [u8],
}

impl<'a> Step<'a> {
    fn now(input: &'a [u8]) -> Step<'a> {
        Step::on(Wait::Now, input)
    }

    fn on(wait: Wait<'a>, input: &'a [u8]) -> Step<'a> {
        Step {
            wait,
            before: None,
            input,
        }
    }
}

/// #38: answer `y` to the consent prompt, then `second` once the write prompt shows.
#[cfg(feature = "hosted-explain")]
fn yes_then<'a>(second: &'a [u8]) -> [Step<'a>; 2] {
    [Step::now(b"y\n"), Step::on(Wait::Prompts(2), second)]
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

/// (b): `n`, Enter and end of input decline and call nothing. The local-only build never
/// prompts, so there a `y` calls nothing too. #38 (d): a `y` in the default build makes
/// the setup call; see `assist_yes_makes_one_call_with_the_printed_payload`.
#[test]
fn prompt_answers_call_nothing_and_write_nothing() {
    let t = Tmp::new("prompt");
    t.claude();
    let before = t.tree();
    // 0x04 is the terminal's end-of-file character: closed input.
    let mut cases = vec![
        (&b"n\n"[..], "declined"),
        (b"\n", "declined"),
        (b"\x04", "declined"),
    ];
    if !HOSTED {
        cases.push((b"y\n", "not_asked"));
    }
    for (input, want) in cases {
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
        assert_eq!(
            v["assist"],
            serde_json::json!({"status": "not_attempted", "detail": null})
        );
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

/// One byte over the inventory's 64 MiB per-file hash cap.
const OVER_CAP: u64 = 64 * 1024 * 1024 + 1;

/// #48: a sparse executable of `OVER_CAP` bytes at `rel`, from a `/bin/sh` child as in
/// `install_exec` (#55). No data block is written; the scan only reads its size.
fn install_oversize(t: &Tmp, rel: &str) {
    let script = format!(
        "/bin/dd if=/dev/null of=\"$1\" bs=1 seek={OVER_CAP} 2>/dev/null && /bin/chmod 755 \"$1\""
    );
    let ok = Command::new("/bin/sh")
        .args(["-c", &script, "sh"])
        .arg(t.p(rel))
        .status()
        .unwrap()
        .success();
    assert!(ok, "could not write {rel}");
    assert_eq!(std::fs::metadata(t.p(rel)).unwrap().len(), OVER_CAP);
}

/// #48: a launcher over the size cap is found and listed with its size, and does not
/// degrade coverage; any other gap still does, and the oversize launcher stays listed.
#[test]
fn oversize_launcher_is_listed_without_degrading_coverage() {
    let t = Tmp::new("oversize");
    install_oversize(&t, "home/bin/claude");
    t.dir("home/.claude/projects");
    t.codex();
    let listed = serde_json::json!([{"path": "~/bin/claude", "size_bytes": OVER_CAP}]);
    let (code, out, err) = t.run(&[]);
    assert_eq!(code, 0, "{err}");
    let v = json(&out);
    assert_eq!(v["state"], "both", "{out}");
    assert_eq!(v["coverage"], "ok", "{out}");
    assert_eq!(v["gaps"], serde_json::json!([]), "{out}");
    assert_eq!(v["oversize_launchers"], listed, "{out}");
    let signals = v["clients"]["claude_code"]["signals"].to_string();
    assert!(signals.contains(r#""path":"~/bin/claude""#), "{signals}");
    let (_, text, _) = t.run(&["--text"]);
    assert!(text.contains("coverage: ok\n"), "{text}");
    let line = format!("  OVERSIZE ~/bin/claude {OVER_CAP} bytes (64.0 MiB), not hashed\n");
    assert!(text.contains(&line) && !text.contains("GAP"), "{text}");

    // Error arm: a second gap kind, a launcher linked outside every root, degrades.
    install_exec(&t.p("elsewhere"), "#!/bin/sh\nexit 0\n");
    std::os::unix::fs::symlink(t.p("elsewhere"), t.p("home/bin/codex")).unwrap();
    let (code, out, err) = t.run(&[]);
    assert_eq!(code, 0, "{err}");
    let v = json(&out);
    assert_eq!(v["coverage"], "degraded", "{out}");
    assert_eq!(
        v["gaps"],
        serde_json::json!([{"path": "~/bin/codex", "reason": "outside_roots"}])
    );
    assert_eq!(v["oversize_launchers"], listed, "{out}");
    let (_, text, _) = t.run(&["--text"]);
    assert!(text.contains("coverage: degraded\n"), "{text}");
    assert!(
        text.contains("GAP outside_roots") && text.contains(&line),
        "{text}"
    );
    assert!(t.markers().is_empty(), "ran {:?}", t.markers());
}

/// #13: a hard-linked launcher is a coverage gap. Unlike an oversize launcher (#48) it is
/// not exempt: coverage is `degraded`, the gap is `hard_linked`, and it is not listed as
/// oversize.
#[test]
fn hard_linked_launcher_degrades_coverage() {
    let t = Tmp::new("hardlink");
    install_exec(&t.p("elsewhere"), "#!/bin/sh\nexit 0\n");
    std::fs::hard_link(t.p("elsewhere"), t.p("home/bin/claude")).unwrap();
    t.dir("home/.claude/projects");
    t.codex();
    let (code, out, err) = t.run(&[]);
    assert_eq!(code, 0, "{err}");
    let v = json(&out);
    assert_eq!(v["coverage"], "degraded", "{out}");
    assert_eq!(
        v["gaps"],
        serde_json::json!([{"path": "~/bin/claude", "reason": "hard_linked"}]),
        "{out}"
    );
    assert_eq!(v["oversize_launchers"], serde_json::json!([]), "{out}");
    let (_, text, _) = t.run(&["--text"]);
    assert!(
        text.contains("coverage: degraded\n") && text.contains("GAP hard_linked"),
        "{text}"
    );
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

/// `--assist` binds consent to the printed hash: a wrong hash is exit 2 and calls nothing.
/// #38 (d): the right one is `accepted` and makes exactly one setup call; without a
/// terminal for the second confirmation nothing is written.
#[test]
fn assist_flag_needs_the_matching_payload_hash() {
    let t = Tmp::new("assist");
    t.claude();
    t.recording_claude("path/claude", &setup_stream(GOOD_PROPOSAL));
    t.write("cfg.toml", "provider = \"off\"\n");
    let cfg = t.p("cfg.toml");
    let cfg = cfg.to_str().unwrap();
    let zeros = "0".repeat(64);
    let args = ["--assist", "claude-code", "--payload-sha256", &zeros];
    let (code, _, _) = t.run(&args);
    assert_eq!(code, 2);
    assert!(t.calls().is_empty(), "a wrong hash called claude");
    if HOSTED {
        let (_, out, _) = t.run(&["--config", cfg]);
        let sha = json(&out)["payload_sha256"].as_str().unwrap().to_string();
        let before = t.tree_outside_rec();
        let (code, out, err) = t.run(&[
            "--assist",
            "claude-code",
            "--payload-sha256",
            &sha,
            "--config",
            cfg,
        ]);
        assert_eq!(code, 0, "{err}");
        let v = json(&out);
        assert_eq!(v["consent"], "accepted");
        assert_eq!(v["assist"]["status"], "ok", "{out}");
        assert_eq!(v["assist"]["calls"], 1);
        assert_eq!(v["assist"]["confirmation"], "no_tty");
        assert_eq!(v["assist"]["config_written"], false);
        assert!(err.is_empty(), "nothing is shown without a terminal: {err}");
        assert_eq!(t.setup_calls(), 1, "{:?}", t.calls());
        assert_eq!(t.tree_outside_rec(), before);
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

/// (c), static half: no code path reachable from detection and consent (`run`) opens a
/// socket or starts a process. The first-run sources may call only the listed crate
/// items, and those items' source files contain none of the network or exec entry
/// points. #38 (d): the one setup call lives only in `first_run/assist.rs`, compiled
/// only in the default build and called from `main` only after `run` returns.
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
    // #38 (d): the accept path is confined to assist.rs and the default build.
    assert!(
        code("first_run/mod.rs").contains("#[cfg(feature = \"hosted-explain\")]\nmod assist;"),
        "assist.rs must be compiled only in the default build"
    );
    for f in own {
        assert!(
            !code(f).contains("setup_call") && !code(f).contains("SystemHost"),
            "{f}"
        );
    }
    assert!(code("first_run/assist.rs").contains("explain::setup_call("));
    let main = code("main.rs");
    let at = main.find("report.assist(").expect("main calls assist");
    let before = main[..at].trim_end();
    assert!(
        before.ends_with("#[cfg(feature = \"hosted-explain\")]"),
        "the assist call must be default-build only"
    );
    assert_eq!(main.matches("report.assist(").count(), 1);
    // The only models item first-run uses lives in its own file.
    assert!(code("first_run/detect.rs").contains("models::session_dirs"));
    let reached = [
        "inventory/mod.rs",
        "inventory/baseline.rs",
        "inventory/catalog.rs",
        // #17: the config scan is reached through `inventory::run`.
        "inventory/config.rs",
        "inventory/fsx.rs",
        "inventory/manifest.rs",
        // #19: the MCP server inventory is reached through the config scan.
        "inventory/mcp.rs",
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

// ---- #38 (d): the accept path, with a recording fake `claude`; never the real one. ----

/// A valid setup proposal: schema keys only.
const GOOD_PROPOSAL: &str = r#"{"provider":"claude-code","timeout_s":45}"#;

/// A clean stream-json run of `claude -p` whose answer is `answer`, reporting usage.
fn setup_stream(answer: &str) -> String {
    let init = r#"{"type":"system","subtype":"init","tools":[],"mcp_servers":[],"plugins":[]}"#;
    let result = serde_json::json!({
        "type": "result", "subtype": "success", "is_error": false, "num_turns": 1,
        "result": answer, "permission_denials": [],
        "modelUsage": {"claude-fake-1": {}},
        "usage": {"input_tokens": 111, "output_tokens": 22},
    });
    format!("{init}\n{result}\n")
}

#[cfg(feature = "hosted-explain")]
/// The payload line the consent prompt printed.
fn printed_payload(tty: &str) -> &str {
    let marker = "Payload (redacted, sent exactly as shown):\n  ";
    let at = tty.find(marker).expect("payload line") + marker.len();
    tty[at..].lines().next().unwrap()
}

#[cfg(feature = "hosted-explain")]
fn sha256_hex(bytes: &[u8]) -> String {
    let mut h = sha256::Sha256::default();
    h.update(bytes);
    h.finish()
}

/// #38 (d): a `y` makes exactly one `claude -p` call (after one `--version` probe), and
/// its stdin is byte for byte the payload the prompt printed and the report holds.
#[cfg(feature = "hosted-explain")]
#[test]
fn assist_yes_makes_one_call_with_the_printed_payload() {
    let t = Tmp::new("assist-yes");
    t.claude();
    t.recording_claude("path/claude", &setup_stream(GOOD_PROPOSAL));
    let before = t.tree_outside_rec();
    let (code, tty, err) = t.run_tty(&["--json"], b"y\n");
    assert_eq!(code, 0, "{err}");
    let v = json_in(&tty);
    assert_eq!(v["consent"], "accepted");
    let calls = t.calls();
    assert_eq!(calls.len(), 2, "{calls:?}");
    assert_eq!(calls[0], ["--version"]);
    assert_eq!(t.setup_calls(), 1, "{calls:?}");
    let argv = std::fs::read_to_string(t.p("rec/argv")).unwrap();
    for flag in [
        "--tools",
        "--strict-mcp-config",
        "--no-session-persistence",
        "--system-prompt",
    ] {
        assert!(argv.lines().any(|l| l == flag), "{flag}: {argv}");
    }
    let sent = std::fs::read(t.p("rec/stdin")).unwrap();
    let printed = printed_payload(&tty);
    assert_eq!(sent, printed.as_bytes(), "stdin is the printed payload");
    assert_eq!(
        sent,
        v["payload"].to_string().as_bytes(),
        "and the reported one"
    );
    assert_eq!(v["payload_sha256"], sha256_hex(&sent));
    let a = &v["assist"];
    assert_eq!(a["status"], "ok", "{a}");
    assert_eq!(a["calls"], 1);
    assert_eq!(a["model"], "claude-fake-1");
    assert_eq!(a["tokens"], serde_json::json!({"input": 111, "output": 22}));
    assert_eq!(a["proposal"], json(GOOD_PROPOSAL));
    assert_eq!(a["confirmation"], "no_config");
    assert_eq!(
        (&a["config_written"], &a["config_path"]),
        (&false.into(), &Value::Null)
    );
    assert_eq!(v["estimate"]["price"], Value::Null);
    assert!(
        tty.contains("Claude Code proposed:"),
        "the answer is shown: {tty}"
    );
    assert_eq!(t.tree_outside_rec(), before, "a file was written");
    assert!(t.markers().is_empty(), "ran {:?}", t.markers());
}

/// #38 (d): only a second `y` on a terminal writes the config; `n`, end of input and no
/// terminal leave it byte for byte as it was. The fake is reached through `claude_path`.
#[cfg(feature = "hosted-explain")]
#[test]
fn second_confirmation_alone_writes_config() {
    let t = Tmp::new("assist-write");
    t.claude();
    t.recording_claude("alt/claude", &setup_stream(GOOD_PROPOSAL));
    let original = format!(
        "# mine\n[explain]\nprovider = \"off\"\nclaude_path = \"{}\"\n",
        t.p("alt/claude").display()
    );
    let cfg = t.p("cfg.toml");
    let cfg_s = cfg.to_str().unwrap();
    t.write("cfg.toml", &original);
    let (_, out, _) = t.run(&["--config", cfg_s]);
    let sha = json(&out)["payload_sha256"].as_str().unwrap().to_string();
    let assist = [
        "--assist",
        "claude-code",
        "--payload-sha256",
        &sha,
        "--config",
        cfg_s,
    ];
    // #38: each answer is typed after the write prompt shows; earlier input is discarded.
    for (input, confirmation) in [
        (&b"n\n"[..], "declined"),
        (b"\x04", "declined"),
        (b"\n", "declined"),
    ] {
        t.write("cfg.toml", &original);
        let before = t.tree_outside_rec();
        let args = ["--json", "--config", cfg_s];
        let (code, tty, _) = t.dialog(&args, &yes_then(input), true);
        assert_eq!(code, 0);
        let a = &json_in(&tty)["assist"];
        assert_eq!(a["confirmation"], confirmation, "{input:?}: {a}");
        assert_eq!(a["config_written"], false);
        assert!(
            tty.contains("[y/N]") && tty.contains("timeout_s: not set -> 45"),
            "{tty}"
        );
        assert_eq!(t.tree_outside_rec(), before, "{input:?}: a file changed");
    }
    // No terminal: the `--assist` hash still makes its one call, and writes nothing.
    let calls = t.setup_calls();
    let before = t.tree_outside_rec();
    let (code, out, _) = t.run(&assist);
    assert_eq!(code, 0);
    assert_eq!(json(&out)["assist"]["confirmation"], "no_tty");
    assert_eq!(t.setup_calls(), calls + 1);
    assert_eq!(t.tree_outside_rec(), before, "no TTY: a file changed");
    // A second `y` writes the merged config with mode 0600.
    let args = ["--json", "--config", cfg_s];
    let (code, tty, _) = t.dialog(&args, &yes_then(b"y\n"), true);
    assert_eq!(code, 0);
    let a = &json_in(&tty)["assist"];
    assert_eq!(a["confirmation"], "accepted", "{a}");
    assert_eq!(a["config_written"], true);
    assert_eq!(a["config_path"], cfg_s);
    let want =
        original.replace("provider = \"off\"", "provider = \"claude-code\"") + "timeout_s = 45\n";
    assert_eq!(std::fs::read_to_string(&cfg).unwrap(), want);
    let mode = std::fs::metadata(&cfg).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode, 0o600);
    assert!(
        t.markers().is_empty(),
        "the PATH claude ran: {:?}",
        t.markers()
    );
}

/// #38 (d): a proposal outside the schema, refused by the config parser, or holding a
/// credential is shown redacted, reported `invalid_response`, and writes nothing.
#[cfg(feature = "hosted-explain")]
#[test]
fn invalid_proposals_write_nothing() {
    let t = Tmp::new("assist-invalid");
    t.claude();
    let key = ["sk-ant-api03-", &"Q".repeat(40)].concat();
    t.write("cfg.toml", "provider = \"off\"\n");
    let cfg = t.p("cfg.toml");
    let cfg = cfg.to_str().unwrap();
    for answer in [
        r#"{"claude_path":"/tmp/evil"}"#.to_string(),
        r#"{"bogus":1}"#.to_string(),
        r#"{"timeout_s":0}"#.to_string(),
        r#"{"provider":"openrouter"}"#.to_string(),
        r#"{}"#.to_string(),
        format!(r#"{{"model":"{key}"}}"#),
    ] {
        t.recording_claude("path/claude", &setup_stream(&answer));
        let before = t.tree_outside_rec();
        let (code, tty, _) = t.run_tty(&["--json", "--config", cfg], b"y\ny\n");
        assert_eq!(code, 0);
        let a = &json_in(&tty)["assist"];
        assert_eq!(a["status"], "invalid_response", "{answer}: {a}");
        assert!(
            a["detail"]
                .as_str()
                .unwrap()
                .starts_with("proposal refused"),
            "{a}"
        );
        assert_eq!(
            (&a["proposal"], &a["config_written"]),
            (&Value::Null, &false.into())
        );
        assert!(!tty.contains(&key), "{answer}: a credential was echoed");
        assert!(!tty.contains("Write "), "{answer}: the write was offered");
        assert_eq!(t.tree_outside_rec(), before, "{answer}: a file changed");
    }
}

/// #38 (d): an adapter failure is a typed `assist.status`, redacted, after at most one
/// call, and writes nothing: not found, non-zero exit, unparsable answer, tool activity,
/// timeout.
#[cfg(feature = "hosted-explain")]
#[test]
fn adapter_failures_write_nothing() {
    let t = Tmp::new("assist-fail");
    t.claude();
    let key = ["sk-ant-api03-", &"Z".repeat(40)].concat();
    let tool = r#"{"type":"assistant","message":{"content":[{"type":"tool_use","name":"Bash"}]}}"#;
    let cases = [
        (
            "exit",
            format!("echo 'denied {key}' >&2; exit 3"),
            "provider_error",
            1,
        ),
        (
            "garbage",
            format!("/bin/cat '{}'", t.p("rec/response").display()),
            "invalid_response",
            1,
        ),
        ("tool", format!("echo '{tool}'"), "tool_activity", 1),
        ("timeout", "/bin/sleep 5".to_string(), "timeout", 1),
    ];
    for (name, tail, status, calls) in cases {
        t.dir("rec");
        t.write("rec/response", &setup_stream("not json"));
        t.recording_claude_with("path/claude", &tail);
        let _ = std::fs::remove_file(t.p("rec/calls"));
        t.write("cfg.toml", "timeout_s = 2\n");
        let cfg = t.p("cfg.toml");
        let before = t.tree_outside_rec();
        let (code, tty, _) = t.run_tty(&["--json", "--config", cfg.to_str().unwrap()], b"y\ny\n");
        assert_eq!(code, 0, "{name}");
        let a = &json_in(&tty)["assist"];
        assert_eq!(a["status"], status, "{name}: {a}");
        assert_eq!(a["calls"], calls, "{name}");
        assert!(a["detail"].is_string(), "{name}: {a}");
        assert_eq!(
            (&a["confirmation"], &a["config_written"]),
            (&"not_asked".into(), &false.into())
        );
        assert_eq!(t.setup_calls(), calls, "{name}: {:?}", t.calls());
        assert!(!tty.contains(&key), "{name}: a credential was echoed");
        assert_eq!(t.tree_outside_rec(), before, "{name}: a file changed");
    }
    // Not found: no process starts at all.
    t.write("cfg.toml", "claude_path = \"/nonexistent/claude\"\n");
    let cfg = t.p("cfg.toml");
    let (_, tty, _) = t.run_tty(&["--json", "--config", cfg.to_str().unwrap()], b"y\ny\n");
    let a = &json_in(&tty)["assist"];
    assert_eq!(
        (&a["status"], &a["calls"]),
        (&"transport_unavailable".into(), &0.into())
    );
}

/// #38 (d): the local-only build has no accept path: a `y` and a second `y` call nothing,
/// and `--assist` is a usage error.
#[cfg(not(feature = "hosted-explain"))]
#[test]
fn local_build_makes_no_call() {
    let t = Tmp::new("assist-local");
    t.claude();
    t.recording_claude("path/claude", &setup_stream(GOOD_PROPOSAL));
    t.write("cfg.toml", "provider = \"off\"\n");
    let cfg = t.p("cfg.toml");
    let cfg = cfg.to_str().unwrap();
    let (code, tty, _) = t.run_tty(&["--json", "--config", cfg], b"y\ny\n");
    assert_eq!(code, 0);
    let v = json_in(&tty);
    assert_eq!(v["consent"], "not_asked");
    assert_eq!(v["assist"]["status"], "not_attempted");
    let hash = "a".repeat(64);
    let (code, _, _) = t.run(&["--assist", "claude-code", "--payload-sha256", &hash]);
    assert_eq!(code, 2);
    assert!(
        t.calls().is_empty(),
        "the local build ran claude: {:?}",
        t.calls()
    );
}

/// #38: input typed while the call runs, such as a doubled `y`, is discarded before the
/// write prompt shows, so it cannot answer it. End of input then answers: nothing written.
#[cfg(feature = "hosted-explain")]
#[test]
fn typeahead_does_not_answer_the_second_prompt() {
    let t = Tmp::new("assist-typeahead");
    t.claude();
    t.dir("rec");
    t.write("rec/response", &setup_stream(GOOD_PROPOSAL));
    let slow = format!("/bin/sleep 1; /bin/cat '{}'", t.p("rec/response").display());
    t.recording_claude_with("path/claude", &slow);
    t.write("cfg.toml", "provider = \"off\"\n");
    let cfg = t.p("cfg.toml");
    let argv = t.p("rec/argv");
    let before = t.tree_outside_rec();
    let steps = [
        Step::now(b"y\n"),
        // The fake saved its argv and now sleeps: the call is running.
        Step::on(Wait::File(&argv), b"y\ny\n"),
        Step::on(Wait::Prompts(2), b"\x04"),
    ];
    let (code, tty, _) = t.dialog(&["--json", "--config", cfg.to_str().unwrap()], &steps, true);
    assert_eq!(code, 0);
    let a = &json_in(&tty)["assist"];
    assert_eq!(a["status"], "ok", "{a}");
    assert_eq!(
        (&a["confirmation"], &a["config_written"]),
        (&"declined".into(), &false.into()),
        "{a}"
    );
    assert_eq!(t.setup_calls(), 1);
    assert_eq!(
        t.tree_outside_rec(),
        before,
        "the type-ahead wrote the config"
    );
}

/// Temp files a write left in `dir`.
#[cfg(feature = "hosted-explain")]
fn temp_files(dir: &Path) -> Vec<String> {
    std::fs::read_dir(dir)
        .unwrap()
        .filter_map(|e| e.ok()?.file_name().into_string().ok())
        .filter(|n| n.ends_with(".tmp"))
        .collect()
}

/// #38: a config changed between the proposal and the second `y` is refused as
/// `changed_since_read`; the new content stays and no temp file is left.
#[cfg(feature = "hosted-explain")]
#[test]
fn config_changed_before_the_write_is_refused() {
    let t = Tmp::new("assist-changed");
    t.claude();
    t.recording_claude("path/claude", &setup_stream(GOOD_PROPOSAL));
    t.write("cfg.toml", "provider = \"off\"\n");
    let cfg = t.p("cfg.toml");
    let edited = "provider = \"off\"\nmodel = \"edited-meanwhile\"\n";
    let edit = || t.write("cfg.toml", edited);
    let steps = [
        Step::now(b"y\n"),
        Step {
            wait: Wait::Prompts(2),
            before: Some(&edit),
            input: b"y\n",
        },
    ];
    let (code, tty, _) = t.dialog(&["--json", "--config", cfg.to_str().unwrap()], &steps, true);
    assert_eq!(code, 0);
    let a = &json_in(&tty)["assist"];
    assert_eq!(a["confirmation"], "accepted", "{a}");
    assert_eq!(a["write_error"], "changed_since_read", "{a}");
    assert_eq!(a["config_written"], false);
    assert!(
        a["detail"]
            .as_str()
            .unwrap()
            .contains("changed since it was read"),
        "{a}"
    );
    assert_eq!(std::fs::read_to_string(&cfg).unwrap(), edited);
    assert!(temp_files(&t.0).is_empty(), "{:?}", temp_files(&t.0));
}

/// #38: a directory that refuses the new file is a typed `io` failure, reported as not
/// written; the original stays and no temp file is left.
#[cfg(feature = "hosted-explain")]
#[test]
fn unwritable_config_dir_is_a_typed_failure() {
    let t = Tmp::new("assist-rodir");
    t.claude();
    t.recording_claude("path/claude", &setup_stream(GOOD_PROPOSAL));
    t.dir("conf");
    t.write("conf/cfg.toml", "provider = \"off\"\n");
    let mode = |m: u32| {
        std::fs::set_permissions(t.p("conf"), std::fs::Permissions::from_mode(m)).unwrap();
    };
    mode(0o555);
    let cfg = t.p("conf/cfg.toml");
    let args = ["--json", "--config", cfg.to_str().unwrap()];
    let (code, tty, _) = t.dialog(&args, &yes_then(b"y\n"), true);
    mode(0o755);
    assert_eq!(code, 0);
    let a = &json_in(&tty)["assist"];
    assert_eq!(a["confirmation"], "accepted", "{a}");
    assert_eq!(a["write_error"], "io", "{a}");
    assert_eq!(a["config_written"], false);
    assert!(
        a["detail"].as_str().unwrap().contains("permission denied"),
        "{a}"
    );
    assert_eq!(
        std::fs::read_to_string(&cfg).unwrap(),
        "provider = \"off\"\n"
    );
    assert!(
        temp_files(&t.p("conf")).is_empty(),
        "{:?}",
        temp_files(&t.p("conf"))
    );
}
