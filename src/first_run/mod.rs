//! `agentdog first-run`: detect Claude Code and Codex, offer assistance, start on local
//! rules.
//!
//! Why: #38. The website install page ends with `agentdog first-run`. Detection must be
//! deterministic and offline, the user must see the payload and a token estimate before
//! any call, and a decline or a script must leave the machine as it was.
//! What: `parse` reads the options; `run` detects (`detect`), builds the offer for an
//! assistable Claude Code (`offer`), and settles consent: `not_asked` when nothing is
//! assistable, `non_interactive_default` without a TTY or with `--no-prompt`, else the
//! answer to one prompt. V1 makes no model call on any answer: `y` is recorded as
//! `accepted_pending` (Architect ruling 22:17Z holds the accept path). No path here
//! writes a file, opens a socket or starts a process.
//! Test: `parse_first_run_options`, `consent_from_answer_accepts_only_yes`, and `tests/first_run.rs`.
// #38: docs/agent/first-run.md is the contract.

mod detect;
mod offer;

use std::ffi::OsString;
use std::fmt::Write as _;
use std::io::{BufRead, Read, Write};
use std::path::{Path, PathBuf};

use serde_json::{Value, json};

use crate::inventory::{Kind, printable};
use crate::redact::redact;
use detect::{Found, Signal};
use offer::Offer;

/// #38: only the default build has an assistant adapter (`claude -p`, `hosted-explain`);
/// the local-only build detects and reports but never prompts.
const ASSIST_ADAPTER: bool = cfg!(feature = "hosted-explain");

/// Largest config file read for its key names.
const MAX_CONFIG_BYTES: u64 = 64 * 1024;

/// The decline path: what monitoring is today, run on demand.
const LOCAL_RULES: [&str; 3] = [
    "agentdog health",
    "agentdog inventory --state-dir DIR",
    "agentdog models",
];

/// Parsed `first-run` options.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Options {
    /// `Some(true)` for `--text`, `Some(false)` for `--json`; `None` follows the TTY.
    pub text: Option<bool>,
    pub no_prompt: bool,
    /// `--assist claude-code --payload-sha256 HASH`: the hash a script consents to.
    pub assist_sha256: Option<String>,
    pub config: Option<PathBuf>,
    /// `--bin-root` and `--npm-root`; any replaces every default bin and npm root.
    pub roots: Vec<(Kind, PathBuf)>,
}

/// Parses the words after `first-run`; `Err` means usage error (exit 2).
pub fn parse(args: &[String]) -> Result<Options, ()> {
    let mut o = Options::default();
    let (mut assist, mut sha) = (false, None);
    let mut it = args.iter();
    while let Some(a) = it.next() {
        let mut value = || it.next().filter(|v| !v.is_empty()).ok_or(());
        match a.as_str() {
            "--json" if o.text.is_none() => o.text = Some(false),
            "--text" if o.text.is_none() => o.text = Some(true),
            "--no-prompt" => o.no_prompt = true,
            // #38: the local-only build has no adapter, so `--assist` is not an option.
            "--assist" if ASSIST_ADAPTER && !assist => {
                if value()? != "claude-code" {
                    return Err(());
                }
                assist = true;
            }
            "--payload-sha256" if sha.is_none() => {
                let v = value()?;
                let hex = v.len() == 64 && v.bytes().all(|b| b.is_ascii_hexdigit());
                sha = Some(hex.then(|| v.to_ascii_lowercase()).ok_or(())?);
            }
            "--config" if o.config.is_none() => o.config = Some(absolute(value()?)),
            "--bin-root" => o.roots.push((Kind::Bin, absolute(value()?))),
            "--npm-root" => o.roots.push((Kind::Npm, absolute(value()?))),
            _ => return Err(()),
        }
    }
    // No consent without naming both the client and the payload hash.
    if assist != sha.is_some() {
        return Err(());
    }
    o.assist_sha256 = sha;
    Ok(o)
}

fn absolute(v: &str) -> PathBuf {
    let p = Path::new(v);
    if p.is_absolute() {
        return p.to_path_buf();
    }
    std::env::current_dir().map_or_else(|_| p.to_path_buf(), |cwd| cwd.join(p))
}

/// The consent outcome.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Consent {
    NotAsked,
    Declined,
    /// `y`, or a matching `--assist` hash. V1 calls nothing: assistance is held.
    AcceptedPending,
    NonInteractiveDefault,
}

impl Consent {
    pub fn as_str(self) -> &'static str {
        match self {
            Consent::NotAsked => "not_asked",
            Consent::Declined => "declined",
            Consent::AcceptedPending => "accepted_pending",
            Consent::NonInteractiveDefault => "non_interactive_default",
        }
    }
}

/// Reads one answer line: `y` or `yes` accepts; `n`, Enter, end of input, a read
/// error or anything else declines.
fn consent_from_answer(input: &mut dyn BufRead) -> Consent {
    let mut line = String::new();
    match input.take(64).read_line(&mut line) {
        Ok(_) if matches!(line.trim().to_ascii_lowercase().as_str(), "y" | "yes") => {
            Consent::AcceptedPending
        }
        _ => Consent::Declined,
    }
}

/// A failure before any report: exit code (1 detection, 2 usage) and message.
pub type Failure = (u8, String);

/// Everything one run settled.
#[derive(Debug)]
pub struct Report {
    found: Found,
    offer: Option<Offer>,
    consent: Consent,
    /// `HOME` as given and canonical, for home-relative paths.
    homes: Vec<PathBuf>,
}

/// Runs first-run. `interactive` is true only with a TTY on stdin, stdout and stderr
/// and no `--no-prompt`; the prompt goes to `prompt` and the answer comes from `answer`.
/// A failed or partial prompt write declines.
pub fn run(
    opts: &Options,
    env: &dyn Fn(&str) -> Option<OsString>,
    interactive: bool,
    prompt: &mut dyn Write,
    answer: &mut dyn BufRead,
) -> Result<Report, Failure> {
    let found = detect::detect(&opts.roots, env).map_err(|m| (1, m))?;
    let keys = match &opts.config {
        Some(p) => config_keys(p).map_err(|m| (2, m))?,
        None => Vec::new(),
    };
    let offer = (ASSIST_ADAPTER && !found.claude.is_empty()).then(|| Offer::new(&found, &keys));
    let consent = match (&offer, &opts.assist_sha256) {
        (None, Some(_)) => return Err((2, "--assist: Claude Code is not detected".into())),
        (None, None) => Consent::NotAsked,
        (Some(o), Some(h)) if *h == o.sha256 => Consent::AcceptedPending,
        (Some(_), Some(_)) => {
            return Err((2, "--payload-sha256 does not match this payload".into()));
        }
        (Some(_), None) if !interactive => Consent::NonInteractiveDefault,
        (Some(o), None) => {
            // #38: an answer to a prompt that was not fully shown is no consent.
            let shown = prompt
                .write_all(o.prompt(&found.claude).as_bytes())
                .and_then(|()| prompt.flush());
            match shown {
                Ok(()) => consent_from_answer(answer),
                Err(_) => Consent::Declined,
            }
        }
    };
    let homes = env("HOME")
        .map(PathBuf::from)
        .into_iter()
        .flat_map(|h| [std::fs::canonicalize(&h).ok(), Some(h)])
        .flatten()
        .collect();
    Ok(Report {
        found,
        offer,
        consent,
        homes,
    })
}

/// Names of the `[explain]` keys a config file sets; the file must parse.
fn config_keys(path: &Path) -> Result<Vec<String>, String> {
    let f = std::fs::File::open(path).map_err(|e| format!("config: {}", e.kind()))?;
    let mut text = String::new();
    f.take(MAX_CONFIG_BYTES + 1)
        .read_to_string(&mut text)
        .map_err(|e| format!("config: {}", e.kind()))?;
    if text.len() as u64 > MAX_CONFIG_BYTES {
        return Err(format!("config: larger than {MAX_CONFIG_BYTES} bytes"));
    }
    crate::explain::keys_set(&text)
}

impl Report {
    /// #38: 0, or 1 when no launcher or package root could be scanned, as `inventory`.
    pub fn exit_code(&self) -> u8 {
        u8::from(!self.found.scanned)
    }

    fn coverage(&self) -> &'static str {
        if self.found.gaps.is_empty() && self.found.scanned {
            "ok"
        } else {
            "degraded"
        }
    }

    fn state(&self) -> &'static str {
        match (self.found.claude.is_empty(), self.found.codex.is_empty()) {
            (true, true) => "neither",
            (false, true) => "claude_only",
            (true, false) => "codex_only",
            (false, false) => "both",
        }
    }

    /// A path in home-relative form when under `HOME`, redacted.
    fn show(&self, p: &Path) -> String {
        let rel = self.homes.iter().find_map(|h| p.strip_prefix(h).ok());
        let s = match rel {
            Some(r) if r.as_os_str().is_empty() => "~".to_string(),
            Some(r) => format!("~/{}", r.to_string_lossy()),
            None => p.to_string_lossy().into_owned(),
        };
        redact(&s).0
    }

    /// Why a client cannot assist, or `None` when it can.
    fn reason(&self, claude: bool) -> Option<&'static str> {
        let signals = if claude {
            &self.found.claude
        } else {
            &self.found.codex
        };
        match (signals.is_empty(), claude) {
            (true, _) => Some("not_detected"),
            (false, false) => Some("no_tool_less_adapter"),
            (false, true) if !ASSIST_ADAPTER => Some("local_only_build"),
            (false, true) => None,
        }
    }

    fn client(&self, claude: bool, signals: &[Signal]) -> Value {
        let list: Vec<Value> = signals
            .iter()
            .map(|s| {
                let mut v = json!({"signal": s.kind, "path": self.show(&s.path)});
                if let Some(st) = s.status {
                    v["status"] = json!(st);
                }
                v
            })
            .collect();
        let reason = self.reason(claude);
        json!({
            "detected": !signals.is_empty(),
            "signals": list,
            "assistable": reason.is_none(),
            "reason": reason,
            "signin": "unverified",
        })
    }

    fn assist_detail(&self) -> Option<&'static str> {
        (self.consent == Consent::AcceptedPending)
            .then_some("assistance is not yet available in this build; nothing was sent")
    }

    fn value(&self) -> Value {
        let o = self.offer.as_ref();
        json!({
            "schema": "agentdog.first-run/v1",
            "version": env!("CARGO_PKG_VERSION"),
            "build_sha": option_env!("AGENTDOG_GIT_COMMIT"),
            "state": self.state(),
            // #38: a degraded scan may have missed a client; never a clean negative.
            "coverage": self.coverage(),
            "gaps": self.found.gaps.iter()
                .map(|(p, r)| json!({"path": self.show(p), "reason": r}))
                .collect::<Vec<_>>(),
            "clients": {
                "claude_code": self.client(true, &self.found.claude),
                "codex": self.client(false, &self.found.codex),
            },
            "consent": self.consent.as_str(),
            "payload": o.map(Offer::payload_value),
            "payload_sha256": o.map(|o| o.sha256.clone()),
            "estimate": o.map(Offer::estimate),
            "assist": {"status": "not_attempted", "detail": self.assist_detail()},
            "monitoring": {
                "mode": "local_rules",
                "commands": LOCAL_RULES,
                "transcript_rules": "not_built",
            },
        })
    }

    /// The report as pretty JSON with a trailing newline.
    pub fn to_json(&self) -> String {
        let mut s = serde_json::to_string_pretty(&self.value()).unwrap_or_default();
        s.push('\n');
        s
    }

    /// The report as plain lines. Paths are escaped with `printable`.
    pub fn to_text(&self) -> String {
        let mut s = String::from("agentdog first-run\n");
        let _ = writeln!(s, "state: {}", self.state());
        let _ = writeln!(s, "coverage: {}", self.coverage());
        for (p, r) in &self.found.gaps {
            let _ = writeln!(s, "  GAP {r} {}", printable(&self.show(p)));
        }
        for (name, claude, signals) in [
            ("Claude Code", true, &self.found.claude),
            ("Codex", false, &self.found.codex),
        ] {
            if signals.is_empty() {
                let _ = writeln!(s, "{name}: not detected");
                continue;
            }
            let can = match self.reason(claude) {
                None => "can assist",
                Some("local_only_build") => "cannot assist: this local-only build has no assistant",
                Some(_) => "cannot assist in this version",
            };
            let _ = writeln!(s, "{name}: detected, sign-in not verified, {can}");
            for sig in signals {
                let st = sig.status.map(|x| format!(" ({x})")).unwrap_or_default();
                let path = printable(&self.show(&sig.path));
                let _ = writeln!(s, "  {:<12} {path}{st}", sig.kind);
            }
        }
        let _ = writeln!(s, "consent: {}", self.consent.as_str());
        if let Some(d) = self.assist_detail() {
            let _ = writeln!(s, "{}.", capitalize(d));
        }
        if let Some(o) = &self.offer {
            let _ = writeln!(
                s,
                "estimate: {} input + 600 output tokens, 1 call, price unknown",
                o.input_tokens
            );
        }
        s.push_str("Nothing was sent. Monitoring runs on local rules, on demand:\n");
        for c in LOCAL_RULES {
            let _ = writeln!(s, "  {c}");
        }
        s.push_str("A rule monitor over agent transcripts is not built yet.\n");
        s
    }
}

fn capitalize(s: &str) -> String {
    let mut c = s.chars();
    c.next()
        .map(|f| f.to_uppercase().chain(c).collect())
        .unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn words(w: &[&str]) -> Vec<String> {
        w.iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn parse_first_run_options() {
        let o = parse(&words(&[
            "--text",
            "--no-prompt",
            "--config",
            "/c.toml",
            "--bin-root",
            "/b",
            "--npm-root",
            "/n",
        ]))
        .unwrap();
        assert_eq!(o.text, Some(true));
        assert!(o.no_prompt);
        assert_eq!(o.config, Some(PathBuf::from("/c.toml")));
        assert_eq!(
            o.roots,
            vec![
                (Kind::Bin, PathBuf::from("/b")),
                (Kind::Npm, PathBuf::from("/n"))
            ]
        );
        assert_eq!(parse(&[]), Ok(Options::default()));
        let hash = "a".repeat(64);
        let assist = parse(&words(&[
            "--assist",
            "claude-code",
            "--payload-sha256",
            &hash,
        ]));
        assert_eq!(assist.is_ok(), ASSIST_ADAPTER);
        for bad in [
            &["--json", "--text"][..],
            &["--bogus"],
            &["--config"],
            &["--assist", "claude-code"],
            &["--assist", "codex", "--payload-sha256", &hash],
            &["--payload-sha256", &hash],
            &["--assist", "claude-code", "--payload-sha256", "abc"],
        ] {
            assert_eq!(parse(&words(bad)), Err(()), "{bad:?}");
        }
    }

    /// Accepts `limit` bytes, then fails: a prompt cut short.
    struct Broken(usize);

    impl Write for Broken {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            if self.0 == 0 {
                return Err(std::io::ErrorKind::BrokenPipe.into());
            }
            let n = buf.len().min(self.0);
            self.0 -= n;
            Ok(n)
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    /// #38: a `y` typed after a prompt that failed or was cut short is no consent.
    #[test]
    fn failed_prompt_write_declines() {
        let d = std::env::temp_dir().join(format!("agentdog-fr-broken-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(d.join(".claude")).unwrap();
        std::fs::create_dir_all(d.join("bin")).unwrap();
        let home = d.clone().into_os_string();
        let env = move |k: &str| (k == "HOME").then(|| home.clone());
        let opts = Options {
            roots: vec![(Kind::Bin, d.join("bin"))],
            ..Options::default()
        };
        let want = if ASSIST_ADAPTER {
            Consent::Declined
        } else {
            Consent::NotAsked
        };
        for limit in [0, 10] {
            let r = run(&opts, &env, true, &mut Broken(limit), &mut &b"y\n"[..]).unwrap();
            assert_eq!(r.consent, want, "limit {limit}");
        }
        // The same answer after a whole prompt is accepted, so the check can fail.
        let r = run(&opts, &env, true, &mut Vec::new(), &mut &b"y\n"[..]).unwrap();
        let ok = if ASSIST_ADAPTER {
            Consent::AcceptedPending
        } else {
            Consent::NotAsked
        };
        assert_eq!(r.consent, ok);
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn consent_from_answer_accepts_only_yes() {
        let c = |s: &str| consent_from_answer(&mut s.as_bytes());
        assert_eq!(c("y\n"), Consent::AcceptedPending);
        assert_eq!(c(" YES \n"), Consent::AcceptedPending);
        for no in ["n\n", "\n", "", "maybe\n", "yy\n"] {
            assert_eq!(c(no), Consent::Declined, "{no:?}");
        }
    }
}
