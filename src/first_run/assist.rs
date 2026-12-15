//! The accept path: one Claude Code setup call, a proposal checked by the config parser,
//! and a config write only after a second, separate confirmation.
//!
//! Why: #38 (d). A user who said `y` to the printed payload gets suggested `[explain]`
//! settings from Claude Code. The call must carry exactly that payload and keep the
//! `explain` adapter's safeguards; the answer is untrusted model output, so it is shown,
//! validated, and written only when the user confirms the write itself.
//! What: `Report::assist` runs only for `consent: accepted`. It makes one call through
//! `explain::setup_call` (system prompt = instructions and schema, stdin = the payload),
//! echoes the redacted answer, validates it (schema keys only, then the config parser),
//! shows the change against the `--config` file, and on a second `y` on a terminal
//! replaces that file through a new mode-0600 file and a rename. Any failure, refusal,
//! `n`, end of input, missing terminal or missing `--config` writes nothing.
//! Test: `proposal_keys_and_values_are_checked`, `merge_replaces_and_appends`, and
//! the accept-path tests in tests/first_run.rs.
// #38: docs/agent/first-run.md section 4.

use std::fmt::Write as _;
use std::io::{BufRead, Write};
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;

use serde_json::{Map, Value, json};

use super::{Consent, Report, answer_is_yes, offer, read_config};
use crate::explain::{self, Host};
use crate::inventory::printable;
use crate::redact::redact;

/// The keys the setup schema offers; every other key is refused before the parser.
const SETUP_KEYS: [&str; 5] = [
    "provider",
    "model",
    "timeout_s",
    "max_output_tokens",
    "max_calls_per_run",
];
/// Providers the setup schema offers.
const SETUP_PROVIDERS: [&str; 2] = ["off", "claude-code"];
/// Most bytes of the model's answer echoed to the user.
const ECHO_MAX: usize = 2048;

/// Text made safe to show: credentials redacted, controls escaped, length capped.
fn safe(text: &str, max: usize) -> String {
    let mut s = printable(&redact(text).0);
    if s.len() > max {
        let mut cut = max;
        while !s.is_char_boundary(cut) {
            cut -= 1;
        }
        s.truncate(cut);
        s.push_str("...");
    }
    s
}

/// The answer text as one JSON object; one surrounding Markdown code fence is allowed.
fn parse_answer(text: &str) -> Result<Map<String, Value>, String> {
    let t = text.trim();
    let t = t
        .strip_prefix("```json")
        .or_else(|| t.strip_prefix("```"))
        .and_then(|r| r.strip_suffix("```"))
        .unwrap_or(t);
    match serde_json::from_str::<Value>(t.trim()) {
        Ok(Value::Object(m)) => Ok(m),
        _ => Err("answer is not one JSON object".into()),
    }
}

/// Checks a proposal and renders it as `(key, value)` config lines.
///
/// What: refuses an empty proposal, a key outside `SETUP_KEYS`, a provider outside
/// `SETUP_PROVIDERS`, a value that is not a string or a whole number, and a control
/// character; then the rendered lines must pass the `explain` config parser, which
/// refuses credential-shaped and out-of-range values. Errors are redacted.
/// Test: `proposal_keys_and_values_are_checked`.
fn check_proposal(m: &Map<String, Value>) -> Result<Vec<(String, String)>, String> {
    if m.is_empty() {
        return Err("the proposal sets no keys".into());
    }
    let mut lines = Vec::new();
    for (k, v) in m {
        if !SETUP_KEYS.contains(&k.as_str()) {
            return Err(format!("unknown key `{}`", safe(k, 64)));
        }
        let rendered = match v {
            Value::String(s) if s.chars().any(char::is_control) => {
                return Err(format!("{k}: control character in value"));
            }
            Value::String(s) if k == "provider" && !SETUP_PROVIDERS.contains(&s.as_str()) => {
                return Err("provider: expected \"off\" or \"claude-code\"".into());
            }
            Value::String(s) => format!("\"{}\"", s.replace('\\', "\\\\").replace('"', "\\\"")),
            Value::Number(n) if n.is_u64() => n.to_string(),
            _ => return Err(format!("{k}: expected a string or a whole number")),
        };
        lines.push((k.clone(), rendered));
    }
    let text = render(&lines);
    explain::parse_config(&text).map_err(|e| safe(&e, 300))?;
    Ok(lines)
}

fn render(lines: &[(String, String)]) -> String {
    lines.iter().map(|(k, v)| format!("{k} = {v}\n")).collect()
}

/// The key a config line sets, if any.
fn line_key(line: &str) -> Option<&str> {
    let (k, _) = explain::strip_comment(line).split_once('=')?;
    Some(k.trim())
}

/// The current config with each proposed key replaced in place and the rest appended.
/// Other keys, comments and blank lines are kept.
/// Test: `merge_replaces_and_appends`.
fn merge(current: &str, lines: &[(String, String)]) -> String {
    let mut used = vec![false; lines.len()];
    let mut out = String::new();
    if current.trim().is_empty() {
        out.push_str("[explain]\n");
    }
    for l in current.lines() {
        let hit = line_key(l).and_then(|k| lines.iter().position(|(n, _)| n == k));
        match hit {
            Some(i) => {
                used[i] = true;
                let _ = writeln!(out, "{} = {}", lines[i].0, lines[i].1);
            }
            None if current.trim().is_empty() => {}
            None => {
                out.push_str(l);
                out.push('\n');
            }
        }
    }
    for (i, (k, v)) in lines.iter().enumerate() {
        if !used[i] {
            let _ = writeln!(out, "{k} = {v}");
        }
    }
    out
}

/// The current raw value of `key` in `current`, or "not set".
fn current_value(current: &str, key: &str) -> String {
    current
        .lines()
        .find(|l| line_key(l) == Some(key))
        .and_then(|l| explain::strip_comment(l).split_once('='))
        .map_or_else(|| "not set".to_string(), |(_, v)| v.trim().to_string())
}

/// Replaces `path` with `text` when it still holds `expected`: a new file created with
/// mode 0600 beside it, synced, then renamed over it.
fn write_config(path: &Path, expected: &str, text: &str) -> Result<(), String> {
    if read_config(path)? != expected {
        return Err("config changed since it was read".into());
    }
    let (Some(dir), Some(name)) = (path.parent(), path.file_name()) else {
        return Err("config path has no parent directory".into());
    };
    let tmp = dir.join(format!(
        ".{}.agentdog-{}.tmp",
        name.to_string_lossy(),
        std::process::id()
    ));
    let written = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&tmp)
        .and_then(|mut f| f.write_all(text.as_bytes()).and_then(|()| f.sync_all()))
        .and_then(|()| std::fs::rename(&tmp, path));
    written.map_err(|e| {
        let _ = std::fs::remove_file(&tmp);
        format!("config write: {}", e.kind())
    })
}

impl Report {
    /// #38 (d): the accept path. Does nothing unless consent is `accepted`.
    ///
    /// What: one setup call; then, on an answer that passes `check_proposal` and a
    /// `--config` file, a second prompt on a terminal. Only `y` there writes. Everything
    /// shown on `prompt` is redacted; nothing is shown without a terminal. Records the
    /// `assist` report object: `status`, `detail`, `calls`, `model`, `transport`,
    /// `tokens`, `proposal`, `confirmation`, `config_written`, `config_path`.
    /// Test: `assist_yes_makes_one_call_with_the_printed_payload`,
    /// `second_confirmation_alone_writes_config`, `invalid_proposals_write_nothing`,
    /// `adapter_failures_write_nothing`, `assist_flag_needs_the_matching_payload_hash`.
    pub fn assist(
        &mut self,
        host: &dyn Host,
        interactive: bool,
        prompt: &mut dyn Write,
        answer: &mut dyn BufRead,
    ) {
        let Some(offer) = self
            .offer
            .as_ref()
            .filter(|_| self.consent == Consent::Accepted)
        else {
            return;
        };
        let config_text = self.config.as_ref().map(|(_, t)| t.as_str());
        let out = explain::setup_call(
            config_text,
            &offer::system_prompt(),
            &offer.payload,
            host,
            &parse_answer,
        );
        let mut say = String::new();
        let mut a = json!({
            "status": "ok",
            "detail": null,
            "calls": u8::from(out.started),
            "model": out.call.model.as_deref().map(|m| safe(m, 128)),
            "transport": out.call.transport.as_ref().map(|t| json!({
                "path": self.show(Path::new(&t.path)),
                "version": safe(&t.version, 128),
            })),
            "tokens": {"input": out.usage.input, "output": out.usage.output},
            "proposal": null,
            "confirmation": "not_asked",
            "config_written": false,
            "config_path": self.config.as_ref().map(|(p, _)| self.show(p)),
        });
        let lines = match out.call.result {
            Err(f) => {
                let detail = safe(&f.detail, 300);
                let _ = writeln!(
                    say,
                    "Claude Code call failed: {} ({detail}).",
                    f.kind.as_str()
                );
                a["status"] = f.kind.as_str().into();
                a["detail"] = detail.into();
                None
            }
            Ok(m) => {
                let shown = safe(&Value::Object(m.clone()).to_string(), ECHO_MAX);
                let _ = writeln!(say, "Claude Code proposed: {shown}");
                match check_proposal(&m) {
                    Ok(lines) => {
                        a["proposal"] = Value::Object(m);
                        Some(lines)
                    }
                    Err(e) => {
                        a["status"] = "invalid_response".into();
                        a["detail"] = format!("proposal refused: {e}").into();
                        let _ = writeln!(say, "The proposal was refused: {e}.");
                        None
                    }
                }
            }
        };
        if let Some(lines) = lines {
            self.confirm_write(&lines, interactive, &mut a, &mut say, prompt, answer);
        } else if interactive {
            say.push_str("Nothing was written.\n");
            let _ = prompt
                .write_all(say.as_bytes())
                .and_then(|()| prompt.flush());
        }
        self.assisted = Some(a);
    }

    /// The second confirmation and the write. `say` holds what is still to be shown.
    fn confirm_write(
        &self,
        lines: &[(String, String)],
        interactive: bool,
        a: &mut Value,
        say: &mut String,
        prompt: &mut dyn Write,
        answer: &mut dyn BufRead,
    ) {
        let Some((path, current)) = &self.config else {
            a["confirmation"] = "no_config".into();
            if interactive {
                let _ = writeln!(
                    say,
                    "No --config FILE was given, so nothing was written. The settings:\n{}",
                    safe(&render(lines), ECHO_MAX)
                );
                let _ = prompt
                    .write_all(say.as_bytes())
                    .and_then(|()| prompt.flush());
            }
            return;
        };
        if !interactive {
            a["confirmation"] = "no_tty".into();
            return;
        }
        let merged = merge(current, lines);
        if let Err(e) = explain::parse_config(&merged) {
            a["detail"] = format!("merged config refused: {}", safe(&e, 300)).into();
            let _ = writeln!(say, "The merged config was refused; nothing was written.");
            let _ = prompt
                .write_all(say.as_bytes())
                .and_then(|()| prompt.flush());
            return;
        }
        let shown = self.show(path);
        let _ = writeln!(say, "Changes to {}:", printable(&shown));
        for (k, v) in lines {
            let old = safe(&current_value(current, k), 128);
            let _ = writeln!(say, "  {k}: {old} -> {}", safe(v, 256));
        }
        let _ = write!(
            say,
            "Write {} (mode 0600, replacing the file)? y = write, n or Enter = write nothing [y/N] ",
            printable(&shown)
        );
        // A confirmation typed after a prompt that was not fully shown is no confirmation.
        let asked = prompt
            .write_all(say.as_bytes())
            .and_then(|()| prompt.flush());
        if asked.is_err() || !answer_is_yes(answer) {
            a["confirmation"] = "declined".into();
            return;
        }
        a["confirmation"] = "accepted".into();
        match write_config(path, current, &merged) {
            Ok(()) => a["config_written"] = true.into(),
            Err(e) => a["detail"] = safe(&e, 300).into(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn obj(v: Value) -> Map<String, Value> {
        v.as_object().unwrap().clone()
    }

    #[test]
    fn proposal_keys_and_values_are_checked() {
        let ok = obj(json!({"provider": "claude-code", "timeout_s": 30, "model": "a\"b"}));
        let lines = check_proposal(&ok).unwrap();
        assert!(
            lines.contains(&("model".into(), "\"a\\\"b\"".into())),
            "{lines:?}"
        );
        let key = ["sk-ant-api03-", &"C".repeat(40)].concat();
        let bad = [
            json!({}),
            json!({"claude_path": "/tmp/x"}),
            json!({"bogus": 1}),
            json!({key.clone(): 1}),
            json!({"provider": "openrouter"}),
            json!({"model": key.clone()}),
            json!({"model": "a\nclaude_path = \"/tmp/x\""}),
            json!({"timeout_s": 0}),
            json!({"timeout_s": -1}),
            json!({"timeout_s": 1.5}),
            json!({"model": ["x"]}),
        ];
        for b in bad {
            let e = check_proposal(&obj(b.clone())).unwrap_err();
            assert!(!e.contains(&key), "{b}: {e}");
        }
        assert!(parse_answer("```json\n{\"timeout_s\":5}\n```").is_ok());
        for no in ["", "[1]", "not json", "{\"a\":1} {}"] {
            assert!(parse_answer(no).is_err(), "{no}");
        }
    }

    #[test]
    fn merge_replaces_and_appends() {
        let current = "# mine\n[explain]\nprovider = \"off\" # was\napi_key_env = \"K_EY\"\n";
        let lines = vec![
            ("provider".to_string(), "\"claude-code\"".to_string()),
            ("timeout_s".to_string(), "30".to_string()),
        ];
        assert_eq!(
            merge(current, &lines),
            "# mine\n[explain]\nprovider = \"claude-code\"\napi_key_env = \"K_EY\"\ntimeout_s = 30\n"
        );
        assert_eq!(merge("", &lines[1..]), "[explain]\ntimeout_s = 30\n");
        assert_eq!(current_value(current, "provider"), "\"off\"");
        assert_eq!(current_value(current, "model"), "not set");
    }
}
