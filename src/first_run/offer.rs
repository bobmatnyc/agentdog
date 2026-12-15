//! The assistance offer: the redacted payload, its hash, the local token estimate and
//! the prompt text. Nothing here sends anything.
//!
//! Why: #38 shows the user exactly what one setup call would carry, and what it would
//! cost in tokens, before asking. The payload built here is the stdin of that call, byte
//! for byte (`assist.rs`).
//! What: `Offer::new` builds the payload (version, OS, which signals fired, inventory
//! harness names, names of the `[explain]` keys set), passes it through the credential
//! redactor, hashes it, and estimates input tokens as ceil(bytes / 3) over the fixed
//! instructions, schema and payload. Output is the setup cap; price is always `null`.
//! Test: `estimate_is_ceil_of_bytes_over_three`, `payload_is_redacted_and_pathless`.
// #38: docs/agent/first-run.md section 2.

use std::fmt::Write as _;

use serde_json::{Value, json};

use super::detect::{Found, Signal};
use crate::redact::redact;
use crate::sha256::Sha256;

/// Instructions the setup call carries in `--system-prompt`. Counted in the estimate.
const INSTRUCTIONS: &str = "You suggest settings for agentdog, a local monitor. Read the \
machine summary below. Reply with one JSON object whose keys are agentdog [explain] \
settings from the schema, and nothing else. Never include a credential value.";

/// The answer schema the setup call carries after the instructions. Counted in the
/// estimate. `assist.rs` refuses any key or provider outside it.
const SCHEMA: &str = r#"{"type":"object","additionalProperties":false,"properties":{"provider":{"enum":["off","claude-code"]},"model":{"type":"string"},"timeout_s":{"type":"integer","minimum":1,"maximum":300},"max_output_tokens":{"type":"integer","minimum":64,"maximum":4096},"max_calls_per_run":{"type":"integer","minimum":0,"maximum":10}}}"#;

/// Bytes per token in the estimate; deliberately low so the estimate errs high.
const BYTES_PER_TOKEN: u64 = 3;
/// Output cap of the one setup call (spec section 4, step 3).
const SETUP_MAX_OUTPUT_TOKENS: u64 = 600;

/// #38 (d): the `--system-prompt` of the setup call: the instructions, one newline, the
/// schema. The estimate counts the first and last; the newline is one byte more.
#[cfg(feature = "hosted-explain")]
pub fn system_prompt() -> String {
    format!("{INSTRUCTIONS}\n{SCHEMA}")
}

/// What the prompt shows and the report records for an assistable client.
#[derive(Debug)]
pub struct Offer {
    /// The redacted payload, compact JSON, exactly as it would be sent.
    pub payload: String,
    pub sha256: String,
    pub input_tokens: u64,
}

/// Signal kinds in first-seen order, without duplicates or paths.
fn kinds(signals: &[Signal]) -> Vec<&'static str> {
    let mut out = Vec::new();
    for s in signals {
        if !out.contains(&s.kind) {
            out.push(s.kind);
        }
    }
    out
}

impl Offer {
    pub fn new(found: &Found, keys: &[String]) -> Offer {
        let v = json!({
            "agentdog_version": env!("CARGO_PKG_VERSION"),
            "os": std::env::consts::OS,
            "signals": {"claude_code": kinds(&found.claude), "codex": kinds(&found.codex)},
            "harnesses": found.harnesses,
            "explain_keys_set": keys,
        });
        let payload = redact(&v.to_string()).0;
        let mut h = Sha256::default();
        h.update(payload.as_bytes());
        let bytes = (INSTRUCTIONS.len() + SCHEMA.len() + payload.len()) as u64;
        Offer {
            sha256: h.finish(),
            input_tokens: bytes.div_ceil(BYTES_PER_TOKEN),
            payload,
        }
    }

    /// The payload as a JSON value, for the report.
    pub fn payload_value(&self) -> Value {
        serde_json::from_str(&self.payload).unwrap_or(Value::Null)
    }

    /// The `estimate` object: setup inputs and result, price `null`, monitoring.
    pub fn estimate(&self) -> Value {
        json!({
            "input_tokens": self.input_tokens,
            "output_tokens": SETUP_MAX_OUTPUT_TOKENS,
            "calls": 1,
            "method": "input = ceil(utf8 bytes of instructions + schema + payload / 3); \
                output = max_output_tokens cap; the client's tokenizer and overhead are unknown",
            "inputs": {
                "instructions_bytes": INSTRUCTIONS.len(),
                "schema_bytes": SCHEMA.len(),
                "payload_bytes": self.payload.len(),
                "bytes_per_token": BYTES_PER_TOKEN,
                "max_output_tokens": SETUP_MAX_OUTPUT_TOKENS,
            },
            "price": null,
            // No finding history is stored, so the event rate and the 30-day figure
            // are unknown, not 0.
            "monitor": {
                "local_rules_tokens": 0,
                "events_per_day": null,
                "projected_30_day_tokens": null,
            },
        })
    }

    /// The consent prompt for Claude Code, ending with the question.
    pub fn prompt(&self, claude: &[Signal]) -> String {
        let mut s = String::new();
        let _ = writeln!(s, "agentdog first-run: Claude Code detected");
        let _ = writeln!(s, "  signals: {}", kinds(claude).join(", "));
        let _ = writeln!(s, "  sign-in: not verified");
        let _ = writeln!(
            s,
            "Use: one call that reads the redacted summary below and returns suggested\n\
             [explain] settings. No tools, no files read by the client."
        );
        let _ = writeln!(
            s,
            "Payload (redacted, sent exactly as shown):\n  {}",
            self.payload
        );
        let _ = writeln!(s, "Payload SHA-256: {}", self.sha256);
        let _ = writeln!(
            s,
            "Estimate, setup: input {} tokens = ceil(({} + {} + {} bytes) / {}); output {} \
             (max_output_tokens); 1 call.",
            self.input_tokens,
            INSTRUCTIONS.len(),
            SCHEMA.len(),
            self.payload.len(),
            BYTES_PER_TOKEN,
            SETUP_MAX_OUTPUT_TOKENS
        );
        let _ = writeln!(
            s,
            "  This is an estimate: Claude Code's own overhead and tokenizer are unknown to agentdog."
        );
        let _ = writeln!(
            s,
            "Estimate, monitoring: 0 model tokens for local rules. Events per day: unknown\n\
             (no finding history is stored), so there is no 30-day projection."
        );
        let _ = writeln!(s, "Price: unknown.");
        s.push_str("Use Claude Code for this one setup call? y = yes, n or Enter = local rules only [y/N] ");
        s
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    fn found() -> Found {
        let sig = |kind| Signal {
            kind,
            path: PathBuf::from("/home/sk-ant-api03-AAAAAAAAAAAAAAAAAAAAAAAA/.claude"),
            status: None,
        };
        Found {
            claude: vec![sig("launcher"), sig("config_dir"), sig("launcher")],
            codex: vec![],
            harnesses: vec!["claude_code"],
            ..Found::default()
        }
    }

    #[test]
    fn estimate_is_ceil_of_bytes_over_three() {
        let o = Offer::new(&found(), &[]);
        let bytes = (INSTRUCTIONS.len() + SCHEMA.len() + o.payload.len()) as u64;
        assert_eq!(o.input_tokens, bytes.div_ceil(3));
        assert!(o.input_tokens * 3 >= bytes && (o.input_tokens - 1) * 3 < bytes);
        let e = o.estimate();
        assert_eq!(e["price"], Value::Null);
        assert_eq!(e["output_tokens"], 600);
        assert_eq!(e["inputs"]["payload_bytes"], o.payload.len());
        assert_eq!(e["monitor"]["events_per_day"], Value::Null);
    }

    #[test]
    fn payload_is_redacted_and_pathless() {
        let keys = vec![
            "provider".to_string(),
            "sk-ant-api03-BBBBBBBBBBBBBBBBBBBBBBBB".into(),
        ];
        let o = Offer::new(&found(), &keys);
        assert!(!o.payload.contains("sk-ant-api03"), "{}", o.payload);
        assert!(!o.payload.contains("/home"), "{}", o.payload);
        let v = o.payload_value();
        assert_eq!(
            v["signals"]["claude_code"],
            json!(["launcher", "config_dir"])
        );
        assert_eq!(o.sha256.len(), 64);
        assert!(o.prompt(&found().claude).contains(&o.sha256));
    }
}
