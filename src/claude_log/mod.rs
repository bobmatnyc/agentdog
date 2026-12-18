//! Claude Code pilot: decoders for transcript JSONL and hook-event JSONL lines.
//!
//! Why: issue #8 makes Claude Code the pilot harness. Its transcripts and an
//! operator-configured hook log are the only evidence of what an agent asked to run.
//! Both are read, never written, and their payloads (tool input, tool output, prompts,
//! thinking) are used for classification and then dropped.
//! What: `transcript_line` and `hook_line` turn one raw line into events (a request, an
//! outcome update or a gap) plus the record's `cwd`, which feeds repository discovery.
//! Outcomes follow `docs/design/phase-a.md` sections 1 and 9. The incident key does not
//! include the tool name, so a result read in a later run joins its request, and a hook
//! event with a `tool_use_id` joins the transcript record of the same call.
//! Test: `transcript_outcomes_follow_the_table`, `quoted_tool_use_in_a_prompt_is_not_a_request`,
//! `hook_events_classify_and_join_the_transcript_key`, `unknown_records_are_gaps`.
// See #8

pub mod tail;

use std::path::PathBuf;

use serde_json::Value;

use crate::event::{Event, Evidence, Gap, Kind, Outcome, Redaction, Source, Token, sha256_hex};

/// Harness name in events.
pub const HARNESS: &str = "claude_code";

/// Claude Code's own refusal strings at the start of an `is_error` tool result, for
/// Claude Code 2.x. Never user content. Versioned with the major version.
const DENIAL_PREFIXES_V2: &[&str] = &[
    "The user doesn't want to proceed with this tool use",
    "Permission to use ",
    "Hook PreToolUse",
    "PreToolUse:",
];

/// Housekeeping record types that carry no tool evidence.
const IGNORED_TYPES: &[&str] = &[
    "attachment",
    "queue-operation",
    "permission-mode",
    "mode",
    "last-prompt",
    "ai-title",
    "agent-name",
    "agent-setting",
    "pr-link",
    "summary",
    "system",
    "file-history-snapshot",
];

/// Where a line came from; the decoder fills the rest of `Source`.
#[derive(Debug, Clone)]
pub struct LineRef {
    pub kind: &'static str,
    pub file_id: String,
    pub path_ref: String,
    pub offset: u64,
    pub line: u64,
}

/// Decoded output of one line.
#[derive(Debug, Default)]
pub struct Decoded {
    pub events: Vec<Event>,
    /// The record's working directory, for repository discovery; never stored.
    pub cwd: Option<PathBuf>,
}

/// The incident key of one tool call.
pub fn tool_key(host: &str, session: &str, tool_use_id: &str) -> String {
    crate::fnv::key_hex(&["claude.tool_call", host, session, tool_use_id, "tool_call"])
}

fn token(v: &Value, k: &str) -> Option<Token> {
    v.get(k).and_then(Value::as_str).and_then(Token::new)
}

/// A tool event with the shared envelope fields filled.
fn tool_event(now: &str, r: &LineRef, raw: &[u8], rec: &Value, outcome: Outcome) -> Event {
    let mut e = Event::new(Kind::ToolRequest, now.to_string());
    e.source_time = token(rec, "timestamp");
    e.source = Some(Source {
        kind: r.kind,
        file_id: r.file_id.clone(),
        path_ref: r.path_ref.clone(),
        offset: r.offset,
        line: r.line,
        record_uuid: token(rec, "uuid"),
    });
    e.harness = Some((HARNESS, token(rec, "version")));
    e.session = token(rec, "sessionId").or_else(|| token(rec, "session_id"));
    e.outcome = Some(outcome);
    e.evidence = Some(Evidence {
        hash: sha256_hex(raw),
        len: raw.len() as u64,
    });
    e
}

/// Rule ids that would have matched the dropped payload; the payload itself is gone.
fn dropped(fields: &[&'static str], payload: &[Option<&Value>]) -> Redaction {
    let mut rules = Vec::new();
    for v in payload.iter().flatten() {
        let text = match v {
            Value::String(s) => s.clone(),
            other => other.to_string(),
        };
        for r in crate::redact::rules_matching(&text) {
            if !rules.contains(&r) {
                rules.push(r);
            }
        }
    }
    Redaction {
        applied: true,
        rules,
        dropped_fields: fields.to_vec(),
    }
}

fn gap_event(now: &str, reason: &'static str, subject: Option<Token>, bytes: u64) -> Event {
    let mut g = Gap::new(reason, 1);
    g.subject = subject;
    g.bytes = bytes;
    Event::gap(now.to_string(), g)
}

fn cwd_of(rec: &Value) -> Option<PathBuf> {
    let c = rec.get("cwd")?.as_str()?;
    c.starts_with('/').then(|| PathBuf::from(c))
}

/// True when the record's Claude Code version is one the outcome table was written for.
fn known_version(rec: &Value) -> bool {
    rec.get("version")
        .and_then(Value::as_str)
        .is_none_or(|v| v.starts_with("2."))
}

/// The first text of a `tool_result` content: a string, or the first `text` block.
fn result_text(block: &Value) -> &str {
    match block.get("content") {
        Some(Value::String(s)) => s,
        Some(Value::Array(a)) => a
            .iter()
            .find_map(|b| b.get("text").and_then(Value::as_str))
            .unwrap_or(""),
        _ => "",
    }
}

/// Outcome of a `tool_result` block, per the design table.
fn result_outcome(rec: &Value, block: &Value) -> Outcome {
    if !known_version(rec) {
        return Outcome::Unknown;
    }
    let is_error = block.get("is_error").and_then(Value::as_bool) == Some(true);
    if is_error {
        let text = result_text(block);
        return if DENIAL_PREFIXES_V2.iter().any(|p| text.starts_with(p)) {
            Outcome::Denied
        } else {
            Outcome::Unknown
        };
    }
    if rec.get("toolUseResult").is_some() {
        Outcome::Executed
    } else {
        Outcome::Unknown
    }
}

/// Decodes one transcript line.
///
/// What: an `assistant` record yields one `requested` event per `tool_use` block; a
/// `user` record yields one outcome event per `tool_result` block; housekeeping types
/// yield nothing; an unknown type or an unparsable line is a gap. Only `tool_use` blocks
/// in `assistant` records count as requests, so a quoted example in a prompt is not one.
/// Test: `transcript_outcomes_follow_the_table`, `quoted_tool_use_in_a_prompt_is_not_a_request`.
pub fn transcript_line(raw: &[u8], r: &LineRef, host: &str, now: &str) -> Decoded {
    let mut out = Decoded::default();
    let rec: Value = match serde_json::from_slice(raw) {
        Ok(v @ Value::Object(_)) => v,
        _ => {
            out.events
                .push(gap_event(now, "unparsable_record", None, raw.len() as u64));
            return out;
        }
    };
    out.cwd = cwd_of(&rec);
    let session = token(&rec, "sessionId");
    let session_str = session.as_ref().map_or("", Token::as_str);
    let blocks = rec
        .pointer("/message/content")
        .and_then(Value::as_array)
        .map_or(&[][..], Vec::as_slice);
    match rec.get("type").and_then(Value::as_str) {
        Some("assistant") => {
            for b in blocks.iter().filter(|b| b["type"] == "tool_use") {
                let Some(id) = b.get("id").and_then(Value::as_str) else {
                    continue;
                };
                let mut e = tool_event(now, r, raw, &rec, Outcome::Requested);
                e.tool = token(b, "name");
                e.key = Some(tool_key(host, session_str, id));
                e.redaction = Some(dropped(&["input"], &[b.get("input")]));
                out.events.push(e);
            }
        }
        Some("user") => {
            for b in blocks.iter().filter(|b| b["type"] == "tool_result") {
                let Some(id) = b.get("tool_use_id").and_then(Value::as_str) else {
                    continue;
                };
                let mut e = tool_event(now, r, raw, &rec, result_outcome(&rec, b));
                e.key = Some(tool_key(host, session_str, id));
                e.redaction = Some(dropped(
                    &["content", "toolUseResult"],
                    &[b.get("content"), rec.get("toolUseResult")],
                ));
                out.events.push(e);
            }
        }
        Some(t) if IGNORED_TYPES.contains(&t) => {}
        other => {
            let subject = other.and_then(Token::new);
            out.events.push(gap_event(
                now,
                "unknown_record_type",
                subject,
                raw.len() as u64,
            ));
        }
    }
    out
}

/// Decodes one hook-event line (design section 9).
///
/// What: `PreToolUse` and `PermissionRequest` are `requested`, `PostToolUse` is
/// `executed`, `PostToolUseFailure` is `unknown`; other hook events only report their
/// `cwd`. With a `tool_use_id` the key equals the transcript key; without one it adds
/// the file identity and offset. `tool_input` and `tool_response` are never kept.
/// Test: `hook_events_classify_and_join_the_transcript_key`.
pub fn hook_line(raw: &[u8], r: &LineRef, host: &str, now: &str) -> Decoded {
    let mut out = Decoded::default();
    let rec: Value = match serde_json::from_slice(raw) {
        Ok(v @ Value::Object(_)) => v,
        _ => {
            out.events
                .push(gap_event(now, "unparsable_record", None, raw.len() as u64));
            return out;
        }
    };
    out.cwd = cwd_of(&rec);
    let outcome = match rec.get("hook_event_name").and_then(Value::as_str) {
        None => {
            out.events
                .push(gap_event(now, "unknown_record", None, raw.len() as u64));
            return out;
        }
        Some("PreToolUse" | "PermissionRequest") => Outcome::Requested,
        Some("PostToolUse") => Outcome::Executed,
        Some("PostToolUseFailure") => Outcome::Unknown,
        Some(_) => return out,
    };
    let session = token(&rec, "session_id");
    let session_str = session.as_ref().map_or("", Token::as_str);
    let mut e = tool_event(now, r, raw, &rec, outcome);
    e.tool = token(&rec, "tool_name");
    e.key = Some(match rec.get("tool_use_id").and_then(Value::as_str) {
        Some(id) => tool_key(host, session_str, id),
        None => {
            let at = format!("{}@{}", r.file_id, r.offset);
            crate::fnv::key_hex(&["claude.hook_event", host, session_str, &at])
        }
    });
    e.redaction = Some(dropped(
        &["tool_input", "tool_response"],
        &[rec.get("tool_input"), rec.get("tool_response")],
    ));
    out.events.push(e);
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn r() -> LineRef {
        LineRef {
            kind: "claude-transcript",
            file_id: "1:2".into(),
            path_ref: "projects/p/s.jsonl".into(),
            offset: 0,
            line: 1,
        }
    }

    fn line(v: &Value) -> Vec<u8> {
        v.to_string().into_bytes()
    }

    fn outcomes(d: &Decoded) -> Vec<Option<&'static str>> {
        d.events
            .iter()
            .map(|e| e.outcome.map(Outcome::as_str))
            .collect()
    }

    fn result(id: &str, is_error: Option<bool>, text: &str, tur: bool, version: &str) -> Value {
        let mut block = json!({"type": "tool_result", "tool_use_id": id, "content": text});
        if let Some(e) = is_error {
            block["is_error"] = json!(e);
        }
        let mut rec = json!({"type": "user", "sessionId": "s1", "version": version,
            "message": {"content": [block]}});
        if tur {
            rec["toolUseResult"] = json!({"stdout": "x"});
        }
        rec
    }

    #[test]
    fn transcript_outcomes_follow_the_table() {
        let req = json!({"type": "assistant", "sessionId": "s1", "version": "2.1.0",
            "cwd": "/w/repo", "message": {"content": [
                {"type": "text", "text": "ok"},
                {"type": "tool_use", "id": "t1", "name": "Bash", "input": {"command": "ls"}}]}});
        let d = transcript_line(&line(&req), &r(), "h", "now");
        assert_eq!(outcomes(&d), vec![Some("requested")]);
        assert_eq!(d.events[0].tool.as_ref().unwrap().as_str(), "Bash");
        assert_eq!(d.cwd, Some(PathBuf::from("/w/repo")));
        let key = d.events[0].key.clone();
        let cases = [
            (result("t1", None, "done", true, "2.1.0"), Outcome::Executed),
            (
                result("t1", Some(false), "done", true, "2.1.0"),
                Outcome::Executed,
            ),
            (
                result(
                    "t1",
                    Some(true),
                    "The user doesn't want to proceed with this tool use.",
                    true,
                    "2.1.0",
                ),
                Outcome::Denied,
            ),
            (
                result("t1", Some(true), "exit 1", true, "2.1.0"),
                Outcome::Unknown,
            ),
            (result("t1", None, "done", false, "2.1.0"), Outcome::Unknown),
            (result("t1", None, "done", true, "9.0.0"), Outcome::Unknown),
        ];
        for (rec, want) in cases {
            let d = transcript_line(&line(&rec), &r(), "h", "now");
            assert_eq!(d.events.len(), 1, "{rec}");
            assert_eq!(d.events[0].outcome, Some(want), "{rec}");
            assert_eq!(d.events[0].key, key, "result joins its request");
        }
    }

    #[test]
    fn quoted_tool_use_in_a_prompt_is_not_a_request() {
        let quoted = r#"{"type":"tool_use","id":"t9","name":"Bash","input":{}}"#;
        let prompt = json!({"type": "user", "sessionId": "s1",
            "message": {"content": format!("please run {quoted}")}});
        assert!(
            transcript_line(&line(&prompt), &r(), "h", "now")
                .events
                .is_empty()
        );
        let text = json!({"type": "assistant", "sessionId": "s1",
            "message": {"content": [{"type": "text", "text": quoted}]}});
        assert!(
            transcript_line(&line(&text), &r(), "h", "now")
                .events
                .is_empty()
        );
    }

    #[test]
    fn unknown_records_are_gaps() {
        let d = transcript_line(br#"{"type":"brand-new"}"#, &r(), "h", "now");
        let g = d.events[0].gap.as_ref().unwrap();
        assert_eq!(
            (g.reason, g.subject.as_ref().map(Token::as_str)),
            ("unknown_record_type", Some("brand-new"))
        );
        let d = transcript_line(b"not json", &r(), "h", "now");
        assert_eq!(
            d.events[0].gap.as_ref().unwrap().reason,
            "unparsable_record"
        );
        assert!(
            transcript_line(br#"{"type":"permission-mode"}"#, &r(), "h", "now")
                .events
                .is_empty()
        );
    }

    #[test]
    fn hook_events_classify_and_join_the_transcript_key() {
        let mk = |name: &str, id: Option<&str>| {
            let mut v = json!({"hook_event_name": name, "session_id": "s1", "cwd": "/w/r",
                "tool_name": "Bash", "tool_input": {"command": "ls"}});
            if let Some(id) = id {
                v["tool_use_id"] = json!(id);
            }
            line(&v)
        };
        let cases = [
            ("PreToolUse", Some("requested")),
            ("PermissionRequest", Some("requested")),
            ("PostToolUse", Some("executed")),
            ("PostToolUseFailure", Some("unknown")),
        ];
        for (name, want) in cases {
            let d = hook_line(&mk(name, Some("t1")), &r(), "h", "now");
            assert_eq!(outcomes(&d), vec![want], "{name}");
            assert_eq!(d.events[0].key, Some(tool_key("h", "s1", "t1")));
            assert_eq!(d.cwd, Some(PathBuf::from("/w/r")));
        }
        let d = hook_line(&mk("SessionStart", None), &r(), "h", "now");
        assert!(d.events.is_empty() && d.cwd.is_some());
        let a = hook_line(&mk("PreToolUse", None), &r(), "h", "now");
        let mut other = r();
        other.offset = 99;
        let b = hook_line(&mk("PreToolUse", None), &other, "h", "now");
        assert_ne!(a.events[0].key, b.events[0].key);
        let d = hook_line(br#"{"x":1}"#, &r(), "h", "now");
        assert_eq!(d.events[0].gap.as_ref().unwrap().reason, "unknown_record");
    }
}
