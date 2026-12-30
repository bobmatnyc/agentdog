//! Codex session-log reader: per-model prompt, request and token counts.
//!
//! Why: #33. Codex is the other agent client in daily use, and its session files record
//! each turn's model and token usage, so `models` can count it rather than list it as
//! discovered with unknown usage. No prompt text may survive the read.
//! What: `scan` reads `*.jsonl` session files under `$CODEX_HOME/sessions` and
//! `$CODEX_HOME/archived_sessions`, skips other record types before parsing, and
//! aggregates rows keyed by model. Per file, usage comes from `token_usage_record`
//! records when there are any, else from the increase of the cumulative `token_count`
//! total; prompts come from user `message` records, else from `user_message` events.
//! Test: the unit tests below and `tests/models.rs`.
// #33: docs/agent/models.md#codex-records is the contract.

use std::collections::{BTreeMap, HashSet};
use std::ffi::OsString;
use std::fs::File;
use std::io::{BufRead, BufReader};
use std::path::{Path, PathBuf};
use std::time::SystemTime;

use serde_json::Value;

use super::claude::{self, Dir, HEAD, MAX_LINE};
use super::clean;

/// Record types this reader parses, as they appear in a line's first `HEAD` bytes.
const WANTED: &[&[u8]] = &[
    b"\"type\":\"turn_context\"",
    b"\"type\":\"token_usage_record\"",
    b"\"payload\":{\"type\":\"task_started\"",
    b"\"payload\":{\"type\":\"token_count\"",
    b"\"payload\":{\"type\":\"user_message\"",
    b"\"payload\":{\"type\":\"message\"",
];

/// Prompts from user `message` records, and from `user_message` events.
const MESSAGE: usize = 0;
const EVENT: usize = 1;

/// Token counts. Codex `input` includes `cached`, and `output` includes `reasoning`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Tokens {
    pub input: u64,
    pub output: u64,
    pub cached: Option<u64>,
    pub cache_write: Option<u64>,
    pub reasoning: Option<u64>,
}

impl Tokens {
    /// `None` unless both `input_tokens` and `output_tokens` are present.
    pub(super) fn of(u: &Value) -> Option<Tokens> {
        Some(Tokens {
            input: u["input_tokens"].as_u64()?,
            output: u["output_tokens"].as_u64()?,
            cached: u["cached_input_tokens"].as_u64(),
            cache_write: u["cache_write_input_tokens"].as_u64(),
            reasoning: u["reasoning_output_tokens"].as_u64(),
        })
    }

    fn add(&mut self, o: &Tokens) {
        self.input = self.input.saturating_add(o.input);
        self.output = self.output.saturating_add(o.output);
        for (slot, n) in [
            (&mut self.cached, o.cached),
            (&mut self.cache_write, o.cache_write),
            (&mut self.reasoning, o.reasoning),
        ] {
            if let Some(n) = n {
                *slot = Some(slot.unwrap_or(0).saturating_add(n));
            }
        }
    }

    /// The increase from `prev` to `self`, a later cumulative sample. A total that went
    /// down restarted, so all of it is new.
    // #33: cumulative samples repeat; adding them, or every `last_token_usage`, double counts.
    pub(super) fn since(&self, prev: &Tokens) -> Tokens {
        if self.input < prev.input || self.output < prev.output {
            return *self;
        }
        let d = |a: Option<u64>, b: Option<u64>| a.map(|a| a.saturating_sub(b.unwrap_or(0)));
        Tokens {
            input: self.input - prev.input,
            output: self.output - prev.output,
            cached: d(self.cached, prev.cached),
            cache_write: d(self.cache_write, prev.cache_write),
            reasoning: d(self.reasoning, prev.reasoning),
        }
    }
}

/// Counts for one model, or for prompts no usage followed (`None` model).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Row {
    pub prompts: u64,
    /// Distinct responses from `token_usage_record` records.
    pub requests: u64,
    /// Responses whose record carried no usage.
    pub without_usage: u64,
    /// Some usage came from `token_count` samples, which name no request.
    pub sampled: bool,
    pub tokens: Tokens,
    pub first: Option<String>,
    pub last: Option<String>,
}

impl Row {
    fn seen(&mut self, ts: Option<&str>) {
        claude::widen(&mut self.first, &mut self.last, ts);
    }

    fn merge(&mut self, o: &Row) {
        self.prompts += o.prompts;
        self.requests += o.requests;
        self.without_usage += o.without_usage;
        self.sampled |= o.sampled;
        self.tokens.add(&o.tokens);
        self.seen(o.first.as_deref());
        self.seen(o.last.as_deref());
    }
}

pub type Rows = BTreeMap<Option<String>, Row>;

/// What one scan of `CODEX_HOME` found.
#[derive(Debug, Default)]
pub struct Scan {
    /// Counts over `sessions` and `archived_sessions`; `path` is `CODEX_HOME`.
    pub dir: Dir,
    /// `*.jsonl.zst` session files in the window, not read.
    pub compressed: u64,
    /// Usage records with no model to count them under.
    pub unattributed: u64,
    pub rows: Rows,
}

impl Scan {
    /// A session file exists, read or not, or the directory could not be listed.
    pub fn found(&self) -> bool {
        let d = &self.dir;
        d.status == "unreadable" || d.files + d.outside_window + d.unreadable + self.compressed > 0
    }

    /// Input that may have held usage was not counted, so no row is complete.
    pub fn dropped(&self) -> bool {
        !self.partial_reasons().is_empty()
    }

    /// Every source-level cause of dropped input, in a fixed order; empty when none.
    // #33 ruling A: `partial_reason` names each cause, not only compressed files.
    pub fn partial_reasons(&self) -> Vec<String> {
        let d = &self.dir;
        let mut out = Vec::new();
        let mut add = |n: u64, what: &str| {
            if n > 0 {
                out.push(format!("{what}: {n}"));
            }
        };
        add(self.compressed, "compressed sessions not read");
        add(u64::from(d.truncated), "scan truncated at file limit");
        add(d.malformed, "malformed lines");
        add(d.oversize, "oversize lines");
        add(d.unreadable, "unreadable files");
        add(self.unattributed, "usage records with no model");
        out
    }
}

/// `$CODEX_HOME`, else `$HOME/.codex`. Relative values are ignored.
pub fn home(env: &dyn Fn(&str) -> Option<OsString>) -> Option<PathBuf> {
    let abs = |k: &str| env(k).map(PathBuf::from).filter(|p| p.is_absolute());
    abs("CODEX_HOME").or_else(|| abs("HOME").map(|h| h.join(".codex")))
}

/// Reads every session file in the window under `home`. Never fails: a missing
/// directory is `absent`, and no `home` is `unavailable`.
pub fn scan(home: Option<&Path>, since: Option<SystemTime>) -> Scan {
    let mut out = Scan::default();
    let Some(home) = home else {
        out.dir.status = "unavailable";
        return out;
    };
    out.dir.path = home.to_path_buf();
    let mut files = Vec::new();
    let (mut read, mut unreadable) = (false, false);
    for sub in ["sessions", "archived_sessions"] {
        let root = home.join(sub);
        let listed = match std::fs::symlink_metadata(&root) {
            Ok(m) if m.is_dir() => {
                let n = Some(&mut out.compressed);
                claude::walk(&root, 0, since, &mut files, &mut out.dir, n).is_ok()
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
            _ => false,
        };
        read |= listed;
        if !listed {
            unreadable = true;
            out.dir.unreadable += 1;
        }
    }
    out.dir.status = match (read, unreadable) {
        (true, _) => "read",
        (false, true) => "unreadable",
        (false, false) => "absent",
    };
    files.sort();
    let mut seen = Seen::default();
    for path in files {
        match File::open(&path) {
            Ok(f) => {
                out.dir.files += 1;
                if read_file(BufReader::new(f), &mut out, &mut seen).is_err() {
                    out.dir.unreadable += 1;
                }
            }
            Err(_) => out.dir.unreadable += 1,
        }
    }
    out
}

/// Ids already counted, across files: a copied session counts once.
#[derive(Default)]
struct Seen {
    responses: HashSet<u64>,
    prompts: HashSet<u64>,
}

/// One file's counts, kept apart until its end, when the representation to count is
/// known.
#[derive(Default)]
struct Session {
    /// The model of the current turn.
    model: Option<String>,
    /// The current turn was started by an automation, not a person.
    automated: bool,
    /// A user `message` prompt record was seen, so `user_message` events are copies.
    messages: bool,
    pending: [Row; 2],
    prompts: [Rows; 2],
    records: Rows,
    samples: Rows,
    has_records: bool,
    total: Option<Tokens>,
    /// Usage with no model, from records and from samples.
    unattributed: [u64; 2],
}

impl Session {
    /// Counts waiting prompts against `model`, the model of the usage that follows them.
    fn attribute(&mut self, model: &str) {
        for k in [MESSAGE, EVENT] {
            let p = std::mem::take(&mut self.pending[k]);
            if p.prompts > 0 {
                let row = self.prompts[k].entry(Some(model.to_string())).or_default();
                row.merge(&p);
            }
        }
    }

    fn finish(mut self, out: &mut Scan) {
        for k in [MESSAGE, EVENT] {
            let p = std::mem::take(&mut self.pending[k]);
            if p.prompts > 0 {
                self.prompts[k].entry(None).or_default().merge(&p);
            }
        }
        // #33: one prompt can be written as a message and as an event; count one form.
        let prompts = &self.prompts[if self.messages { MESSAGE } else { EVENT }];
        // #33: records include compaction requests that `token_count` leaves out.
        let (usage, lost) = if self.has_records {
            (&self.records, self.unattributed[0])
        } else {
            (&self.samples, self.unattributed[1])
        };
        out.unattributed += lost;
        for (model, row) in prompts.iter().chain(usage) {
            out.rows.entry(model.clone()).or_default().merge(row);
        }
    }
}

fn read_file<R: BufRead>(r: R, out: &mut Scan, seen: &mut Seen) -> std::io::Result<()> {
    let mut s = Session::default();
    claude::for_each_line(r, MAX_LINE, |line| match line {
        // #33: an over-long line of a type never read here drops nothing.
        Err(head) => out.dir.oversize += u64::from(wanted(head)),
        Ok(line) => record(line, out, seen, &mut s),
    })?;
    s.finish(out);
    Ok(())
}

/// Whether a line, judged by its first `HEAD` bytes, may be a record read here. A line
/// that does not show the `payload` key there is parsed to be safe.
pub(super) fn wanted(line: &[u8]) -> bool {
    let head = &line[..line.len().min(HEAD)];
    !claude::contains(head, b"\"payload\":") || WANTED.iter().any(|w| claude::contains(head, w))
}

/// A model name made safe to print, or `None` when absent or empty.
pub(super) fn name(v: &Value) -> Option<String> {
    v.as_str().filter(|s| !s.is_empty()).map(clean)
}

fn record(line: &[u8], out: &mut Scan, seen: &mut Seen, s: &mut Session) {
    if line.iter().all(u8::is_ascii_whitespace) || !wanted(line) {
        return;
    }
    let Ok(v) = serde_json::from_slice::<Value>(line) else {
        out.dir.malformed += 1;
        return;
    };
    let ts = claude::timestamp(&v);
    let ts = ts.as_deref();
    let p = &v["payload"];
    match (v["type"].as_str(), p["type"].as_str()) {
        (Some("turn_context"), _) => {
            if let Some(m) = name(&p["model"]) {
                s.model = Some(m);
            }
        }
        (Some("event_msg"), Some("task_started")) => {
            let trigger = p["turn_attribution"]["turn_trigger"].as_str();
            s.automated = trigger.is_some_and(automated);
        }
        (Some("response_item"), Some("message"))
            if p["role"] == "user" && is_prompt(&p["content"]) =>
        {
            s.messages = true;
            let id = p["id"].as_str();
            if s.automated
                || id.is_some_and(|id| !seen.prompts.insert(claude::hash_of(&[Some(id)])))
            {
                return;
            }
            s.pending[MESSAGE].prompts += 1;
            s.pending[MESSAGE].seen(ts);
        }
        (Some("event_msg"), Some("user_message")) if !s.automated && typed_event(p) => {
            s.pending[EVENT].prompts += 1;
            s.pending[EVENT].seen(ts);
        }
        (Some("token_usage_record"), _) => {
            s.has_records = true;
            if let Some(id) = p["response_id"].as_str() {
                if !seen.responses.insert(claude::hash_of(&[Some(id)])) {
                    return;
                }
            }
            let Some(model) = name(&p["model"]).or_else(|| s.model.clone()) else {
                s.unattributed[0] += 1;
                return;
            };
            let row = s.records.entry(Some(model.clone())).or_default();
            row.requests += 1;
            match Tokens::of(&p["usage"]) {
                Some(t) => row.tokens.add(&t),
                None => row.without_usage += 1,
            }
            row.seen(ts);
            s.attribute(&model);
        }
        (Some("event_msg"), Some("token_count")) => {
            let Some(total) = Tokens::of(&p["info"]["total_token_usage"]) else {
                return;
            };
            let delta = s.total.map_or(total, |prev| total.since(&prev));
            s.total = Some(total);
            if delta.input == 0 && delta.output == 0 {
                return; // a repeated sample
            }
            let Some(model) = s.model.clone() else {
                s.unattributed[1] += 1;
                return;
            };
            let row = s.samples.entry(Some(model.clone())).or_default();
            row.sampled = true;
            row.tokens.add(&delta);
            row.seen(ts);
            s.attribute(&model);
        }
        _ => {}
    }
}

/// A turn trigger that starts a turn with no human prompt.
fn automated(trigger: &str) -> bool {
    trigger == "guardian_review" || trigger.starts_with("automation_")
}

/// Text that is an instruction block or wholly one harness-tagged element.
fn harness(t: &str) -> bool {
    let t = t.trim();
    if t.starts_with("# AGENTS.md instructions") {
        return true;
    }
    let Some(rest) = t.strip_prefix('<') else {
        return false;
    };
    let tag = rest
        .split(|c: char| c == '>' || c.is_whitespace())
        .next()
        .unwrap_or("");
    !tag.is_empty()
        && tag
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_' || b == b'-')
        && t.ends_with(&format!("</{tag}>"))
}

/// A user message's content is a human prompt: text or images, no harness block.
fn is_prompt(content: &Value) -> bool {
    let Some(blocks) = content.as_array() else {
        return content
            .as_str()
            .is_some_and(|t| !t.trim().is_empty() && !harness(t));
    };
    let mut any = false;
    for b in blocks {
        match b["type"].as_str() {
            Some("input_text" | "text") => {
                let t = b["text"].as_str().unwrap_or("");
                if harness(t) {
                    return false;
                }
                any |= !t.trim().is_empty();
            }
            Some("input_image" | "image") => any = true,
            _ => {}
        }
    }
    any
}

/// A `user_message` event a person typed: plain kind, text or images, not harness.
fn typed_event(p: &Value) -> bool {
    if p["kind"].as_str().is_some_and(|k| k != "plain") {
        return false;
    }
    let text = p["message"].as_str().unwrap_or("");
    let images = p["images"].as_array().is_some_and(|a| !a.is_empty());
    !harness(text) && (!text.trim().is_empty() || images)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Reads `lines` as one file.
    fn run(lines: &[&str]) -> Scan {
        let mut out = Scan::default();
        let mut seen = Seen::default();
        read_file(lines.join("\n").as_bytes(), &mut out, &mut seen).unwrap();
        out
    }

    fn turn(model: &str, trigger: &str) -> [String; 2] {
        [
            format!(
                r#"{{"timestamp":"2026-12-14T12:00:00Z","type":"event_msg","payload":{{"type":"task_started","turn_attribution":{{"turn_trigger":"{trigger}"}}}}}}"#
            ),
            format!(
                r#"{{"timestamp":"2026-12-14T12:00:00Z","type":"turn_context","payload":{{"model":"{model}"}}}}"#
            ),
        ]
    }

    fn user(id: &str, content: &str) -> String {
        format!(
            r#"{{"timestamp":"2026-12-14T12:00:01Z","type":"response_item","payload":{{"type":"message","id":"{id}","role":"user","content":{content}}}}}"#
        )
    }

    fn rec(id: &str, model: &str, usage: &str) -> String {
        format!(
            r#"{{"timestamp":"2026-12-14T12:00:02Z","type":"token_usage_record","payload":{{"response_id":"{id}","model":{model},"usage":{usage}}}}}"#
        )
    }

    fn count(input: u64, output: u64) -> String {
        format!(
            r#"{{"timestamp":"2026-12-14T12:00:03Z","type":"event_msg","payload":{{"type":"token_count","info":{{"total_token_usage":{{"input_tokens":{input},"output_tokens":{output}}},"last_token_usage":{{"input_tokens":1,"output_tokens":1}}}}}}}}"#
        )
    }

    /// Typed text and images are prompts; instruction and harness blocks are not.
    #[test]
    fn prompt_shapes() {
        let text = |t: &str| serde_json::json!([{"type": "input_text", "text": t}]);
        for (content, want) in [
            (text("fix the build"), true),
            (text("<div>typed</div> and more"), true),
            (
                serde_json::json!([{"type": "input_image", "image_url": "x"}]),
                true,
            ),
            (
                serde_json::json!([{"type": "input_text", "text": "<image name=[Image #1]>"},
                    {"type": "input_image"}, {"type": "input_text", "text": "</image>"}]),
                true,
            ),
            (
                text("<environment_context>\n x\n</environment_context>"),
                false,
            ),
            (text("<heartbeat>x</heartbeat>"), false),
            (text("# AGENTS.md instructions for /x"), false),
            (text("  "), false),
            (serde_json::json!([]), false),
        ] {
            assert_eq!(is_prompt(&content), want, "{content}");
        }
        let ev = |v: Value| typed_event(&v);
        assert!(ev(serde_json::json!({"message": "hi", "kind": "plain"})));
        assert!(ev(serde_json::json!({"message": "", "images": ["x"]})));
        assert!(!ev(
            serde_json::json!({"message": "x", "kind": "environment_context"})
        ));
        assert!(!ev(
            serde_json::json!({"message": "<user_instructions>x</user_instructions>"})
        ));
    }

    /// #33: a file with records counts each response once and ignores `token_count`;
    /// the model falls back to the turn's; automated turns have no prompt; a model
    /// change splits the rows.
    #[test]
    fn records_count_once_per_response() {
        let u = r#"{"input_tokens":10,"cached_input_tokens":4,"output_tokens":3,"reasoning_output_tokens":2,"cache_write_input_tokens":0}"#;
        let [s1, c1] = turn("m1", "composer");
        let [s2, c2] = turn("m2", "automation_heartbeat_scheduled");
        let out = run(&[
            &s1,
            &c1,
            &user("u1", r#"[{"type":"input_text","text":"go"}]"#),
            &rec("r1", "null", u),
            &count(10, 3),
            &rec("r1", "null", u),
            &rec("r2", r#""m1""#, u),
            &count(20, 6),
            &s2,
            &c2,
            &user("u2", r#"[{"type":"input_text","text":"scheduled"}]"#),
            &rec("r3", "null", u),
        ]);
        let m1 = &out.rows[&Some("m1".to_string())];
        assert_eq!((m1.prompts, m1.requests, m1.sampled), (1, 2, false));
        assert_eq!(
            m1.tokens,
            Tokens {
                input: 20,
                output: 6,
                cached: Some(8),
                cache_write: Some(0),
                reasoning: Some(4)
            }
        );
        let m2 = &out.rows[&Some("m2".to_string())];
        assert_eq!((m2.prompts, m2.requests, m2.tokens.input), (0, 1, 10));
        assert_eq!(out.rows.len(), 2);
    }

    /// #33: without records, tokens are the cumulative total's increases, split at a
    /// model change; repeated samples add nothing; requests are unknown.
    #[test]
    fn samples_count_increases_by_model() {
        let [s1, c1] = turn("m1", "composer");
        let [s2, c2] = turn("m2", "composer");
        let out = run(&[
            &s1,
            &c1,
            &count(5, 1),
            &count(5, 1),
            &count(12, 4),
            &s2,
            &c2,
            &count(30, 9),
            &count(30, 9),
        ]);
        let m1 = &out.rows[&Some("m1".to_string())];
        let m2 = &out.rows[&Some("m2".to_string())];
        assert_eq!(
            (m1.tokens.input, m1.tokens.output, m1.sampled),
            (12, 4, true)
        );
        assert_eq!((m2.tokens.input, m2.tokens.output), (18, 5));
        assert_eq!(m1.requests + m2.requests, 0);
    }

    /// Usage with no model is counted as unattributed; a prompt with no later usage
    /// lands in the `None` row.
    #[test]
    fn unattributed_usage_and_unanswered_prompt() {
        let out = run(&[
            &rec("r1", "null", r#"{"input_tokens":1,"output_tokens":1}"#),
            &user("u1", r#"[{"type":"input_text","text":"q"}]"#),
        ]);
        assert_eq!(out.unattributed, 1);
        assert_eq!(out.rows[&None].prompts, 1);
        assert_eq!(out.rows.len(), 1);
    }

    /// #33: an over-long line counts as dropped only when its head names a record type
    /// read here; the head check skips other types before parsing.
    #[test]
    fn wanted_by_head() {
        assert!(wanted(
            br#"{"timestamp":"t","type":"turn_context","payload":{"model":"m"}}"#
        ));
        assert!(wanted(
            br#"{"timestamp":"t","ordinal":3,"type":"event_msg","payload":{"type":"token_count"}}"#
        ));
        assert!(!wanted(
            br#"{"timestamp":"t","type":"event_msg","payload":{"type":"item_completed"}}"#
        ));
        assert!(!wanted(br#"{"timestamp":"t","type":"compacted","payload":{"message":"","replacement_history":[{"type":"message","role":"user"}]}}"#));
        assert!(wanted(br#"{"no_payload_key":1}"#));
    }

    /// #33: a forked session copies its parent's history into a second file, with the
    /// same prompt `id` and `response_id`; each is counted once across the two files.
    #[test]
    fn forked_session_counts_shared_ids_once() {
        let [s1, c1] = turn("m1", "composer");
        let u = r#"{"input_tokens":10,"output_tokens":3}"#;
        let parent = [
            s1.as_str(),
            &c1,
            &user("u1", r#"[{"type":"input_text","text":"go"}]"#),
            &rec("r1", "null", u),
        ]
        .join("\n");
        let mut out = Scan::default();
        let mut seen = Seen::default();
        for _ in 0..2 {
            read_file(parent.as_bytes(), &mut out, &mut seen).unwrap();
        }
        let m1 = &out.rows[&Some("m1".to_string())];
        assert_eq!((m1.prompts, m1.requests, m1.tokens.input), (1, 1, 10));
        assert_eq!(out.rows.len(), 1);
    }

    /// A cumulative total that goes down restarts; increases never go negative.
    #[test]
    fn since_handles_restart() {
        let t = |i, o| Tokens {
            input: i,
            output: o,
            ..Tokens::default()
        };
        assert_eq!(t(10, 5).since(&t(4, 2)), t(6, 3));
        assert_eq!(t(3, 1).since(&t(10, 5)), t(3, 1));
    }
}
