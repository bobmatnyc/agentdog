//! The stored event schema (version 1) and its JSON line rendering.
//!
//! Why: the store must never hold raw tool input, tool output, prompts or thinking. The
//! guarantee is structural: no field here can carry free text from a transcript. Strings
//! that come from a record are `Token`s (a short, restricted character set), any excerpt
//! is an `Excerpt`, which only `redact::excerpt` can build, and a `finding` keeps only
//! whitelisted name fields, each passed through `redact`.
//! What: `Event` and its parts; `to_line` renders one JSON object per line.
//! Test: `token_rejects_prose_and_long_values`,
//! `tool_request_line_has_schema_fields_and_no_empty_optionals`,
//! `finding_keeps_whitelisted_names_only`.
// See #8

use serde_json::{Map, Value, json};

use crate::sha256::Sha256;

/// Version of the event line shape; bump on any breaking field change.
pub const EVENT_VERSION: u64 = 1;

/// Longest token kept from a record (session ids, versions, tool names, uuids).
const TOKEN_MAX: usize = 128;

/// SHA-256 of `bytes` as `sha256:<hex>`, the form evidence and baselines use.
pub fn sha256_hex(bytes: &[u8]) -> String {
    let mut h = Sha256::default();
    h.update(bytes);
    format!("sha256:{}", h.finish())
}

/// A short identifier copied from a record: `[A-Za-z0-9._:+@-]`, 1..=128 bytes, and
/// not shaped like a credential.
///
/// Why: session ids, versions and tool names are the only record strings the store
/// keeps; restricting their alphabet and length keeps prose and payloads out by type.
/// Test: `token_rejects_prose_and_long_values`.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Token(String);

impl Token {
    /// Accepts `s` when it fits the token alphabet and length and no redaction rule matches.
    pub fn new(s: &str) -> Option<Token> {
        let ok_char = |c: char| c.is_ascii_alphanumeric() || "._:+@-".contains(c);
        let fits = !s.is_empty() && s.len() <= TOKEN_MAX && s.chars().all(ok_char);
        (fits && crate::redact::rules_matching(s).is_empty()).then(|| Token(s.to_string()))
    }

    /// The token text.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// A redacted, truncated excerpt; constructed only by `redact::excerpt`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Excerpt(pub(crate) String);

/// What an event records.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    /// A tool request or an update to its outcome.
    ToolRequest,
    /// Coverage lost or uncertain: skipped bytes, unknown records, evicted segments.
    Gap,
    /// A store lifecycle note, such as a recovered torn line.
    Store,
    /// #8: a config, MCP or project-settings finding from the inventory checks.
    Finding,
}

impl Kind {
    /// The schema string.
    pub fn as_str(self) -> &'static str {
        match self {
            Kind::ToolRequest => "tool_request",
            Kind::Gap => "gap",
            Kind::Store => "store",
            Kind::Finding => "finding",
        }
    }
}

/// Classified outcome of a tool request, as claimed by the log.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Outcome {
    Requested,
    Denied,
    Executed,
    Unknown,
}

impl Outcome {
    /// The schema string.
    pub fn as_str(self) -> &'static str {
        match self {
            Outcome::Requested => "requested",
            Outcome::Denied => "denied",
            Outcome::Executed => "executed",
            Outcome::Unknown => "unknown",
        }
    }
}

/// Where an event's evidence lives: a byte range in a log file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Source {
    /// `claude-transcript` or `claude-hook-event`.
    pub kind: &'static str,
    /// `<dev>:<ino>` of the file.
    pub file_id: String,
    /// Path relative to the log root, redacted.
    pub path_ref: String,
    pub offset: u64,
    /// 1-based line number within the file identity, counted from the cursor start.
    pub line: u64,
    pub record_uuid: Option<Token>,
}

/// Fingerprint of the raw record bytes, for on-demand re-verification.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Evidence {
    /// `sha256:<hex>` of the raw line bytes.
    pub hash: String,
    pub len: u64,
}

/// What was removed from the record before storing.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Redaction {
    pub applied: bool,
    pub rules: Vec<&'static str>,
    pub dropped_fields: Vec<&'static str>,
}

/// Details of a coverage gap.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Gap {
    /// Stable reason id, such as `oversize_line` or `store_evicted`.
    pub reason: &'static str,
    pub count: u64,
    pub bytes: u64,
    /// For `store_evicted`: the first and last sequence numbers lost.
    pub seq_range: Option<(u64, u64)>,
    /// A record-derived name, such as an unknown record type.
    pub subject: Option<Token>,
    pub detail: Option<Excerpt>,
    /// #73: the config path not read, redacted; set only by `Event::config_gap`.
    path: Option<String>,
}

impl Gap {
    /// A gap with only a reason and a count.
    pub fn new(reason: &'static str, count: u64) -> Gap {
        Gap {
            reason,
            count,
            bytes: 0,
            seq_range: None,
            subject: None,
            detail: None,
            path: None,
        }
    }
}

/// One stored event. `seq` is assigned by the store on append.
#[derive(Debug, Clone, PartialEq)]
pub struct Event {
    pub seq: u64,
    pub observed_at: String,
    pub source_time: Option<Token>,
    pub source: Option<Source>,
    /// Harness name and version.
    pub harness: Option<(&'static str, Option<Token>)>,
    pub session: Option<Token>,
    pub kind: Kind,
    pub tool: Option<Token>,
    pub outcome: Option<Outcome>,
    /// Incident dedup key: FNV-1a 64 hex.
    pub key: Option<String>,
    pub evidence: Option<Evidence>,
    pub redaction: Option<Redaction>,
    pub gap: Option<Gap>,
    /// A sanitized finding object; build it with `Event::finding`.
    finding: Option<Value>,
}

/// Finding fields copied into the store. Every other field is dropped.
const FINDING_FIELDS: &[&str] = &[
    "rule",
    "severity",
    "kind",
    "class",
    "name",
    "path",
    "line",
    "lines",
    "line_count",
    "characters",
    "harness",
    "server",
    "command",
    "package",
    "version",
    "pin",
    "event",
    "matcher",
    "program",
    "setting",
    "host",
    "tool",
    "repo",
    "previous_version",
];

/// A finding value with string leaves redacted; nested objects are dropped.
fn sanitize(v: &Value) -> Option<Value> {
    match v {
        Value::String(s) => Some(Value::String(crate::redact::redact(s).0)),
        Value::Number(_) | Value::Bool(_) | Value::Null => Some(v.clone()),
        Value::Array(a) => Some(Value::Array(
            a.iter()
                .filter(|x| !x.is_object() && !x.is_array())
                .filter_map(sanitize)
                .collect(),
        )),
        Value::Object(_) => None,
    }
}

impl Event {
    /// An event of `kind` with every optional field empty.
    pub fn new(kind: Kind, observed_at: String) -> Event {
        Event {
            seq: 0,
            observed_at,
            source_time: None,
            source: None,
            harness: None,
            session: None,
            kind,
            tool: None,
            outcome: None,
            key: None,
            evidence: None,
            redaction: None,
            gap: None,
            finding: None,
        }
    }

    /// A `gap` event.
    pub fn gap(observed_at: String, gap: Gap) -> Event {
        let mut e = Event::new(Kind::Gap, observed_at);
        e.gap = Some(gap);
        e
    }

    /// #73: a `gap` event for a config path the sampler's config check could not read or
    /// compare. The path passes through `redact`. The key is FNV-1a of the host, path,
    /// reason and `since`, so a gap repeated on every tick is one event, whatever its
    /// `count`, and a new reason or `since` another.
    /// Test: `unlistable_config_directory_is_one_gap_event` in `tests/sampler.rs`.
    pub fn config_gap(
        observed_at: String,
        host: &str,
        (path, reason): (&str, &'static str),
        count: u64,
        since: &str,
    ) -> Event {
        let path = crate::redact::redact(path).0;
        let key = crate::fnv::key_hex(&["config_gap", host, &path, reason, since]);
        let mut gap = Gap::new(reason, count);
        gap.path = Some(path);
        let mut e = Event::gap(observed_at, gap);
        e.key = Some(key);
        e
    }

    /// #8: a `finding` event from an inventory finding object. Only `FINDING_FIELDS` are
    /// kept, string leaves pass through `redact`, and nested objects are dropped. The key
    /// is FNV-1a of the rule, host, path, name, matcher and program fields, so a finding repeated on every
    /// tick is one incident.
    pub fn finding(observed_at: String, host: &str, finding: &Value) -> Event {
        let mut m = Map::new();
        if let Some(obj) = finding.as_object() {
            for k in FINDING_FIELDS {
                if let Some(v) = obj.get(*k).and_then(sanitize) {
                    m.insert((*k).to_string(), v);
                }
            }
        }
        let field = |k: &str| m.get(k).and_then(Value::as_str).unwrap_or("").to_string();
        let parts = [
            field("rule"),
            host.to_string(),
            field("repo"),
            field("path"),
            field("name"),
            field("server"),
            field("tool"),
            field("event"),
            field("setting"),
            // #8: two hooks under one event differ by matcher or program.
            field("matcher"),
            field("program"),
        ];
        let refs: Vec<&str> = parts.iter().map(String::as_str).collect();
        let mut e = Event::new(Kind::Finding, observed_at);
        e.key = Some(crate::fnv::key_hex(&refs));
        e.finding = Some(Value::Object(m));
        e
    }

    /// Dedup identity: the key plus the outcome, so an outcome change is a new entry.
    pub fn dedup_token(&self) -> Option<u64> {
        let key = self.key.as_deref()?;
        let outcome = self.outcome.map_or("", Outcome::as_str);
        Some(crate::fnv::hash(format!("{key}|{outcome}").as_bytes()))
    }

    /// Renders the event as one JSON object; absent optional fields are omitted.
    pub fn to_value(&self) -> Value {
        let tok = |t: &Option<Token>| t.as_ref().map(|t| t.as_str().to_string());
        let mut m = Map::new();
        m.insert("v".into(), json!(EVENT_VERSION));
        m.insert("seq".into(), json!(self.seq));
        m.insert("observed_at".into(), json!(self.observed_at));
        m.insert("kind".into(), json!(self.kind.as_str()));
        let mut put = |k: &str, v: Option<Value>| {
            if let Some(v) = v {
                m.insert(k.into(), v);
            }
        };
        put("source_time", tok(&self.source_time).map(Value::from));
        put(
            "source",
            self.source.as_ref().map(|s| {
                json!({
                    "kind": s.kind,
                    "file_id": s.file_id,
                    "path_ref": s.path_ref,
                    "offset": s.offset,
                    "line": s.line,
                    "record_uuid": tok(&s.record_uuid),
                })
            }),
        );
        put(
            "harness",
            self.harness
                .as_ref()
                .map(|(name, v)| json!({"name": name, "version": tok(v)})),
        );
        put("session", tok(&self.session).map(Value::from));
        put("tool", tok(&self.tool).map(Value::from));
        put("outcome", self.outcome.map(|o| json!(o.as_str())));
        if self.kind == Kind::ToolRequest {
            put("corroboration", Some(json!("none")));
        }
        put("key", self.key.clone().map(Value::from));
        put(
            "evidence",
            self.evidence
                .as_ref()
                .map(|e| json!({"hash": e.hash, "len": e.len})),
        );
        put(
            "redaction",
            self.redaction.as_ref().map(|r| {
                json!({"applied": r.applied, "rules": r.rules, "dropped_fields": r.dropped_fields})
            }),
        );
        put(
            "gap",
            self.gap.as_ref().map(|g| {
                let mut v = json!({"reason": g.reason, "count": g.count, "bytes": g.bytes});
                if let Some((first, last)) = g.seq_range {
                    v["first_seq"] = json!(first);
                    v["last_seq"] = json!(last);
                }
                if let Some(s) = &g.subject {
                    v["subject"] = json!(s.as_str());
                }
                if let Some(d) = &g.detail {
                    v["detail"] = json!(d.0);
                }
                if let Some(p) = &g.path {
                    v["path"] = json!(p);
                }
                v
            }),
        );
        put("finding", self.finding.clone());
        Value::Object(m)
    }

    /// The event as one JSON line, newline included.
    pub fn to_line(&self) -> String {
        let mut s = self.to_value().to_string();
        s.push('\n');
        s
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn token_rejects_prose_and_long_values() {
        assert!(Token::new("0b7c3d2e-1111-4222-8333-944445555666").is_some());
        assert!(Token::new("2.1.0").is_some());
        assert!(Token::new("mcp__server__tool").is_some());
        assert!(Token::new("").is_none());
        assert!(Token::new("two words").is_none());
        assert!(Token::new("a/b").is_none());
        assert!(Token::new(&"x".repeat(TOKEN_MAX + 1)).is_none());
        let aws_shaped = ["AK", "IA", "QWERTYUIOPASDFGH"].concat();
        assert!(Token::new(&aws_shaped).is_none(), "credential-shaped token");
    }

    #[test]
    fn tool_request_line_has_schema_fields_and_no_empty_optionals() {
        let mut e = Event::new(Kind::ToolRequest, "2026-01-01T00:00:00Z".into());
        e.seq = 7;
        e.tool = Token::new("Bash");
        e.outcome = Some(Outcome::Executed);
        e.key = Some("00000000000000ff".into());
        e.evidence = Some(Evidence {
            hash: sha256_hex(b"abc"),
            len: 3,
        });
        let v: Value = serde_json::from_str(&e.to_line()).expect("valid json");
        assert_eq!(v["v"], 1);
        assert_eq!(v["seq"], 7);
        assert_eq!(v["kind"], "tool_request");
        assert_eq!(v["outcome"], "executed");
        assert_eq!(v["corroboration"], "none");
        // FIPS 180-4 vector for "abc".
        assert_eq!(
            v["evidence"]["hash"],
            "sha256:ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        assert!(v.get("session").is_none());
        assert!(v.get("gap").is_none());
    }

    #[test]
    fn dedup_token_differs_by_outcome() {
        let mut e = Event::new(Kind::ToolRequest, String::new());
        assert_eq!(e.dedup_token(), None);
        e.key = Some("k".into());
        e.outcome = Some(Outcome::Requested);
        let requested = e.dedup_token();
        e.outcome = Some(Outcome::Executed);
        assert_ne!(requested, e.dedup_token());
    }

    #[test]
    fn finding_keeps_whitelisted_names_only() {
        let secret = ["gh", "p_", "Q7xK2mP9vL4nR8sT1wY6zA3bC5dE0fG"].concat();
        let f = json!({
            "rule": "project.hook_command", "severity": "high", "path": "/r/.claude/settings.json",
            "program": format!("curl {secret}"), "command_text": "rm -rf /",
            "env": {"K": "v"}, "lines": [1, 2, {"x": 1}],
        });
        let a = Event::finding("t".into(), "h", &f);
        let line = a.to_line();
        assert!(!line.contains("rm -rf") && !line.contains("env"), "{line}");
        assert!(!line.contains("Q7xK2m"), "{line}");
        assert!(line.contains("[REDACTED:github_token]"), "{line}");
        let v: Value = serde_json::from_str(&line).unwrap();
        assert_eq!(v["finding"]["lines"], json!([1, 2]));
        // Same finding, same key; another path, another key.
        assert_eq!(a.key, Event::finding("u".into(), "h", &f).key);
        let mut g = f.clone();
        g["path"] = json!("/other");
        assert_ne!(a.key, Event::finding("t".into(), "h", &g).key);
    }
}
