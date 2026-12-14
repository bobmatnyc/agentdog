//! Incident v1 input and explanation v1 output: parsing, limits and redaction.
//!
//! Why: the incident is the only data that reaches a provider, so every evidence field is
//! redacted on the way in; the model's answer is untrusted text, so it is schema-checked
//! and must cite only evidence ids the incident supplied. Schemas: docs/agent/explain-config.md.
// See #3

use serde_json::{Map, Value, json};

use crate::redact::redact;

/// Largest incident file read, in bytes.
pub const INCIDENT_MAX_BYTES: u64 = 64 * 1024;
const EVIDENCE_MAX: usize = 16;
const EXCERPT_IN_MAX: usize = 4096;
const EXCERPT_OUT_MAX: usize = 1024;
const TEXT_MAX: usize = 600;
const CHECKS_MAX: usize = 8;

/// One evidence entry, already redacted.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Evidence {
    pub id: String,
    pub source: String,
    pub excerpt: String,
}

/// A parsed, redacted incident.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Incident {
    pub id: String,
    pub kind: String,
    pub observed_at: String,
    pub evidence: Vec<Evidence>,
    /// Redaction rule ids hit while reading the evidence.
    pub redactions: Vec<&'static str>,
}

/// A schema-checked explanation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Explanation {
    pub summary: String,
    pub likely_cause: String,
    pub suggested_checks: Vec<String>,
    pub confidence: String,
    pub evidence_refs: Vec<String>,
}

fn ident_ok(s: &str) -> bool {
    (1..=64).contains(&s.len())
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._:-".contains(&b))
}

fn obj<'a>(v: &'a Value, allowed: &[&str], what: &str) -> Result<&'a Map<String, Value>, String> {
    let m = v
        .as_object()
        .ok_or_else(|| format!("{what}: expected an object"))?;
    if let Some(k) = m.keys().find(|k| !allowed.contains(&k.as_str())) {
        return Err(format!("{what}: unknown field `{k}`"));
    }
    Ok(m)
}

fn field<'a>(m: &'a Map<String, Value>, key: &str, what: &str) -> Result<&'a str, String> {
    m.get(key)
        .and_then(Value::as_str)
        .ok_or_else(|| format!("{what}: `{key}` must be a string"))
}

/// Truncates to at most `max` bytes on a char boundary.
fn truncate(mut s: String, max: usize) -> String {
    if s.len() > max {
        let mut cut = max;
        while !s.is_char_boundary(cut) {
            cut -= 1;
        }
        s.truncate(cut);
    }
    s
}

/// Parses an incident v1 document and redacts its evidence.
///
/// What: requires `v = 1`, `id`, `kind`, `observed_at` and 1 to 16 `evidence` entries
/// with unique `id`, `source` and `excerpt`; unknown fields are refused. `source` and
/// `excerpt` are redacted, then the excerpt is cut to 1024 bytes.
/// Test: `parse_incident_redacts_and_limits`, `parse_incident_rejects_bad_shapes`.
pub fn parse_incident(text: &str) -> Result<Incident, String> {
    let v: Value = serde_json::from_str(text).map_err(|e| format!("incident: {e}"))?;
    let m = obj(
        &v,
        &["v", "id", "kind", "observed_at", "evidence"],
        "incident",
    )?;
    if m.get("v").and_then(Value::as_u64) != Some(1) {
        return Err("incident: `v` must be 1".into());
    }
    let id = field(m, "id", "incident")?;
    let kind = field(m, "kind", "incident")?;
    if !ident_ok(id) || !ident_ok(kind) {
        return Err("incident: `id` and `kind` must be 1-64 of [A-Za-z0-9._:-]".into());
    }
    let observed_at = field(m, "observed_at", "incident")?;
    if observed_at.is_empty() || observed_at.len() > 40 || observed_at.contains(char::is_control) {
        return Err("incident: `observed_at` must be a short timestamp".into());
    }
    let list = m
        .get("evidence")
        .and_then(Value::as_array)
        .filter(|l| (1..=EVIDENCE_MAX).contains(&l.len()))
        .ok_or_else(|| format!("incident: `evidence` must hold 1-{EVIDENCE_MAX} entries"))?;
    let mut evidence: Vec<Evidence> = Vec::new();
    let mut redactions: Vec<&'static str> = Vec::new();
    for e in list {
        let em = obj(e, &["id", "source", "excerpt"], "evidence")?;
        let eid = field(em, "id", "evidence")?;
        if !ident_ok(eid) || evidence.iter().any(|x| x.id == eid) {
            return Err(format!("evidence: id `{eid}` is malformed or repeated"));
        }
        let source = field(em, "source", "evidence")?;
        let excerpt = field(em, "excerpt", "evidence")?;
        if source.len() > 256 || excerpt.len() > EXCERPT_IN_MAX {
            return Err(format!("evidence `{eid}`: source or excerpt too long"));
        }
        let (source, hits_a) = redact(source);
        let (excerpt, hits_b) = redact(excerpt);
        for h in hits_a.into_iter().chain(hits_b) {
            if !redactions.contains(&h) {
                redactions.push(h);
            }
        }
        evidence.push(Evidence {
            id: eid.to_string(),
            source,
            excerpt: truncate(excerpt, EXCERPT_OUT_MAX),
        });
    }
    Ok(Incident {
        id: id.to_string(),
        kind: kind.to_string(),
        observed_at: observed_at.to_string(),
        evidence,
        redactions,
    })
}

impl Incident {
    /// The redacted incident as compact JSON: the only incident data a prompt carries.
    pub fn prompt_json(&self) -> String {
        json!({
            "id": self.id,
            "kind": self.kind,
            "observed_at": self.observed_at,
            "evidence": self.evidence_json(),
        })
        .to_string()
    }

    pub fn evidence_json(&self) -> Value {
        Value::Array(
            self.evidence
                .iter()
                .map(|e| json!({"id": e.id, "source": e.source, "excerpt": e.excerpt}))
                .collect(),
        )
    }
}

/// Cleans one model-written string: redacted, controls replaced, length-checked.
fn clean_text(v: Option<&Value>, key: &str, max: usize) -> Result<String, String> {
    let s = v
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty() && s.len() <= max)
        .ok_or_else(|| format!("`{key}` must be a non-empty string of at most {max} bytes"))?;
    let s: String = s
        .chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect();
    Ok(redact(&s).0)
}

/// Removes one surrounding Markdown code fence, if present.
fn unfence(text: &str) -> &str {
    let t = text.trim();
    let Some(rest) = t.strip_prefix("```") else {
        return t;
    };
    let body = rest.split_once('\n').map_or("", |(_, b)| b);
    body.trim_end().strip_suffix("```").unwrap_or(body).trim()
}

/// Validates a model answer against explanation schema v1.
///
/// What: the answer (optionally inside one code fence) must be a JSON object with exactly
/// `summary`, `likely_cause`, `suggested_checks` (0-8 strings), `confidence`
/// (`low`|`medium`|`high`) and `evidence_refs` (1+ ids, each present in `incident`).
/// Test: `validate_accepts_schema_v1`, `validate_rejects_bad_answers`.
pub fn validate(answer: &str, incident: &Incident) -> Result<Explanation, String> {
    let v: Value = serde_json::from_str(unfence(answer))
        .map_err(|_| "answer is not a JSON object".to_string())?;
    let keys = [
        "summary",
        "likely_cause",
        "suggested_checks",
        "confidence",
        "evidence_refs",
    ];
    let m = obj(&v, &keys, "answer")?;
    let summary = clean_text(m.get("summary"), "summary", TEXT_MAX)?;
    let likely_cause = clean_text(m.get("likely_cause"), "likely_cause", TEXT_MAX)?;
    let checks = m
        .get("suggested_checks")
        .and_then(Value::as_array)
        .filter(|l| l.len() <= CHECKS_MAX)
        .ok_or_else(|| format!("`suggested_checks` must be a list of at most {CHECKS_MAX}"))?;
    let suggested_checks = checks
        .iter()
        .map(|c| clean_text(Some(c), "suggested_checks[]", 300))
        .collect::<Result<Vec<_>, _>>()?;
    let confidence = m
        .get("confidence")
        .and_then(Value::as_str)
        .filter(|c| matches!(*c, "low" | "medium" | "high"))
        .ok_or("`confidence` must be low, medium or high")?
        .to_string();
    let refs = m
        .get("evidence_refs")
        .and_then(Value::as_array)
        .filter(|l| !l.is_empty() && l.len() <= EVIDENCE_MAX)
        .ok_or("`evidence_refs` must list at least one evidence id")?;
    let mut evidence_refs = Vec::new();
    for r in refs {
        let id = r.as_str().unwrap_or_default();
        if !incident.evidence.iter().any(|e| e.id == id) {
            return Err("`evidence_refs` names an id not in the incident".into());
        }
        if !evidence_refs.iter().any(|x| x == id) {
            evidence_refs.push(id.to_string());
        }
    }
    Ok(Explanation {
        summary,
        likely_cause,
        suggested_checks,
        confidence,
        evidence_refs,
    })
}

impl Explanation {
    pub fn to_json(&self) -> Value {
        json!({
            "summary": self.summary,
            "likely_cause": self.likely_cause,
            "suggested_checks": self.suggested_checks,
            "confidence": self.confidence,
            "evidence_refs": self.evidence_refs,
        })
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    pub(crate) fn sample() -> Incident {
        parse_incident(
            r#"{"v":1,"id":"inc-1","kind":"disk.reserve_low","observed_at":"2026-12-14T07:00:00Z",
                "evidence":[{"id":"ev1","source":"statvfs:/","excerpt":"free 2.1 GiB"},
                            {"id":"ev2","source":"du:cache","excerpt":"cache 40 GiB"}]}"#,
        )
        .unwrap()
    }

    #[test]
    fn parse_incident_redacts_and_limits() {
        let key = ["AK", "IA", "Z7Q2M4N6P8R0T1V3"].concat();
        let text = json!({"v":1,"id":"i","kind":"k","observed_at":"t","evidence":[
            {"id":"e","source":"log","excerpt": format!("{key} {}", "x".repeat(3000))}]})
        .to_string();
        let inc = parse_incident(&text).unwrap();
        assert!(!inc.prompt_json().contains(&key));
        assert!(
            inc.evidence[0]
                .excerpt
                .starts_with("[REDACTED:aws_access_key]")
        );
        assert!(inc.evidence[0].excerpt.len() <= EXCERPT_OUT_MAX);
        assert_eq!(inc.redactions, vec!["aws_access_key"]);
    }

    #[test]
    fn parse_incident_rejects_bad_shapes() {
        let ev = r#"[{"id":"e","source":"s","excerpt":"x"}]"#;
        let cases = [
            "not json".to_string(),
            format!(r#"{{"v":2,"id":"i","kind":"k","observed_at":"t","evidence":{ev}}}"#),
            format!(r#"{{"v":1,"id":"a b","kind":"k","observed_at":"t","evidence":{ev}}}"#),
            r#"{"v":1,"id":"i","kind":"k","observed_at":"t","evidence":[]}"#.to_string(),
            format!(r#"{{"v":1,"id":"i","kind":"k","observed_at":"t","extra":1,"evidence":{ev}}}"#),
            r#"{"v":1,"id":"i","kind":"k","observed_at":"t","evidence":[
                {"id":"e","source":"s","excerpt":"x"},{"id":"e","source":"s","excerpt":"y"}]}"#
                .to_string(),
        ];
        for c in cases {
            assert!(parse_incident(&c).is_err(), "accepted: {c}");
        }
    }

    #[test]
    fn validate_accepts_schema_v1() {
        let inc = sample();
        let answer = "```json\n{\"summary\":\"Disk low\",\"likely_cause\":\"Cache growth\",\
            \"suggested_checks\":[\"du -sh cache\"],\"confidence\":\"medium\",\
            \"evidence_refs\":[\"ev2\",\"ev2\"]}\n```";
        let e = validate(answer, &inc).unwrap();
        assert_eq!(e.evidence_refs, vec!["ev2"]);
        assert_eq!(e.confidence, "medium");
    }

    #[test]
    fn validate_rejects_bad_answers() {
        let inc = sample();
        let good = json!({"summary":"s","likely_cause":"c","suggested_checks":[],
            "confidence":"low","evidence_refs":["ev1"]});
        let mut cases: Vec<String> = vec!["plain prose".into(), "[]".into()];
        for (k, bad) in [
            ("evidence_refs", json!(["ev9"])),
            ("evidence_refs", json!([])),
            ("confidence", json!("certain")),
            ("summary", json!("")),
            ("suggested_checks", Value::Array(vec![json!("a"); 9])),
            ("extra", json!(1)),
        ] {
            let mut v = good.clone();
            v[k] = bad;
            cases.push(v.to_string());
        }
        assert!(validate(&good.to_string(), &inc).is_ok());
        for c in cases {
            assert!(validate(&c, &inc).is_err(), "accepted: {c}");
        }
    }
}
