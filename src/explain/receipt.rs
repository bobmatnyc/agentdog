//! The explain receipt: who answered, how long it took, the outcome, and always the
//! redacted deterministic evidence.
// See #3

use serde_json::{Value, json};

use super::config::{AWS_CHAIN_UNSUPPORTED, Provider};
use super::incident::{Explanation, Incident};
use super::policy::{Check, State};
use super::{Failure, Transport, Usage};
use crate::inventory::printable;

/// One explain result. `outcome` is `Ok(None)` when the provider is off.
#[derive(Debug)]
pub struct Receipt {
    pub incident: Incident,
    pub provider: Provider,
    pub model: Option<String>,
    pub transport: Option<Transport>,
    pub latency_ms: Option<u128>,
    /// Claude Code managed-policy pre-flight; `None` when it did not run. See #3.
    pub managed_policy: Option<Vec<Check>>,
    /// #43: reported token counts; all `None` for `off` and for every failure.
    pub usage: Usage,
    pub outcome: Result<Option<Explanation>, Failure>,
}

/// Agentdog version and build commit, as `version` prints them.
fn build() -> Value {
    json!({
        "version": env!("CARGO_PKG_VERSION"),
        "build_sha": option_env!("AGENTDOG_GIT_COMMIT"),
    })
}

impl Receipt {
    pub fn new(incident: &Incident, provider: Provider) -> Receipt {
        Receipt {
            incident: incident.clone(),
            provider,
            model: None,
            transport: None,
            latency_ms: None,
            managed_policy: None,
            usage: Usage::default(),
            outcome: Ok(None),
        }
    }

    /// Credential scheme of the call; Bedrock is bearer API key only in this cut.
    pub fn auth(&self) -> Option<&'static str> {
        (self.provider == Provider::Bedrock).then_some("bedrock_api_key")
    }

    /// Known limits of the selected adapter.
    pub fn limits(&self) -> Vec<&'static str> {
        match self.provider {
            Provider::Bedrock => vec![AWS_CHAIN_UNSUPPORTED],
            _ => Vec::new(),
        }
    }

    /// `ok`, `off`, or the failure kind.
    pub fn status(&self) -> &'static str {
        match &self.outcome {
            Ok(Some(_)) => "ok",
            Ok(None) => "off",
            Err(f) => f.kind.as_str(),
        }
    }

    /// #43: `reported` only when both input and output counts were reported.
    pub fn usage_status(&self) -> &'static str {
        if self.usage.reported() {
            "reported"
        } else {
            "unknown"
        }
    }

    /// #43: one `tokens` line; a missing count prints `unknown`, never 0.
    fn tokens_line(&self) -> String {
        let u = &self.usage;
        if u.input.is_none() && u.output.is_none() && u.cached.is_none() {
            return "tokens     unknown\n".into();
        }
        let n = |c: Option<u64>| c.map_or("unknown".to_string(), |n| n.to_string());
        let counts = format!(
            "in {} out {} cached {}",
            n(u.input),
            n(u.output),
            n(u.cached)
        );
        if u.reported() {
            format!("tokens     {counts}\n")
        } else {
            format!("tokens     unknown; {counts}\n")
        }
    }

    pub fn to_json(&self) -> String {
        let (explanation, error) = match &self.outcome {
            Ok(e) => (e.as_ref().map(Explanation::to_json), Value::Null),
            Err(f) => {
                let mut e = json!({"kind": f.kind.as_str(), "detail": f.detail});
                // #15: a plugin refusal names each plugin from the init event.
                if let Some(p) = &f.plugins {
                    e["plugins"] = p.to_json();
                }
                (None, e)
            }
        };
        let v = json!({
            "v": 1,
            "kind": "agentdog.explain_receipt",
            "status": self.status(),
            "provider": self.provider.as_str(),
            "model": self.model,
            "agentdog": build(),
            "transport": self.transport.as_ref().map(|t| json!({"path": t.path, "version": t.version})),
            "auth": self.auth(),
            "limits": self.limits(),
            "latency_ms": self.latency_ms,
            // #43: additive key; `v` stays 1.
            "usage": {
                "status": self.usage_status(),
                "input": self.usage.input,
                "output": self.usage.output,
                "cached": self.usage.cached,
            },
            "managed_policy": self.managed_policy.as_ref().map(|c| c.iter().map(|c| json!({
                "path": c.path,
                "state": c.state_str(),
                "reason": match &c.state { State::Blocking(why) => Some(why.as_str()), _ => None },
            })).collect::<Vec<_>>()),
            "explanation": explanation,
            "error": error,
            "incident": {
                "id": self.incident.id,
                "kind": self.incident.kind,
                "observed_at": self.incident.observed_at,
                "redactions": self.incident.redactions,
            },
            "evidence": self.incident.evidence_json(),
        });
        let mut s = serde_json::to_string_pretty(&v).unwrap_or_default();
        s.push('\n');
        s
    }

    pub fn to_text(&self) -> String {
        let p = |s: &str| printable(s);
        let mut out = String::new();
        let inc = &self.incident;
        out += &format!(
            "incident   {} ({}) observed {}\n",
            p(&inc.id),
            p(&inc.kind),
            p(&inc.observed_at)
        );
        out += &format!(
            "status     {}  provider {}  model {}  latency {}\n",
            self.status(),
            self.provider.as_str(),
            p(self.model.as_deref().unwrap_or("-")),
            self.latency_ms
                .map_or("-".to_string(), |ms| format!("{ms} ms"))
        );
        out += &format!(
            "agentdog   {} ({})\n",
            env!("CARGO_PKG_VERSION"),
            option_env!("AGENTDOG_GIT_COMMIT").unwrap_or("unknown build")
        );
        if let Some(a) = self.auth() {
            out += &format!("auth       {a}; {}\n", self.limits().join("; "));
        }
        for c in self.managed_policy.iter().flatten() {
            out += &format!("policy     {} {}\n", p(&c.path), c.state_str());
        }
        if let Some(t) = &self.transport {
            out += &format!("transport  {} ({})\n", p(&t.path), p(&t.version));
        }
        out += &self.tokens_line();
        match &self.outcome {
            Ok(Some(e)) => {
                out += &format!("summary    {}\n", p(&e.summary));
                out += &format!("cause      {}\n", p(&e.likely_cause));
                for c in &e.suggested_checks {
                    out += &format!("check      - {}\n", p(c));
                }
                out += &format!(
                    "confidence {}; cites {}\n",
                    e.confidence,
                    p(&e.evidence_refs.join(", "))
                );
            }
            Ok(None) => out += "explain    provider is off; deterministic evidence only\n",
            Err(f) => {
                out += &format!("error      {}: {}\n", f.kind.as_str(), p(&f.detail));
                // #15: one line per init-event plugin on a plugin refusal.
                out += &f.plugins.as_ref().map(|l| l.to_text()).unwrap_or_default();
            }
        }
        out += "evidence\n";
        for e in &inc.evidence {
            out += &format!("  {}  {}  {}\n", p(&e.id), p(&e.source), p(&e.excerpt));
        }
        if !inc.redactions.is_empty() {
            out += &format!("redacted   {}\n", inc.redactions.join(", "));
        }
        out
    }
}
