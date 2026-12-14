//! The cloud usage receipt: per-model usage figures and billed cost, each with a status.
//!
//! Why: an operator must tell "the provider reported nothing" from "the provider reported
//! zero", so every figure carries a status and `no_data` never renders as `0`.
// #26: read-only Bedrock and Vertex usage and cost receipts.

use serde_json::{Value, json};

use crate::inventory::printable;

/// Status of one figure or section.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Status {
    Ok,
    NoData,
    Zero,
    CredentialMissing,
    TransportUnavailable,
    AccessDenied,
    CliError,
}

impl Status {
    pub fn as_str(self) -> &'static str {
        match self {
            Status::Ok => "ok",
            Status::NoData => "no_data",
            Status::Zero => "zero",
            Status::CredentialMissing => "credential_missing",
            Status::TransportUnavailable => "transport_unavailable",
            Status::AccessDenied => "access_denied",
            Status::CliError => "cli_error",
        }
    }

    /// Severity for the report's overall status; the highest wins.
    fn rank(self) -> u8 {
        match self {
            Status::Ok => 0,
            Status::Zero => 1,
            Status::NoData => 2,
            Status::TransportUnavailable => 3,
            Status::CredentialMissing => 4,
            Status::AccessDenied => 5,
            Status::CliError => 6,
        }
    }
}

/// A failure with its detail already cleaned of ids and credentials.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Fail {
    pub status: Status,
    pub detail: String,
}

impl Fail {
    pub fn new(status: Status, detail: impl Into<String>) -> Fail {
        Fail {
            status,
            detail: detail.into(),
        }
    }
}

/// One number with its status. `value` is set only for `ok` and `zero`.
#[derive(Debug, Clone, PartialEq)]
pub struct Figure {
    pub status: Status,
    pub value: Option<f64>,
    pub detail: Option<String>,
}

impl Figure {
    /// Sums `values`: none is `no_data`, a zero sum is `zero`, else `ok`.
    ///
    /// Test: `figure_separates_no_data_from_zero`.
    pub fn sum(values: &[f64]) -> Figure {
        if values.is_empty() {
            return Figure::no_data(None);
        }
        let total: f64 = values.iter().sum();
        let status = if total == 0.0 {
            Status::Zero
        } else {
            Status::Ok
        };
        Figure {
            status,
            value: Some(total),
            detail: None,
        }
    }

    pub fn no_data(detail: Option<&str>) -> Figure {
        Figure {
            status: Status::NoData,
            value: None,
            detail: detail.map(str::to_string),
        }
    }

    pub fn fail(f: &Fail) -> Figure {
        Figure {
            status: f.status,
            value: None,
            detail: Some(f.detail.clone()),
        }
    }

    /// Counts render as integers, costs as decimals.
    fn json(&self, integer: bool) -> Value {
        let value = self.value.map(|v| {
            if integer && v.fract() == 0.0 && (0.0..9.0e15).contains(&v) {
                json!(v as u64)
            } else {
                json!(v)
            }
        });
        json!({"status": self.status.as_str(), "value": value, "detail": self.detail})
    }

    fn text(&self) -> String {
        match self.value {
            Some(v) if self.status == Status::Ok || self.status == Status::Zero => v.to_string(),
            _ => self.status.as_str().to_string(),
        }
    }
}

/// Usage of one model over the window.
#[derive(Debug, Clone, PartialEq)]
pub struct ModelRow {
    pub model: String,
    pub invocations: Figure,
    pub input_tokens: Figure,
    pub output_tokens: Figure,
}

/// A CLI that carried part of the report.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Transport {
    pub tool: &'static str,
    pub path: String,
    pub version: Option<String>,
}

/// Billed cost for the window, by calendar day.
#[derive(Debug, Clone, PartialEq)]
pub struct Cost {
    pub figure: Figure,
    pub currency: Option<String>,
    pub source: &'static str,
    pub services: Vec<String>,
    /// `[start, end)` dates of the cost query.
    pub period: Option<(String, String)>,
    /// The provider marked part of the amount as not final.
    pub provider_estimated: Option<bool>,
    /// `before_credits` when the query leaves credits out. See #26.
    pub basis: Option<&'static str>,
}

/// One `account bedrock|vertex` result.
#[derive(Debug, Clone, PartialEq)]
pub struct Report {
    pub provider: &'static str,
    /// Identity kind and the label the operator gave; `None` when none was named.
    pub identity: Option<(&'static str, String)>,
    pub since: String,
    pub start: String,
    pub end: String,
    pub transports: Vec<Transport>,
    pub usage_status: Status,
    pub usage_detail: Option<String>,
    pub models: Vec<ModelRow>,
    pub cost: Cost,
    pub limits: Vec<&'static str>,
}

impl Report {
    /// Marks usage and cost with one failure; used before any CLI runs.
    pub fn fail_all(&mut self, f: &Fail) {
        self.fail_usage(f);
        self.cost.figure = Figure::fail(f);
    }

    pub fn fail_usage(&mut self, f: &Fail) {
        self.usage_status = f.status;
        self.usage_detail = Some(f.detail.clone());
        self.models.clear();
    }

    /// Sets the usage status from the rows: no rows is `no_data`.
    pub fn settle_usage(&mut self) {
        let all: Vec<Status> = self
            .models
            .iter()
            .flat_map(|m| [&m.invocations, &m.input_tokens, &m.output_tokens])
            .map(|f| f.status)
            .collect();
        self.usage_status = if all.contains(&Status::Ok) {
            Status::Ok
        } else if all.contains(&Status::Zero) {
            Status::Zero
        } else {
            Status::NoData
        };
    }

    /// The most severe of the usage and cost statuses.
    pub fn status(&self) -> Status {
        [self.usage_status, self.cost.figure.status]
            .into_iter()
            .max_by_key(|s| s.rank())
            .unwrap_or(Status::NoData)
    }

    pub fn to_json(&self) -> String {
        let v = json!({
            "v": 1,
            "kind": "agentdog.account_usage",
            "provider": self.provider,
            "status": self.status().as_str(),
            "identity": self.identity.as_ref().map(|(k, l)| json!({"kind": k, "label": l})),
            "window": {"since": self.since, "start": self.start, "end": self.end},
            "agentdog": {
                "version": env!("CARGO_PKG_VERSION"),
                "build_sha": option_env!("AGENTDOG_GIT_COMMIT"),
            },
            "transports": self.transports.iter().map(|t| json!({
                "tool": t.tool, "path": t.path, "version": t.version,
            })).collect::<Vec<_>>(),
            "usage": {
                "status": self.usage_status.as_str(),
                "detail": self.usage_detail,
                "models": self.models.iter().map(|m| json!({
                    "model": m.model,
                    "invocations": m.invocations.json(true),
                    "input_tokens": m.input_tokens.json(true),
                    "output_tokens": m.output_tokens.json(true),
                })).collect::<Vec<_>>(),
            },
            "cost": {
                "status": self.cost.figure.status.as_str(),
                "amount": self.cost.figure.json(false)["value"],
                "currency": self.cost.currency,
                "detail": self.cost.figure.detail,
                "source": self.cost.source,
                "services": self.cost.services,
                "period": self.cost.period.as_ref().map(|(s, e)| json!({"start": s, "end_exclusive": e})),
                "provider_estimated": self.cost.provider_estimated,
                "basis": self.cost.basis,
            },
            "limits": self.limits,
        });
        let mut s = serde_json::to_string_pretty(&v).unwrap_or_default();
        s.push('\n');
        s
    }

    pub fn to_text(&self) -> String {
        let p = |s: &str| printable(s);
        let mut out = format!(
            "provider   {}  status {}\n",
            self.provider,
            self.status().as_str()
        );
        out += &match &self.identity {
            Some((k, l)) => format!("identity   {k} {}\n", p(l)),
            None => "identity   none named\n".to_string(),
        };
        out += &format!(
            "window     {} ({} to {})\n",
            p(&self.since),
            self.start,
            self.end
        );
        for t in &self.transports {
            out += &format!(
                "transport  {} {} ({})\n",
                t.tool,
                p(&t.path),
                p(t.version.as_deref().unwrap_or("-"))
            );
        }
        out += &format!("usage      {}", self.usage_status.as_str());
        if let Some(d) = &self.usage_detail {
            out += &format!(": {}", p(d));
        }
        out.push('\n');
        for m in &self.models {
            out += &format!(
                "  {}  invocations {}  input {}  output {}\n",
                p(&m.model),
                m.invocations.text(),
                m.input_tokens.text(),
                m.output_tokens.text()
            );
        }
        let c = &self.cost;
        out += &format!("cost       {}", c.figure.text());
        if let Some(cur) = &c.currency {
            out += &format!(" {}", p(cur));
        }
        if c.basis == Some("before_credits") && c.figure.value.is_some() {
            out += " before credits";
        }
        out += &format!("  source {}", c.source);
        if let Some(d) = &c.figure.detail {
            out += &format!(": {}", p(d));
        }
        out.push('\n');
        for l in &self.limits {
            out += &format!("limit      {l}\n");
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn figure_separates_no_data_from_zero() {
        let none = Figure::sum(&[]);
        assert_eq!(none.status, Status::NoData);
        assert_eq!(none.value, None);
        assert_eq!(none.json(true)["value"], Value::Null);
        assert_eq!(none.text(), "no_data");
        let zero = Figure::sum(&[0.0, 0.0]);
        assert_eq!(zero.status, Status::Zero);
        assert_eq!(zero.json(true)["value"], json!(0));
        let ok = Figure::sum(&[2.0, 3.0]);
        assert_eq!(
            (ok.status, ok.json(true)["value"].clone()),
            (Status::Ok, json!(5))
        );
    }

    #[test]
    fn overall_status_is_the_most_severe() {
        assert!(Status::CliError.rank() > Status::NoData.rank());
        assert!(Status::NoData.rank() > Status::Zero.rank());
    }
}
