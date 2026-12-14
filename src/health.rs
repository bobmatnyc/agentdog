//! The host health model, its degraded-coverage rule and its JSON and text renderings.
// See #1

use std::fmt::Write as _;
use std::time::SystemTime;

use crate::json::push_string;
use crate::time::rfc3339;

/// Version of the JSON document shape; bump on any breaking field change.
pub const SCHEMA_VERSION: u32 = 1;

/// A measured value: an exact integer count or a finite float.
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum Value {
    Int(u64),
    Float(f64),
}

/// Why a measurement could not be read.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Reason {
    /// The platform has no source for this measurement, or the source is absent.
    Unsupported,
    /// The source exists but the process may not read it.
    PermissionDenied,
    /// The source was read but failed or returned data that did not parse.
    ReadError,
}

impl Reason {
    /// The schema string for this reason.
    pub fn as_str(self) -> &'static str {
        match self {
            Reason::Unsupported => "unsupported",
            Reason::PermissionDenied => "permission_denied",
            Reason::ReadError => "read_error",
        }
    }
}

/// One named host measurement with its evidence source and observation time.
///
/// Why: a client must be able to tell a real value from a missing one and see which OS
/// source produced it, so a gap never looks like a zero.
/// What: `outcome` holds either the value or the `Reason` it is unavailable; the JSON
/// renders `status` and, only when unavailable, `reason` from it. `observed_at` is taken
/// when that value was read, not when the report was assembled.
/// Test: `report_json_has_schema_fields`, `unavailable_measurement_degrades_coverage`.
#[derive(Debug, Clone, PartialEq)]
pub struct Measurement {
    pub name: &'static str,
    pub unit: &'static str,
    pub source: &'static str,
    pub observed_at: SystemTime,
    pub outcome: Result<Value, Reason>,
}

impl Measurement {
    /// Builds a measurement from a read result.
    pub fn new(
        name: &'static str,
        unit: &'static str,
        source: &'static str,
        observed_at: SystemTime,
        outcome: Result<Value, Reason>,
    ) -> Self {
        Measurement {
            name,
            unit,
            source,
            observed_at,
            outcome,
        }
    }

    /// True when the value was read.
    pub fn is_ok(&self) -> bool {
        self.outcome.is_ok()
    }
}

/// A point-in-time host health report (`schema_version` 1).
///
/// Why: issue #1 needs one read-only snapshot that is identical in shape on macOS and
/// Linux and states its own coverage, so a consumer never has to guess what is missing.
/// What: holds host identity (OS, OS version, architecture; never a hostname or user
/// name) and the measurement list. Degraded rule: a measurement that cannot be read
/// becomes unavailable with a `Reason` and never aborts the report; `coverage` is "ok"
/// only when every measurement is ok, otherwise "degraded"; `exit_code` is 0 when at
/// least one measurement is ok and 1 when none is.
/// Test: `unavailable_measurement_degrades_coverage`, `all_unavailable_exits_one`,
/// `report_json_has_schema_fields`.
#[derive(Debug, Clone, PartialEq)]
pub struct Report {
    pub agentdog_version: &'static str,
    pub os: &'static str,
    pub os_version: String,
    pub arch: &'static str,
    pub collected_at: SystemTime,
    pub measurements: Vec<Measurement>,
}

impl Report {
    /// "ok" when every measurement is ok, else "degraded".
    pub fn coverage(&self) -> &'static str {
        if self.measurements.iter().all(Measurement::is_ok) {
            "ok"
        } else {
            "degraded"
        }
    }

    /// Names of the unavailable measurements, in report order.
    pub fn unavailable(&self) -> Vec<&'static str> {
        self.measurements
            .iter()
            .filter(|m| !m.is_ok())
            .map(|m| m.name)
            .collect()
    }

    /// Process exit code under the degraded rule: 0 if any measurement is ok, else 1.
    pub fn exit_code(&self) -> u8 {
        if self.measurements.iter().any(Measurement::is_ok) {
            0
        } else {
            1
        }
    }

    /// Renders the schema-1 JSON document followed by a newline.
    pub fn to_json(&self) -> String {
        let mut out = String::with_capacity(4096);
        let _ = write!(
            out,
            "{{\"schema_version\":{SCHEMA_VERSION},\"agentdog_version\":"
        );
        push_string(&mut out, self.agentdog_version);
        out.push_str(",\"os\":");
        push_string(&mut out, self.os);
        out.push_str(",\"os_version\":");
        push_string(&mut out, &self.os_version);
        out.push_str(",\"arch\":");
        push_string(&mut out, self.arch);
        out.push_str(",\"collected_at\":");
        push_string(&mut out, &rfc3339(self.collected_at));
        out.push_str(",\"coverage\":");
        push_string(&mut out, self.coverage());
        out.push_str(",\"unavailable\":[");
        for (i, name) in self.unavailable().iter().enumerate() {
            if i > 0 {
                out.push(',');
            }
            push_string(&mut out, name);
        }
        out.push_str("],\"measurements\":[");
        for (i, m) in self.measurements.iter().enumerate() {
            if i > 0 {
                out.push(',');
            }
            push_measurement(&mut out, m);
        }
        out.push_str("]}\n");
        out
    }

    /// Renders a human-readable summary and measurement table.
    pub fn to_text(&self) -> String {
        let mut out = String::new();
        let _ = writeln!(out, "agentdog {}", self.agentdog_version);
        let _ = writeln!(out, "os:           {} {}", self.os, self.os_version);
        let _ = writeln!(out, "arch:         {}", self.arch);
        let _ = writeln!(out, "collected_at: {}", rfc3339(self.collected_at));
        let _ = writeln!(out, "coverage:     {}", self.coverage());
        out.push('\n');
        push_row(&mut out, ["NAME", "VALUE", "UNIT", "STATUS", "SOURCE"]);
        for m in &self.measurements {
            let (value, status) = match m.outcome {
                Ok(v) => (format_value(v), "ok".to_string()),
                Err(r) => ("-".to_string(), format!("unavailable ({})", r.as_str())),
            };
            push_row(
                &mut out,
                [m.name, value.as_str(), m.unit, status.as_str(), m.source],
            );
        }
        out
    }
}

/// Appends one aligned text-table row: name, value, unit, status, source.
fn push_row(out: &mut String, [name, value, unit, status, source]: [&str; 5]) {
    let _ = writeln!(
        out,
        "{name:<24} {value:>22} {unit:<8} {status:<30} {source}"
    );
}

/// Appends one measurement object to `out`.
fn push_measurement(out: &mut String, m: &Measurement) {
    out.push_str("{\"name\":");
    push_string(out, m.name);
    out.push_str(",\"value\":");
    match m.outcome {
        Ok(v) => out.push_str(&format_value(v)),
        Err(_) => out.push_str("null"),
    }
    out.push_str(",\"unit\":");
    push_string(out, m.unit);
    out.push_str(",\"source\":");
    push_string(out, m.source);
    out.push_str(",\"observed_at\":");
    push_string(out, &rfc3339(m.observed_at));
    match m.outcome {
        Ok(_) => out.push_str(",\"status\":\"ok\""),
        Err(r) => {
            out.push_str(",\"status\":\"unavailable\",\"reason\":");
            push_string(out, r.as_str());
        }
    }
    out.push('}');
}

/// Formats a value as a JSON number; a non-finite float becomes `null`.
fn format_value(v: Value) -> String {
    match v {
        Value::Int(n) => n.to_string(),
        Value::Float(f) if f.is_finite() => {
            let s = format!("{f:.2}");
            let s = s.trim_end_matches('0').trim_end_matches('.');
            if s.is_empty() || s == "-" {
                "0".to_string()
            } else {
                s.to_string()
            }
        }
        Value::Float(_) => "null".to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{Duration, UNIX_EPOCH};

    fn at(secs: u64) -> SystemTime {
        UNIX_EPOCH + Duration::from_secs(secs)
    }

    fn report(measurements: Vec<Measurement>) -> Report {
        Report {
            agentdog_version: "0.1.0",
            os: "linux",
            os_version: "Example OS 1.0 (kernel 6.1.0-test)".to_string(),
            arch: "x86_64",
            collected_at: at(1_700_000_000),
            measurements,
        }
    }

    fn ok(name: &'static str, v: Value) -> Measurement {
        let source = "linux:/proc/loadavg";
        Measurement::new(name, "count", source, at(1_700_000_000), Ok(v))
    }

    #[test]
    fn report_json_has_schema_fields() {
        let r = report(vec![
            ok("load.avg_1m", Value::Float(0.5)),
            ok("cpu.logical_count", Value::Int(8)),
        ]);
        let want = concat!(
            "{\"schema_version\":1,\"agentdog_version\":\"0.1.0\",\"os\":\"linux\",",
            "\"os_version\":\"Example OS 1.0 (kernel 6.1.0-test)\",\"arch\":\"x86_64\",",
            "\"collected_at\":\"2023-11-14T22:13:20Z\",\"coverage\":\"ok\",\"unavailable\":[],",
            "\"measurements\":[",
            "{\"name\":\"load.avg_1m\",\"value\":0.5,\"unit\":\"count\",",
            "\"source\":\"linux:/proc/loadavg\",\"observed_at\":\"2023-11-14T22:13:20Z\",",
            "\"status\":\"ok\"},",
            "{\"name\":\"cpu.logical_count\",\"value\":8,\"unit\":\"count\",",
            "\"source\":\"linux:/proc/loadavg\",\"observed_at\":\"2023-11-14T22:13:20Z\",",
            "\"status\":\"ok\"}]}\n"
        );
        assert_eq!(r.to_json(), want);
    }

    #[test]
    fn unavailable_measurement_degrades_coverage() {
        let missing = Measurement::new(
            "memory.pressure",
            "percent",
            "linux:/proc/pressure/memory",
            at(1_700_000_000),
            Err(Reason::Unsupported),
        );
        let r = report(vec![ok("load.avg_1m", Value::Float(1.0)), missing]);
        assert_eq!(r.coverage(), "degraded");
        assert_eq!(r.unavailable(), vec!["memory.pressure"]);
        assert_eq!(r.exit_code(), 0);
        let json = r.to_json();
        assert!(
            json.contains("\"unavailable\":[\"memory.pressure\"]"),
            "{json}"
        );
        assert!(
            json.contains("\"value\":null,\"unit\":\"percent\""),
            "{json}"
        );
        assert!(
            json.contains("\"status\":\"unavailable\",\"reason\":\"unsupported\"}"),
            "{json}"
        );
        assert!(r.to_text().contains("unavailable (unsupported)"));
    }

    #[test]
    fn all_unavailable_exits_one() {
        let m = Measurement::new(
            "uptime_seconds",
            "seconds",
            "linux:/proc/uptime",
            at(0),
            Err(Reason::PermissionDenied),
        );
        let r = report(vec![m]);
        assert_eq!(r.exit_code(), 1);
        assert_eq!(r.coverage(), "degraded");
        assert!(r.to_json().contains("\"reason\":\"permission_denied\""));
    }

    #[test]
    fn format_value_is_a_json_number() {
        let cases = [
            (Value::Int(17_179_869_184), "17179869184"),
            (Value::Float(0.0), "0"),
            (Value::Float(2.5), "2.5"),
            (Value::Float(1.256), "1.26"),
            (Value::Float(3.0), "3"),
            (Value::Float(f64::NAN), "null"),
        ];
        for (v, want) in cases {
            assert_eq!(format_value(v), want, "value={v:?}");
        }
    }
}
