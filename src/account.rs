//! On-demand provider account telemetry. Only aggregate numbers leave this module.
//!
//! `openrouter` reads the activity API with a management key; `bedrock` and `vertex`
//! read usage and cost through the cloud CLIs, read-only, with an explicitly named
//! identity. Docs: docs/agent/account.md.

// #26: read-only Bedrock and Vertex usage and cost receipts.
mod bedrock;
mod cli;
mod cloud;
mod report;
mod vertex;

pub use cloud::{Cloud, Options, parse as parse_cloud, run as run_cloud};

use crate::{explain, time};
use serde_json::{Value, json};
use std::process::Command;
use std::time::{Duration, SystemTime};

const KEY_ENV: &str = "AGENTDOG_OPENROUTER_ACTIVITY_KEY";
const LIMIT: usize = 1024 * 1024;

pub fn openrouter() -> Result<Value, &'static str> {
    let key = std::env::var(KEY_ENV).map_err(|_| "AGENTDOG_OPENROUTER_ACTIVITY_KEY is missing")?;
    if key.is_empty()
        || !key
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"-_.".contains(&b))
    {
        return Err("invalid credential format");
    }
    let curl = explain::discover_curl(None, &explain::SYSTEM_CURL)
        .map_err(|_| "system curl is unavailable")?;
    let previous_day = SystemTime::now()
        .checked_sub(Duration::from_secs(86_400))
        .ok_or("invalid system clock")?;
    let timestamp = time::rfc3339(previous_day);
    let date = &timestamp[..10];
    let url = format!("https://openrouter.ai/api/v1/activity?date={date}");
    let input = format!("header = \"Authorization: Bearer {key}\"\n");
    let mut cmd = Command::new(curl);
    cmd.env_clear().args([
        "--disable",
        "--config",
        "-",
        "--proto",
        "=https",
        "--silent",
        "--tlsv1.2",
        "--max-time",
        "15",
        "--max-filesize",
        "1048576",
        "--write-out",
        "\\n%{http_code}",
        &url,
    ]);
    let response = explain::run_bounded(cmd, input.as_bytes(), Duration::from_secs(16), LIMIT + 4)
        .map_err(|_| "provider request failed or exceeded its limit")?;
    if response.code != Some(0) {
        return Err("provider transport unavailable");
    }
    let split = response
        .stdout
        .iter()
        .rposition(|&b| b == b'\n')
        .ok_or("invalid HTTP response")?;
    match &response.stdout[split + 1..] {
        b"200" => summary(&response.stdout[..split], date),
        b"401" | b"403" => {
            Err("access denied: check the management key and Activity read permission")
        }
        b"429" => Err("provider rate limit reached"),
        _ => Err("provider request unsuccessful"),
    }
}

fn summary(body: &[u8], date: &str) -> Result<Value, &'static str> {
    let data: Value = serde_json::from_slice(body).map_err(|_| "invalid activity response")?;
    let rows = data["data"].as_array().ok_or("missing activity data")?;
    let mut requests = 0u64;
    let mut usage = 0.0;
    for row in rows {
        let count = row["requests"].as_u64().ok_or("invalid request count")?;
        requests = requests.checked_add(count).ok_or("invalid request total")?;
        let cost = row["usage"].as_f64().ok_or("invalid usage")?;
        if cost < 0.0 {
            return Err("invalid usage");
        }
        usage += cost;
    }
    if !usage.is_finite() {
        return Err("invalid usage total");
    }
    Ok(json!({"provider":"openrouter","utc_date":date,"requests":requests,"usage_usd":usage}))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn activity_output_contains_only_aggregate_fields() {
        let rows =
            br#"{"data":[{"requests":3,"usage":0.25,"key":"private"},{"requests":2,"usage":0.5}]}"#;
        assert_eq!(
            summary(rows, "2026-12-14").unwrap(),
            json!({"provider":"openrouter","utc_date":"2026-12-14","requests":5,"usage_usd":0.75})
        );
        assert!(summary(br#"{"data":[{"usage":0}]}"#, "2026-12-14").is_err());
        assert!(summary(br#"{"data":[]}"#, "2026-12-14").is_ok());
    }
}
