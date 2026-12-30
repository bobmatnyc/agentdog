//! `GET /v1/sample`: the last minute of this host as one JSON object.
//!
//! Why: the console that reads it rejects a reading with a missing or wrong field, so a
//! value that could not be read must not be sent as a number.
//! What: [`render`] writes the reading, or names the first required field that is missing
//! and the reason. Numbers are rounded to two decimals; byte and token counts are whole.
//! Test: `src/collector/tests/sample.rs`, which holds the field rules.
// #97: docs/agent/collector.md#v1sample is the contract.

use std::fmt::Write as _;

use super::inference::View;
use super::rates::{Point, Ring};
use crate::json::push_string;

/// Seconds the reading covers.
const WINDOW: f64 = 60.0;
/// A newest point older than this is not sent.
pub const STALE: f64 = 15.0;
/// Programs in the reading; the entry [`UNSEEN`] comes on top.
const APPS: usize = 5;
pub const UNSEEN: &str = "not visible to this user";
/// Room for rounding, so the first of 12 points is not lost.
const SLACK: f64 = 1.0;

/// Name and value of one series of `history`.
type Series = (&'static str, fn(&Point) -> Option<f64>);

/// Why there is no reading.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Missing {
    pub field: &'static str,
    pub reason: &'static str,
}

impl Missing {
    pub fn json(self) -> String {
        format!(
            "{{\"error\":\"unavailable\",\"field\":\"{}\",\"reason\":\"{}\"}}",
            self.field, self.reason
        )
    }
}

/// Appends `v` with at most two decimals. A value above 0 never reads 0.
fn num(out: &mut String, v: f64) {
    if !v.is_finite() {
        out.push_str("null");
        return;
    }
    let v = if v > 0.0 { v.max(0.01) } else { v };
    let start = out.len();
    let _ = write!(out, "{v:.2}");
    let end = out.trim_end_matches('0').trim_end_matches('.').len();
    out.truncate(end.max(start + 1));
    if &out[start..] == "-0" {
        out.replace_range(start.., "0");
    }
}

fn maybe(out: &mut String, v: Option<f64>) {
    match v {
        Some(v) => num(out, v),
        None => out.push_str("null"),
    }
}

/// Appends `[a,b,…]` with `f` for each item.
fn list<T>(
    out: &mut String,
    items: impl IntoIterator<Item = T>,
    mut f: impl FnMut(&mut String, T),
) {
    out.push('[');
    for (i, item) in items.into_iter().enumerate() {
        if i > 0 {
            out.push(',');
        }
        f(out, item);
    }
    out.push(']');
}

fn key(out: &mut String, name: &str) {
    if !out.ends_with('{') {
        out.push(',');
    }
    push_string(out, name);
    out.push(':');
}

/// The load of program `name` in one point: 0 when it did not run or used nothing, and
/// `None` when the point kept only larger ones.
fn load(p: &Point, name: &str) -> Option<f64> {
    if name == UNSEEN {
        return Some(p.unseen);
    }
    let found = p.apps.iter().find(|(n, _)| &**n == name).map(|a| a.1);
    found.or((p.apps.len() < super::apps::KEPT).then_some(0.0))
}

/// The reading at time `now`, on the clock of the points.
pub fn render(ring: &Ring, ai: &View, host: &str, now: f64) -> Result<String, Missing> {
    let missing = |field, reason| Missing { field, reason };
    let raw = ring.last().ok_or(missing("history", "starting"))?;
    raw.cpu.map_err(|r| missing("cpu", r.as_str()))?;
    let [capacity, available] = raw.memory.map_err(|r| missing("ram", r.as_str()))?;
    let [used, free] = raw
        .volume
        .map_err(|r| missing("disk_percent", r.as_str()))?;
    let last = ring.points.back().ok_or(missing("history", "starting"))?;
    let age = (now - last.at).max(0.0);
    if age > STALE {
        return Err(missing("history", "stale"));
    }
    let points: Vec<&Point> = ring
        .points
        .iter()
        .filter(|p| p.at > last.at - WINDOW + SLACK)
        .collect();

    let mut s = String::with_capacity(8 * 1024);
    let _ = write!(s, "{{\"now\":{:.3},\"age\":{age:.3}", last.at);
    key(&mut s, "host");
    push_string(&mut s, host);
    key(&mut s, "history");
    s.push('{');
    key(&mut s, "time");
    list(&mut s, &points, |s, p| num(s, p.at - last.at));
    let series: [Series; 9] = [
        ("cpu", |p| Some(p.cpu)),
        ("gpu", |p| p.gpu),
        ("ram", |p| p.ram),
        ("rx", |p| p.rates[0]),
        ("tx", |p| p.rates[1]),
        ("read", |p| p.rates[2]),
        ("write", |p| p.rates[3]),
        ("tokens_in", |p| p.tokens[0]),
        ("tokens_out", |p| p.tokens[1]),
    ];
    for (name, get) in series {
        key(&mut s, name);
        list(&mut s, &points, |s, p| maybe(s, get(p)));
    }
    s.push('}');
    key(&mut s, "core_history");
    list(&mut s, &points, |s, p| list(s, &p.cores, |s, v| num(s, *v)));
    key(&mut s, "core_load");
    list(&mut s, &last.cores, |s, v| num(s, *v));
    let _ = write!(s, ",\"cores\":{}", last.cores.len());
    key(&mut s, "cpu");
    num(&mut s, last.cpu);
    key(&mut s, "ram");
    num(&mut s, super::rates::ram([capacity, available]));
    key(&mut s, "gpu");
    maybe(&mut s, last.gpu);
    let _ = write!(
        s,
        ",\"available\":{available},\"capacity\":{capacity},\"free\":{free}"
    );
    key(&mut s, "disk_percent");
    num(&mut s, super::rates::share([used, free]));

    apps(&mut s, &points, last);
    inference(&mut s, ai, last.at);
    // This collector judges nothing: no events, no flags, and no baseline to wait for.
    // It does not ask model servers, so the loaded models are not known.
    s.push_str(",\"events\":[],\"flags\":[],\"baseline_ready\":true,\"loaded_models\":null}");
    Ok(s)
}

fn apps(s: &mut String, points: &[&Point], last: &Point) {
    let mut top: Vec<(&str, f64)> = last
        .apps
        .iter()
        .take(APPS)
        .map(|(n, v)| (&**n, *v))
        .collect();
    top.push((UNSEEN, last.unseen));
    top.sort_by(|a, b| b.1.total_cmp(&a.1));
    key(s, "apps");
    list(s, &top, |s, (name, v)| {
        s.push('[');
        push_string(s, name);
        s.push(',');
        num(s, *v);
        s.push(']');
    });
    key(s, "app_trends");
    s.push('{');
    for (name, _) in &top {
        key(s, name);
        list(s, points, |s, p| {
            list(s, [Some(p.at - last.at), load(p, name)], maybe);
        });
    }
    s.push('}');
    key(s, "app_peaks");
    s.push('{');
    for (name, _) in &top {
        key(s, name);
        let peak = points.iter().filter_map(|p| load(p, name));
        num(s, peak.fold(0.0, f64::max));
    }
    s.push('}');
}

fn inference(s: &mut String, ai: &View, now: f64) {
    key(s, "ai_events");
    let recent = ai.events.iter().filter(|e| e.0 > now - WINDOW + SLACK);
    list(s, recent, |s, (at, client, [input, output])| {
        let _ = write!(s, "[{at:.3},\"{client}\",{input},{output}]");
    });
    key(s, "model_receipts");
    // The reader takes no null for input and output, so a request without them is left
    // out; `/metrics` counts it as one without usage.
    let known = ai.receipts.iter().filter(|r| r.usage.known);
    list(s, known, |s, r| {
        let u = &r.usage;
        let _ = write!(s, "[{:.3},\"{}\",{},{},", r.at, r.client, u.input, u.output);
        match &r.model {
            Some(m) => push_string(s, m),
            None => s.push_str("null"),
        }
        for n in [u.cache_read, u.cache_write] {
            match n {
                Some(n) => {
                    let _ = write!(s, ",{n}");
                }
                None => s.push_str(",null"),
            }
        }
        s.push(']');
    });
    key(s, "sources");
    let found = ai.states.iter().filter(|(_, state)| state.is_ok());
    list(s, found, |s, (client, _)| {
        push_string(s, super::inference::client_name(*client));
    });
}
