//! The field rules a reader of `/v1/sample` applies, and what the answer must hold.
// See #97

use std::sync::Arc;

use serde_json::{Value, json};

use super::super::inference::{Receipt, View};
use super::super::rates::Ring;
use super::super::sample::{Missing, UNSEEN, render};
use super::{extra, look, ring};
use crate::health::Reason;
use crate::models::live::{Client, Usage};

const SERIES: [&str; 9] = [
    "cpu",
    "gpu",
    "ram",
    "rx",
    "tx",
    "read",
    "write",
    "tokens_in",
    "tokens_out",
];

fn number(v: &Value) -> bool {
    v.as_f64().is_some_and(|n| n.abs() < 1e18)
}

fn natural(v: &Value) -> bool {
    number(v) && v.as_f64() >= Some(0.0)
}

fn maybe(v: &Value) -> bool {
    v.is_null() || natural(v)
}

fn text(v: &Value) -> bool {
    v.as_str().is_some_and(|s| s.len() < 2000)
}

/// Every item of a list satisfies `ok`.
fn all(v: &Value, ok: impl Fn(&Value) -> bool) -> bool {
    v.as_array().is_some_and(|a| a.iter().all(ok))
}

/// The first field that breaks a rule. A missing key reads as null.
pub fn problem(d: &Value) -> Option<String> {
    let h = &d["history"];
    let times = h["time"].as_array().cloned().unwrap_or_default();
    let t: Vec<f64> = times.iter().filter_map(Value::as_f64).collect();
    let last = t.last().copied().unwrap_or(f64::NAN);
    let rising = t.windows(2).all(|w| w[0] <= w[1]);
    if t.len() != times.len() || t.len() > 1000 || !rising || !(last > -5.0 && last < 1.0) {
        return Some("time".into());
    }
    for name in SERIES {
        let same = h[name].as_array().map(Vec::len) == Some(t.len());
        if !same || !all(&h[name], maybe) {
            return Some(name.into());
        }
    }
    let pair = |v: &Value| text(&v[0]) && natural(&v[1]);
    let receipt = |v: &Value| {
        number(&v[0])
            && text(&v[1])
            && natural(&v[2])
            && natural(&v[3])
            && (v[4].is_null() || text(&v[4]))
            && maybe(&v[5])
            && maybe(&v[6])
    };
    let request = |v: &Value| number(&v[0]) && text(&v[1]) && natural(&v[2]) && natural(&v[3]);
    let cores = d["cores"].as_u64().is_some_and(|n| (1..=4096).contains(&n));
    let table =
        |v: &Value, ok: &dyn Fn(&Value) -> bool| v.as_object().is_some_and(|o| o.values().all(ok));
    let trend = |v: &Value| all(v, |p| number(&p[0]) && maybe(&p[1]));
    let checks = [
        ("now", number(&d["now"])),
        ("cpu", natural(&d["cpu"])),
        ("ram", natural(&d["ram"])),
        ("available", natural(&d["available"])),
        ("free", natural(&d["free"])),
        ("disk_percent", natural(&d["disk_percent"])),
        ("capacity", d["capacity"].as_f64() > Some(0.0)),
        ("cores", cores),
        ("gpu", d.get("gpu").is_some_and(maybe)),
        ("core_history", all(&d["core_history"], |r| all(r, natural))),
        ("apps", all(&d["apps"], pair)),
        ("app_peaks", table(&d["app_peaks"], &natural)),
        ("events", d["events"].is_array()),
        ("ai_events", all(&d["ai_events"], request)),
        ("model_receipts", all(&d["model_receipts"], receipt)),
        ("sources", all(&d["sources"], text)),
        ("flags", d["flags"].is_array()),
        ("baseline_ready", d["baseline_ready"].is_boolean()),
        ("app_trends", table(&d["app_trends"], &trend)),
    ];
    let bad = checks.iter().find(|(_, ok)| !ok);
    bad.map(|(name, _)| name.to_string())
}

fn view() -> View {
    let mut v = View::default();
    v.states[0] = (Client::Claude, Ok(()));
    v.events.push_back((1110.0, "Claude", [1000, 50]));
    v.receipts.push_back(Receipt {
        at: 1110.0,
        client: "Claude",
        model: Some("fixture-model".into()),
        usage: Usage {
            input: 1000,
            output: 50,
            cache_read: Some(900),
            cache_write: None,
            known: true,
        },
        key: Some(1),
    });
    v
}

fn body(r: &Ring) -> String {
    let now = r.last().unwrap().clock.at + 2.0;
    render(r, &view(), "fixture", now).unwrap()
}

fn parsed(r: &Ring) -> Value {
    serde_json::from_str(&body(r)).unwrap()
}

#[test]
fn a_full_reading_satisfies_every_rule() {
    let d = parsed(&ring(24, 4));
    assert_eq!(problem(&d), None, "{d}");
    let times: Vec<i64> = (0..12).map(|n| -55 + 5 * n).collect();
    assert_eq!(d["history"]["time"], json!(times));
    assert_eq!((&d["now"], &d["age"]), (&json!(1120.0), &json!(2.0)));
    assert_eq!(
        (&d["cpu"], &d["ram"], &d["gpu"]),
        (&json!(25), &json!(75), &json!(12))
    );
    assert_eq!((&d["free"], &d["disk_percent"]), (&json!(100), &json!(75)));
    assert_eq!(d["core_load"], json!([25, 25, 25, 25]));
    assert_eq!(d["history"]["rx"][11], 1000);
    assert_eq!(
        d["apps"],
        json!([[UNSEEN, 55], ["builder", 40], ["editor", 5]])
    );
    assert_eq!(d["app_trends"]["builder"][0], json!([-55, 40]));
    assert_eq!(d["app_peaks"]["editor"], 5);
    assert_eq!(d["sources"], json!(["Claude"]));
    assert_eq!(
        d["model_receipts"],
        json!([[1110.0, "Claude", 1000, 50, "fixture-model", 900, null]])
    );
}

/// The rules themselves can fail: each required field, taken out once, is named.
#[test]
fn each_missing_field_is_noticed() {
    let whole = parsed(&ring(24, 2));
    for name in [
        "now",
        "cpu",
        "ram",
        "available",
        "free",
        "disk_percent",
        "capacity",
        "cores",
        "gpu",
        "core_history",
        "apps",
        "app_peaks",
        "events",
        "ai_events",
        "model_receipts",
        "sources",
        "flags",
        "baseline_ready",
        "app_trends",
    ] {
        let mut d = whole.clone();
        d.as_object_mut().unwrap().remove(name).expect(name);
        assert_eq!(problem(&d).as_deref(), Some(name));
    }
    for name in SERIES.into_iter().chain(["time"]) {
        let mut d = whole.clone();
        d["history"]
            .as_object_mut()
            .unwrap()
            .remove(name)
            .expect(name);
        assert_eq!(problem(&d).as_deref(), Some(name));
    }
}

#[test]
fn no_reading_without_a_required_value() {
    let denied = Err(Reason::PermissionDenied);
    let refused = |r: &Ring, now: f64| render(r, &View::default(), "h", now).unwrap_err();
    let missing = |field, reason| Missing { field, reason };
    assert_eq!(
        refused(&Ring::default(), 0.0),
        missing("history", "starting")
    );
    assert_eq!(refused(&ring(1, 2), 1005.0), missing("history", "starting"));
    let r = ring(3, 2);
    assert!(render(&r, &View::default(), "h", 1030.0).is_ok());
    assert_eq!(refused(&r, 1030.5), missing("history", "stale"));

    for field in ["cpu", "ram", "disk_percent"] {
        let mut r = ring(3, 2);
        let mut raw = look(4, 2);
        match field {
            "cpu" => raw.cpu = Err(Reason::PermissionDenied),
            "ram" => raw.memory = Err(Reason::PermissionDenied),
            _ => raw.volume = Err(Reason::PermissionDenied),
        }
        r.take(raw, extra(), 64);
        let m = refused(&r, 1020.0);
        assert_eq!(m, missing(field, "permission_denied"));
        let v: Value = serde_json::from_str(&m.json()).unwrap();
        assert_eq!(
            (&v["field"], &v["reason"]),
            (&json!(field), &json!("permission_denied"))
        );
    }
    // Null is allowed for a series and for the GPU, so those do not stop the reading.
    let mut r = ring(3, 2);
    let mut raw = look(4, 2);
    (raw.net, raw.io, raw.gpu) = (denied, denied, Err(Reason::Unsupported));
    r.take(raw, extra(), 64);
    let d: Value =
        serde_json::from_str(&render(&r, &View::default(), "h", 1020.0).unwrap()).unwrap();
    assert_eq!(problem(&d), None);
    assert!(d["gpu"].is_null() && d["history"]["rx"][2].is_null());
}

#[test]
fn numbers_are_short_and_small_ones_do_not_vanish() {
    let mut r = Ring::default();
    for n in 1..=3 {
        let mut raw = look(n, 1);
        raw.gpu = Ok(0.0004);
        raw.ticks = vec![[100 * n, 0, 23 * n, 377 * n + n % 2]];
        let mut e = extra();
        e.apps = vec![(Arc::from("tiny"), 0.001)];
        r.take(raw, e, 64);
    }
    let text = body(&r);
    let d: Value = serde_json::from_str(&text).unwrap();
    assert_eq!(
        (&d["gpu"], &d["app_peaks"]["tiny"]),
        (&json!(0.01), &json!(0.01))
    );
    assert!(!text.contains(char::is_whitespace) || !text.contains(": "));
    for (i, _) in text.match_indices('.') {
        let digits = text[i + 1..].bytes().take_while(u8::is_ascii_digit).count();
        // Only the times of `now`, `age` and the requests have three.
        assert!(
            digits <= 3,
            "{}",
            &text[i.saturating_sub(9)..i + digits + 1]
        );
    }
    assert!(d["cpu"].to_string().len() <= 5, "{}", d["cpu"]);
}

/// A full reading of a host with 16 busy cores, 5 programs and 2 agent requests a minute.
///
/// The bound: 12 points of 16 cores and 9 series with at most 6 characters and a comma
/// (`99.99,`), the series of bytes with up to 13; 6 programs with 12 pairs of at most 14
/// (`[-55,100.25],`) plus their names twice; 1 KiB for the rest. That is about
/// 1,350 + 1,000 + 1,300 + 1,024 = 4.7 KB. 5 KiB therefore holds for any values of that
/// host, and a field that is sent twice or without rounding breaks it.
#[test]
fn a_full_reading_is_small() {
    let mut r = Ring::default();
    let names = ["compiler", "indexer", "browser", "editor", "terminal"];
    for n in 1..=24u64 {
        let mut raw = look(n, 16);
        for (i, t) in raw.ticks.iter_mut().enumerate() {
            let i = i as u64;
            *t = [171 * n + i * n, 0, 37 * n, 211 * n + (n * n + i) % 7];
        }
        raw.nics[0].bytes = [123_456_789 * n * n, 98_765_432 * n * n];
        raw.disks[0].bytes = [223_456_789 * n * n, 298_765_432 * n * n];
        raw.memory = Ok([(64 << 30) + 1, (16 << 30) + 12_345 * n]);
        let mut e = extra();
        e.apps = names
            .iter()
            .enumerate()
            .map(|(i, &s)| (Arc::from(s), 101.237 - i as f64 * 7.111 - n as f64 / 7.0))
            .collect();
        e.tokens = Some([123_457 * n, 3331 * n]);
        r.take(raw, e, 64);
    }
    let mut ai = view();
    ai.receipts.push_back(ai.receipts[0].clone());
    ai.events.push_back(ai.events[0]);
    let text = render(&r, &ai, "fixture", 1121.0).unwrap();
    assert_eq!(problem(&serde_json::from_str(&text).unwrap()), None);
    assert!(text.len() < 5 * 1024, "{} bytes", text.len());
    assert!(text.len() > 2 * 1024, "{} bytes", text.len());
}
