//! `/metrics` through a small strict reader of the text format. See #97

use std::collections::{BTreeMap, BTreeSet};

use super::super::inference::{Counts, Series, View};
use super::super::metrics::render;
use super::super::rates::Ring;
use super::super::raw::Raw;
use super::{extra, look, ring};
use crate::health::Reason;
use crate::models::live::Client;

type Labels = Vec<(String, String)>;

fn name_ok(s: &str) -> bool {
    !s.is_empty()
        && !s.starts_with(|c: char| c.is_ascii_digit())
        && s.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
}

/// `name{a="b",…} value`; panics on anything else.
fn sample(line: &str) -> (String, Labels, f64) {
    let end = line.find(['{', ' ']).expect(line);
    let (name, mut rest) = line.split_at(end);
    assert!(name_ok(name), "{line}");
    let mut labels = Vec::new();
    if let Some(inner) = rest.strip_prefix('{') {
        rest = inner;
        loop {
            let (key, after) = rest.split_once("=\"").expect(line);
            assert!(name_ok(key), "{line}");
            let mut value = String::new();
            let mut chars = after.char_indices();
            let close = loop {
                match chars.next().expect(line) {
                    (_, '\\') => value.push(match chars.next().expect(line).1 {
                        'n' => '\n',
                        c @ ('\\' | '"') => c,
                        _ => panic!("{line}"),
                    }),
                    (i, '"') => break i,
                    (_, c) => value.push(c),
                }
            };
            labels.push((key.to_string(), value));
            rest = &after[close + 1..];
            match rest.strip_prefix(',') {
                Some(more) => rest = more,
                None => break,
            }
        }
        rest = rest.strip_prefix('}').expect(line);
    }
    let value: f64 = rest.strip_prefix(' ').expect(line).parse().expect(line);
    assert!(value.is_finite(), "{line}");
    (name.to_string(), labels, value)
}

/// Every sample by name and labels. Each family has one `HELP`, then one `TYPE`, then its
/// samples in one group, and no series comes twice.
pub fn read(page: &str) -> BTreeMap<(String, Labels), f64> {
    assert!(page.ends_with('\n'));
    let (mut out, mut seen) = (BTreeMap::new(), BTreeSet::new());
    let (mut family, mut kind) = (String::new(), String::new());
    let mut lines = page.lines();
    while let Some(line) = lines.next() {
        if let Some(help) = line.strip_prefix("# HELP ") {
            let (name, _) = help.split_once(' ').expect(line);
            assert!(seen.insert(name.to_string()), "twice: {name}");
            let rest = lines.next().unwrap().strip_prefix("# TYPE ").expect(line);
            let (typed, k) = rest.split_once(' ').expect(line);
            assert_eq!(typed, name);
            assert!(["counter", "gauge"].contains(&k), "{rest}");
            (family, kind) = (name.to_string(), k.to_string());
            continue;
        }
        let (name, labels, value) = sample(line);
        assert_eq!(name, family, "{line}");
        assert_eq!(name.ends_with("_total"), kind == "counter", "{line}");
        assert!(out.insert((name, labels), value).is_none(), "twice: {line}");
    }
    out
}

fn labels(l: &[(&str, &str)]) -> Labels {
    l.iter()
        .map(|(k, v)| (k.to_string(), v.to_string()))
        .collect()
}

fn view(model: &str) -> View {
    let mut v = View::default();
    v.states[0] = (Client::Claude, Ok(()));
    let series = Series {
        client: "Claude",
        provider: "anthropic",
        model: model.to_string(),
    };
    let counts = Counts {
        requests: 3,
        input: 9_007_199_254_740_991,
        output: 7,
        ..Counts::default()
    };
    v.counts.insert(series, counts);
    v.errors.insert("rate_limit", 2);
    v
}

#[test]
fn the_page_parses_and_holds_the_values() {
    let odd = "a\"b\\c\nd";
    let page = render(&ring(4, 2), &view(odd), 1.7e9, 1021.0);
    let all = read(&page);
    let get = |name: &str, l: &[(&str, &str)]| {
        let key = (name.to_string(), labels(l));
        *all.get(&key)
            .unwrap_or_else(|| panic!("{key:?} in\n{page}"))
    };
    assert_eq!(get("process_start_time_seconds", &[]), 1.7e9);
    let core = [("cpu_logical_number", "1"), ("cpu_mode", "idle")];
    assert!((get("system_cpu_time_seconds_total", &core) - 11.25).abs() < 1e-9);
    assert_eq!(get("agentdog_system_cpu_utilization_ratio", &[]), 0.25);
    assert_eq!(get("agentdog_system_load_average_1m", &[]), 1.5);
    let receive = [("network_io_direction", "receive")];
    assert_eq!(get("system_network_io_bytes_total", &receive), 15_000.0);
    assert_eq!(
        get(
            "system_disk_io_bytes_total",
            &[("disk_io_direction", "write")]
        ),
        60_000.0
    );
    assert_eq!(get("hw_gpu_utilization_ratio", &[]), 0.12);
    let app = [("process_executable_name", "builder")];
    assert_eq!(get("agentdog_app_cpu_utilization_ratio", &app), 0.4);
    let model = [
        ("agentdog_client", "Claude"),
        ("gen_ai_provider_name", "anthropic"),
        ("gen_ai_request_model", odd),
    ];
    assert_eq!(get("agentdog_gen_ai_requests_total", &model), 3.0);
    // Counters are whole and exact in the text, however large.
    assert!(page.contains(" 9007199254740991\n"));
    let error = [("agentdog_client", "Claude"), ("error_type", "rate_limit")];
    assert_eq!(get("agentdog_gen_ai_errors_total", &error), 2.0);
    let slow = [
        ("metric", "gen_ai_client_inference_duration_seconds"),
        ("state", "unsupported"),
    ];
    assert_eq!(get("agentdog_metric_state", &slow), 1.0);
    // Every family but the state itself has exactly one state.
    let states: Vec<&String> = all
        .keys()
        .filter(|(n, _)| n == "agentdog_metric_state")
        .map(|(_, l)| &l[0].1)
        .collect();
    let families: BTreeSet<&String> = all.keys().map(|(n, _)| n).collect();
    assert_eq!(states.iter().collect::<BTreeSet<_>>().len(), states.len());
    for f in families {
        assert!(f == "agentdog_metric_state" || states.contains(&f), "{f}");
    }
}

#[test]
fn what_cannot_be_read_is_a_state_and_no_value() {
    let mut r = Ring::default();
    for n in 1..=2 {
        let raw = Raw {
            memory: Err(Reason::ReadError),
            net: Err(Reason::PermissionDenied),
            gpu: Err(Reason::Unsupported),
            ..look(n, 1)
        };
        r.take(raw, extra(), 64);
    }
    let all = read(&render(&r, &View::default(), 1.0, 1011.0));
    for (metric, state) in [
        ("system_memory_limit_bytes", "read_error"),
        ("system_network_io_bytes_total", "permission_denied"),
        ("hw_gpu_utilization_ratio", "unsupported"),
        (
            "gen_ai_client_inference_usage_input_tokens_total",
            "unsupported",
        ),
        ("system_disk_io_bytes_total", "supported"),
    ] {
        let key = labels(&[("metric", metric), ("state", state)]);
        assert!(
            all.contains_key(&("agentdog_metric_state".into(), key)),
            "{metric}"
        );
        let has = all.keys().any(|(n, _)| n == metric);
        assert_eq!(has, state == "supported", "{metric}");
    }
}

#[test]
fn the_page_is_bounded() {
    let mut e = extra();
    e.apps = (0..500)
        .map(|n| (std::sync::Arc::from(format!("p{n}")), 1.0))
        .collect();
    let mut r = Ring::default();
    r.take(look(1, 1024), extra(), 64);
    r.take(look(2, 1024), e, 64);
    assert!(read(&render(&r, &View::default(), 1.0, 1011.0)).len() < 1200);
}

/// Before the first look, and when the looks have stopped, each family has its state and
/// none that comes from a look has a value.
#[test]
fn no_value_without_a_present_look() {
    let named = |page: &str| -> BTreeSet<String> {
        let all = read(page);
        let states = all.keys().filter(|(n, _)| n == "agentdog_metric_state");
        states.map(|(_, l)| l[0].1.clone()).collect()
    };
    let (r, v) = (ring(4, 2), view("m"));
    let fresh = render(&r, &v, 1.0, 1035.0);
    assert!(fresh.contains("\nsystem_memory_limit_bytes "));
    let empty = Ring::default();
    let cases = [
        (render(&empty, &View::default(), 1.0, 3.0), "starting"),
        (render(&r, &v, 1.0, 1035.5), "stale"),
    ];
    for (page, state) in &cases {
        assert_eq!(named(page), named(&fresh), "{state}");
        let mut with_value = BTreeSet::new();
        for (name, labels) in read(page).into_keys() {
            if name != "agentdog_metric_state" {
                with_value.insert(name);
            } else if labels[1].1 != "supported" {
                assert_eq!(labels[1].1, *state, "{labels:?}");
            }
        }
        with_value.remove("agentdog_collector_sample_age_seconds");
        assert_eq!(
            with_value.into_iter().collect::<Vec<_>>(),
            ["process_start_time_seconds"]
        );
    }
}
