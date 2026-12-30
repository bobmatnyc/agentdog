//! `GET /metrics`: Prometheus text format 0.0.4.
//!
//! Why: names follow the OpenTelemetry semantic conventions (system v1.46.0, generative
//! AI v0.1.0) in their Prometheus spelling, so that a later OTLP export has the same
//! ones. What has no standard name begins with `agentdog_`.
//! What: counters run from the start of this process, which `process_start_time_seconds`
//! gives. A family that cannot be read is left out, and `agentdog_metric_state` names
//! every family with its state.
//! Test: `src/collector/tests/metrics.rs`.
// #97: docs/agent/collector.md#metrics is the contract.

use std::fmt::Write as _;

use super::inference::{Counts, View, client_name};
use super::rates::{Ring, ram, share};
use super::raw::{CORES, MODES, Raw};
use super::sample::{STALE, UNSEEN};
use crate::health::Reason;
use crate::models::live::Client;

/// Most cores with a series of their own.
const CORE_SERIES: usize = 256;
/// Most programs with a series of their own.
const APP_SERIES: usize = 20;

/// The reason is a [`Reason`], or `starting` or `stale` as in `/v1/sample`.
type State = Result<(), &'static str>;
/// Name, help text and value of a counter kept per client, provider and model.
type Family = (&'static str, &'static str, fn(&Counts) -> Option<u64>);

struct Page {
    out: String,
    states: Vec<(&'static str, State)>,
    /// `Err` while there is no present look, so nothing that comes from one is given.
    present: State,
}

/// Appends `v` with `\`, `"` and line feed escaped, as the format asks.
fn label(out: &mut String, name: &str, v: &str) {
    let _ = write!(out, "{name}=\"");
    for c in v.chars() {
        match c {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\n' => out.push_str("\\n"),
            c => out.push(c),
        }
    }
    out.push('"');
}

impl Page {
    /// Starts one family: its state, and with a value also `HELP` and `TYPE`.
    fn family(&mut self, name: &'static str, kind: &str, help: &str, state: State) -> bool {
        let state = self.present.and(state);
        self.states.push((name, state));
        if state.is_ok() {
            let _ = writeln!(self.out, "# HELP {name} {help}\n# TYPE {name} {kind}");
        }
        state.is_ok()
    }

    /// Gives the family just started this state instead: its values are a lower bound.
    fn at_least(&mut self, state: State) {
        if let (Some(last), Err(_)) = (self.states.last_mut(), state) {
            last.1 = state;
        }
    }

    fn line(&mut self, name: &str, labels: &[(&str, &str)], v: impl std::fmt::Display) {
        self.out.push_str(name);
        for (i, (k, value)) in labels.iter().enumerate() {
            self.out.push(if i == 0 { '{' } else { ',' });
            label(&mut self.out, k, value);
        }
        if !labels.is_empty() {
            self.out.push('}');
        }
        let _ = writeln!(self.out, " {v}");
    }

    fn one(&mut self, name: &'static str, help: &str, v: Result<f64, &'static str>) {
        if self.family(name, "gauge", help, v.map(|_| ())) {
            self.line(name, &[], v.unwrap_or_default());
        }
    }
}

/// The page at time `now`, on the clock of the points. `started` is the wall-clock time
/// of the start in seconds.
pub fn render(ring: &Ring, ai: &View, started: f64, now: f64) -> String {
    let mut p = Page {
        out: String::with_capacity(16 * 1024),
        states: Vec::new(),
        present: Ok(()),
    };
    p.one(
        "process_start_time_seconds",
        "Start of this process; every counter here runs from then.",
        Ok(started),
    );
    p.one(
        "agentdog_collector_sample_age_seconds",
        "Age of the newest complete interval.",
        ring.points
            .back()
            .map(|l| (now - l.at).max(0.0))
            .ok_or("starting"),
    );
    p.present = match ring.last() {
        None => Err("starting"),
        Some(raw) if now - raw.clock.at > STALE => Err("stale"),
        Some(_) => Ok(()),
    };
    host(&mut p, ring, now);
    inference(&mut p, ai);
    own(&mut p, ring, ai);
    p.present = Ok(());
    let name = "agentdog_metric_state";
    let help = "1 for the present state of each metric family.";
    p.family(name, "gauge", help, Ok(()));
    p.states.pop();
    for (metric, state) in std::mem::take(&mut p.states) {
        let state = state.err().unwrap_or("supported");
        p.line(name, &[("metric", metric), ("state", state)], 1);
    }
    p.out
}

/// The newest point, unless it is too old to pass for the present.
fn host(p: &mut Page, ring: &Ring, now: f64) {
    // Before the first look every family still has its state.
    let none = Raw::default();
    let raw = ring.last().unwrap_or(&none);
    let last = ring.points.back().filter(|l| now - l.at <= STALE);
    // Between the first look and the first interval, a rate is not there yet.
    let late = if ring.points.is_empty() {
        "starting"
    } else {
        "stale"
    };
    let cpu = raw.cpu.map_err(Reason::as_str);
    let formed = cpu.and(last.map(|_| ()).ok_or(late));

    let name = "system_cpu_time_seconds_total";
    if p.family(name, "counter", "CPU time per core and mode.", cpu) {
        for (i, core) in ring.cpu_seconds.iter().take(CORE_SERIES).enumerate() {
            let core_name = i.to_string();
            for (mode, v) in MODES.iter().zip(core) {
                let labels = [("cpu_logical_number", &*core_name), ("cpu_mode", *mode)];
                p.line(name, &labels, v);
            }
        }
    }
    p.one(
        "agentdog_system_cpu_utilization_ratio",
        "Share of all cores in use over the last interval.",
        formed.map(|()| last.map_or(0.0, |l| l.cpu / 100.0)),
    );
    p.one(
        "system_cpu_logical_count",
        "Logical cores.",
        cpu.map(|()| raw.ticks.len().min(CORES) as f64),
    );
    for (i, name) in [
        "agentdog_system_load_average_1m",
        "agentdog_system_load_average_5m",
        "agentdog_system_load_average_15m",
    ]
    .into_iter()
    .enumerate()
    {
        p.one(
            name,
            "Load average.",
            raw.load.map(|l| l[i]).map_err(Reason::as_str),
        );
    }
    let memory = raw.memory.map_err(Reason::as_str);
    p.one(
        "system_memory_limit_bytes",
        "Total memory.",
        memory.map(|m| m[0] as f64),
    );
    p.one(
        "agentdog_system_memory_available_bytes",
        "Memory that programs can take without swapping.",
        memory.map(|m| m[1] as f64),
    );
    p.one(
        "agentdog_system_memory_utilization_ratio",
        "Share of memory that is not available.",
        memory.map(|m| ram(m) / 100.0),
    );
    let volume = raw.volume.map_err(Reason::as_str);
    let name = "system_filesystem_usage_bytes";
    if p.family(
        name,
        "gauge",
        "Space of the main volume.",
        volume.map(|_| ()),
    ) {
        let v = volume.unwrap_or_default();
        p.line(name, &[("system_filesystem_state", "used")], v[0]);
        p.line(name, &[("system_filesystem_state", "free")], v[1]);
    }
    p.one(
        "system_filesystem_utilization_ratio",
        "Share of the main volume in use.",
        volume.map(|v| share(v) / 100.0),
    );
    let pairs = [
        (
            "system_disk_io_bytes_total",
            "Bytes read from and written to the disks.",
            raw.io,
            [
                ("disk_io_direction", "read"),
                ("disk_io_direction", "write"),
            ],
            2,
        ),
        (
            "system_network_io_bytes_total",
            "Bytes over the hardware links; loopback, tunnels and bridges are left out.",
            raw.net,
            [
                ("network_io_direction", "receive"),
                ("network_io_direction", "transmit"),
            ],
            0,
        ),
    ];
    for (name, help, state, labels, at) in pairs {
        if p.family(name, "counter", help, state.map_err(Reason::as_str)) {
            for (i, l) in labels.into_iter().enumerate() {
                p.line(name, &[l], ring.totals[at + i]);
            }
        }
    }
    p.one(
        "system_uptime_seconds",
        "Time since boot.",
        raw.uptime.map_err(Reason::as_str),
    );
    p.one(
        "hw_gpu_utilization_ratio",
        "Share of the busiest GPU in use.",
        raw.gpu.map(|g| g / 100.0).map_err(Reason::as_str),
    );
    let name = "agentdog_app_cpu_utilization_ratio";
    let help = "CPU per program over the last interval; 1 is one core.";
    if p.family(name, "gauge", help, formed)
        && let Some(l) = last
    {
        for (app, v) in l.apps.iter().take(APP_SERIES) {
            p.line(name, &[("process_executable_name", &**app)], v / 100.0);
        }
        // The rest of the readable ones, so the sum over the series is the host's use.
        let rest = l.cores.iter().sum::<f64>()
            - l.unseen
            - l.apps.iter().take(APP_SERIES).map(|a| a.1).sum::<f64>();
        let rest = rest.max(0.0) / 100.0;
        p.line(name, &[("process_executable_name", "all others")], rest);
        let unseen = l.unseen / 100.0;
        p.line(name, &[("process_executable_name", UNSEEN)], unseen);
    }
}

fn inference(p: &mut Page, ai: &View) {
    // One log that can be read is enough for the family; each client's own state is in
    // `agentdog_inference_source_state`.
    let any = ai.states.iter().find(|(_, s)| s.is_ok());
    let state = any
        .or(ai.states.first())
        .map_or(Ok(()), |(_, s)| s.map_err(Reason::as_str));
    let families: [Family; 6] = [
        (
            "agentdog_gen_ai_requests_total",
            "Model requests in the logs of the agent clients.",
            |c| Some(c.requests),
        ),
        (
            "agentdog_gen_ai_requests_without_usage_total",
            "Requests whose first log line gave no token count.",
            |c| Some(c.without_usage),
        ),
        (
            "gen_ai_client_inference_usage_input_tokens_total",
            "Input tokens, those from the cache included.",
            |c| c.tokens(0),
        ),
        (
            "gen_ai_client_inference_usage_output_tokens_total",
            "Output tokens.",
            |c| c.tokens(1),
        ),
        (
            "agentdog_gen_ai_cache_read_input_tokens_total",
            "Input tokens read from the cache.",
            |c| c.tokens(2),
        ),
        (
            "agentdog_gen_ai_cache_creation_input_tokens_total",
            "Input tokens written to the cache.",
            |c| c.tokens(3),
        ),
    ];
    for (name, help, get) in families {
        if p.family(name, "counter", help, state) {
            p.at_least(ai.complete);
            for (s, c) in &ai.counts {
                // No request of this model gave this count: it is not known, not 0.
                let Some(n) = get(c) else { continue };
                let labels = [
                    ("agentdog_client", s.client),
                    ("gen_ai_provider_name", s.provider),
                    ("gen_ai_request_model", s.model.as_str()),
                ];
                p.line(name, &labels, n);
            }
        }
    }
    let name = "agentdog_gen_ai_errors_total";
    let claude = ai.states.iter().find(|(c, _)| *c == Client::Claude);
    let state = claude.map_or(Err(Reason::Unsupported), |(_, s)| *s);
    let state = state.map_err(Reason::as_str);
    let help = "API errors that the Claude log marks; the Codex log marks none.";
    if p.family(name, "counter", help, state) {
        p.at_least(ai.complete);
        for (kind, n) in &ai.errors {
            let labels = [
                ("agentdog_client", client_name(Client::Claude)),
                ("error_type", *kind),
            ];
            p.line(name, &labels, n);
        }
    }
    // Neither log holds how long a request took.
    let none = Err(Reason::Unsupported.as_str());
    p.family(
        "gen_ai_client_inference_duration_seconds",
        "histogram",
        "",
        none,
    );
    let name = "agentdog_inference_source_state";
    let help = "1 for the present state of each client's log folder.";
    if !p.family(name, "gauge", help, Ok(())) {
        return;
    }
    for (client, state) in ai.states {
        let state = state.map_or_else(Reason::as_str, |()| "supported");
        let labels = [("agentdog_client", client_name(client)), ("state", state)];
        p.line(name, &labels, 1);
    }
}

/// How far this collector itself is behind.
fn own(p: &mut Page, ring: &Ring, ai: &View) {
    p.one(
        "agentdog_collector_log_bytes_behind",
        "Bytes in the followed logs that are not read yet.",
        Ok(ai.behind as f64),
    );
    p.one(
        "agentdog_collector_log_search_complete",
        "1 when every log that was there at the start is found.",
        Ok(f64::from(u8::from(ai.searched))),
    );
    for (name, help, v) in [
        (
            "agentdog_collector_intervals_dropped_total",
            "Intervals without a point because of a sleep or a delay.",
            ring.gaps,
        ),
        (
            "agentdog_collector_log_lines_skipped_total",
            "Log lines that are too long or cannot be parsed.",
            ai.skipped_lines,
        ),
        (
            "agentdog_collector_log_files_skipped_total",
            "Times a log file was passed over because too many are followed.",
            ai.skipped_files,
        ),
        (
            "agentdog_collector_log_read_errors_total",
            "Failed reads of a log folder or a log file.",
            ai.read_errors,
        ),
        (
            "agentdog_collector_log_requests_too_old_total",
            "Requests and errors found too late to tell from a copy, and not counted.",
            ai.too_old,
        ),
    ] {
        if p.family(name, "counter", help, Ok(())) {
            p.line(name, &[], v);
        }
    }
    let name = "agentdog_collector_log_calls_total";
    let help = "Calls that look for new and longer logs: states and folder lists.";
    if p.family(name, "counter", help, Ok(())) {
        for (call, n) in ["stat", "list"].into_iter().zip(ai.calls) {
            p.line(name, &[("call", call)], n);
        }
    }
}
