//! Logs that grow, repeat, break and move. The logs are synthetic. See #97

use std::ffi::OsString;
use std::fs::{self, File};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime};

use super::super::inference::{Counts, Inference, View};
use super::super::metrics;
use super::super::sample::render;
use super::super::tail::{LINE, Limits};
use super::ring;
use crate::health::Reason;

/// Planted in every place of a record that must not be passed on.
const MARK: &str = "PRIVATE_FIXTURE_97";

/// The time of a record written that many seconds ago. The collector starts 10 hours ago.
pub fn ago(seconds: u64) -> String {
    crate::time::rfc3339(SystemTime::now() - Duration::from_secs(seconds))
}

pub struct Home {
    pub dir: PathBuf,
    pub at: f64,
    pub ai: Inference,
}

impl Home {
    /// `before` runs before the collector starts.
    pub fn new(tag: &str, before: impl FnOnce(&Path)) -> Home {
        Home::with(tag, Limits::default(), before)
    }

    pub fn with(tag: &str, limits: Limits, before: impl FnOnce(&Path)) -> Home {
        let dir =
            std::env::temp_dir().join(format!("agentdog-collect-{tag}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(dir.join(".claude/projects/p")).unwrap();
        fs::create_dir_all(dir.join(".codex/sessions/2026/12/30")).unwrap();
        let dir = fs::canonicalize(&dir).unwrap();
        before(&dir);
        let home: OsString = dir.clone().into();
        let env = move |k: &str| (k == "HOME").then(|| home.clone());
        let start = SystemTime::now() - Duration::from_secs(10 * 3600);
        let mut h = Home {
            dir,
            at: 100.0,
            ai: Inference::with(&env, start, limits),
        };
        h.poll();
        h
    }

    pub fn claude(&self) -> PathBuf {
        self.dir.join(".claude/projects/p/s.jsonl")
    }

    fn codex(&self) -> PathBuf {
        self.dir.join(".codex/sessions/2026/12/30/r.jsonl")
    }

    pub fn poll(&mut self) -> Option<[u64; 2]> {
        self.at += 5.0;
        self.ai.poll(self.at)
    }

    pub fn view(&self) -> View {
        self.ai.view()
    }

    /// Input and output tokens and requests over all series.
    pub fn sum(&self) -> [u64; 3] {
        let v = self.view();
        let sum = |f: fn(&Counts) -> u64| v.counts.values().map(f).sum::<u64>();
        [sum(|c| c.requests), sum(|c| c.input), sum(|c| c.output)]
    }
}

impl Drop for Home {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.dir);
    }
}

/// Sets the modification time of a file or folder to that many seconds ago.
pub fn set_age(path: &Path, seconds: u64) {
    let time = SystemTime::now() - Duration::from_secs(seconds);
    File::open(path).unwrap().set_modified(time).unwrap();
}

pub fn append(path: &Path, text: &str) {
    let mut f = File::options()
        .create(true)
        .append(true)
        .open(path)
        .unwrap();
    f.write_all(text.as_bytes()).unwrap();
}

pub fn claude(id: &str, output: u64) -> String {
    claude_at(&ago(0), id, output)
}

pub fn claude_at(time: &str, id: &str, output: u64) -> String {
    format!(
        r#"{{"type":"assistant","timestamp":"{time}","uuid":"{MARK}","cwd":"/{MARK}","sessionId":"{MARK}","requestId":"{MARK}{id}","message":{{"id":"{id}","model":"fixture-model","content":[{{"type":"text","text":"{MARK}"}}],"usage":{{"input_tokens":10,"cache_read_input_tokens":80,"cache_creation_input_tokens":5,"output_tokens":{output}}}}}}}"#
    ) + "\n"
}

fn codex(kind: &str, payload: &str) -> String {
    let time = ago(0);
    format!(r#"{{"timestamp":"{time}","type":"{kind}","payload":{payload}}}"#) + "\n"
}

fn codex_start() -> String {
    codex(
        "session_meta",
        &format!(r#"{{"id":"{MARK}","cwd":"/{MARK}","model_provider":"openai"}}"#),
    ) + &codex("turn_context", r#"{"turn_id":"t","model":"fixture-codex"}"#)
}

fn codex_count(total: u64, last: u64) -> String {
    let u =
        |n: u64| format!(r#"{{"input_tokens":{n},"cached_input_tokens":0,"output_tokens":{n}}}"#);
    let info = format!(
        r#"{{"type":"token_count","info":{{"total_token_usage":{},"last_token_usage":{}}}}}"#,
        u(total),
        u(last)
    );
    codex("event_msg", &info)
}

fn codex_record(id: &str) -> String {
    codex(
        "token_usage_record",
        &format!(
            r#"{{"response_id":"{MARK}{id}","session_id":"{MARK}","usage":{{"input_tokens":30,"cached_input_tokens":20,"output_tokens":4}}}}"#
        ),
    )
}

#[test]
fn a_request_on_several_lines_counts_once_with_its_final_usage() {
    let mut h = Home::new("repeat", |_| ());
    append(&h.claude(), &(claude("m1", 1) + &claude("m1", 7)));
    assert_eq!(h.poll(), Some([95, 7]));
    append(&h.claude(), &(claude("m1", 9) + &claude("m2", 3)));
    assert_eq!(h.poll(), Some([95, 5]));
    assert_eq!(h.sum(), [2, 190, 12]);
    let v = h.view();
    let (series, counts) = v.counts.iter().next().unwrap();
    assert_eq!(
        (series.provider, series.model.as_str()),
        ("anthropic", "fixture-model")
    );
    assert_eq!((counts.cache_read, counts.cache_write), (160, 10));
    let outputs: Vec<u64> = v.receipts.iter().map(|r| r.usage.output).collect();
    assert_eq!(outputs, [9, 3]);
    // A resumed session copies its records to a new file, old ones and recent ones.
    let copy = claude_at(&ago(11 * 3600), "m0", 50) + &claude("m2", 3);
    append(&h.dir.join(".claude/projects/p/copy.jsonl"), &copy);
    h.poll();
    assert_eq!(h.sum(), [2, 190, 12]);
}

#[test]
fn what_was_logged_before_the_start_is_not_counted() {
    let mut h = Home::new("before", |dir| {
        append(&dir.join(".claude/projects/p/s.jsonl"), &claude("m1", 5));
        for n in 0..3000 {
            append(
                &dir.join(format!(".claude/projects/p/old{n}.jsonl")),
                "{}\n",
            );
        }
    });
    assert_eq!(h.sum(), [0; 3]);
    assert!(h.view().searched);
    append(&h.claude(), &claude("m2", 6));
    // The sweep reaches every file within a few ticks.
    for _ in 0..5 {
        h.poll();
    }
    assert_eq!(h.sum(), [1, 95, 6]);
}

#[test]
fn half_written_cut_and_replaced_files() {
    let mut h = Home::new("cut", |_| ());
    let line = claude("m1", 5);
    append(&h.claude(), &line[..60]);
    assert_eq!(h.poll(), Some([0, 0]));
    append(&h.claude(), &line[60..]);
    h.poll();
    assert_eq!(h.sum()[0], 1);
    // Cut to nothing and written anew, but shorter than before.
    File::create(h.claude()).unwrap();
    h.poll();
    append(&h.claude(), &claude("m2", 5));
    h.poll();
    assert_eq!(h.sum()[0], 2);
    // Replaced by another file, and the old one kept under a new name.
    fs::rename(h.claude(), h.dir.join(".claude/projects/p/s.1.jsonl")).unwrap();
    append(&h.claude(), &claude("m3", 5));
    for _ in 0..3 {
        h.poll();
    }
    assert_eq!(h.sum()[0], 3);
    fs::remove_file(h.claude()).unwrap();
    assert_eq!(h.poll(), Some([0, 0]));
}

#[test]
fn a_huge_line_is_passed_over_and_the_rest_is_caught_up() {
    let mut h = Home::new("huge", |_| ());
    append(
        &h.claude(),
        &("x".repeat(6 * LINE) + "\n" + &claude("m1", 5)),
    );
    h.poll();
    assert_eq!(h.sum()[0], 0);
    assert!(h.view().behind > LINE as u64, "{}", h.view().behind);
    h.poll();
    assert_eq!(h.sum()[0], 1);
    let v = h.view();
    assert_eq!((v.behind, v.skipped_lines), (0, 1));
    append(&h.claude(), "{\"type\":\"assistant\" broken\n");
    h.poll();
    assert_eq!(h.view().skipped_lines, 2);
}

#[test]
fn claude_errors_count_once_and_are_no_request() {
    let mut h = Home::new("error", |_| ());
    let time = ago(0);
    let error = |uuid: &str, kind: &str| {
        format!(
            r#"{{"type":"assistant","timestamp":"{time}","uuid":"{uuid}","isApiErrorMessage":true,"error":"{kind}","message":{{"id":"x","model":"<synthetic>","content":[{{"type":"text","text":"{MARK}"}}],"usage":{{"input_tokens":0,"output_tokens":0}}}}}}"#
        ) + "\n"
    };
    let lines = [
        error("a", "rate_limit"),
        error("a", "rate_limit"),
        error("b", MARK),
    ];
    append(&h.claude(), &lines.concat());
    h.poll();
    let errors: Vec<_> = h.view().errors.into_iter().collect();
    assert_eq!(errors, [("other", 1), ("rate_limit", 1)]);
    assert_eq!(h.sum()[0], 0);
}

#[test]
fn codex_records_and_samples_are_one_request_each() {
    let mut h = Home::new("codex", |_| ());
    // With records, the cumulative sample beside each is a copy, before it or after.
    let text = codex_start() + &codex_count(500, 34) + &codex_record("r1") + &codex_count(534, 34);
    append(&h.codex(), &text);
    h.poll();
    append(&h.codex(), &(codex_record("r1") + &codex_record("r2")));
    h.poll();
    h.poll();
    assert_eq!(h.sum(), [2, 60, 8]);
    let v = h.view();
    let series = v.counts.keys().next().unwrap();
    assert_eq!((series.client, series.provider), ("Codex", "openai"));
    assert_eq!(series.model, "fixture-codex");

    // An older version writes samples only. The first total holds earlier use.
    let mut h = Home::new("samples", |_| ());
    let text =
        codex_start() + &codex_count(500, 11) + &codex_count(500, 11) + &codex_count(513, 13);
    append(&h.codex(), &text);
    h.poll();
    h.poll();
    assert_eq!(h.sum(), [2, 24, 24]);
}

#[test]
fn an_absent_log_folder_is_unsupported_and_not_zero() {
    let mut h = Home::new("absent", |dir| {
        fs::remove_dir_all(dir.join(".claude")).unwrap();
        fs::remove_dir_all(dir.join(".codex")).unwrap();
    });
    assert_eq!(h.poll(), None);
    assert!(
        h.view()
            .states
            .iter()
            .all(|(_, s)| *s == Err(Reason::Unsupported))
    );
}

#[test]
fn no_text_of_a_log_gets_out() {
    let mut h = Home::new("leak", |_| ());
    let named = claude("m1", 5).replace("fixture-model", &format!("/{MARK}/model.gguf"));
    append(&h.claude(), &(named + &claude("m2", 5)));
    append(&h.codex(), &(codex_start() + &codex_record("r1")));
    h.poll();
    assert_eq!(h.sum()[0], 3);
    let (r, v) = (ring(3, 2), h.view());
    let all = render(&r, &v, "h", 1016.0).unwrap() + &metrics::render(&r, &v, 1.0, 1016.0);
    assert!(all.contains("fixture-codex"));
    assert!(!all.contains("PRIVATE") && !format!("{v:?}").contains("PRIVATE"));
    assert!(!all.contains(h.dir.to_str().unwrap()));
}

#[test]
fn memory_of_requests_and_series_is_bounded() {
    let mut h = Home::new("bound", |_| ());
    let mut text = String::new();
    for n in 0..500 {
        let line = claude(&format!("m{n}"), 1);
        text += &line.replace("fixture-model", &format!("model-{n}"));
    }
    append(&h.claude(), &text);
    h.poll();
    let v = h.view();
    assert_eq!(h.sum()[0], 500);
    assert!(v.counts.len() <= 65 && v.receipts.len() == 256);
}

/// The page of `/metrics` for what is counted so far.
pub fn page(h: &Home) -> String {
    metrics::render(&ring(3, 2), &h.view(), 1.0, 1016.0)
}

/// Puts a plain file in place of `folder`, which cannot be listed then, also by root.
pub fn block(folder: &Path) -> PathBuf {
    let aside = folder.with_extension("aside");
    fs::rename(folder, &aside).unwrap();
    File::create(folder).unwrap();
    aside
}

#[test]
fn a_failed_listing_forgets_no_file() {
    let mut h = Home::new("listing", |_| ());
    let folder = h.dir.join(".codex/sessions");
    append(&h.codex(), &(codex_start() + &codex_count(500, 11)));
    for _ in 0..3 {
        h.poll();
    }
    append(&h.codex(), &codex_count(513, 13));
    append(&h.codex(), "{\"type\":\"turn_context\" broken\n");
    for _ in 0..3 {
        h.poll();
    }
    assert_eq!(h.sum(), [2, 24, 24]);
    let aside = block(&folder);
    for _ in 0..4 {
        h.poll();
    }
    fs::remove_file(&folder).unwrap();
    fs::rename(&aside, &folder).unwrap();
    // The file keeps its place: its broken line is not read a second time.
    for _ in 0..3 {
        h.poll();
    }
    assert_eq!(h.sum(), [2, 24, 24]);
    assert_eq!(h.view().skipped_lines, 1);
    append(&h.codex(), &codex_count(520, 7));
    for _ in 0..3 {
        h.poll();
    }
    assert_eq!(h.sum(), [3, 31, 31]);
    // The failure itself is shown.
    let page = page(&h);
    let line = page
        .lines()
        .find_map(|l| l.strip_prefix("agentdog_collector_log_read_errors_total "));
    assert!(line.and_then(|n| n.parse().ok()) >= Some(4), "{line:?}");
}

#[test]
fn a_file_that_is_missed_once_keeps_its_place() {
    let mut h = Home::new("missed", |_| ());
    // Without an id, nothing but the place in the file prevents a second count.
    let line = claude("m1", 5)
        .replace("\"requestId\"", "\"x\"")
        .replace("\"id\"", "\"y\"")
        .replace("\"uuid\"", "\"z\"");
    append(&h.claude(), &line);
    h.poll();
    assert_eq!(h.sum()[0], 1);
    let away = h.dir.join("away");
    // One complete sweep without it: it can have moved past the reader.
    fs::rename(h.claude(), &away).unwrap();
    h.poll();
    fs::rename(&away, h.claude()).unwrap();
    h.poll();
    h.poll();
    assert_eq!(h.sum()[0], 1);
    // After more of them it is gone, and what comes back is a new file.
    fs::rename(h.claude(), &away).unwrap();
    for _ in 0..3 {
        h.poll();
    }
    fs::rename(&away, h.claude()).unwrap();
    h.poll();
    assert_eq!(h.sum()[0], 2);
}

#[test]
fn a_copy_of_a_request_that_is_forgotten_is_not_counted() {
    let mut h = Home::new("copies", |_| ());
    let line = |n: u64| claude_at(&ago(9000 - n), &format!("m{n}"), 1);
    let text: Vec<String> = (0..8300).map(line).collect();
    append(&h.claude(), &text.concat());
    for _ in 0..3 {
        h.poll();
    }
    assert_eq!(h.sum()[0], 8300);
    // A session resumed much later copies the oldest and the newest requests.
    let copies = text[..20].concat() + &text[8290..].concat();
    append(&h.dir.join(".claude/projects/p/copy.jsonl"), &copies);
    h.poll();
    h.poll();
    assert_eq!(h.sum()[0], 8300);
    let shown = "\nagentdog_collector_log_requests_too_old_total 20\n";
    assert!(page(&h).contains(shown));
    append(&h.claude(), &claude("new", 1));
    h.poll();
    assert_eq!(h.sum()[0], 8301);
}

#[test]
fn a_copied_codex_sample_is_not_counted_again() {
    let mut h = Home::new("fork", |_| ());
    let text = codex_start() + &codex_count(500, 11) + &codex_count(513, 13);
    append(&h.codex(), &text);
    h.poll();
    h.poll();
    append(&h.codex().with_file_name("copy.jsonl"), &text);
    h.poll();
    h.poll();
    assert_eq!(h.sum(), [2, 24, 24]);
}

#[test]
fn tokens_are_unknown_during_the_first_search() {
    let limits = Limits {
        entries: 5000,
        ..Limits::default()
    };
    let mut h = Home::with("search", limits, |dir| {
        let folder = dir.join(".claude/projects/p");
        for n in 0..6000 {
            File::create(folder.join(format!("old{n}.jsonl"))).unwrap();
        }
        // A folder that changed just now would be listed once more.
        set_age(&folder, 60);
    });
    assert!(!h.view().searched);
    // The search ends in this interval, so it is not known as a whole.
    assert_eq!(h.poll(), None);
    assert!(h.view().searched);
    assert_eq!(h.poll(), Some([0, 0]));
}

#[test]
fn a_request_without_usage_is_not_zero_tokens() {
    let mut h = Home::new("unknown", |_| ());
    let silent = claude("m1", 5).replace("\"usage\"", "\"none\"");
    append(&h.claude(), &silent);
    assert_eq!(h.poll(), None);
    let v = h.view();
    let text = render(&ring(3, 2), &v, "h", 1016.0).unwrap();
    assert!(text.contains("\"model_receipts\":[]"), "{text}");
    assert!(v.events.is_empty());
    let page = page(&h);
    let labels = "{agentdog_client=\"Claude\",gen_ai_provider_name=\"anthropic\",gen_ai_request_model=\"fixture-model\"}";
    let without = format!("agentdog_gen_ai_requests_without_usage_total{labels} 1\n");
    assert!(page.contains(&without), "{page}");
    for name in [
        "gen_ai_client_inference_usage_input_tokens_total",
        "gen_ai_client_inference_usage_output_tokens_total",
        "agentdog_gen_ai_cache_read_input_tokens_total",
    ] {
        assert!(!page.contains(&format!("{name}{labels}")), "{page}");
    }
    // A later line of the same request can still give it.
    append(&h.claude(), &claude("m1", 5));
    assert_eq!(h.poll(), Some([95, 5]));
    assert_eq!(h.poll(), Some([0, 0]));
}

#[test]
fn a_request_found_late_is_no_present_use() {
    let mut h = Home::new("late", |_| ());
    let text = claude_at(&ago(60), "m1", 7) + &claude_at(&ago(3600), "m2", 8);
    append(&h.claude(), &text);
    assert_eq!(h.poll(), Some([0, 0]));
    assert_eq!(h.sum(), [2, 190, 15]);
    let v = h.view();
    let receipts: Vec<f64> = v.receipts.iter().map(|r| h.at - r.at).collect();
    assert!(receipts.len() == 1 && (59.0..63.0).contains(&receipts[0]));
    let events: Vec<_> = v.events.iter().map(|e| (h.at - e.0, e.2)).collect();
    assert!(events.len() == 1 && (54.0..63.0).contains(&events[0].0));
    assert_eq!(events[0].1, [95, 7]);
}
