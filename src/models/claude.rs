//! Claude Code session-log reader: per-model prompt, request and token counts.
//!
//! Why: #32. Claude Code is the local client that leaves usage metadata on disk, so its
//! transcripts are the one trustworthy local record of which models were used and how
//! much. No prompt text may survive the read.
//! What: `scan` walks `*.jsonl` files under the projects directory, parses each bounded
//! line, and aggregates into rows keyed by model. It keeps counts, model names and
//! timestamps only; message content is inspected for its shape and dropped.
//! Test: the unit tests below and `tests/models.rs`.
// #32: see docs/agent/models.md for the record rules.

use std::collections::hash_map::DefaultHasher;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs::File;
use std::hash::{Hash, Hasher};
use std::io::{BufRead, BufReader};
use std::path::{Path, PathBuf};
use std::time::SystemTime;

use serde_json::Value;

use super::clean;

/// Lines longer than this are skipped and counted, never buffered.
pub const MAX_LINE: usize = 16 * 1024 * 1024;
/// Files read per scan; past it the scan stops and is marked truncated.
pub const MAX_FILES: usize = 200_000;
/// Directory levels below the projects directory: project/session/subagents/file.
const MAX_DEPTH: usize = 4;
/// Bytes kept from the start of an over-long line, so a reader can name its record type.
// #33: Codex skips an over-long line of an irrelevant record type without counting it.
pub(super) const HEAD: usize = 512;

/// Harness-inserted text in a user record: not something a person typed to the model.
const HARNESS_TAGS: &[&str] = &[
    "task-notification",
    "system-reminder",
    "local-command-stdout",
    "local-command-stderr",
    "local-command-caveat",
    "bash-input",
    "bash-stdout",
    "bash-stderr",
    "user-prompt-submit-hook",
];

/// Counts for one model, or for prompts no request answered (`None` model).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Row {
    pub prompts: u64,
    pub requests: u64,
    pub input: u64,
    pub output: u64,
    pub cache_read: Option<u64>,
    pub cache_creation: Option<u64>,
    /// Counted requests missing `input_tokens` or `output_tokens`.
    pub without_usage: u64,
    pub first: Option<String>,
    pub last: Option<String>,
}

impl Row {
    fn seen(&mut self, ts: Option<&str>) {
        widen(&mut self.first, &mut self.last, ts);
    }
}

/// Widens a first and last time to include `ts`.
// #33: shared with the Codex rows.
pub(super) fn widen(first: &mut Option<String>, last: &mut Option<String>, ts: Option<&str>) {
    let Some(ts) = ts else { return };
    if first.as_deref().is_none_or(|f| ts < f) {
        *first = Some(ts.to_string());
    }
    if last.as_deref().is_none_or(|l| ts > l) {
        *last = Some(ts.to_string());
    }
}

/// Rows keyed by model; `None` holds prompts no request answered.
pub type Rows = BTreeMap<Option<String>, Row>;

/// What one projects directory yielded.
#[derive(Debug, Default)]
pub struct Dir {
    pub path: PathBuf,
    /// `read`, `absent` or `unreadable`.
    pub status: &'static str,
    pub files: u64,
    pub malformed: u64,
    pub oversize: u64,
    pub unreadable: u64,
    pub truncated: bool,
    /// Transcripts skipped because they were last modified before the window.
    pub outside_window: u64,
}

/// The outcome of one scan over every projects directory.
#[derive(Debug, Default)]
pub struct Scan {
    pub dirs: Vec<Dir>,
    pub rows: Rows,
}

/// Token counts one model request reported.
#[derive(Debug, Clone, Copy, Default)]
pub(super) struct Usage {
    pub(super) input: Option<u64>,
    pub(super) output: Option<u64>,
    pub(super) cache_read: Option<u64>,
    pub(super) cache_creation: Option<u64>,
}

impl Usage {
    fn of(u: &Value) -> Usage {
        Usage {
            input: u["input_tokens"].as_u64(),
            output: u["output_tokens"].as_u64(),
            cache_read: u["cache_read_input_tokens"].as_u64(),
            cache_creation: u["cache_creation_input_tokens"].as_u64(),
        }
    }
}

/// One model request: its row and the usage of its latest record.
struct Request {
    model: String,
    usage: Usage,
}

/// Global de-duplication: a resumed session can copy earlier records into a new file.
#[derive(Default)]
struct Seen {
    /// Request key to its index in `list`.
    requests: HashMap<u64, usize>,
    list: Vec<Request>,
    prompts: HashSet<u64>,
}

/// Adds each request's final usage to its row.
fn finish(rows: &mut Rows, seen: Seen) {
    for r in seen.list {
        let row = rows.entry(Some(r.model)).or_default();
        let u = r.usage;
        match (u.input, u.output) {
            (Some(i), Some(o)) => {
                row.input = row.input.saturating_add(i);
                row.output = row.output.saturating_add(o);
            }
            _ => row.without_usage += 1,
        }
        for (n, slot) in [
            (u.cache_read, &mut row.cache_read),
            (u.cache_creation, &mut row.cache_creation),
        ] {
            if let Some(n) = n {
                *slot = Some(slot.unwrap_or(0).saturating_add(n));
            }
        }
    }
}

pub(super) fn hash_of(parts: &[Option<&str>]) -> u64 {
    let mut h = DefaultHasher::new();
    parts.hash(&mut h);
    h.finish()
}

/// Reads every transcript under each of `dirs`, de-duplicating requests and prompts
/// across them. With `since`, a file last modified before it is skipped and counted.
/// A missing directory is `absent`, not an error.
pub fn scan(dirs: &[PathBuf], since: Option<SystemTime>) -> Scan {
    let mut out = Scan::default();
    let mut seen = Seen::default();
    for dir in dirs {
        let d = scan_dir(dir, since, &mut out.rows, &mut seen);
        out.dirs.push(d);
    }
    finish(&mut out.rows, seen);
    out
}

fn scan_dir(dir: &Path, since: Option<SystemTime>, rows: &mut Rows, seen: &mut Seen) -> Dir {
    let mut out = Dir {
        path: dir.to_path_buf(),
        ..Dir::default()
    };
    let mut files = Vec::new();
    match std::fs::symlink_metadata(dir) {
        Ok(m) if m.is_dir() => {}
        Ok(_) => {
            out.status = "unreadable";
            return out;
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            out.status = "absent";
            return out;
        }
        Err(_) => {
            out.status = "unreadable";
            return out;
        }
    }
    if walk(dir, 0, since, &mut files, &mut out, None).is_err() {
        out.status = "unreadable";
        return out;
    }
    out.status = "read";
    files.sort();
    for path in files {
        match File::open(&path) {
            Ok(f) => {
                out.files += 1;
                if read_file(BufReader::new(f), &mut out, rows, seen).is_err() {
                    out.unreadable += 1;
                }
            }
            Err(_) => out.unreadable += 1,
        }
    }
    out
}

/// Collects `*.jsonl` regular files; links are never followed. `Err` only for `dir`
/// itself at depth 0; a deeper unreadable directory is counted. With `compressed`, a
/// `*.jsonl.zst` file in the window is counted there, unread.
pub(super) fn walk(
    dir: &Path,
    depth: usize,
    since: Option<SystemTime>,
    files: &mut Vec<PathBuf>,
    out: &mut Dir,
    mut compressed: Option<&mut u64>,
) -> Result<(), ()> {
    let entries = match std::fs::read_dir(dir) {
        Ok(e) => e,
        Err(_) if depth > 0 => {
            out.unreadable += 1;
            return Ok(());
        }
        Err(_) => return Err(()),
    };
    for entry in entries.flatten() {
        let Ok(ft) = entry.file_type() else { continue };
        let path = entry.path();
        // #33: Codex compresses older sessions; they are counted, never decompressed.
        let zst = compressed.is_some()
            && path
                .file_name()
                .and_then(|n| n.to_str())
                .is_some_and(|n| n.ends_with(".jsonl.zst"));
        if ft.is_dir() && depth < MAX_DEPTH {
            walk(
                &path,
                depth + 1,
                since,
                files,
                out,
                compressed.as_deref_mut(),
            )?;
        } else if ft.is_file() && (zst || path.extension().is_some_and(|x| x == "jsonl")) {
            if files.len() >= MAX_FILES {
                out.truncated = true;
                return Ok(());
            }
            // #32: stateless window; an older transcript is skipped unread.
            if let Some(since) = since {
                match entry.metadata().and_then(|m| m.modified()) {
                    Ok(t) if t < since => {
                        out.outside_window += 1;
                        continue;
                    }
                    Ok(_) => {}
                    Err(_) => {
                        out.unreadable += 1;
                        continue;
                    }
                }
            }
            match compressed.as_deref_mut() {
                Some(n) if zst => *n += 1,
                _ => files.push(path),
            }
        }
    }
    Ok(())
}

/// Calls `f` with each line (without its newline) as `Ok`, or, for a line over `max`,
/// with its first `HEAD` bytes as `Err`. Memory stays bounded by `max` plus the
/// reader's buffer.
pub(super) fn for_each_line<R: BufRead>(
    mut r: R,
    max: usize,
    mut f: impl FnMut(Result<&[u8], &[u8]>),
) -> std::io::Result<()> {
    let mut line = Vec::new();
    let mut over = false;
    loop {
        let buf = r.fill_buf()?;
        if buf.is_empty() {
            if over {
                f(Err(&line));
            } else if !line.is_empty() {
                f(Ok(&line));
            }
            return Ok(());
        }
        let (chunk, done) = match buf.iter().position(|&b| b == b'\n') {
            Some(i) => (&buf[..i], i + 1),
            None => (buf, buf.len()),
        };
        let ends = done > chunk.len();
        if !over && line.len() + chunk.len() <= max {
            line.extend_from_slice(chunk);
        } else {
            // #33: keep only the first `HEAD` bytes of an over-long line.
            if !over {
                over = true;
                line.truncate(HEAD);
            }
            let need = HEAD.saturating_sub(line.len());
            line.extend_from_slice(&chunk[..need.min(chunk.len())]);
        }
        r.consume(done);
        if ends {
            if over {
                f(Err(&line));
            } else {
                f(Ok(&line));
            }
            line.clear();
            over = false;
        }
    }
}

/// Prompts waiting for the next request in the same file.
#[derive(Default)]
struct Pending {
    prompts: u64,
    row: Row,
}

fn read_file<R: BufRead>(
    r: R,
    out: &mut Dir,
    rows: &mut Rows,
    seen: &mut Seen,
) -> std::io::Result<()> {
    let mut pending = Pending::default();
    for_each_line(r, MAX_LINE, |line| match line {
        Err(_) => out.oversize += 1,
        Ok(line) => record(line, out, rows, seen, &mut pending),
    })?;
    if pending.prompts > 0 {
        merge_pending(rows.entry(None).or_default(), &mut pending);
    }
    Ok(())
}

fn merge_pending(row: &mut Row, pending: &mut Pending) {
    row.prompts += pending.prompts;
    row.seen(pending.row.first.as_deref());
    row.seen(pending.row.last.as_deref());
    *pending = Pending::default();
}

pub(super) fn contains(hay: &[u8], needle: &[u8]) -> bool {
    hay.windows(needle.len()).any(|w| w == needle)
}

fn record(line: &[u8], out: &mut Dir, rows: &mut Rows, seen: &mut Seen, pending: &mut Pending) {
    if line.iter().all(u8::is_ascii_whitespace) {
        return;
    }
    // Only user and assistant records matter; skip the rest before parsing.
    if !contains(line, b"\"user\"") && !contains(line, b"\"assistant\"") {
        return;
    }
    // #32: a tool result is most of a transcript's bytes and never a prompt or request.
    // Inside a JSON string a quote is escaped, so this unescaped key is a real key.
    if contains(line, b"\"toolUseResult\":") {
        return;
    }
    let Ok(v) = serde_json::from_slice::<Value>(line) else {
        out.malformed += 1;
        return;
    };
    let ts = timestamp(&v);
    match v["type"].as_str() {
        Some("assistant") => request(&v, ts.as_deref(), rows, seen, pending),
        Some("user") if is_human_prompt(&v) => {
            let uuid = v["uuid"].as_str();
            if uuid.is_some() && !seen.prompts.insert(hash_of(&[uuid])) {
                return;
            }
            pending.prompts += 1;
            pending.row.seen(ts.as_deref());
        }
        _ => {}
    }
}

/// The key, model and usage of an `assistant` record that names a model request.
// #97: shared with `live`.
pub(super) fn request_of(v: &Value) -> Option<(Option<u64>, &str, Usage)> {
    let m = &v["message"];
    let model = m["model"]
        .as_str()
        .filter(|s| !s.is_empty() && *s != "<synthetic>")?;
    let ids = [m["id"].as_str(), v["requestId"].as_str()];
    let key = if ids.iter().any(Option::is_some) {
        Some(hash_of(&ids))
    } else {
        v["uuid"].as_str().map(|u| hash_of(&[None, None, Some(u)]))
    };
    Some((key, model, Usage::of(&m["usage"])))
}

fn request(v: &Value, ts: Option<&str>, rows: &mut Rows, seen: &mut Seen, pending: &mut Pending) {
    let Some((key, model, usage)) = request_of(v) else {
        return;
    };
    // #32: a streamed request repeats on one record per content block; early records
    // can carry a placeholder `output_tokens`, so the latest record's usage wins.
    if let Some(&i) = key.and_then(|k| seen.requests.get(&k)) {
        let r = &mut seen.list[i];
        r.usage = usage;
        rows.entry(Some(r.model.clone())).or_default().seen(ts);
        return;
    }
    let model = clean(model);
    if let Some(k) = key {
        seen.requests.insert(k, seen.list.len());
    }
    seen.list.push(Request {
        model: model.clone(),
        usage,
    });
    let row = rows.entry(Some(model)).or_default();
    row.requests += 1;
    row.seen(ts);
    if pending.prompts > 0 {
        merge_pending(row, pending);
    }
}

/// A plausible RFC 3339 timestamp, or `None`; never arbitrary record text.
pub(super) fn timestamp(v: &Value) -> Option<String> {
    let s = v["timestamp"].as_str()?;
    let ok = (10..=40).contains(&s.len())
        && s.as_bytes()[..4].iter().all(u8::is_ascii_digit)
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"-:.+".contains(&b));
    ok.then(|| s.to_string())
}

/// A user record a person typed: not meta, sidechain, compact summary or tool result.
fn is_human_prompt(v: &Value) -> bool {
    let flag = |k: &str| v[k].as_bool() == Some(true);
    if flag("isMeta") || flag("isSidechain") || flag("isCompactSummary") {
        return false;
    }
    if v.get("toolUseResult").is_some() {
        return false;
    }
    let m = &v["message"];
    if m["role"].as_str().is_some_and(|r| r != "user") {
        return false;
    }
    match &m["content"] {
        Value::String(s) => typed_text(s),
        Value::Array(blocks) => {
            let kind = |b: &Value| b["type"].as_str().unwrap_or("").to_string();
            if blocks.iter().any(|b| kind(b) == "tool_result") {
                return false;
            }
            blocks.iter().any(|b| match kind(b).as_str() {
                "image" => true,
                "text" => b["text"].as_str().is_some_and(typed_text),
                _ => false,
            })
        }
        _ => false,
    }
}

/// Text a person typed, as opposed to harness-inserted text or an interrupt marker.
fn typed_text(s: &str) -> bool {
    let t = s.trim_start();
    if t.is_empty() || t.starts_with("[Request interrupted by user") {
        return false;
    }
    let Some(rest) = t.strip_prefix('<') else {
        return true;
    };
    let tag: String = rest.chars().take_while(|&c| c != '>').collect();
    !HARNESS_TAGS.contains(&tag.as_str())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Reads `lines` as one file; returns the file's stats and the finished rows.
    fn run(lines: &[&str]) -> Scan {
        let mut dir = Dir::default();
        let mut rows = Rows::new();
        let mut seen = Seen::default();
        let text = lines.join("\n");
        read_file(text.as_bytes(), &mut dir, &mut rows, &mut seen).unwrap();
        finish(&mut rows, seen);
        Scan {
            dirs: vec![dir],
            rows,
        }
    }

    fn user(extra: &str, content: &str) -> String {
        format!(
            r#"{{"type":"user","uuid":"{extra}","message":{{"role":"user","content":{content}}}{}}}"#,
            if extra.starts_with("meta") {
                r#","isMeta":true"#
            } else if extra.starts_with("side") {
                r#","isSidechain":true"#
            } else {
                ""
            }
        )
    }

    fn assistant(id: &str, req: &str, model: &str, usage: &str) -> String {
        format!(
            r#"{{"type":"assistant","timestamp":"2026-12-14T12:00:0{}Z","requestId":"{req}","message":{{"id":"{id}","model":"{model}","usage":{usage}}}}}"#,
            id.len()
        )
    }

    /// Only typed text counts as a prompt; tool results, meta, sidechain, harness tags
    /// and interrupt markers do not.
    #[test]
    fn human_prompt_rules() {
        let cases = [
            (user("p1", r#""hello""#), true),
            (user("p2", r#"[{"type":"text","text":"hi"}]"#), true),
            (user("p3", r#"[{"type":"image","source":{}}]"#), true),
            (
                user("p4", r#""<command-name>/review</command-name>""#),
                true,
            ),
            (user("p5", r#""<div>typed markup</div>""#), true),
            (
                user("t1", r#"[{"type":"tool_result","content":"x"}]"#),
                false,
            ),
            (user("meta1", r#""hello""#), false),
            (user("side1", r#""hello""#), false),
            (
                user("h1", r#""<task-notification>x</task-notification>""#),
                false,
            ),
            (
                user("h2", r#""  <system-reminder>x</system-reminder>""#),
                false,
            ),
            (
                user(
                    "i1",
                    r#"[{"type":"text","text":"[Request interrupted by user]"}]"#,
                ),
                false,
            ),
            (user("e1", r#""""#), false),
        ];
        for (line, want) in cases {
            let v: Value = serde_json::from_str(&line).unwrap();
            assert_eq!(is_human_prompt(&v), want, "{line}");
        }
        let v: Value = serde_json::from_str(
            r#"{"type":"user","toolUseResult":{},"message":{"role":"user","content":"x"}}"#,
        )
        .unwrap();
        assert!(!is_human_prompt(&v));
    }

    /// Streaming chunks of one request count once; a synthetic placeholder never.
    #[test]
    fn requests_dedupe_on_message_and_request_id() {
        let u = r#"{"input_tokens":10,"output_tokens":2,"cache_read_input_tokens":5}"#;
        let out = run(&[
            &user("p1", r#""q""#),
            &assistant("m1", "r1", "m", u),
            &assistant("m1", "r1", "m", u),
            &assistant("m22", "r2", "m", u),
            &assistant("m3", "r3", "<synthetic>", u),
        ]);
        let row = &out.rows[&Some("m".to_string())];
        assert_eq!(
            (row.prompts, row.requests, row.input, row.output),
            (1, 2, 20, 4)
        );
        assert_eq!((row.cache_read, row.cache_creation), (Some(10), None));
        assert_eq!(row.first.as_deref(), Some("2026-12-14T12:00:02Z"));
        assert_eq!(row.last.as_deref(), Some("2026-12-14T12:00:03Z"));
        assert_eq!(out.rows.len(), 1);
    }

    /// #32: early streaming records carry a placeholder `output_tokens`; the last
    /// record's usage is the one counted.
    #[test]
    fn streamed_request_counts_final_usage() {
        let out = run(&[
            &assistant("m1", "r1", "m", r#"{"input_tokens":10,"output_tokens":1}"#),
            &assistant("m1", "r1", "m", r#"{"input_tokens":10,"output_tokens":7}"#),
            &assistant("m1", "r1", "m", r#"{"input_tokens":10,"output_tokens":40}"#),
        ]);
        let row = &out.rows[&Some("m".to_string())];
        assert_eq!((row.requests, row.input, row.output), (1, 10, 40));
    }

    /// A request without usage is counted but leaves its tokens unknown, not zero.
    #[test]
    fn missing_usage_is_counted_not_zeroed() {
        let out = run(&[&assistant("m1", "r1", "m", "{}"), "{not json \"user\""]);
        let row = &out.rows[&Some("m".to_string())];
        assert_eq!((row.requests, row.without_usage), (1, 1));
        assert_eq!(out.dirs[0].malformed, 1);
    }

    /// #32: a tool-result line is skipped before parsing, so even a broken one is not
    /// counted as malformed; a prompt that quotes the key is still a prompt.
    #[test]
    fn tool_result_lines_skip_parsing() {
        let out = run(&[
            r#"{"type":"user","toolUseResult":{"x":1},"message":{"role":"user","content":[{"type":"tool_result"#,
            &user("p1", r#""see \"toolUseResult\": in docs""#),
        ]);
        assert_eq!(out.dirs[0].malformed, 0);
        assert_eq!(out.rows[&None].prompts, 1);
    }

    /// A prompt no request answered lands in the `None` row.
    #[test]
    fn unanswered_prompt_has_no_model() {
        let out = run(&[&user("p1", r#""q""#)]);
        assert_eq!(out.rows[&None].prompts, 1);
    }

    /// Over-long lines are skipped and counted; the next line still parses.
    #[test]
    fn line_reader_skips_oversize_lines() {
        let text = b"aaaa\nbbbbbbbbbb\ncc";
        let mut seen = Vec::new();
        for_each_line(&text[..], 5, |l| seen.push(l.ok().map(<[u8]>::to_vec))).unwrap();
        assert_eq!(
            seen,
            vec![Some(b"aaaa".to_vec()), None, Some(b"cc".to_vec())]
        );
        let mut n = 0;
        let r = BufReader::with_capacity(2, &b"abcdefgh\nxy\n"[..]);
        for_each_line(r, 4, |l| {
            n += 1;
            if n == 2 {
                assert_eq!(l, Ok(&b"xy"[..]));
            } else {
                assert_eq!(l, Err(&b"abcdefgh"[..]));
            }
        })
        .unwrap();
        assert_eq!(n, 2);
    }

    /// Timestamps are kept only when they look like RFC 3339.
    #[test]
    fn timestamp_rejects_free_text() {
        let ts = |s: &str| timestamp(&serde_json::json!({ "timestamp": s }));
        assert_eq!(
            ts("2026-12-14T12:00:00.123Z").as_deref(),
            Some("2026-12-14T12:00:00.123Z")
        );
        assert_eq!(ts("PRIVATE prompt words"), None);
        assert_eq!(ts("2026"), None);
    }
}
