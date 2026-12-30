//! `agentdog models`: which models are used on this machine, and how much.
//!
//! Why: #32, the local-only V1. Model use leaves local evidence: Claude Code session logs
//! record each request, and local runtimes answer on loopback. Reporting it needs no
//! account, and a count that is not knowable must read as unknown, never as zero.
//! What: `parse` reads the options; `run` reads Claude Code transcripts
//! (`claude::scan`) and Codex session files (`codex::scan`), probes Ollama and llama-server on 127.0.0.1 (`probe`), and lists
//! other agent clients the inventory finds as discovered with unknown usage, except
//! Codex when its session files were found. It writes
//! no file and keeps no state, so two runs over unchanged input print the same report.
//! Test: `parse_models_options`, `claude_dir_precedence`, and `tests/models.rs`.
// #32: docs/agent/models.md is the contract.

mod claude;
mod codex;
// #97: the same records, one line at a time, for `collect`.
pub(crate) mod live;
mod probe;
// #38: first-run's session-directory signal, in its own file so it can be checked for
// network and exec code on its own.
mod sessions;

pub use sessions::session_dirs;

use std::collections::BTreeSet;
use std::ffi::OsString;
use std::fmt::Write as _;
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime};

use serde_json::{Value, json};

use crate::inventory;

pub const OLLAMA_PORT: u16 = 11434;
pub const LLAMA_SERVER_PORT: u16 = 8080;
/// Longest model name kept, in characters.
const MAX_NAME: usize = 200;
/// Default window: transcripts modified in the last this many days.
pub const WINDOW_DAYS: u64 = 7;

/// Parsed `models` options.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Options {
    pub text: bool,
    /// Read all history instead of the last `WINDOW_DAYS` days.
    pub all: bool,
    pub claude_projects: Option<PathBuf>,
    /// Bin roots for client discovery; empty means the inventory defaults.
    pub bin_roots: Vec<PathBuf>,
    pub ollama_port: u16,
    pub llama_server_port: u16,
}

impl Default for Options {
    fn default() -> Self {
        Options {
            text: false,
            all: false,
            claude_projects: None,
            bin_roots: Vec::new(),
            ollama_port: OLLAMA_PORT,
            llama_server_port: LLAMA_SERVER_PORT,
        }
    }
}

/// Parses the words after `models`; `Err` means usage error.
pub fn parse(args: &[String]) -> Result<Options, ()> {
    let mut o = Options::default();
    let (mut ollama, mut llama) = (None, None);
    let mut it = args.iter();
    while let Some(flag) = it.next() {
        match flag.as_str() {
            "--json" => o.text = false,
            "--text" => o.text = true,
            "--all" => o.all = true,
            "--claude-projects" if o.claude_projects.is_none() => {
                o.claude_projects = Some(absolute(value(it.next())?));
            }
            "--bin-root" => o.bin_roots.push(absolute(value(it.next())?)),
            "--ollama-port" if ollama.is_none() => ollama = Some(port(it.next())?),
            "--llama-server-port" if llama.is_none() => llama = Some(port(it.next())?),
            _ => return Err(()),
        }
    }
    o.ollama_port = ollama.unwrap_or(OLLAMA_PORT);
    o.llama_server_port = llama.unwrap_or(LLAMA_SERVER_PORT);
    Ok(o)
}

fn value(v: Option<&String>) -> Result<&str, ()> {
    v.map(String::as_str).filter(|v| !v.is_empty()).ok_or(())
}

fn port(v: Option<&String>) -> Result<u16, ()> {
    value(v)?.parse::<u16>().ok().filter(|p| *p != 0).ok_or(())
}

fn absolute(v: &str) -> PathBuf {
    let p = Path::new(v);
    if p.is_absolute() {
        return p.to_path_buf();
    }
    std::env::current_dir().map_or_else(|_| p.to_path_buf(), |cwd| cwd.join(p))
}

/// A model name or label made safe to print: no control characters, bounded length.
pub(crate) fn clean(s: &str) -> String {
    s.chars()
        .take(MAX_NAME)
        .map(|c| if c.is_control() { '?' } else { c })
        .collect()
}

/// The Claude Code projects directories: the flag alone, else both
/// `$CLAUDE_CONFIG_DIR/projects` and `$HOME/.claude/projects`, each in canonical form
/// when it exists, without duplicates. Relative environment values are ignored.
// #32: Architect ruling 21:14Z, read both locations.
fn claude_dirs(opts: &Options, env: &dyn Fn(&str) -> Option<OsString>) -> Vec<PathBuf> {
    let candidates: Vec<PathBuf> = match &opts.claude_projects {
        Some(p) => vec![p.clone()],
        None => {
            let abs = |k: &str| env(k).map(PathBuf::from).filter(|p| p.is_absolute());
            [
                abs("CLAUDE_CONFIG_DIR").map(|d| d.join("projects")),
                abs("HOME").map(|h| h.join(".claude").join("projects")),
            ]
            .into_iter()
            .flatten()
            .collect()
        }
    };
    let mut out: Vec<PathBuf> = Vec::new();
    for c in candidates {
        let c = std::fs::canonicalize(&c).unwrap_or(c);
        if !out.contains(&c) {
            out.push(c);
        }
    }
    out
}

/// Agent clients the inventory finds, other than those with a reader here.
#[derive(Debug)]
enum Clients {
    Found(BTreeSet<String>),
    Unavailable(String),
}

fn clients(opts: &Options, env: &dyn Fn(&str) -> Option<OsString>) -> Clients {
    let inv = inventory::Options {
        text: false,
        roots: opts
            .bin_roots
            .iter()
            .map(|p| (inventory::Kind::Bin, p.clone()))
            .collect(),
        // No state dir: the inventory then writes nothing.
        state_dir: None,
    };
    match inventory::run(&inv, inventory::Limits::default(), env) {
        Ok(report) => Clients::Found(
            report
                .harnesses()
                .into_iter()
                .filter(|h| *h != "claude_code")
                .map(|h| h.replace('_', "-"))
                .collect(),
        ),
        Err(message) => Clients::Unavailable(clean(&message)),
    }
}

/// Everything one run found.
#[derive(Debug)]
pub struct Report {
    all: bool,
    claude: claude::Scan,
    codex: codex::Scan,
    runtimes: Vec<probe::Runtime>,
    clients: Clients,
}

/// Runs every source once. Never fails: an absent or unreadable source is reported.
pub fn run(opts: &Options, env: &dyn Fn(&str) -> Option<OsString>) -> Report {
    let since = (!opts.all).then(|| {
        SystemTime::now()
            .checked_sub(Duration::from_secs(WINDOW_DAYS * 86_400))
            .unwrap_or(SystemTime::UNIX_EPOCH)
    });
    let claude = claude::scan(&claude_dirs(opts, env), since);
    // #33: Codex session files, under the same window.
    let codex = codex::scan(codex::home(env).as_deref(), since);
    Report {
        all: opts.all,
        claude,
        codex,
        runtimes: vec![
            probe::ollama(opts.ollama_port),
            probe::llama_server(opts.llama_server_port),
        ],
        clients: clients(opts, env),
    }
}

/// A count rendered as JSON: the number when known, else `null`.
fn known(n: u64, ok: bool) -> Value {
    if ok { json!(n) } else { Value::Null }
}

impl Report {
    fn sources(&self) -> Vec<Value> {
        let mut out: Vec<Value> = self
            .claude
            .dirs
            .iter()
            .map(|d| {
                json!({
                    "source": "claude-code",
                    "status": d.status,
                    "path": d.path.to_string_lossy(),
                    "files": d.files,
                    "malformed_lines": d.malformed,
                    "oversize_lines": d.oversize,
                    "unreadable_files": d.unreadable,
                    "truncated": d.truncated,
                    "files_outside_window": d.outside_window,
                })
            })
            .collect();
        if out.is_empty() {
            // Neither HOME nor CLAUDE_CONFIG_DIR names a directory to read.
            out.push(json!({"source": "claude-code", "status": "unavailable"}));
        }
        for r in &self.runtimes {
            out.push(json!({
                "source": r.source,
                "status": r.status,
                "endpoint": format!("127.0.0.1:{}", r.port),
            }));
        }
        // #33: Codex is read, not merely discovered, once a session file is found.
        let codex_read = self.codex.found();
        if codex_read {
            let (d, c) = (&self.codex.dir, &self.codex);
            // #33 ruling A: name every cause of partial rows, including compressed
            // sessions, which V1 does not read (follow-up #36); `null` when none.
            let reasons = c.partial_reasons();
            let reason = (!reasons.is_empty()).then_some(reasons);
            out.push(json!({
                "source": "codex",
                "status": d.status,
                "path": d.path.to_string_lossy(),
                "files": d.files,
                "files_outside_window": d.outside_window,
                "compressed_files": c.compressed,
                "malformed_lines": d.malformed,
                "oversize_lines": d.oversize,
                "unreadable_files": d.unreadable,
                "unattributed_usage": c.unattributed,
                "truncated": d.truncated,
                "partial_reason": reason,
            }));
        }
        match &self.clients {
            Clients::Found(names) => {
                for n in names.iter().filter(|n| !(codex_read && *n == "codex")) {
                    out.push(json!({"source": n, "status": "discovered", "usage": "unknown"}));
                }
            }
            Clients::Unavailable(reason) => out.push(json!({
                "source": "inventory",
                "status": "unavailable",
                "detail": reason,
            })),
        }
        out
    }

    fn models(&self) -> Vec<Value> {
        let mut out = Vec::new();
        // #32: any dropped input (malformed, oversize or unreadable lines or files, or a
        // truncated walk) may have held requests, so no row can read as complete.
        let dropped = self
            .claude
            .dirs
            .iter()
            .any(|d| d.truncated || d.malformed > 0 || d.oversize > 0 || d.unreadable > 0);
        for (model, row) in &self.claude.rows {
            // #32 critic 2: the row of prompts no request answered has no token count to
            // report; its tokens are unknown, not 0.
            let answered = model.is_some();
            let tokens_ok = answered && row.without_usage == 0;
            let counts = match (answered, tokens_ok && !dropped) {
                (false, _) => "unknown",
                (true, true) => "reported",
                (true, false) => "partial",
            };
            out.push(json!({
                "model": model,
                "source": "claude-code",
                "state": null,
                "first_seen": row.first,
                "last_seen": row.last,
                "prompts": row.prompts,
                "requests": row.requests,
                "input_tokens": known(row.input, tokens_ok),
                "output_tokens": known(row.output, tokens_ok),
                "cache_read_input_tokens": row.cache_read,
                "cache_creation_input_tokens": row.cache_creation,
                "reasoning_output_tokens": null,
                "requests_without_usage": if answered { json!(row.without_usage) } else { Value::Null },
                "counts": counts,
            }));
        }
        out.extend(self.codex_rows());
        for r in &self.runtimes {
            for (model, state) in &r.models {
                out.push(json!({
                    "model": model,
                    "source": r.source,
                    "state": state,
                    "first_seen": null,
                    "last_seen": null,
                    "prompts": null,
                    "requests": null,
                    "input_tokens": null,
                    "output_tokens": null,
                    "cache_read_input_tokens": null,
                    "cache_creation_input_tokens": null,
                    "reasoning_output_tokens": null,
                    "requests_without_usage": null,
                    "counts": "unknown",
                }));
            }
        }
        out
    }

    /// Codex rows. Requests are known only from `token_usage_record` records.
    // #33: a row counted from cumulative samples has `requests: null` and is `partial`.
    fn codex_rows(&self) -> Vec<Value> {
        let dropped = self.codex.dropped();
        let mut out = Vec::new();
        for (model, row) in &self.codex.rows {
            let answered = model.is_some();
            let tokens_ok = answered && row.without_usage == 0;
            let requests_ok = answered && !row.sampled;
            let counts = match (answered, tokens_ok && requests_ok && !dropped) {
                (false, _) => "unknown",
                (true, true) => "reported",
                (true, false) => "partial",
            };
            let t = &row.tokens;
            let opt = |n: Option<u64>| if answered { json!(n) } else { Value::Null };
            out.push(json!({
                "model": model,
                "source": "codex",
                "state": null,
                "first_seen": row.first,
                "last_seen": row.last,
                "prompts": row.prompts,
                "requests": known(row.requests, requests_ok),
                "input_tokens": known(t.input, tokens_ok),
                "output_tokens": known(t.output, tokens_ok),
                "cache_read_input_tokens": opt(t.cached),
                "cache_creation_input_tokens": opt(t.cache_write),
                "reasoning_output_tokens": opt(t.reasoning),
                "requests_without_usage": known(row.without_usage, requests_ok),
                "counts": counts,
            }));
        }
        out
    }

    /// The window in effect: `7d` (files modified in the last 7 days) or `all`.
    fn window(&self) -> String {
        if self.all {
            "all".into()
        } else {
            format!("{WINDOW_DAYS}d")
        }
    }

    fn value(&self) -> Value {
        json!({
            "schema": "agentdog.models/v1",
            "window": self.window(),
            "sources": self.sources(),
            "models": self.models(),
        })
    }

    /// The report as pretty JSON with a trailing newline.
    pub fn to_json(&self) -> String {
        let mut s = serde_json::to_string_pretty(&self.value()).unwrap_or_default();
        s.push('\n');
        s
    }

    /// The report as two plain tables; `unknown` marks a count that is not knowable.
    pub fn to_text(&self) -> String {
        let cell = |v: &Value| match v {
            Value::Null => "unknown".to_string(),
            Value::String(s) => s.clone(),
            other => other.to_string(),
        };
        let mut s = if self.all {
            String::from("WINDOW  all history\n\n")
        } else {
            format!(
                "WINDOW  transcripts modified in the last {WINDOW_DAYS} days (--all for all history)\n\n"
            )
        };
        s.push_str("SOURCE              STATUS        DETAIL\n");
        for src in self.sources() {
            let detail = match src["source"].as_str() {
                // #33: Codex adds compressed files and unattributed usage.
                Some("claude-code" | "codex") if src.get("path").is_some() => format!(
                    "{}: {} files, {} outside window, {} malformed lines, {} oversize lines, {} unreadable files{}{}{}",
                    cell(&src["path"]),
                    src["files"],
                    src["files_outside_window"],
                    src["malformed_lines"],
                    src["oversize_lines"],
                    src["unreadable_files"],
                    match src.get("compressed_files") {
                        Some(n) => format!(", {n} compressed files"),
                        None => String::new(),
                    },
                    match src.get("unattributed_usage") {
                        Some(n) => format!(", {n} unattributed usage records"),
                        None => String::new(),
                    },
                    if src["truncated"] == true {
                        ", truncated"
                    } else {
                        ""
                    }
                ),
                _ => cell(
                    src.get("endpoint")
                        .or(src.get("detail"))
                        .unwrap_or(&json!("usage unknown")),
                ),
            };
            let _ = writeln!(
                s,
                "{:<19} {:<13} {detail}",
                cell(&src["source"]),
                cell(&src["status"])
            );
            // #33 ruling A: the same causes as `partial_reason`, in the same order.
            if let Some(reasons) = src.get("partial_reason").and_then(Value::as_array) {
                let list: Vec<String> = reasons.iter().map(cell).collect();
                let _ = writeln!(s, "{:<33} rows partial: {}", "", list.join("; "));
            }
        }
        s.push_str(
            "\nMODEL                          SOURCE        STATE      PROMPTS  REQUESTS  INPUT       OUTPUT      CACHE_READ  CACHE_WRITE  LAST_SEEN\n",
        );
        for m in self.models() {
            let state = if m["state"].is_null() {
                "-".into()
            } else {
                cell(&m["state"])
            };
            let model = if m["model"].is_null() {
                "(no request)".into()
            } else {
                cell(&m["model"])
            };
            let _ = writeln!(
                s,
                "{model:<30} {:<13} {state:<10} {:<8} {:<9} {:<11} {:<11} {:<11} {:<12} {}",
                cell(&m["source"]),
                cell(&m["prompts"]),
                cell(&m["requests"]),
                cell(&m["input_tokens"]),
                cell(&m["output_tokens"]),
                cell(&m["cache_read_input_tokens"]),
                cell(&m["cache_creation_input_tokens"]),
                if m["last_seen"].is_null() {
                    "-".into()
                } else {
                    cell(&m["last_seen"])
                },
            );
        }
        s
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn words(w: &[&str]) -> Vec<String> {
        w.iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn parse_models_options() {
        let o = parse(&words(&[
            "--text",
            "--all",
            "--claude-projects",
            "/p",
            "--bin-root",
            "/b1",
            "--bin-root",
            "/b2",
            "--ollama-port",
            "1234",
            "--llama-server-port",
            "5678",
        ]))
        .unwrap();
        assert!(o.text && o.all);
        assert_eq!(o.claude_projects, Some(PathBuf::from("/p")));
        assert_eq!(
            o.bin_roots,
            vec![PathBuf::from("/b1"), PathBuf::from("/b2")]
        );
        assert_eq!((o.ollama_port, o.llama_server_port), (1234, 5678));
        assert_eq!(parse(&[]).unwrap(), Options::default());
        for bad in [
            &["--ollama-port", "0"][..],
            &["--ollama-port", "70000"],
            &["--ollama-port", "1", "--ollama-port", "2"],
            &["--claude-projects"],
            &["--claude-projects", "/a", "--claude-projects", "/b"],
            &["--bogus"],
        ] {
            assert!(parse(&words(bad)).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn claude_dirs_reads_both_and_dedupes() {
        let env = |vars: &'static [(&'static str, &'static str)]| {
            move |k: &str| {
                vars.iter()
                    .find(|(n, _)| *n == k)
                    .map(|(_, v)| OsString::from(v))
            }
        };
        let o = Options::default();
        let both = env(&[("CLAUDE_CONFIG_DIR", "/cfg"), ("HOME", "/h")]);
        let p = |s: &str| PathBuf::from(s);
        assert_eq!(
            claude_dirs(&o, &both),
            [p("/cfg/projects"), p("/h/.claude/projects")]
        );
        let home = env(&[("CLAUDE_CONFIG_DIR", "rel"), ("HOME", "/h")]);
        assert_eq!(claude_dirs(&o, &home), [p("/h/.claude/projects")]);
        // CLAUDE_CONFIG_DIR naming ~/.claude is read once.
        let same = env(&[("CLAUDE_CONFIG_DIR", "/h/.claude"), ("HOME", "/h")]);
        assert_eq!(claude_dirs(&o, &same), [p("/h/.claude/projects")]);
        assert!(claude_dirs(&o, &env(&[])).is_empty());
        let flagged = Options {
            claude_projects: Some(p("/x")),
            ..Options::default()
        };
        assert_eq!(claude_dirs(&flagged, &both), [p("/x")]);
    }

    #[test]
    fn clean_strips_controls_and_caps_length() {
        assert_eq!(clean("a\u{1b}[31mb\n"), "a?[31mb?");
        assert_eq!(clean(&"x".repeat(500)).chars().count(), MAX_NAME);
    }
}
