//! `agentdog models`: which models are used on this machine, and how much.
//!
//! Why: #32, the local-only V1. Model use leaves local evidence: Claude Code session logs
//! record each request, and local runtimes answer on loopback. Reporting it needs no
//! account, and a count that is not knowable must read as unknown, never as zero.
//! What: `parse` reads the options; `run` reads Claude Code transcripts
//! (`claude::scan`), probes Ollama and llama-server on 127.0.0.1 (`probe`), and lists
//! other agent clients the inventory finds as discovered with unknown usage. It writes
//! no file and keeps no state, so two runs over unchanged input print the same report.
//! Test: `parse_models_options`, `claude_dir_precedence`, and `tests/models.rs`.
// #32: docs/agent/models.md is the contract.

mod claude;
mod probe;

use std::collections::BTreeSet;
use std::ffi::OsString;
use std::fmt::Write as _;
use std::path::{Path, PathBuf};

use serde_json::{Value, json};

use crate::inventory;

pub const OLLAMA_PORT: u16 = 11434;
pub const LLAMA_SERVER_PORT: u16 = 8080;
/// Longest model name kept, in characters.
const MAX_NAME: usize = 200;

/// Parsed `models` options.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Options {
    pub text: bool,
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

/// The Claude Code projects directory: the flag, else `$CLAUDE_CONFIG_DIR/projects`,
/// else `$HOME/.claude/projects`. Relative environment values are ignored.
fn claude_dir(opts: &Options, env: &dyn Fn(&str) -> Option<OsString>) -> Option<PathBuf> {
    if let Some(p) = &opts.claude_projects {
        return Some(p.clone());
    }
    let abs = |k: &str| env(k).map(PathBuf::from).filter(|p| p.is_absolute());
    abs("CLAUDE_CONFIG_DIR")
        .map(|d| d.join("projects"))
        .or_else(|| abs("HOME").map(|h| h.join(".claude").join("projects")))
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
    claude: claude::Scan,
    runtimes: Vec<probe::Runtime>,
    clients: Clients,
}

/// Runs every source once. Never fails: an absent or unreadable source is reported.
pub fn run(opts: &Options, env: &dyn Fn(&str) -> Option<OsString>) -> Report {
    let claude = match claude_dir(opts, env) {
        Some(dir) => claude::scan(&dir),
        None => claude::Scan {
            status: "unavailable",
            ..Default::default()
        },
    };
    Report {
        claude,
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
        let c = &self.claude;
        let mut out = vec![json!({
            "source": "claude-code",
            "status": c.status,
            "files": c.files,
            "malformed_lines": c.malformed,
            "oversize_lines": c.oversize,
            "unreadable_files": c.unreadable,
            "truncated": c.truncated,
        })];
        for r in &self.runtimes {
            out.push(json!({
                "source": r.source,
                "status": r.status,
                "endpoint": format!("127.0.0.1:{}", r.port),
            }));
        }
        match &self.clients {
            Clients::Found(names) => {
                for n in names {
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
        for (model, row) in &self.claude.rows {
            let tokens_ok = row.without_usage == 0;
            let complete = tokens_ok && !self.claude.truncated;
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
                "requests_without_usage": row.without_usage,
                "counts": if complete { "reported" } else { "partial" },
            }));
        }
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
                    "requests_without_usage": null,
                    "counts": "unknown",
                }));
            }
        }
        out
    }

    fn value(&self) -> Value {
        json!({
            "schema": "agentdog.models/v1",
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
        let mut s = String::from("SOURCE              STATUS        DETAIL\n");
        for src in self.sources() {
            let detail = match src["source"].as_str() {
                Some("claude-code") => format!(
                    "{} files, {} malformed lines, {} oversize lines{}",
                    src["files"],
                    src["malformed_lines"],
                    src["oversize_lines"],
                    if self.claude.truncated {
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
        assert!(o.text);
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
    fn claude_dir_precedence() {
        let env = |vars: &'static [(&'static str, &'static str)]| {
            move |k: &str| {
                vars.iter()
                    .find(|(n, _)| *n == k)
                    .map(|(_, v)| OsString::from(v))
            }
        };
        let o = Options::default();
        let both = env(&[("CLAUDE_CONFIG_DIR", "/cfg"), ("HOME", "/h")]);
        assert_eq!(claude_dir(&o, &both), Some(PathBuf::from("/cfg/projects")));
        let home = env(&[("CLAUDE_CONFIG_DIR", "rel"), ("HOME", "/h")]);
        assert_eq!(
            claude_dir(&o, &home),
            Some(PathBuf::from("/h/.claude/projects"))
        );
        assert_eq!(claude_dir(&o, &env(&[])), None);
        let flagged = Options {
            claude_projects: Some(PathBuf::from("/x")),
            ..Options::default()
        };
        assert_eq!(claude_dir(&flagged, &both), Some(PathBuf::from("/x")));
    }

    #[test]
    fn clean_strips_controls_and_caps_length() {
        assert_eq!(clean("a\u{1b}[31mb\n"), "a?[31mb?");
        assert_eq!(clean(&"x".repeat(500)).chars().count(), MAX_NAME);
    }
}
