//! One log line at a time, for a reader that follows the logs as they grow.
//!
//! Why: `agentdog collect` counts requests while they happen. It must read a record as
//! `agentdog models` does, so the record rules stay in `claude` and `codex`.
//! What: [`line`] turns one line into at most one [`Event`]. An event holds numbers, a
//! hash of the request's id, a model and a provider name; no other text of the line.
//! Test: `src/collector/tests/inference.rs`.
// #97: docs/agent/collector.md#inference is the contract.

use std::ffi::OsString;
use std::path::PathBuf;

use serde_json::Value;

use super::codex::{self, Tokens};
use super::{Options, claude, claude_dirs};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Client {
    Claude,
    Codex,
}

/// Input counts what the model read, cached tokens included, for both clients.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Usage {
    pub input: u64,
    pub output: u64,
    pub cache_read: Option<u64>,
    pub cache_write: Option<u64>,
    /// The line gives input and output. Without it, their 0 means "not known".
    pub known: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Event {
    /// A line of a request. Claude repeats a request, and a later line can hold more.
    Request {
        /// Time of the record in milliseconds since the Unix epoch, when it has one.
        at: Option<i64>,
        key: Option<u64>,
        model: Option<String>,
        provider: String,
        usage: Usage,
    },
    /// An API error the log marks, with a kind from [`ERRORS`].
    Error {
        at: Option<i64>,
        key: Option<u64>,
        kind: &'static str,
    },
}

/// Error kinds that are passed on; any other text of the log becomes `other`.
pub const ERRORS: [&str; 8] = [
    "authentication_failed",
    "billing_error",
    "invalid_request",
    "max_output_tokens",
    "model_not_found",
    "overloaded",
    "rate_limit",
    "server_error",
];

/// What the earlier lines of one Codex session say about the next one.
#[derive(Debug, Default)]
pub struct Session {
    model: Option<String>,
    provider: Option<String>,
    total: Option<Tokens>,
    /// The session has `token_usage_record` lines, so its cumulative samples are copies.
    records: bool,
    /// Usage from a sample, kept until the next line shows that no record holds it too.
    held: Option<Event>,
}

/// The folders the clients write their logs to.
pub fn roots(env: &dyn Fn(&str) -> Option<OsString>) -> Vec<(Client, PathBuf)> {
    let mut out: Vec<_> = claude_dirs(&Options::default(), env)
        .into_iter()
        .map(|d| (Client::Claude, d))
        .collect();
    if let Some(home) = codex::home(env) {
        for sub in ["sessions", "archived_sessions"] {
            out.push((Client::Codex, home.join(sub)));
        }
    }
    out
}

/// Reads one line. `since` is an RFC 3339 time in UTC: an older record, which a resumed
/// session copies into its new file, is no new request. `Err` means a line that should
/// be a record and does not parse.
pub fn line(
    client: Client,
    line: &[u8],
    since: &str,
    session: &mut Session,
) -> Result<Option<Event>, ()> {
    let wanted = match client {
        Client::Claude => {
            claude::contains(line, b"\"assistant\"")
                && !claude::contains(line, b"\"toolUseResult\":")
        }
        Client::Codex => {
            codex::wanted(line)
                || claude::contains(&line[..line.len().min(256)], b"\"session_meta\"")
        }
    };
    if !wanted {
        return Ok(None);
    }
    let v: Value = serde_json::from_slice(line).map_err(|_| ())?;
    // Both end in `Z`; the first 19 characters are date and time to the second.
    let time = claude::timestamp(&v);
    let old = time.as_ref().is_some_and(|t| t.get(..19) < since.get(..19));
    let at = time.as_deref().and_then(crate::time::parse_ms);
    let event = match client {
        Client::Claude => claude_event(&v, at),
        Client::Codex => codex_event(&v, at, session),
    };
    if old {
        session.held = None;
    }
    Ok(event.filter(|_| !old))
}

fn claude_event(v: &Value, at: Option<i64>) -> Option<Event> {
    if v["type"] != "assistant" {
        return None;
    }
    if v["isApiErrorMessage"] == true {
        let kind = v["error"].as_str().unwrap_or("");
        return Some(Event::Error {
            at,
            key: v["uuid"].as_str().map(|u| claude::hash_of(&[Some(u)])),
            kind: ERRORS.into_iter().find(|k| *k == kind).unwrap_or("other"),
        });
    }
    let (key, model, u) = claude::request_of(v)?;
    // The log names no provider, but the hosted ones mark their message ids.
    let id = v["message"]["id"].as_str().unwrap_or("");
    let provider = if id.starts_with("msg_bdrk_") {
        "aws.bedrock"
    } else if id.starts_with("msg_vrtx_") {
        "gcp.vertex_ai"
    } else {
        "anthropic"
    };
    let input = [u.input, u.cache_read, u.cache_creation];
    let input = input.into_iter().flatten().fold(0, u64::saturating_add);
    Some(Event::Request {
        at,
        key,
        model: Some(super::clean(model)),
        provider: provider.to_string(),
        usage: Usage {
            input,
            output: u.output.unwrap_or(0),
            cache_read: u.cache_read,
            cache_write: u.cache_creation,
            known: u.input.is_some() && u.output.is_some(),
        },
    })
}

fn codex_event(v: &Value, at: Option<i64>, s: &mut Session) -> Option<Event> {
    let p = &v["payload"];
    match (v["type"].as_str()?, p["type"].as_str()) {
        ("session_meta", _) => {
            s.provider = codex::name(&p["model_provider"]);
            None
        }
        ("turn_context", _) => {
            if let Some(m) = codex::name(&p["model"]) {
                s.model = Some(m);
            }
            None
        }
        ("token_usage_record", _) => {
            s.records = true;
            s.held = None;
            let key = p["response_id"]
                .as_str()
                .map(|id| claude::hash_of(&[Some(id)]));
            let model = codex::name(&p["model"]).or_else(|| s.model.clone());
            Some(s.request(at, key, model, Tokens::of(&p["usage"])))
        }
        ("event_msg", Some("token_count")) if !s.records => {
            let total = Tokens::of(&p["info"]["total_token_usage"])?;
            // The first sample seen can hold hours of earlier use: take its last request.
            let new = match s.total.replace(total) {
                Some(before) => total.since(&before),
                None => Tokens::of(&p["info"]["last_token_usage"])?,
            };
            if new.input == 0 && new.output == 0 {
                return None; // a repeated sample
            }
            // A sample has no id. Its time and its running total know a copy in another file.
            let ids = [total.input, total.output].map(|n| n.to_string());
            let key = v["timestamp"]
                .as_str()
                .map(|t| claude::hash_of(&[Some(t), Some(&ids[0]), Some(&ids[1])]));
            let next = s.request(at, key, s.model.clone(), Some(new));
            s.held.replace(next)
        }
        _ => None,
    }
}

impl Session {
    fn request(
        &self,
        at: Option<i64>,
        key: Option<u64>,
        model: Option<String>,
        t: Option<Tokens>,
    ) -> Event {
        let known = t.is_some();
        let t = t.unwrap_or_default();
        Event::Request {
            at,
            key,
            model,
            provider: self.provider.clone().unwrap_or_default(),
            usage: Usage {
                input: t.input,
                output: t.output,
                cache_read: t.cached,
                cache_write: t.cache_write,
                known,
            },
        }
    }

    /// Usage still held when the file did not grow any more.
    pub fn rest(&mut self) -> Option<Event> {
        self.held.take()
    }
}
