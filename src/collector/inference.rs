//! Requests, tokens and API errors, counted from the clients' logs.
//!
//! Why: the logs repeat one request over several lines and can copy it to another file.
//! What: a request is counted at its first line. A later line adds only what its usage
//! has more. Requests are remembered by a hash, the newest `SEEN` of them. Counts are
//! kept per client, provider and model, at most `SERIES`; past that they go to `other`.
//! Test: `src/collector/tests/inference.rs`.
// See #97

use std::collections::{BTreeMap, HashMap, VecDeque};
use std::ffi::OsString;
use std::time::SystemTime;

use super::label;
use super::tail::Tail;
use crate::health::Reason;
use crate::models::live::{self, Client, Event, Usage};

const SEEN: usize = 8192;
const SERIES: usize = 64;
/// Most requests kept for `model_receipts`.
const RECEIPTS: usize = 256;
/// Seconds a request stays in `model_receipts`, and a sum in `ai_events`.
const KEEP: f64 = 120.0;

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct Series {
    /// `Claude` or `Codex`, as readers of the sample know them.
    pub client: &'static str,
    pub provider: &'static str,
    pub model: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Counts {
    pub requests: u64,
    /// Requests whose first line gives no input or no output count.
    pub without_usage: u64,
    pub input: u64,
    pub output: u64,
    pub cache_read: u64,
    pub cache_write: u64,
}

#[derive(Debug, Clone, PartialEq)]
pub struct Receipt {
    pub at: f64,
    pub client: &'static str,
    pub model: Option<String>,
    pub usage: Usage,
    pub key: Option<u64>,
}

/// What the answers show of the counts; taken once per tick, so no answer waits for a log.
#[derive(Debug, Clone)]
pub struct View {
    pub counts: BTreeMap<Series, Counts>,
    /// Claude API errors by kind.
    pub errors: BTreeMap<&'static str, u64>,
    pub receipts: VecDeque<Receipt>,
    /// Time, client, input and output tokens of one interval.
    pub events: VecDeque<(f64, &'static str, [u64; 2])>,
    pub states: [(Client, Result<(), Reason>); 2],
    /// Every log that was there at the start is found.
    pub searched: bool,
    /// Bytes written to the logs and not read yet.
    pub behind: u64,
    pub skipped_lines: u64,
    pub skipped_files: u64,
}

impl Default for View {
    fn default() -> Self {
        let none = Err(Reason::Unsupported);
        View {
            counts: BTreeMap::new(),
            errors: BTreeMap::new(),
            receipts: VecDeque::new(),
            events: VecDeque::new(),
            states: [(Client::Claude, none), (Client::Codex, none)],
            searched: false,
            behind: 0,
            skipped_lines: 0,
            skipped_files: 0,
        }
    }
}

#[derive(Default)]
struct Book {
    seen: HashMap<u64, (Usage, Series)>,
    order: VecDeque<u64>,
    counts: BTreeMap<Series, Counts>,
    errors: BTreeMap<&'static str, u64>,
    receipts: VecDeque<Receipt>,
    bad_lines: u64,
    /// Tokens of this tick per client: Claude, Codex; input, output.
    tick: [[u64; 2]; 2],
}

pub struct Inference {
    tail: Tail,
    since: String,
    book: Book,
    states: [(Client, Result<(), Reason>); 2],
    events: VecDeque<(f64, &'static str, [u64; 2])>,
}

pub fn client_name(c: Client) -> &'static str {
    match c {
        Client::Claude => "Claude",
        Client::Codex => "Codex",
    }
}

impl Inference {
    pub fn new(env: &dyn Fn(&str) -> Option<OsString>, start: SystemTime) -> Inference {
        let none = Err(Reason::Unsupported);
        Inference {
            tail: Tail::new(live::roots(env)),
            since: crate::time::rfc3339(start),
            book: Book::default(),
            states: [(Client::Claude, none), (Client::Codex, none)],
            events: VecDeque::new(),
        }
    }

    /// Reads what is new and returns the input and output tokens of this interval, or
    /// `None` when there is no log to read.
    pub fn poll(&mut self, at: f64) -> Option<[u64; 2]> {
        let (book, since) = (&mut self.book, self.since.as_str());
        book.tick = [[0; 2]; 2];
        self.tail.poll(|client, session, line| {
            let event = match line {
                Some(l) => live::line(client, l, since, session).unwrap_or_else(|()| {
                    book.bad_lines += 1;
                    None
                }),
                None => session.rest(),
            };
            if let Some(e) = event {
                book.add(client, e, at);
            }
        });
        for (client, state) in &mut self.states {
            *state = self.tail.state(*client);
        }
        let old = at - KEEP;
        while self.book.receipts.front().is_some_and(|r| r.at < old) {
            self.book.receipts.pop_front();
        }
        while self.events.front().is_some_and(|e| e.0 < old) {
            self.events.pop_front();
        }
        let tick = self.book.tick;
        for (client, sum) in [Client::Claude, Client::Codex].into_iter().zip(tick) {
            if sum != [0, 0] {
                self.events.push_back((at, client_name(client), sum));
            }
        }
        let any = self.states.iter().any(|(_, s)| s.is_ok());
        any.then(|| std::array::from_fn(|i| tick[0][i].saturating_add(tick[1][i])))
    }

    pub fn view(&self) -> View {
        View {
            counts: self.book.counts.clone(),
            errors: self.book.errors.clone(),
            receipts: self.book.receipts.clone(),
            events: self.events.clone(),
            states: self.states,
            searched: self.tail.searched(),
            behind: self.tail.behind(),
            skipped_lines: self.tail.skipped_lines.saturating_add(self.book.bad_lines),
            skipped_files: self.tail.skipped_files,
        }
    }
}

fn index(c: Client) -> usize {
    match c {
        Client::Claude => 0,
        Client::Codex => 1,
    }
}

/// How much `new` has more than `old`, and the larger of both.
fn grown(old: &Usage, new: &Usage) -> (Usage, Usage) {
    let more = |n: Option<u64>, o: Option<u64>| n.map(|n| n.saturating_sub(o.unwrap_or(0)));
    let gain = Usage {
        input: new.input.saturating_sub(old.input),
        output: new.output.saturating_sub(old.output),
        cache_read: more(new.cache_read, old.cache_read),
        cache_write: more(new.cache_write, old.cache_write),
        known: new.known,
    };
    let top = Usage {
        input: old.input.max(new.input),
        output: old.output.max(new.output),
        cache_read: old.cache_read.max(new.cache_read),
        cache_write: old.cache_write.max(new.cache_write),
        known: old.known || new.known,
    };
    (gain, top)
}

impl Book {
    fn add(&mut self, client: Client, event: Event, at: f64) {
        match event {
            Event::Error { key, kind } => {
                if key.is_none_or(|k| self.first(k, Usage::default(), None)) {
                    *self.errors.entry(kind).or_default() += 1;
                }
            }
            Event::Request {
                key,
                model,
                provider,
                usage,
            } => {
                if let Some(k) = key
                    && let Some((old, series)) = self.seen.get_mut(&k)
                {
                    let (gain, top) = grown(old, &usage);
                    *old = top;
                    if let Some(r) = self.receipts.iter_mut().rev().find(|r| r.key == key) {
                        r.usage = top;
                    }
                    let series = series.clone();
                    self.count(client, &series, &gain, 0);
                    return;
                }
                let model = model.map(|m| label::model(&m));
                let series = self.series(Series {
                    client: client_name(client),
                    provider: label::provider(&provider),
                    model: model.clone().unwrap_or_else(|| label::UNKNOWN.to_string()),
                });
                if let Some(k) = key {
                    self.first(k, usage, Some(&series));
                }
                self.count(client, &series, &usage, 1);
                if self.receipts.len() >= RECEIPTS {
                    self.receipts.pop_front();
                }
                self.receipts.push_back(Receipt {
                    at,
                    client: client_name(client),
                    model,
                    usage,
                    key,
                });
            }
        }
    }

    /// Remembers `key`; false when it was known.
    fn first(&mut self, key: u64, usage: Usage, series: Option<&Series>) -> bool {
        if self.seen.contains_key(&key) {
            return false;
        }
        if self.order.len() >= SEEN
            && let Some(old) = self.order.pop_front()
        {
            self.seen.remove(&old);
        }
        let series = series.cloned().unwrap_or(Series {
            client: "",
            provider: label::UNKNOWN,
            model: String::new(),
        });
        self.order.push_back(key);
        self.seen.insert(key, (usage, series));
        true
    }

    fn series(&self, s: Series) -> Series {
        if self.counts.contains_key(&s) || self.counts.len() < SERIES {
            return s;
        }
        Series {
            provider: label::OTHER,
            model: label::OTHER.to_string(),
            ..s
        }
    }

    fn count(&mut self, client: Client, series: &Series, u: &Usage, requests: u64) {
        let tick = &mut self.tick[index(client)];
        for (slot, n) in tick.iter_mut().zip([u.input, u.output]) {
            *slot = slot.saturating_add(n);
        }
        if !self.counts.contains_key(series) {
            self.counts.insert(series.clone(), Counts::default());
        }
        let Some(c) = self.counts.get_mut(series) else {
            return;
        };
        c.requests += requests;
        c.without_usage += u64::from(requests > 0 && !u.known);
        for (slot, n) in [
            (&mut c.input, u.input),
            (&mut c.output, u.output),
            (&mut c.cache_read, u.cache_read.unwrap_or(0)),
            (&mut c.cache_write, u.cache_write.unwrap_or(0)),
        ] {
            *slot = slot.saturating_add(n);
        }
    }
}
