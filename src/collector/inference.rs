//! Requests, tokens and API errors, counted from the clients' logs.
//!
//! Why: the logs repeat one request over several lines and can copy it to another file.
//! What: a request is counted at its first line. A later line adds only what its usage
//! has more. Requests are remembered by a hash, the newest `SEEN` of them by the time of
//! their record. One that is no newer than the newest forgotten one can be a copy, so it
//! is not counted but shown in [`View::too_old`]. Counts are kept per client, provider
//! and model, at most `SERIES`; past that they go to `other`. A request belongs to the
//! time of its record: one that is found late raises the counters, not the present rate.
//! Test: `src/collector/tests/inference.rs`.
// See #97

use std::collections::{BTreeMap, BTreeSet, HashMap, VecDeque};
use std::ffi::OsString;
use std::time::{SystemTime, UNIX_EPOCH};

use super::label;
use super::rates::PERIOD;
use super::tail::{Limits, Tail};
use crate::health::Reason;
use crate::models::live::{self, Client, Event, Usage};

const SEEN: usize = 8192;
const SERIES: usize = 64;
/// Most requests kept for `model_receipts`.
const RECEIPTS: usize = 256;
/// Seconds a request stays in `model_receipts`, and a sum in `ai_events`.
const KEEP: f64 = 120.0;
/// Intervals back to the last look at a folder, when it turns out to be unreadable.
const LOOKED: u32 = 3;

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
    /// Whether a request gave input, output, cache read, cache write. Without one, the
    /// 0 above means "not known".
    pub(super) given: [bool; 4],
}

impl Counts {
    /// Input, output, cache read or cache write, or `None` when no request gave it.
    pub fn tokens(&self, i: usize) -> Option<u64> {
        let n = [self.input, self.output, self.cache_read, self.cache_write][i];
        (n > 0 || self.given[i]).then_some(n)
    }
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
    /// Whether all use is known, or why not.
    pub complete: Result<(), &'static str>,
    /// Calls for the state of a file or folder, and for the list of a folder.
    pub calls: [u64; 2],
    /// Bytes written to the logs and not read yet.
    pub behind: u64,
    pub skipped_lines: u64,
    pub skipped_files: u64,
    /// Failed reads of a folder or a log.
    pub read_errors: u64,
    /// Requests and errors that are older than the memory reaches, and not counted.
    pub too_old: u64,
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
            complete: Err("searching"),
            calls: [0; 2],
            behind: 0,
            skipped_lines: 0,
            skipped_files: 0,
            read_errors: 0,
            too_old: 0,
        }
    }
}

#[derive(Default)]
struct Book {
    seen: HashMap<u64, (Usage, Series)>,
    /// Record time in milliseconds and key of every entry of `seen`.
    order: BTreeSet<(i64, u64)>,
    /// The newest time that was forgotten.
    floor: Option<i64>,
    too_old: u64,
    counts: BTreeMap<Series, Counts>,
    errors: BTreeMap<&'static str, u64>,
    receipts: VecDeque<Receipt>,
    bad_lines: u64,
    /// Tokens of this tick per client: Claude, Codex; input, output.
    tick: [[u64; 2]; 2],
    /// A request of this tick did not say how many tokens it used.
    unsure: bool,
    /// Tokens of older intervals: how many intervals ago, client, input and output;
    /// `None` when a request of that interval did not give them.
    late: BTreeMap<(u32, usize), Option<[u64; 2]>>,
}

/// When a record is from: wall clock in milliseconds, and seconds before this look.
#[derive(Clone, Copy)]
struct When {
    ms: i64,
    age: f64,
}

impl When {
    /// A record without a time, or from the future, is from now.
    fn of(at: Option<i64>, now: i64) -> When {
        let ms = at.unwrap_or(now).min(now);
        let age = now.saturating_sub(ms) as f64 / 1000.0;
        When { ms, age }
    }

    /// Whole intervals since then; 0 for the present one.
    fn back(self) -> u32 {
        (self.age / PERIOD) as u32
    }
}

pub struct Inference {
    tail: Tail,
    since: String,
    book: Book,
    states: [(Client, Result<(), Reason>); 2],
    events: VecDeque<(f64, &'static str, [u64; 2])>,
    /// End and tokens of older intervals that this look found.
    late: Vec<(f64, Option<[u64; 2]>)>,
    complete: Result<(), &'static str>,
}

pub fn client_name(c: Client) -> &'static str {
    match c {
        Client::Claude => "Claude",
        Client::Codex => "Codex",
    }
}

impl Inference {
    pub fn new(env: &dyn Fn(&str) -> Option<OsString>, start: SystemTime) -> Inference {
        Inference::with(env, start, Limits::default())
    }

    pub fn with(
        env: &dyn Fn(&str) -> Option<OsString>,
        start: SystemTime,
        limits: Limits,
    ) -> Inference {
        let since = start.duration_since(UNIX_EPOCH);
        let since = since.map_or(0, |d| d.as_secs() as i64);
        let none = Err(Reason::Unsupported);
        Inference {
            tail: Tail::new(live::roots(env), since, limits),
            since: crate::time::rfc3339(start),
            book: Book::default(),
            states: [(Client::Claude, none), (Client::Codex, none)],
            events: VecDeque::new(),
            late: Vec::new(),
            complete: Err("searching"),
        }
    }

    /// Use of older intervals that the last [`Inference::poll`] found.
    pub fn late(&mut self) -> Vec<(f64, Option<[u64; 2]>)> {
        std::mem::take(&mut self.late)
    }

    /// Reads what is new and returns the input and output tokens of this interval, or
    /// `None` when they are not known: there is no log to read, use can be missed as
    /// [`Tail::complete`] says, or a request did not give its usage.
    pub fn poll(&mut self, at: f64) -> Option<[u64; 2]> {
        let (book, since) = (&mut self.book, self.since.as_str());
        (book.tick, book.unsure) = ([[0; 2]; 2], false);
        let now = SystemTime::now().duration_since(UNIX_EPOCH);
        let now = now.map_or(0, |d| i64::try_from(d.as_millis()).unwrap_or(i64::MAX));
        // The logs that the first search has not found yet may have grown.
        let searched = self.tail.searched();
        self.tail.poll(|client, session, line| {
            let event = match line {
                Some(l) => live::line(client, l, since, session).unwrap_or_else(|()| {
                    book.bad_lines += 1;
                    None
                }),
                None => session.rest(),
            };
            if let Some(e) = event {
                book.add(client, e, at, now);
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
        self.late.clear();
        for ((back, client), sum) in std::mem::take(&mut self.book.late) {
            let end = at - f64::from(back) * PERIOD;
            self.late.push((end, sum));
            if let Some(sum) = sum.filter(|s| *s != [0, 0]) {
                self.event(end, CLIENTS[client], sum);
            }
        }
        let complete = self.tail.complete();
        if self.complete.is_ok() && complete.is_err() {
            // The use since the last look at the place that fails is not known either.
            let ends = (1..LOOKED).map(|n| (at - f64::from(n) * PERIOD, None));
            self.late.extend(ends);
        }
        self.complete = complete;
        for (client, sum) in CLIENTS.into_iter().zip(tick) {
            if sum != [0, 0] {
                self.event(at, client, sum);
            }
        }
        let any = self.states.iter().any(|(_, s)| s.is_ok());
        let known = any && searched && complete.is_ok() && !self.book.unsure;
        known.then(|| std::array::from_fn(|i| tick[0][i].saturating_add(tick[1][i])))
    }

    /// Adds tokens to the client's entry of that interval. The entries stay in order.
    fn event(&mut self, at: f64, client: Client, sum: [u64; 2]) {
        let name = client_name(client);
        let same = |e: &&mut (f64, &str, [u64; 2])| e.1 == name && (e.0 - at).abs() < PERIOD / 2.0;
        if let Some(e) = self.events.iter_mut().find(same) {
            for (slot, n) in e.2.iter_mut().zip(sum) {
                *slot = slot.saturating_add(n);
            }
            return;
        }
        let place = self.events.partition_point(|e| e.0 <= at);
        self.events.insert(place, (at, name, sum));
    }

    pub fn view(&self) -> View {
        View {
            counts: self.book.counts.clone(),
            errors: self.book.errors.clone(),
            receipts: self.book.receipts.clone(),
            events: self.events.clone(),
            states: self.states,
            searched: self.tail.searched(),
            complete: self.complete,
            calls: self.tail.calls(),
            behind: self.tail.behind(),
            skipped_lines: self.tail.skipped_lines.saturating_add(self.book.bad_lines),
            skipped_files: self.tail.skipped_files,
            read_errors: self.tail.read_errors(),
            too_old: self.book.too_old,
        }
    }
}

const CLIENTS: [Client; 2] = [Client::Claude, Client::Codex];

/// Place in [`CLIENTS`].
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
        known: old.known || new.known,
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
    fn add(&mut self, client: Client, event: Event, at: f64, now: i64) {
        match event {
            Event::Error { at, key, kind } => {
                let when = When::of(at, now);
                let repeated = key.is_some_and(|k| self.seen.contains_key(&k));
                if !repeated && self.first(key, when, Usage::default(), None) {
                    *self.errors.entry(kind).or_default() += 1;
                }
            }
            Event::Request {
                at: time,
                key,
                model,
                provider,
                usage,
            } => {
                let when = When::of(time, now);
                if let Some(k) = key
                    && let Some((old, series)) = self.seen.get_mut(&k)
                {
                    let (gain, top) = grown(old, &usage);
                    // Of a request that did not give its usage before, nothing was shown.
                    let shown = if old.known { gain } else { top };
                    *old = top;
                    if let Some(r) = self.receipts.iter_mut().rev().find(|r| r.key == key) {
                        r.usage = top;
                    }
                    let series = series.clone();
                    self.count(&series, &gain, 0);
                    self.show(client, &shown, when);
                    return;
                }
                let model = model.map(|m| label::model(&m));
                let series = self.series(Series {
                    client: client_name(client),
                    provider: label::provider(&provider),
                    model: model.clone().unwrap_or_else(|| label::UNKNOWN.to_string()),
                });
                if !self.first(key, when, usage, Some(&series)) {
                    return;
                }
                self.count(&series, &usage, 1);
                self.show(client, &usage, when);
                let receipt = Receipt {
                    at: at - when.age,
                    client: client_name(client),
                    model,
                    usage,
                    key,
                };
                // In the order of their times, so that the oldest one makes room.
                let place = self.receipts.partition_point(|r| r.at <= receipt.at);
                self.receipts.insert(place, receipt);
                if self.receipts.len() > RECEIPTS {
                    self.receipts.pop_front();
                }
            }
        }
    }

    /// Remembers a new `key`; false when it can be one that is forgotten already.
    fn first(
        &mut self,
        key: Option<u64>,
        when: When,
        usage: Usage,
        series: Option<&Series>,
    ) -> bool {
        if self.floor.is_some_and(|f| when.ms <= f) {
            self.too_old += 1;
            return false;
        }
        let Some(key) = key else { return true };
        let series = series.cloned().unwrap_or(Series {
            client: "",
            provider: label::UNKNOWN,
            model: String::new(),
        });
        self.order.insert((when.ms, key));
        self.seen.insert(key, (usage, series));
        if self.order.len() > SEEN
            && let Some((ms, old)) = self.order.pop_first()
        {
            self.seen.remove(&old);
            self.floor = self.floor.max(Some(ms));
        }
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

    /// Adds known tokens to the interval they belong to.
    fn show(&mut self, client: Client, u: &Usage, when: When) {
        let (back, client) = (when.back(), index(client));
        if when.age > KEEP {
            return;
        }
        if !u.known {
            if back == 0 {
                self.unsure = true;
            } else {
                self.late.insert((back, client), None);
            }
            return;
        }
        let slots = if back == 0 {
            &mut self.tick[client]
        } else {
            let late = self.late.entry((back, client)).or_insert(Some([0; 2]));
            let Some(slots) = late else { return };
            slots
        };
        for (slot, n) in slots.iter_mut().zip([u.input, u.output]) {
            *slot = slot.saturating_add(n);
        }
    }

    fn count(&mut self, series: &Series, u: &Usage, requests: u64) {
        if !self.counts.contains_key(series) {
            self.counts.insert(series.clone(), Counts::default());
        }
        let Some(c) = self.counts.get_mut(series) else {
            return;
        };
        c.requests += requests;
        for (slot, given) in c.given.iter_mut().zip([
            u.known,
            u.known,
            u.cache_read.is_some(),
            u.cache_write.is_some(),
        ]) {
            *slot |= given;
        }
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
