//! Bounded, crash-safe event store: JSONL segments under `<state>/events/`.
//!
//! Why: the sampler must survive crashes and a full disk without losing its place or
//! filling the host. What: whole lines are appended with one write to an `O_APPEND`
//! segment and fsynced per batch; segments rotate at a target size; before a new segment
//! opens, the oldest segments are deleted until the total fits the cap, and the loss is
//! recorded as a `store_evicted` gap. Startup truncates a torn trailing line. A `flock`
//! on `<state>/lock` keeps a second writer out. Incident events are deduplicated by
//! their key and outcome against the last two segments.
//! Test: `eviction_at_cap_records_a_gap`, `duplicates_are_skipped_across_reopen`,
//! `torn_trailing_line_is_truncated_on_open`, `second_writer_is_refused`.
// See #8

use std::collections::{HashSet, VecDeque};
use std::fs::{self, File};
use std::io::{self, BufRead, BufReader, Read, Seek, SeekFrom, Write};
use std::os::fd::AsRawFd;
use std::path::{Path, PathBuf};
use std::time::SystemTime;

use serde_json::{Value, json};

use crate::event::{Event, Gap, Kind};
use crate::state::{
    EVENTS_DIR, LOCK_FILE, META_FILE, ensure_private_dir, open_private_append, sync_dir,
    write_atomic,
};
use crate::time::rfc3339;

/// Segment rotation target.
pub const SEGMENT_BYTES: u64 = 4 * 1024 * 1024;
/// Total size cap for all segments.
pub const CAP_BYTES: u64 = 100 * 1024 * 1024;
/// Most dedup entries kept in memory.
const DEDUP_MAX: usize = 100_000;

/// Size limits; tests shrink them.
#[derive(Debug, Clone, Copy)]
pub struct Limits {
    pub segment_bytes: u64,
    pub cap_bytes: u64,
}

impl Default for Limits {
    fn default() -> Self {
        Limits {
            segment_bytes: SEGMENT_BYTES,
            cap_bytes: CAP_BYTES,
        }
    }
}

/// Why an append or open failed.
#[derive(Debug)]
pub enum StoreError {
    /// Another process holds the store lock.
    Locked,
    /// The filesystem is full; nothing was appended and the store is marked degraded.
    Degraded(String),
    Io(io::Error),
}

impl std::fmt::Display for StoreError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            StoreError::Locked => write!(f, "another agentdog instance holds the store lock"),
            StoreError::Degraded(why) => write!(f, "store degraded: {why}"),
            StoreError::Io(e) => write!(f, "store i/o error: {e}"),
        }
    }
}

impl From<io::Error> for StoreError {
    fn from(e: io::Error) -> Self {
        StoreError::Io(e)
    }
}

/// Counts from one append.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct Appended {
    pub written: usize,
    pub duplicates: usize,
}

/// The single writer of a state directory's event store.
pub struct Store {
    root: PathBuf,
    events_dir: PathBuf,
    limits: Limits,
    _lock: File,
    seg_no: u64,
    seg: File,
    seg_len: u64,
    next_seq: u64,
    seen: HashSet<u64>,
    seen_order: VecDeque<u64>,
    /// Store-generated events (eviction gaps) not yet durable.
    carry: Vec<Event>,
    degraded: Option<String>,
    /// Test shim: fail with ENOSPC once a segment would exceed this many bytes.
    #[cfg(test)]
    pub fail_after_bytes: Option<u64>,
}

fn segment_name(n: u64) -> String {
    format!("seg-{n:08}.jsonl")
}

/// Segment numbers present in `events_dir`, ascending.
fn list_segments(events_dir: &Path) -> io::Result<Vec<u64>> {
    let mut out: Vec<u64> = fs::read_dir(events_dir)?
        .filter_map(Result::ok)
        .filter_map(|e| {
            let name = e.file_name().into_string().ok()?;
            name.strip_prefix("seg-")?
                .strip_suffix(".jsonl")?
                .parse()
                .ok()
        })
        .collect();
    out.sort_unstable();
    Ok(out)
}

/// `seq` of the first line of a segment.
fn first_seq(path: &Path) -> Option<u64> {
    let mut line = String::new();
    BufReader::new(File::open(path).ok()?)
        .take(1 << 20)
        .read_line(&mut line)
        .ok()?;
    serde_json::from_str::<Value>(&line).ok()?["seq"].as_u64()
}

fn is_disk_full(e: &io::Error) -> bool {
    matches!(e.raw_os_error(), Some(libc::ENOSPC | libc::EDQUOT))
        || e.kind() == io::ErrorKind::StorageFull
}

fn lock_exclusive(f: &File) -> Result<(), StoreError> {
    // SAFETY: flock takes a valid open descriptor and an operation flag; no memory access.
    let rc = unsafe { libc::flock(f.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) };
    if rc == 0 {
        return Ok(());
    }
    let e = io::Error::last_os_error();
    if e.raw_os_error() == Some(libc::EWOULDBLOCK) {
        Err(StoreError::Locked)
    } else {
        Err(StoreError::Io(e))
    }
}

// #9: the `flock` belongs to the open file description, and every child forked while the
// store is open holds a copy of the lock descriptor until it execs (`O_CLOEXEC` closes it
// only then). Closing our descriptor alone would leave the lock held by such a child, so a
// store reopened at that moment in this process, or a sampler restarted at once, would
// read `Locked`. `LOCK_UN` releases the lock for every copy.
impl Drop for Store {
    /// Releases the single-instance lock before the descriptor closes.
    /// Test: `reopen_is_not_blocked_by_a_forked_child`.
    fn drop(&mut self) {
        // SAFETY: flock on the descriptor this store owns; no memory access.
        unsafe { libc::flock(self._lock.as_raw_fd(), libc::LOCK_UN) };
    }
}

impl Store {
    /// Opens (creating if needed) the store under `root`, taking the single-instance lock.
    ///
    /// What: truncates a torn trailing line in the newest segment and records it as a
    /// `store` event; rebuilds the next sequence number and the dedup set from the last
    /// two segments.
    /// Test: `torn_trailing_line_is_truncated_on_open`, `second_writer_is_refused`.
    pub fn open(root: &Path, limits: Limits) -> Result<Store, StoreError> {
        ensure_private_dir(root)?;
        let events_dir = root.join(EVENTS_DIR);
        ensure_private_dir(&events_dir)?;
        let lock = open_private_append(&root.join(LOCK_FILE))?;
        lock_exclusive(&lock)?;

        let mut segs = list_segments(&events_dir)?;
        if segs.is_empty() {
            segs.push(1);
        }
        let seg_no = *segs.last().unwrap_or(&1);
        let seg_path = events_dir.join(segment_name(seg_no));
        let seg = open_private_append(&seg_path)?;
        sync_dir(&events_dir)?;
        let torn = truncate_torn_tail(&seg)?;
        let seg_len = seg.metadata()?.len();

        let mut store = Store {
            root: root.to_path_buf(),
            events_dir,
            limits,
            _lock: lock,
            seg_no,
            seg,
            seg_len,
            next_seq: 1,
            seen: HashSet::new(),
            seen_order: VecDeque::new(),
            carry: Vec::new(),
            degraded: None,
            #[cfg(test)]
            fail_after_bytes: None,
        };
        for n in segs.iter().rev().take(2).rev() {
            store.absorb_segment(&store.events_dir.join(segment_name(*n)))?;
        }
        if torn > 0 {
            let mut gap = Gap::new("torn_line_truncated", 1);
            gap.bytes = torn;
            let mut e = Event::new(Kind::Store, rfc3339(SystemTime::now()));
            e.gap = Some(gap);
            store.carry.push(e);
        }
        Ok(store)
    }

    /// Reads one segment's sequence numbers and dedup tokens into memory.
    fn absorb_segment(&mut self, path: &Path) -> io::Result<()> {
        let reader = BufReader::new(File::open(path)?);
        for line in reader.split(b'\n') {
            let Ok(v) = serde_json::from_slice::<Value>(&line?) else {
                continue;
            };
            if let Some(seq) = v["seq"].as_u64() {
                self.next_seq = self.next_seq.max(seq + 1);
            }
            if let Some(key) = v["key"].as_str() {
                let outcome = v["outcome"].as_str().unwrap_or("");
                self.remember(crate::fnv::hash(format!("{key}|{outcome}").as_bytes()));
            }
        }
        Ok(())
    }

    fn remember(&mut self, token: u64) {
        if self.seen.insert(token) {
            self.seen_order.push_back(token);
            if self.seen_order.len() > DEDUP_MAX {
                if let Some(old) = self.seen_order.pop_front() {
                    self.seen.remove(&old);
                }
            }
        }
    }

    /// Appends `events` durably (one write, then fsync); duplicates are skipped.
    ///
    /// Why: callers save transcript cursors only after this returns `Ok`, so a crash
    /// between the two replays events that dedup then drops.
    /// What: assigns sequence numbers; rotates and evicts first when the segment is at
    /// its target size; on ENOSPC truncates any partial write, marks the store degraded
    /// in `meta.json` and returns `Degraded` with nothing appended.
    /// Test: `eviction_at_cap_records_a_gap`, `disk_full_marks_degraded_and_appends_nothing`,
    /// `duplicates_are_skipped_across_reopen`.
    pub fn append(&mut self, events: Vec<Event>) -> Result<Appended, StoreError> {
        let mut stats = Appended::default();
        let mut batch_tokens = HashSet::new();
        let mut fresh: Vec<Event> = Vec::with_capacity(events.len());
        for e in events {
            if let Some(t) = e.dedup_token() {
                if self.seen.contains(&t) || !batch_tokens.insert(t) {
                    stats.duplicates += 1;
                    continue;
                }
            }
            fresh.push(e);
        }
        if fresh.is_empty() && self.carry.is_empty() {
            return Ok(stats);
        }
        if self.seg_len >= self.limits.segment_bytes {
            self.rotate()?;
        }
        let mut all = std::mem::take(&mut self.carry);
        let carried = all.len();
        all.extend(fresh);
        let mut buf = String::new();
        let mut seq = self.next_seq;
        for e in &mut all {
            e.seq = seq;
            seq += 1;
            buf.push_str(&e.to_line());
        }
        if let Err(err) = self.write_durably(buf.as_bytes()) {
            all.truncate(carried);
            self.carry = all;
            return Err(self.fail(err));
        }
        self.seg_len += buf.len() as u64;
        self.next_seq = seq;
        for e in &all {
            if let Some(t) = e.dedup_token() {
                self.remember(t);
            }
        }
        stats.written = all.len() - carried;
        if self.degraded.take().is_some() {
            self.write_meta(&json!({}))?;
        }
        Ok(stats)
    }

    fn write_durably(&mut self, bytes: &[u8]) -> io::Result<()> {
        #[cfg(test)]
        if let Some(limit) = self.fail_after_bytes {
            if self.seg_len + bytes.len() as u64 > limit {
                let _ = self.seg.write_all(&bytes[..bytes.len() / 2]);
                return Err(io::Error::from_raw_os_error(libc::ENOSPC));
            }
        }
        self.seg.write_all(bytes)?;
        self.seg.sync_data()
    }

    /// Rolls back a failed write and classifies the error.
    fn fail(&mut self, err: io::Error) -> StoreError {
        let _ = self.seg.set_len(self.seg_len);
        let _ = self.seg.sync_all();
        if is_disk_full(&err) {
            let why = format!("filesystem full: {err}");
            self.degraded = Some(why.clone());
            let _ = self.write_meta(&json!({}));
            StoreError::Degraded(why)
        } else {
            StoreError::Io(err)
        }
    }

    /// Closes the current segment, evicts oldest segments to fit the cap, opens the next.
    fn rotate(&mut self) -> io::Result<()> {
        let segs = list_segments(&self.events_dir)?;
        let sizes: Vec<u64> = segs
            .iter()
            .map(|n| fs::metadata(self.events_dir.join(segment_name(*n))).map_or(0, |m| m.len()))
            .collect();
        let mut total: u64 = sizes.iter().sum();
        let mut evicted = 0u64;
        let mut evicted_bytes = 0u64;
        let mut lost: Option<(u64, u64)> = None;
        for (i, n) in segs.iter().enumerate() {
            if total + self.limits.segment_bytes <= self.limits.cap_bytes {
                break;
            }
            let path = self.events_dir.join(segment_name(*n));
            let first = first_seq(&path);
            let next_first = segs
                .get(i + 1)
                .and_then(|m| first_seq(&self.events_dir.join(segment_name(*m))))
                .unwrap_or(self.next_seq);
            fs::remove_file(&path)?;
            total -= sizes[i];
            evicted += 1;
            evicted_bytes += sizes[i];
            if let Some(first) = first {
                let last = next_first.saturating_sub(1).max(first);
                lost = Some(lost.map_or((first, last), |(a, _)| (a, last)));
            }
        }
        self.seg_no += 1;
        self.seg = open_private_append(&self.events_dir.join(segment_name(self.seg_no)))?;
        self.seg_len = 0;
        sync_dir(&self.events_dir)?;
        if evicted > 0 {
            let mut gap = Gap::new("store_evicted", evicted);
            gap.bytes = evicted_bytes;
            gap.seq_range = lost;
            self.carry.push(Event::gap(rfc3339(SystemTime::now()), gap));
        }
        Ok(())
    }

    /// Writes `meta.json`: degraded state, update time, plus caller status fields.
    pub fn write_meta(&self, status: &Value) -> io::Result<()> {
        let mut meta = json!({
            "v": 1,
            "degraded": self.degraded,
            "updated_at": rfc3339(SystemTime::now()),
        });
        if let (Some(m), Some(s)) = (meta.as_object_mut(), status.as_object()) {
            for (k, v) in s {
                m.insert(k.clone(), v.clone());
            }
        }
        write_atomic(&self.root.join(META_FILE), meta.to_string().as_bytes())
    }
}

/// Truncates bytes after the last newline (a torn write); returns how many were removed.
fn truncate_torn_tail(f: &File) -> io::Result<u64> {
    let len = f.metadata()?.len();
    if len == 0 {
        return Ok(0);
    }
    let mut r = f;
    let mut pos = len;
    let mut buf = vec![0u8; 64 * 1024];
    while pos > 0 {
        let start = pos.saturating_sub(buf.len() as u64);
        let n = usize::try_from(pos - start).unwrap_or(buf.len());
        r.seek(SeekFrom::Start(start))?;
        r.read_exact(&mut buf[..n])?;
        if let Some(i) = buf[..n].iter().rposition(|&b| b == b'\n') {
            let keep = start + i as u64 + 1;
            if keep < len {
                f.set_len(keep)?;
                f.sync_all()?;
            }
            return Ok(len - keep);
        }
        pos = start;
    }
    f.set_len(0)?;
    f.sync_all()?;
    Ok(len)
}

/// Events read back from a store.
#[derive(Debug, Default)]
pub struct ReadBack {
    pub events: Vec<Value>,
    /// Lines that were not valid JSON objects (skipped).
    pub malformed: usize,
    /// Matching events dropped because of the limit (oldest first).
    pub truncated: usize,
}

/// Reads stored events in sequence order without taking the lock.
///
/// What: keeps events whose `observed_at` is at or after `since` (both RFC 3339 UTC
/// second-precision strings, so text order is time order), and only the newest `limit`.
/// Test: `read_back_filters_by_time_and_limit`.
pub fn read_events(root: &Path, since: Option<&str>, limit: usize) -> io::Result<ReadBack> {
    let events_dir = root.join(EVENTS_DIR);
    let mut out = ReadBack::default();
    let mut kept: VecDeque<Value> = VecDeque::new();
    let segs = match list_segments(&events_dir) {
        Ok(s) => s,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(out),
        Err(e) => return Err(e),
    };
    for n in segs {
        let Ok(f) = File::open(events_dir.join(segment_name(n))) else {
            continue; // evicted while reading
        };
        for line in BufReader::new(f).split(b'\n') {
            let line = line?;
            let v = match serde_json::from_slice::<Value>(&line) {
                Ok(v) if v.is_object() => v,
                _ => {
                    out.malformed += 1;
                    continue;
                }
            };
            if let Some(s) = since {
                if v["observed_at"].as_str().is_none_or(|t| t < s) {
                    continue;
                }
            }
            kept.push_back(v);
            if kept.len() > limit {
                kept.pop_front();
                out.truncated += 1;
            }
        }
    }
    out.events = kept.into();
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::event::{Outcome, Token};
    use crate::state::testutil::TempDir;

    fn incident(key: &str, outcome: Outcome) -> Event {
        let mut e = Event::new(Kind::ToolRequest, "2026-01-01T00:00:00Z".into());
        e.key = Some(key.into());
        e.outcome = Some(outcome);
        e.tool = Token::new("Bash");
        e
    }

    fn all_lines(root: &Path) -> Vec<Value> {
        read_events(root, None, usize::MAX).unwrap().events
    }

    #[test]
    fn appends_assign_increasing_seq_and_survive_reopen() {
        let t = TempDir::new("store-seq");
        {
            let mut s = Store::open(t.path(), Limits::default()).unwrap();
            let got = s
                .append(vec![
                    incident("a", Outcome::Requested),
                    incident("b", Outcome::Requested),
                ])
                .unwrap();
            assert_eq!(
                got,
                Appended {
                    written: 2,
                    duplicates: 0
                }
            );
        }
        let mut s = Store::open(t.path(), Limits::default()).unwrap();
        s.append(vec![incident("c", Outcome::Requested)]).unwrap();
        let seqs: Vec<u64> = all_lines(t.path())
            .iter()
            .map(|v| v["seq"].as_u64().unwrap())
            .collect();
        assert_eq!(seqs, vec![1, 2, 3]);
    }

    #[test]
    fn duplicates_are_skipped_across_reopen() {
        let t = TempDir::new("store-dedup");
        {
            let mut s = Store::open(t.path(), Limits::default()).unwrap();
            s.append(vec![incident("k", Outcome::Requested)]).unwrap();
        }
        let mut s = Store::open(t.path(), Limits::default()).unwrap();
        let got = s
            .append(vec![
                incident("k", Outcome::Requested),
                incident("k", Outcome::Executed),
                incident("k", Outcome::Executed),
            ])
            .unwrap();
        assert_eq!(
            got,
            Appended {
                written: 1,
                duplicates: 2
            }
        );
        assert_eq!(all_lines(t.path()).len(), 2);
    }

    #[test]
    fn git_findings_are_one_incident_per_line_beside_old_records() {
        let t = TempDir::new("store-git");
        let now = || "2026-01-01T00:00:00Z".to_string();
        drop(Store::open(t.path(), Limits::default()).unwrap());
        // #9: a finding record in the form before the Git fields, with its key then.
        let old = r#"{"finding":{"class":"rules","line":3,"line_count":1,"lines":[3],"name":"rules","path":"/r/CLAUDE.md","rule":"config.hidden_character"},"key":"ca3c9c6b18fdfd9f","kind":"finding","observed_at":"2025-12-01T00:00:00Z","seq":1,"v":1}"#;
        let events = t.path().join("events");
        let seg = events.join(segment_name(
            *list_segments(&events).unwrap().last().unwrap(),
        ));
        fs::write(seg, format!("{old}\n")).unwrap();
        let old: Value = serde_json::from_str(old).unwrap();
        let git = |line: u64| {
            let f = json!({"rule": "git.github_token", "repo": "/r", "path": "a", "line": line,
                "stage": "staged", "would_block": true});
            Event::finding(now(), "h", &f)
        };
        let batch = || vec![Event::finding(now(), "h", &old["finding"]), git(1), git(2)];
        for written in [2, 0] {
            let mut s = Store::open(t.path(), Limits::default()).unwrap();
            let got = s.append(batch()).unwrap();
            let duplicates = 3 - written;
            assert_eq!(
                got,
                Appended {
                    written,
                    duplicates
                }
            );
        }
        let lines = all_lines(t.path());
        assert_eq!(lines.len(), 3);
        assert_eq!(lines[0], old);
        assert_eq!(lines[2]["finding"]["line"], 2);
    }

    /// A pipe whose two ends close on exec; `(read, write)`.
    fn cloexec_pipe() -> (libc::c_int, libc::c_int) {
        let mut fds: [libc::c_int; 2] = [0; 2];
        // SAFETY: pipe fills the two descriptors of `fds`; fcntl only sets their flags.
        unsafe {
            assert_eq!(libc::pipe(fds.as_mut_ptr()), 0);
            for fd in fds {
                assert_eq!(libc::fcntl(fd, libc::F_SETFD, libc::FD_CLOEXEC), 0);
            }
        }
        (fds[0], fds[1])
    }

    /// #9: a child forked while the store is open, and not yet exec'd, holds a copy of the
    /// lock descriptor; dropping the store must still release the lock at once.
    ///
    /// What: the child signals on `forked` from `pre_exec` and then blocks on `release`, so
    /// its copy lives until the reopen has been tried, however loaded the host is. The
    /// parent waits at most `WAIT_MS` for the signal, so a spawn that fails before
    /// `pre_exec` fails the test instead of hanging it; the child is always released and
    /// reaped.
    #[test]
    fn reopen_is_not_blocked_by_a_forked_child() {
        use std::os::unix::process::CommandExt;
        const WAIT_MS: libc::c_int = 5000;
        let t = TempDir::new("store-fork");
        let s = Store::open(t.path(), Limits::default()).unwrap();
        let (forked_rd, forked_wr) = cloexec_pipe();
        let (release_rd, release_wr) = cloexec_pipe();
        let child = std::thread::spawn(move || {
            let mut cmd = std::process::Command::new("/bin/sh");
            cmd.args(["-c", "exit 0"]).env_clear();
            // SAFETY: after fork the closure calls only write(2) and read(2), both
            // async-signal-safe, on descriptors this test owns; no allocation, no std call.
            unsafe {
                cmd.pre_exec(move || {
                    let mut b = [0u8; 1];
                    libc::write(forked_wr, b"x".as_ptr().cast(), 1);
                    libc::read(release_rd, b.as_mut_ptr().cast(), 1);
                    Ok(())
                });
            }
            cmd.status()
        });
        let mut poll = libc::pollfd {
            fd: forked_rd,
            events: libc::POLLIN,
            revents: 0,
        };
        // SAFETY: one valid pollfd, a bounded wait.
        let forked = unsafe { libc::poll(&mut poll, 1, WAIT_MS) } == 1;
        let held = if forked {
            drop(s);
            let reopened = Store::open(t.path(), Limits::default());
            reopened.as_ref().err().map(|e| e.to_string())
        } else {
            None
        };
        // SAFETY: one byte from a static buffer; releases the child whether or not it forked.
        unsafe { libc::write(release_wr, b"x".as_ptr().cast(), 1) };
        let status = child.join().expect("spawn thread panicked");
        // SAFETY: closes the four pipe descriptors this test opened.
        unsafe {
            for fd in [forked_rd, forked_wr, release_rd, release_wr] {
                libc::close(fd);
            }
        }
        assert!(
            forked,
            "the child did not reach pre_exec within {WAIT_MS} ms"
        );
        assert!(status.as_ref().is_ok_and(|st| st.success()), "{status:?}");
        assert_eq!(held, None, "the forked child's copy kept the lock");
    }

    #[test]
    fn second_writer_is_refused() {
        let t = TempDir::new("store-lock");
        let _first = Store::open(t.path(), Limits::default()).unwrap();
        assert!(matches!(
            Store::open(t.path(), Limits::default()),
            Err(StoreError::Locked)
        ));
    }

    #[test]
    fn torn_trailing_line_is_truncated_on_open() {
        let t = TempDir::new("store-torn");
        {
            let mut s = Store::open(t.path(), Limits::default()).unwrap();
            s.append(vec![incident("a", Outcome::Requested)]).unwrap();
        }
        let seg = t.path().join("events").join(segment_name(1));
        let mut f = fs::OpenOptions::new().append(true).open(&seg).unwrap();
        f.write_all(b"{\"v\":1,\"seq\":2,\"ki").unwrap();
        drop(f);
        let mut s = Store::open(t.path(), Limits::default()).unwrap();
        s.append(vec![incident("b", Outcome::Requested)]).unwrap();
        let lines = all_lines(t.path());
        let kinds: Vec<&str> = lines.iter().map(|v| v["kind"].as_str().unwrap()).collect();
        assert_eq!(kinds, vec!["tool_request", "store", "tool_request"]);
        assert_eq!(lines[1]["gap"]["reason"], "torn_line_truncated");
        assert_eq!(lines[1]["gap"]["bytes"], 18);
        assert_eq!(read_events(t.path(), None, 10).unwrap().malformed, 0);
    }

    #[test]
    fn eviction_at_cap_records_a_gap() {
        let t = TempDir::new("store-evict");
        let limits = Limits {
            segment_bytes: 400,
            cap_bytes: 1200,
        };
        let mut s = Store::open(t.path(), limits).unwrap();
        for i in 0..40 {
            s.append(vec![incident(&format!("key-{i}"), Outcome::Requested)])
                .unwrap();
        }
        let total: u64 = fs::read_dir(t.path().join("events"))
            .unwrap()
            .map(|e| e.unwrap().metadata().unwrap().len())
            .sum();
        assert!(
            total <= limits.cap_bytes + limits.segment_bytes,
            "total={total}"
        );
        let lines = all_lines(t.path());
        let gaps: Vec<&Value> = lines
            .iter()
            .filter(|v| v["gap"]["reason"] == "store_evicted")
            .collect();
        assert!(!gaps.is_empty());
        // The newest gap names a range that is really gone and ends just before the
        // oldest surviving incident.
        let oldest_left = lines
            .iter()
            .filter_map(|v| v["seq"].as_u64())
            .min()
            .unwrap();
        let last_lost = gaps.last().unwrap()["gap"]["last_seq"].as_u64().unwrap();
        assert_eq!(last_lost + 1, oldest_left);
        assert_eq!(lines.last().unwrap()["key"], "key-39");
    }

    #[test]
    fn disk_full_marks_degraded_and_appends_nothing() {
        let t = TempDir::new("store-enospc");
        let mut s = Store::open(t.path(), Limits::default()).unwrap();
        s.append(vec![incident("a", Outcome::Requested)]).unwrap();
        let before = fs::read(t.path().join("events").join(segment_name(1))).unwrap();
        s.fail_after_bytes = Some(before.len() as u64 + 10);
        let err = s
            .append(vec![incident("b", Outcome::Requested)])
            .unwrap_err();
        assert!(matches!(err, StoreError::Degraded(_)), "{err}");
        let after = fs::read(t.path().join("events").join(segment_name(1))).unwrap();
        assert_eq!(after, before, "partial write rolled back");
        let meta: Value =
            serde_json::from_slice(&fs::read(t.path().join("meta.json")).unwrap()).unwrap();
        assert!(meta["degraded"].as_str().unwrap().contains("full"));
        // Space comes back: the same event appends and the flag clears.
        s.fail_after_bytes = None;
        assert_eq!(
            s.append(vec![incident("b", Outcome::Requested)])
                .unwrap()
                .written,
            1
        );
        assert!(s.degraded.is_none());
    }

    #[test]
    fn read_back_filters_by_time_and_limit() {
        let t = TempDir::new("store-read");
        let mut s = Store::open(t.path(), Limits::default()).unwrap();
        let mut early = incident("a", Outcome::Requested);
        early.observed_at = "2026-01-01T00:00:00Z".into();
        let mut late = incident("b", Outcome::Requested);
        late.observed_at = "2026-02-01T00:00:00Z".into();
        let mut later = incident("c", Outcome::Requested);
        later.observed_at = "2026-03-01T00:00:00Z".into();
        s.append(vec![early, late, later]).unwrap();
        let r = read_events(t.path(), Some("2026-01-15T00:00:00Z"), 1).unwrap();
        assert_eq!(r.events.len(), 1);
        assert_eq!(r.events[0]["key"], "c");
        assert_eq!(r.truncated, 1);
    }
}
