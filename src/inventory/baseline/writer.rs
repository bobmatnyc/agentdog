//! Writes a baseline through a temp file, without ever holding its text in memory.
//!
//! Why: issue #75. The text can be near 96 MiB; building it took about 2 GB. Another
//! `agentdog` process can write the same file, and a crash can leave a temp file.
//! What: `write` streams the file to a new temp file (mode 0600, no link following),
//! syncs it, publishes it and syncs the directory. A first run publishes with
//! `hard_link`, which fails when another process was first; a rewrite checks that the
//! file is still the one that was loaded, then renames over it. Either way the loser
//! publishes nothing and its temp file is removed. Over the size limit, or on an I/O
//! error, nothing is published and the existing file stays.
//! Test: `a_rewrite_replaces_only_the_file_it_loaded`, `a_second_first_run_publishes_nothing`,
//! `old_temp_files_are_removed_and_nothing_else`, `over_the_limit_nothing_is_published`.
// See #75

use std::fs::{File, OpenOptions};
use std::io::{self, BufWriter, Write};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::Path;
use std::time::{Duration, SystemTime};

use super::{Config, FILE_NAME, Hashes, Skill, Stamp, Stored};
use crate::inventory::digest::{Digest, hex};
use crate::inventory::fsx::Reason;

/// How every file written here starts.
pub(super) const START: &str = r#"{"schema_version":2,"#;
/// A temp file of another process is left over from a crash after this long.
const STALE: Duration = Duration::from_secs(600);

#[cfg(test)]
thread_local! {
    /// A size limit small enough to reach, for the tests of the refusal.
    pub static LIMIT_IN_TEST: std::cell::Cell<Option<u64>> = const { std::cell::Cell::new(None) };
    /// What another process does just before this one publishes.
    pub static BEFORE_PUBLISH_IN_TEST: std::cell::Cell<Option<Box<dyn FnOnce()>>> =
        const { std::cell::Cell::new(None) };
    /// Makes the sync after publishing fail, which no file mode can cause on its own.
    pub static DIR_SYNC_FAILS_IN_TEST: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

fn limit() -> u64 {
    #[cfg(test)]
    if let Some(n) = LIMIT_IN_TEST.get() {
        return n;
    }
    super::MAX_BYTES
}

/// What became of a finished file.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Published {
    Written,
    /// Another process wrote, replaced or removed the baseline first; its state stays.
    Overtaken,
}

/// Writes `stored` in `state_dir`: as a new file, or over the file `loaded` names.
pub fn write(
    state_dir: &Path,
    stored: &Stored,
    loaded: Option<Stamp>,
) -> Result<Published, Reason> {
    remove_stale(state_dir);
    let nanos = SystemTime::now().duration_since(SystemTime::UNIX_EPOCH);
    let nanos = nanos.unwrap_or_default().as_nanos();
    let tmp = state_dir.join(format!("{}{}-{nanos}", prefix(), std::process::id()));
    let file = create(&tmp)?;
    let result = fill(file, stored).and_then(|()| publish(&tmp, state_dir, loaded));
    // After a rename there is no temp file of this name, and nothing happens.
    let _ = std::fs::remove_file(&tmp);
    result
}

/// Creates the temp file. A planted file or link fails the call; it is not ours to remove.
pub(super) fn create(tmp: &Path) -> Result<File, Reason> {
    let mut new = OpenOptions::new();
    new.write(true).create_new(true).mode(0o600);
    let file = new.custom_flags(libc::O_NOFOLLOW).open(tmp);
    file.map_err(|e| Reason::from_io(&e))
}

/// Writes the text and syncs it, so a power loss cannot publish a file cut short.
pub(super) fn fill(file: File, stored: &Stored) -> Result<(), Reason> {
    let mut out = BufWriter::with_capacity(
        64 * 1024,
        Counted {
            file,
            left: limit(),
            over: false,
        },
    );
    let written = text(&mut out, stored).and_then(|()| out.flush());
    // Parted, not dropped: a drop would write the rest of the buffer again.
    let (out, _) = out.into_parts();
    if out.over {
        return Err(Reason::BaselineOverLimit);
    }
    written
        .and_then(|()| out.file.sync_all())
        .map_err(|e| Reason::from_io(&e))
}

fn publish(tmp: &Path, state_dir: &Path, loaded: Option<Stamp>) -> Result<Published, Reason> {
    #[cfg(test)]
    if let Some(other_process) = BEFORE_PUBLISH_IN_TEST.take() {
        other_process();
    }
    let path = state_dir.join(FILE_NAME);
    let done = match loaded {
        None => std::fs::hard_link(tmp, &path),
        Some(stamp) => {
            // Between this check and the rename a window of microseconds stays.
            match std::fs::symlink_metadata(&path) {
                Ok(m) if Stamp::of(&m) == stamp => {}
                Ok(_) => return Ok(Published::Overtaken),
                Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(Published::Overtaken),
                Err(e) => return Err(Reason::from_io(&e)),
            }
            std::fs::rename(tmp, &path)
        }
    };
    match done {
        Err(e) if loaded.is_none() && e.kind() == io::ErrorKind::AlreadyExists => {
            return Ok(Published::Overtaken);
        }
        done => done.map_err(|e| Reason::from_io(&e))?,
    }
    // The new name is durable only once the directory is. The complete file stays in
    // place if this fails, and the run that wrote it names the failure.
    sync_dir(state_dir).map_err(|e| Reason::from_io(&e))?;
    Ok(Published::Written)
}

fn sync_dir(dir: &Path) -> io::Result<()> {
    #[cfg(test)]
    if DIR_SYNC_FAILS_IN_TEST.get() {
        return Err(io::Error::from_raw_os_error(libc::EIO));
    }
    File::open(dir)?.sync_all()
}

/// The start of every temp file's name.
fn prefix() -> String {
    format!(".{FILE_NAME}.tmp-")
}

/// Removes what a crashed writer left: regular files of this user with the temp prefix,
/// older than any live writer. Never follows a link or enters a directory; a file that
/// cannot be removed is not an error.
fn remove_stale(state_dir: &Path) {
    let prefix = prefix();
    // SAFETY: geteuid has no precondition and cannot fail.
    let user = unsafe { libc::geteuid() };
    for entry in std::fs::read_dir(state_dir).into_iter().flatten().flatten() {
        if !entry.file_name().to_string_lossy().starts_with(&prefix) {
            continue;
        }
        let path = entry.path();
        let stale = std::fs::symlink_metadata(&path).is_ok_and(|m| {
            let age = m.modified().ok().and_then(|t| t.elapsed().ok());
            m.is_file() && m.uid() == user && age.is_some_and(|a| a > STALE)
        });
        if stale {
            let _ = std::fs::remove_file(&path);
        }
    }
}

/// Refuses to write past the size limit.
struct Counted {
    file: File,
    left: u64,
    over: bool,
}

impl Write for Counted {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        if buf.len() as u64 > self.left {
            self.over = true;
            return Err(io::Error::other("the baseline is over its size limit"));
        }
        let n = self.file.write(buf)?;
        self.left -= n as u64;
        Ok(n)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.file.flush()
    }
}

/// The whole file: see `docs/agent/inventory.md`.
fn text(out: &mut impl Write, s: &Stored) -> io::Result<()> {
    out.write_all(START.as_bytes())?;
    if let Some(at) = &s.created_at {
        out.write_all(b"\"created_at\":")?;
        string(out, at)?;
        out.write_all(b",")?;
    }
    let none = Config::default();
    let config = s.config.as_ref().unwrap_or(&none);
    let rest = s.rest || config.all_unread || s.skills_unread;
    write!(out, "\"rest\":{rest},\"capped\":")?;
    digests(out, &s.capped)?;
    out.write_all(b",\"config\":")?;
    hashes(out, &config.files)?;
    if let Some(roots) = &config.roots {
        out.write_all(b",\"config_roots\":")?;
        list(out, b"[]", roots, |out, root| {
            out.write_all(b"{\"id\":")?;
            digests(out, &root.id)?;
            out.write_all(b",\"unread\":")?;
            digests(out, &root.unread)?;
            out.write_all(b"}")
        })?;
    }
    out.write_all(b",\"skills\":")?;
    list(out, b"{}", &s.skills, |out, (key, skill)| {
        string(out, key)?;
        out.write_all(b":")?;
        self::skill(out, skill)
    })?;
    out.write_all(b",\"skill_unread\":")?;
    digests(out, &s.skill_unread)?;
    out.write_all(b"}\n")
}

fn skill(out: &mut impl Write, s: &Skill) -> io::Result<()> {
    out.write_all(b"{")?;
    if let Some(hash) = &s.hash {
        out.write_all(b"\"hash\":")?;
        string(out, hash)?;
        out.write_all(b",")?;
    }
    if let Some(files) = &s.files {
        out.write_all(b"\"files\":")?;
        hashes(out, files)?;
        out.write_all(b",")?;
    }
    if let Some(roots) = &s.roots {
        out.write_all(b"\"roots\":")?;
        digests(out, roots)?;
        out.write_all(b",")?;
    }
    out.write_all(b"\"unread\":")?;
    digests(out, &s.unread)?;
    out.write_all(b"}")
}

fn string(out: &mut impl Write, s: &str) -> io::Result<()> {
    Ok(serde_json::to_writer(out, s)?)
}

fn hashes(out: &mut impl Write, map: &Hashes) -> io::Result<()> {
    list(out, b"{}", map, |out, (key, hash)| {
        string(out, key)?;
        out.write_all(b":")?;
        string(out, hash)
    })
}

fn digests(out: &mut impl Write, all: &[Digest]) -> io::Result<()> {
    list(out, b"[]", all, |out, d| {
        out.write_all(b"\"")?;
        out.write_all(&hex(d))?;
        out.write_all(b"\"")
    })
}

/// Writes `items` separated by commas between the two bytes of `ends`.
fn list<W: Write, T>(
    out: &mut W,
    ends: &[u8; 2],
    items: impl IntoIterator<Item = T>,
    mut item: impl FnMut(&mut W, T) -> io::Result<()>,
) -> io::Result<()> {
    out.write_all(&ends[..1])?;
    for (i, it) in items.into_iter().enumerate() {
        if i > 0 {
            out.write_all(b",")?;
        }
        item(out, it)?;
    }
    out.write_all(&ends[1..])
}
