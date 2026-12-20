//! Bounded reader of npm lock files: `package-lock.json` versions 2 and 3, and the hidden
//! lock `node_modules/.package-lock.json`, which has the same form.
//!
//! Why: issue #10, part S1. The MCP drift check parsed a whole lock file into a
//! `serde_json::Value` and skipped one that did not parse, or had no `packages`, without
//! a word. A document of up to 8 MiB costs several times that in memory, and `Value`
//! keeps one of two duplicate keys, so a benign twin can hide the other entry.
//! What: `parse` walks the bytes once with a pull parser. It keeps `lockfileVersion` and,
//! per `packages` entry, `version`, `integrity`, the host and source class of `resolved`,
//! and the flags `link`, `inBundle`, `hasInstallScript`, `dev`, `optional`, `devOptional`
//! and `peer`. Every other value is checked as JSON and dropped. A file that is not JSON,
//! nests deeper than `MAX_DEPTH` or passes its deadline is an `Err`; a file that is not
//! version 2 or 3 is `unsupported_lockfile_version`. An entry that is skipped, and each
//! duplicate key, is counted under its `Reason` in `Lock::gaps`; both entries of a
//! duplicate entry key are kept, and an entry with a repeated field is kept once per
//! value. Past `MAX_ENTRIES` entries or `MAX_KEPT_BYTES` kept, entries are
//! `entry_cap`. A lock key is a label: it is validated and never joined into a path.
//! No user info or URL path of `resolved` is kept.
//! Test: `v2_and_v3_locks_read_every_entry`, `hostile_keys_are_named_and_never_kept`,
//! `duplicate_keys_keep_both_entries`, `limits_are_named_gaps`,
//! `unreadable_documents_are_one_reason`, `repeated_field_is_compared_on_every_value`,
//! `repeated_fields_stay_within_the_byte_budget`.
// See #10
// #10: S2 to S4 read the origin class, the flags and the integrity algorithm.
#![cfg_attr(not(test), allow(dead_code))]

use std::collections::{BTreeMap, HashSet};
use std::time::{Duration, Instant};

use super::pull::{Lexer, R, Stop};

/// Most entries kept per file; about 15,000 fit in 8 MiB.
pub const MAX_ENTRIES: usize = 20_000;
/// Longest `packages` key, in bytes.
pub const MAX_KEY: usize = 1024;
/// Longest package name, scope included, in bytes (npm's limit).
pub const MAX_NAME: usize = 214;
/// Longest kept string value (`version`, `resolved`, `integrity`), in bytes.
pub const MAX_VALUE: usize = 2048;
/// Most bytes the entries and the key set may hold, struct sizes included.
// #10: repeated fields multiply entries; with the 8 MiB file in memory the reader stays
// at 16 MiB, half the PRD's 32 MiB p95 RSS. A typical full lock needs about 6 MiB.
pub const MAX_KEPT_BYTES: usize = 8 * 1024 * 1024;
/// Time one file may take to parse.
pub const TIME_BUDGET: Duration = Duration::from_secs(2);

/// Why a file or an entry was not read.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Reason {
    /// Not JSON, not UTF-8, too deep, or not the lock file shape.
    InvalidManifest,
    /// `lockfileVersion` is absent, or not the integer 2 or 3.
    UnsupportedLockfileVersion,
    /// The parse passed its deadline.
    TimeBudget,
    /// The entry came after `MAX_ENTRIES` kept entries, or after `MAX_KEPT_BYTES` ran out.
    EntryCap,
    /// A key over `MAX_KEY` or a name over `MAX_NAME`.
    NameTooLong,
    /// A key that is not a plain relative location, or a name npm would not publish.
    InvalidName,
    /// A key seen twice in one object.
    DuplicateKey,
    /// A kept string value over `MAX_VALUE`; the value is dropped, the entry kept.
    ValueTooLong,
}

impl Reason {
    /// The schema string for this reason.
    pub fn as_str(self) -> &'static str {
        match self {
            Reason::InvalidManifest => "invalid_manifest",
            Reason::UnsupportedLockfileVersion => "unsupported_lockfile_version",
            Reason::TimeBudget => "time_budget",
            Reason::EntryCap => "entry_cap",
            Reason::NameTooLong => "name_too_long",
            Reason::InvalidName => "invalid_name",
            Reason::DuplicateKey => "duplicate_key",
            Reason::ValueTooLong => "value_too_long",
        }
    }
}

/// Where an entry's artifact came from, by the form of `resolved`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Origin {
    /// No `resolved`: the root, a workspace folder or a bundled package.
    Absent,
    /// An `http` or `https` tarball URL.
    Registry,
    /// A Git URL or a hosted-Git shortcut.
    Git,
    /// A `file:` path.
    File,
    /// `link: true`: `resolved` is a local folder, never followed.
    Link,
    /// Any other form.
    Other,
}

/// The boolean flags of an entry; absent or not `true` is false.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Flags {
    pub link: bool,
    pub in_bundle: bool,
    pub has_install_script: bool,
    pub dev: bool,
    pub optional: bool,
    pub dev_optional: bool,
    pub peer: bool,
}

/// One `packages` entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Entry {
    /// The `packages` key, such as `node_modules/a/node_modules/@s/b`; `""` is the root.
    pub location: String,
    /// The package name after the last `node_modules/`; `None` for the root and for
    /// workspace folders.
    pub name: Option<String>,
    /// `version` when it is a string.
    pub version: Option<String>,
    /// The host of `resolved`, lowercased, without user info; `None` without `://`.
    pub host: Option<String>,
    pub origin: Origin,
    /// `integrity` as written; compared, never reported.
    pub integrity: Option<String>,
    pub flags: Flags,
}

impl Entry {
    /// The algorithm of the first `integrity` hash, such as `sha512`.
    pub fn integrity_algorithm(&self) -> Option<&str> {
        let first = self.integrity.as_deref()?.split_whitespace().next()?;
        Some(first.split_once('-')?.0)
    }

    /// #10: bytes this entry holds: the struct and its strings.
    pub fn kept_bytes(&self) -> usize {
        let len = |s: &Option<String>| s.as_ref().map_or(0, String::len);
        std::mem::size_of::<Entry>()
            + self.location.len()
            + len(&self.name)
            + len(&self.version)
            + len(&self.host)
            + len(&self.integrity)
    }
}

/// A parsed lock file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Lock {
    /// 2 or 3.
    pub version: u8,
    /// Entries in file order.
    pub entries: Vec<Entry>,
    /// Entries skipped and duplicate keys, by reason.
    pub gaps: BTreeMap<Reason, u64>,
}

/// The host of a URL `resolved` value, without user info; the MCP drift baseline holds
/// this exact form (#8). The authority ends at the first `/`, `?`, `#` or `\`.
pub fn registry_host(resolved: &str) -> Option<String> {
    let rest = resolved.split_once("://")?.1;
    // #10: `https://evil.example#@registry.npmjs.org/` is fetched from evil.example.
    let authority = rest.split(['/', '?', '#', '\\']).next()?;
    Some(authority.rsplit('@').next()?.to_ascii_lowercase())
}

/// Parses a lock file; see the module doc. `deadline` bounds the wall time.
pub fn parse(body: &[u8], deadline: Instant) -> Result<Lock, Reason> {
    let s = std::str::from_utf8(body).map_err(|_| Reason::InvalidManifest)?;
    let mut lx = Lexer::new(s, deadline);
    let mut acc = Acc::default();
    match document(&mut lx, &mut acc) {
        Ok(()) => {}
        Err(Stop::Invalid) => return Err(Reason::InvalidManifest),
        Err(Stop::Time) => return Err(Reason::TimeBudget),
    }
    let version = match acc.version {
        _ if acc.version_twice => return Err(Reason::DuplicateKey),
        Some(Some(v @ (2 | 3))) => v as u8,
        _ => return Err(Reason::UnsupportedLockfileVersion),
    };
    if !acc.packages {
        return Err(Reason::InvalidManifest);
    }
    Ok(Lock {
        version,
        entries: acc.entries,
        gaps: acc.gaps,
    })
}

/// What the parse has gathered so far.
#[derive(Default)]
struct Acc {
    entries: Vec<Entry>,
    gaps: BTreeMap<Reason, u64>,
    /// Entry keys seen, over every `packages` object.
    seen: HashSet<String>,
    /// `lockfileVersion`: absent, not an integer, or the integer.
    version: Option<Option<u64>>,
    version_twice: bool,
    packages: bool,
    /// #10: bytes held by `entries` and `seen`, against `MAX_KEPT_BYTES`.
    kept: usize,
    /// #10: the byte budget ran out; nothing more is kept.
    full: bool,
}

impl Acc {
    fn gap(&mut self, r: Reason) {
        *self.gaps.entry(r).or_insert(0) += 1;
    }
}

/// The top-level object.
fn document(lx: &mut Lexer, acc: &mut Acc) -> R<()> {
    if lx.open(b'{', b'}')? {
        loop {
            let key = lx.string(32)?;
            lx.eat(b':')?;
            match key.as_deref() {
                Some("lockfileVersion") => {
                    let v = if matches!(lx.peek(), Some(b'-' | b'0'..=b'9')) {
                        lx.number()?
                    } else {
                        lx.skip(1)?;
                        None
                    };
                    acc.version_twice |= acc.version.is_some();
                    acc.version = Some(v);
                }
                Some("packages") => {
                    if acc.packages {
                        acc.gap(Reason::DuplicateKey);
                    }
                    acc.packages = true;
                    packages(lx, acc)?;
                }
                _ => lx.skip(1)?,
            }
            if !lx.more(b'}')? {
                break;
            }
        }
    }
    if lx.peek().is_some() {
        return Err(Stop::Invalid);
    }
    Ok(())
}

/// The `packages` object.
fn packages(lx: &mut Lexer, acc: &mut Acc) -> R<()> {
    if lx.peek() != Some(b'{') {
        return Err(Stop::Invalid);
    }
    if lx.open(b'{', b'}')? {
        loop {
            lx.on_time()?;
            let key = lx.string(MAX_KEY)?;
            lx.eat(b':')?;
            entry(lx, acc, key)?;
            if !lx.more(b'}')? {
                break;
            }
        }
    }
    Ok(())
}

/// Entry fields read; the position is the bit in the seen mask.
const FIELDS: [&str; 10] = [
    "version",
    "resolved",
    "integrity",
    "link",
    "inBundle",
    "hasInstallScript",
    "dev",
    "optional",
    "devOptional",
    "peer",
];

/// One `packages` member; `key` is `None` when it was over `MAX_KEY`.
fn entry(lx: &mut Lexer, acc: &mut Acc, key: Option<String>) -> R<()> {
    if acc.entries.len() >= MAX_ENTRIES || acc.full {
        acc.gap(Reason::EntryCap);
        return lx.skip(3);
    }
    let Some(location) = key else {
        acc.gap(Reason::NameTooLong);
        return lx.skip(3);
    };
    let name = match location_name(&location) {
        Ok(n) => n,
        Err(r) => {
            acc.gap(r);
            return lx.skip(3);
        }
    };
    if lx.peek() != Some(b'{') {
        acc.gap(Reason::InvalidManifest);
        return lx.skip(3);
    }
    let mut e = Entry {
        location,
        name,
        version: None,
        host: None,
        origin: Origin::Absent,
        integrity: None,
        flags: Flags::default(),
    };
    // #10: every value of a repeated field is kept, so a twin cannot hide one.
    let (mut versions, mut resolveds, mut integrities) = (Vec::new(), Vec::new(), Vec::new());
    let (mut seen, mut twice) = (0u16, false);
    if lx.open(b'{', b'}')? {
        loop {
            let k = lx.string(32)?;
            lx.eat(b':')?;
            let i = k
                .as_deref()
                .and_then(|k| FIELDS.iter().position(|f| *f == k));
            if let Some(i) = i {
                twice |= seen & (1 << i) != 0;
                seen |= 1 << i;
            }
            match i {
                Some(0) => versions.push(text(lx, acc)?),
                Some(1) => resolveds.push(text(lx, acc)?),
                Some(2) => integrities.push(text(lx, acc)?),
                // #10: a repeated flag is set when any of its values is `true`.
                Some(3) => e.flags.link |= lx.flag()?,
                Some(4) => e.flags.in_bundle |= lx.flag()?,
                Some(5) => e.flags.has_install_script |= lx.flag()?,
                Some(6) => e.flags.dev |= lx.flag()?,
                Some(7) => e.flags.optional |= lx.flag()?,
                Some(8) => e.flags.dev_optional |= lx.flag()?,
                Some(9) => e.flags.peer |= lx.flag()?,
                _ => lx.skip(4)?,
            }
            if !lx.more(b'}')? {
                break;
            }
        }
    }
    // #10: a field given twice is named, and the entry is compared once per value.
    if twice {
        acc.gap(Reason::DuplicateKey);
    }
    // Both entries of a duplicate key are kept, so a benign twin cannot hide the other.
    if !acc.seen.insert(e.location.clone()) {
        acc.gap(Reason::DuplicateKey);
    } else {
        acc.kept += e.location.len();
    }
    let n = versions
        .len()
        .max(resolveds.len())
        .max(integrities.len())
        .max(1);
    for i in 0..n {
        let resolved = nth(&resolveds, i);
        let mut v = e.clone();
        v.version = nth(&versions, i);
        v.integrity = nth(&integrities, i);
        v.host = resolved.as_deref().and_then(registry_host);
        v.origin = origin(v.flags.link, resolved.as_deref());
        // #10: every copy counts against the byte budget; past it nothing more is kept.
        let over = acc.kept + v.kept_bytes() > MAX_KEPT_BYTES;
        if acc.entries.len() >= MAX_ENTRIES || over {
            acc.full |= over;
            acc.gap(Reason::EntryCap);
            break;
        }
        acc.kept += v.kept_bytes();
        acc.entries.push(v);
    }
    Ok(())
}

/// #10: value `i` of a repeated field, or its last value when it has fewer.
fn nth(values: &[Option<String>], i: usize) -> Option<String> {
    values.get(i).or(values.last()).cloned().flatten()
}

/// A kept string field: `None` when not a string, or over `MAX_VALUE` (named).
fn text(lx: &mut Lexer, acc: &mut Acc) -> R<Option<String>> {
    if lx.peek() != Some(b'"') {
        lx.skip(4)?;
        return Ok(None);
    }
    let s = lx.string(MAX_VALUE)?;
    if s.is_none() {
        acc.gap(Reason::ValueTooLong);
    }
    Ok(s)
}

/// The source class of `resolved`.
fn origin(link: bool, resolved: Option<&str>) -> Origin {
    const GIT: [&str; 6] = ["git+", "git://", "git@", "github:", "gitlab:", "bitbucket:"];
    if link {
        return Origin::Link;
    }
    let Some(r) = resolved else {
        return Origin::Absent;
    };
    if GIT.iter().any(|p| r.starts_with(p)) {
        Origin::Git
    } else if r.starts_with("file:") {
        Origin::File
    } else if r.starts_with("https://") || r.starts_with("http://") {
        Origin::Registry
    } else {
        Origin::Other
    }
}

/// The package name a `packages` key names; `Ok(None)` for the root and workspace
/// folders. The key must be a relative path of printable ASCII with no empty, `.` or
/// `..` segment and no backslash; the name must be `name` or `@scope/name` in npm's
/// URL-safe characters, not starting with `.`.
fn location_name(key: &str) -> Result<Option<String>, Reason> {
    if key.is_empty() {
        return Ok(None);
    }
    if key.len() > MAX_KEY {
        return Err(Reason::NameTooLong);
    }
    let printable = key.bytes().all(|b| (0x20..0x7f).contains(&b) && b != b'\\');
    if !printable || key.starts_with('/') {
        return Err(Reason::InvalidName);
    }
    let segs: Vec<&str> = key.split('/').collect();
    if segs.iter().any(|s| s.is_empty() || *s == "." || *s == "..") {
        return Err(Reason::InvalidName);
    }
    let Some(i) = segs.iter().rposition(|s| *s == "node_modules") else {
        return Ok(None);
    };
    let name = match &segs[i + 1..] {
        [n] if !n.starts_with('@') => (*n).to_string(),
        [scope, n] if scope.len() > 1 && scope.starts_with('@') => format!("{scope}/{n}"),
        _ => return Err(Reason::InvalidName),
    };
    if name.len() > MAX_NAME {
        return Err(Reason::NameTooLong);
    }
    let part = |s: &str| {
        !s.is_empty()
            && !s.starts_with('.')
            && s.bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"-._~!*'()".contains(&b))
    };
    let bare = name.strip_prefix('@').unwrap_or(name.as_str());
    if !bare.split('/').all(part) {
        return Err(Reason::InvalidName);
    }
    Ok(Some(name))
}

#[cfg(test)]
#[path = "lock_tests.rs"]
mod tests;
