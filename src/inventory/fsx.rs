//! Bounded, link-safe filesystem access for the inventory scan.
//!
//! Why: installed skills and npm packages are often symlinks (to a checkout, or by
//! `npm link`). Following them blindly lets a planted link point the scan at any file on
//! the host, loop forever, or swap a path between check and read.
//! What: `resolve` walks a path one component at a time with `lstat`/`readlink`, a hop cap
//! and cycle detection, and returns the canonical path or a `Reason`. `open_canonical`
//! then reopens that canonical path from `/` with `openat(O_NOFOLLOW)` per component, so
//! a link swapped in after the check fails the open instead of being followed.
//! Test: `resolve_reports_each_link_reason`, `open_canonical_refuses_a_swapped_link`,
//! `list_dir_reports_entry_types`, `list_dir_reports_a_read_error`.
// See #12

use std::collections::HashSet;
use std::ffi::{CString, OsStr, OsString};
use std::fs::File;
use std::io;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::ffi::OsStrExt;
use std::path::{Component, Path, PathBuf};

/// Most symlinks followed while resolving one path.
pub const MAX_HOPS: usize = 8;

/// Why an entry, link target or file could not be inventoried.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Reason {
    /// A path component, or the link target, does not exist.
    Dangling,
    /// Resolution came back to a link it had already followed.
    Cycle,
    /// The canonical target lies outside every allowed root.
    OutsideRoots,
    /// The canonical target lies in a credential location on the deny list.
    SensitivePath,
    /// A manifest (`SKILL.md`, `package.json`) is itself a link; it is never opened.
    /// Also a link to a directory inside a skill folder; it is never entered (#70).
    LinkedManifest,
    /// The process may not stat, list or open the path.
    PermissionDenied,
    /// More than `MAX_HOPS` links were followed.
    TooDeep,
    /// A file was expected and the target is a FIFO, socket, device or directory.
    NotRegularFile,
    /// A directory was expected and the target is something else.
    NotDirectory,
    /// A component turned into a link between resolution and open.
    ChangedDuringScan,
    /// Any other I/O error.
    IoError,
    /// The scan-wide file-count limit was reached.
    FileBudget,
    /// The scan-wide byte limit was reached.
    ByteBudget,
    /// The scan-wide wall-time limit was reached.
    TimeBudget,
    /// The directory held more candidates than the per-directory cap.
    DirEntryCap,
    /// More roots were configured than the root cap.
    RootCap,
    /// A single file is larger than the per-file hash or manifest cap.
    OverSizeCap,
    /// A manifest did not parse, or a field failed validation.
    InvalidManifest,
    /// A package manifest names a different package than its directory.
    IdentityMismatch,
    /// A skill directory has no `SKILL.md`.
    MissingManifest,
    /// A default root needs an environment variable that is unset or not absolute.
    UnsetEnv,
    /// A manifest or launcher has more than one hard link, so a path check cannot
    /// tell where its bytes live; it is not read or hashed.
    // #13: a hard link to a denied file passes every path-based deny check.
    HardLinked,
    /// A skill file that was not read when the baseline was recorded, so there is
    /// nothing to compare it with.
    // #70: without this, an upgrade or an earlier limit would read as "unchanged".
    NotInBaseline,
    /// The inventory baseline would be larger than agentdog reads, so it was not written.
    // #75: not `OverSizeCap`, which names a large file that was scanned.
    BaselineOverLimit,
}

impl Reason {
    /// The schema string for this reason.
    pub fn as_str(self) -> &'static str {
        match self {
            Reason::Dangling => "dangling",
            Reason::Cycle => "cycle",
            Reason::OutsideRoots => "outside_roots",
            Reason::SensitivePath => "sensitive_path",
            Reason::LinkedManifest => "linked_manifest",
            Reason::PermissionDenied => "permission_denied",
            Reason::TooDeep => "too_deep",
            Reason::NotRegularFile => "not_regular_file",
            Reason::NotDirectory => "not_directory",
            Reason::ChangedDuringScan => "changed_during_scan",
            Reason::IoError => "io_error",
            Reason::FileBudget => "file_budget",
            Reason::ByteBudget => "byte_budget",
            Reason::TimeBudget => "time_budget",
            Reason::DirEntryCap => "dir_entry_cap",
            Reason::RootCap => "root_cap",
            Reason::OverSizeCap => "over_size_cap",
            Reason::InvalidManifest => "invalid_manifest",
            Reason::IdentityMismatch => "identity_mismatch",
            Reason::MissingManifest => "missing_manifest",
            Reason::UnsetEnv => "unset_env",
            Reason::HardLinked => "hard_linked",
            Reason::NotInBaseline => "not_in_baseline",
            Reason::BaselineOverLimit => "baseline_over_limit",
        }
    }

    /// Maps an OS error to a reason.
    pub fn from_io(e: &io::Error) -> Reason {
        match e.raw_os_error() {
            Some(libc::ENOENT) | Some(libc::ENOTDIR) => Reason::Dangling,
            Some(libc::EACCES) | Some(libc::EPERM) => Reason::PermissionDenied,
            Some(libc::ELOOP) => Reason::ChangedDuringScan,
            _ => Reason::IoError,
        }
    }
}

/// A resolved path: its canonical form and how many links were followed to reach it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Resolved {
    pub canonical: PathBuf,
    pub hops: usize,
}

/// Resolves an absolute path to its canonical form without trusting any link.
///
/// Every component is `lstat`ed; a link is read with `readlink` and its target spliced in.
/// Following a link a second time is a `Cycle`; more than `MAX_HOPS` links is `TooDeep`;
/// a missing component is `Dangling`. The final component gets the same treatment.
pub fn resolve(path: &Path) -> Result<Resolved, Reason> {
    let mut unlimited = u64::MAX;
    resolve_within(path, &mut unlimited).unwrap_or(Err(Reason::TooDeep))
}

/// `resolve` that takes the bytes of every path it looks up and of every link target it
/// reads from `work`; `None` when that runs out first. The count is the same on every
/// machine.
// #76: one link can cost thousands of lookups, by long targets and by chains.
pub fn resolve_within(path: &Path, work: &mut u64) -> Option<Result<Resolved, Reason>> {
    resolve_counted(path, work).transpose()
}

fn resolve_counted(path: &Path, work: &mut u64) -> Result<Option<Resolved>, Reason> {
    if !path.is_absolute() {
        return Err(Reason::Dangling);
    }
    let mut pending: Vec<OsString> = Vec::new();
    push_components(&mut pending, path);
    let mut current = PathBuf::from("/");
    let mut seen: HashSet<PathBuf> = HashSet::new();
    let mut hops = 0;
    // `pending` is a stack: the next component is at the end.
    while let Some(comp) = pending.pop() {
        if comp == ".." {
            current.pop();
            continue;
        }
        let candidate = current.join(&comp);
        if !spend(work, &candidate) {
            return Ok(None);
        }
        let meta = std::fs::symlink_metadata(&candidate).map_err(|e| Reason::from_io(&e))?;
        if meta.file_type().is_symlink() {
            if !seen.insert(candidate.clone()) {
                return Err(Reason::Cycle);
            }
            hops += 1;
            if hops > MAX_HOPS {
                return Err(Reason::TooDeep);
            }
            let target = std::fs::read_link(&candidate).map_err(|e| Reason::from_io(&e))?;
            // #80: pays for each step in the target, so for `..`, `.` and `/` too, which
            // look nothing up.
            if !spend(work, &target) {
                return Ok(None);
            }
            if target.is_absolute() {
                current = PathBuf::from("/");
            }
            push_components(&mut pending, &target);
        } else if !pending.is_empty() && !meta.is_dir() {
            return Err(Reason::Dangling);
        } else {
            current = candidate;
        }
    }
    Ok(Some(Resolved {
        canonical: current,
        hops,
    }))
}

/// Takes the bytes of `path` from `work`; false, with nothing left, when they are not there.
fn spend(work: &mut u64, path: &Path) -> bool {
    let cost = path.as_os_str().len() as u64;
    let left = work.checked_sub(cost);
    *work = left.unwrap_or(0);
    #[cfg(test)]
    LOOKED_UP_IN_TEST.set(LOOKED_UP_IN_TEST.get() + left.map_or(0, |_| cost));
    left.is_some()
}

#[cfg(test)]
thread_local! {
    /// Bytes that this thread took from a limit on work while resolving (#76).
    pub static LOOKED_UP_IN_TEST: std::cell::Cell<u64> = const { std::cell::Cell::new(0) };
    /// Path parts that this thread opened, or looked up for the deny list. No limit on
    /// work pays for these (#80).
    pub static CHECKED_IN_TEST: std::cell::Cell<u64> = const { std::cell::Cell::new(0) };
}

/// Pushes `path`'s components onto the stack so the first component pops first.
fn push_components(stack: &mut Vec<OsString>, path: &Path) {
    let comps: Vec<OsString> = path
        .components()
        .filter_map(|c| match c {
            Component::Normal(s) => Some(s.to_os_string()),
            Component::ParentDir => Some(OsString::from("..")),
            _ => None,
        })
        .collect();
    stack.extend(comps.into_iter().rev());
}

/// True when `canonical` equals or lies beneath one of `roots` (component-wise).
pub fn within(canonical: &Path, roots: &[PathBuf]) -> bool {
    roots.iter().any(|r| canonical.starts_with(r))
}

/// Where a canonical path may be opened: under an allowed root and under no denied one.
#[derive(Debug, Clone, Default)]
pub struct Policy {
    pub allowed: Vec<PathBuf>,
    pub denied: Vec<PathBuf>,
    /// `(st_dev, st_ino)` of each deny root that exists, from `lstat` as given and
    /// resolved. Matching by identity catches a spelling the path compare misses: a
    /// case variant on a case-insensitive volume, or a firmlink path.
    pub denied_ids: Vec<(u64, u64)>,
}

impl Policy {
    /// Builds a policy and records the identity of every existing deny root.
    pub fn new(allowed: Vec<PathBuf>, denied: Vec<PathBuf>) -> Policy {
        let mut denied_ids: Vec<(u64, u64)> = denied.iter().filter_map(|p| identity(p)).collect();
        denied_ids.sort_unstable();
        denied_ids.dedup();
        Policy {
            allowed,
            denied,
            denied_ids,
        }
    }

    /// True for a credential location: under a denied root (by path or by the identity
    /// of any ancestor, found with `lstat` only), or under `.config/<name>` where the
    /// name contains "token" (both compared in any case).
    pub fn sensitive(&self, canonical: &Path) -> bool {
        if within(canonical, &self.denied) {
            return true;
        }
        let comps: Vec<&OsStr> = canonical.iter().collect();
        let token = comps.windows(2).any(|w| {
            w[0].to_string_lossy().eq_ignore_ascii_case(".config")
                && w[1]
                    .to_string_lossy()
                    .to_ascii_lowercase()
                    .contains("token")
        });
        // #12: the path itself and every ancestor, so a denied file or directory matches.
        token
            || (!self.denied_ids.is_empty()
                && canonical
                    .ancestors()
                    .filter_map(identity)
                    .any(|id| self.denied_ids.binary_search(&id).is_ok()))
    }

    /// Checks a canonical path: the deny list first, then the allowed roots.
    pub fn check(&self, canonical: &Path) -> Result<(), Reason> {
        if self.sensitive(canonical) {
            Err(Reason::SensitivePath)
        } else if !within(canonical, &self.allowed) {
            Err(Reason::OutsideRoots)
        } else {
            Ok(())
        }
    }
}

/// `(st_dev, st_ino)` from `lstat`; `None` if the path cannot be stat'ed.
fn identity(path: &Path) -> Option<(u64, u64)> {
    use std::os::unix::fs::MetadataExt;
    #[cfg(test)]
    CHECKED_IN_TEST.set(CHECKED_IN_TEST.get() + 1);
    std::fs::symlink_metadata(path)
        .ok()
        .map(|m| (m.dev(), m.ino()))
}

/// Resolves `path`, checks it against `policy`, and opens the canonical target.
///
/// Returns the open file and the resolution; the target type was checked: a directory
/// when `want_dir`, a regular file otherwise. Nothing is opened before the check.
pub fn open_checked(
    path: &Path,
    policy: &Policy,
    want_dir: bool,
) -> Result<(File, Resolved), Reason> {
    let resolved = resolve(path)?;
    Ok((open_resolved(&resolved, policy, want_dir)?, resolved))
}

/// The second half of `open_checked`: checks and opens what a path resolved to.
pub fn open_resolved(r: &Resolved, policy: &Policy, want_dir: bool) -> Result<File, Reason> {
    policy.check(&r.canonical)?;
    open_canonical(&r.canonical, want_dir)
}

/// True when the permissions of `path` do not let this process read it. It opens nothing.
/// Any other failure is `false`: the read then finds its own reason.
pub fn unreadable(path: &Path) -> bool {
    let Ok(c) = CString::new(path.as_os_str().as_bytes()) else {
        return false;
    };
    // SAFETY: `c` is a valid NUL-terminated string.
    let rc = unsafe { libc::faccessat(libc::AT_FDCWD, c.as_ptr(), libc::R_OK, libc::AT_EACCESS) };
    rc != 0 && io::Error::last_os_error().raw_os_error() == Some(libc::EACCES)
}

/// Opens the manifest `name` inside the canonical directory `dir`.
///
/// A manifest that is a link is never opened: it is `SensitivePath` when its target is a
/// credential location (found with `lstat`/`readlink` only), else `LinkedManifest`.
pub fn open_manifest(dir: &Path, name: &OsStr, policy: &Policy) -> Result<File, Reason> {
    let path = dir.join(name);
    let meta = std::fs::symlink_metadata(&path).map_err(|e| Reason::from_io(&e))?;
    if meta.file_type().is_symlink() {
        return Err(match resolve(&path) {
            Ok(r) if policy.sensitive(&r.canonical) => Reason::SensitivePath,
            _ => Reason::LinkedManifest,
        });
    }
    policy.check(&path)?;
    // O_NOFOLLOW on every component: a link swapped in since the lstat fails here.
    open_canonical(&path, false)
}

/// Opens a canonical path from `/` with `O_NOFOLLOW` on every component.
///
/// A component that is a link now (it was not during `resolve`) fails with `ELOOP`, which
/// maps to `ChangedDuringScan`. The final open is non-blocking so a FIFO cannot hang the
/// scan; the type is then checked with `fstat`.
pub fn open_canonical(canonical: &Path, want_dir: bool) -> Result<File, Reason> {
    let base = libc::O_RDONLY | libc::O_CLOEXEC | libc::O_NOFOLLOW;
    let mut dir = open_raw(None, OsStr::new("/"), base | libc::O_DIRECTORY)?;
    let comps: Vec<&OsStr> = canonical
        .components()
        .filter_map(|c| match c {
            Component::Normal(s) => Some(s),
            _ => None,
        })
        .collect();
    for (i, comp) in comps.iter().enumerate() {
        let last = i + 1 == comps.len();
        let flags = if !last || want_dir {
            base | libc::O_DIRECTORY
        } else {
            base | libc::O_NONBLOCK
        };
        dir = open_raw(Some(&dir), comp, flags).map_err(|r| {
            // ENOTDIR before the last component means the path no longer exists as checked.
            if !last && r == Reason::NotDirectory {
                Reason::Dangling
            } else {
                r
            }
        })?;
    }
    let file = File::from(dir);
    let meta = file.metadata().map_err(|e| Reason::from_io(&e))?;
    match (want_dir, meta.is_dir(), meta.is_file()) {
        (true, true, _) | (false, _, true) => Ok(file),
        (true, false, _) => Err(Reason::NotDirectory),
        (false, _, false) => Err(Reason::NotRegularFile),
    }
}

/// `openat(dir, name, flags)`, or `open(name)` when `dir` is `None`.
fn open_raw(dir: Option<&OwnedFd>, name: &OsStr, flags: i32) -> Result<OwnedFd, Reason> {
    #[cfg(test)]
    CHECKED_IN_TEST.set(CHECKED_IN_TEST.get() + 1);
    let c = CString::new(name.as_bytes()).map_err(|_| Reason::IoError)?;
    // SAFETY: `c` is a valid NUL-terminated string; the dir fd, if any, is open.
    let fd = unsafe {
        match dir {
            Some(d) => libc::openat(d.as_raw_fd(), c.as_ptr(), flags),
            None => libc::open(c.as_ptr(), flags),
        }
    };
    if fd < 0 {
        let e = io::Error::last_os_error();
        // macOS answers ENOTDIR, Linux ELOOP, for O_NOFOLLOW|O_DIRECTORY on a link.
        if let Some(d) = dir {
            if matches!(e.raw_os_error(), Some(libc::ENOTDIR) | Some(libc::ELOOP))
                && entry_type_fd(d.as_raw_fd(), &c) == Ok(EntryType::Link)
            {
                return Err(Reason::ChangedDuringScan);
            }
        }
        return Err(match e.raw_os_error() {
            Some(libc::ENOTDIR) if flags & libc::O_DIRECTORY != 0 => Reason::NotDirectory,
            _ => Reason::from_io(&e),
        });
    }
    // SAFETY: `fd` was just returned by open/openat and is owned by nobody else.
    Ok(unsafe { OwnedFd::from_raw_fd(fd) })
}

/// The type of one directory entry, read with `fstatat(AT_SYMLINK_NOFOLLOW)`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EntryType {
    Link,
    Dir,
    File,
    Other,
}

/// One directory entry: name and type, or the reason its type could not be read.
pub type Entry = (OsString, Result<EntryType, Reason>);

/// Lists an open directory, reading at most `max_raw` entries; `.` and `..` are skipped.
///
/// Returns the entries sorted by name and whether the listing stopped at `max_raw`. A
/// read error at any point is an `Err`: a partial listing is never returned as a whole.
pub fn list_dir(dir: &File, max_raw: usize) -> Result<(Vec<Entry>, bool), Reason> {
    // SAFETY: dup of an open fd; fdopendir takes ownership of the duplicate.
    let dup = unsafe { libc::dup(dir.as_raw_fd()) };
    if dup < 0 {
        return Err(Reason::from_io(&io::Error::last_os_error()));
    }
    // SAFETY: `dup` is a valid directory fd owned by this call.
    let stream = unsafe { libc::fdopendir(dup) };
    if stream.is_null() {
        let e = io::Error::last_os_error();
        // SAFETY: fdopendir failed, so `dup` is still ours to close.
        unsafe { libc::close(dup) };
        return Err(Reason::from_io(&e));
    }
    read_entries(dir, stream, max_raw)
}

/// Reads and closes `stream`, which the caller opened on a duplicate of `dir`.
fn read_entries(
    dir: &File,
    stream: *mut libc::DIR,
    max_raw: usize,
) -> Result<(Vec<Entry>, bool), Reason> {
    // The duplicate shares the file offset with `dir`; start from the first entry.
    // SAFETY: `stream` is a live DIR*.
    unsafe { libc::rewinddir(stream) };
    let mut out = Vec::new();
    let mut truncated = false;
    let mut failed = None;
    loop {
        // #70: null means the end or an error, told apart only by errno; `entry_type`
        // may have set it, so it is cleared before every call.
        clear_errno();
        // SAFETY: `stream` is a live DIR*; readdir returns null at end or on error.
        let ent = unsafe { libc::readdir(stream) };
        if ent.is_null() {
            let e = io::Error::last_os_error();
            if e.raw_os_error() != Some(0) {
                failed = Some(Reason::from_io(&e));
            }
            break;
        }
        // SAFETY: `ent` points at a dirent whose d_name is NUL-terminated.
        let name = unsafe { std::ffi::CStr::from_ptr((*ent).d_name.as_ptr()) };
        let bytes = name.to_bytes();
        if bytes == b"." || bytes == b".." {
            continue;
        }
        if out.len() == max_raw {
            truncated = true;
            break;
        }
        let ty = entry_type(dir, name);
        out.push((OsStr::from_bytes(bytes).to_os_string(), ty));
    }
    // SAFETY: closes the DIR* and the duplicated fd it owns.
    unsafe { libc::closedir(stream) };
    if let Some(r) = failed {
        return Err(r);
    }
    out.sort_by(|a, b| a.0.cmp(&b.0));
    Ok((out, truncated))
}

/// Sets this thread's errno to 0.
fn clear_errno() {
    // SAFETY: both calls return a valid pointer to this thread's errno.
    #[cfg(target_os = "linux")]
    unsafe {
        *libc::__errno_location() = 0;
    }
    #[cfg(not(target_os = "linux"))]
    unsafe {
        *libc::__error() = 0;
    }
}

/// `fstatat` without following, relative to the open directory.
fn entry_type(dir: &File, name: &std::ffi::CStr) -> Result<EntryType, Reason> {
    entry_type_fd(dir.as_raw_fd(), name)
}

fn entry_type_fd(dir: i32, name: &std::ffi::CStr) -> Result<EntryType, Reason> {
    // SAFETY: zeroed stat is a valid out-parameter; fd and name are valid.
    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    let rc = unsafe { libc::fstatat(dir, name.as_ptr(), &mut st, libc::AT_SYMLINK_NOFOLLOW) };
    if rc != 0 {
        return Err(Reason::from_io(&io::Error::last_os_error()));
    }
    Ok(match st.st_mode & libc::S_IFMT {
        libc::S_IFLNK => EntryType::Link,
        libc::S_IFDIR => EntryType::Dir,
        libc::S_IFREG => EntryType::File,
        _ => EntryType::Other,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::symlink;

    /// A unique temp directory, canonicalized, removed on drop.
    struct Tmp(PathBuf);
    impl Tmp {
        fn new(tag: &str) -> Tmp {
            let base = std::env::temp_dir().join(format!(
                "agentdog-fsx-{tag}-{}-{:?}",
                std::process::id(),
                std::time::SystemTime::now()
            ));
            std::fs::create_dir_all(&base).unwrap();
            Tmp(std::fs::canonicalize(&base).unwrap())
        }
    }
    impl Drop for Tmp {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn resolve_reports_each_link_reason() {
        let t = Tmp::new("resolve");
        let d = &t.0;
        std::fs::create_dir(d.join("real")).unwrap();
        symlink(d.join("real"), d.join("ok")).unwrap();
        symlink(d.join("nope"), d.join("dangling")).unwrap();
        symlink(d.join("cyc-b"), d.join("cyc-a")).unwrap();
        symlink(d.join("cyc-a"), d.join("cyc-b")).unwrap();
        // A chain one longer than the hop cap.
        for i in 0..=MAX_HOPS {
            let next = if i == MAX_HOPS {
                d.join("real")
            } else {
                d.join(format!("chain{}", i + 1))
            };
            symlink(next, d.join(format!("chain{i}"))).unwrap();
        }
        let ok = resolve(&d.join("ok")).unwrap();
        assert_eq!(
            ok,
            Resolved {
                canonical: d.join("real"),
                hops: 1
            }
        );
        assert_eq!(resolve(&d.join("dangling")), Err(Reason::Dangling));
        assert_eq!(resolve(&d.join("cyc-a")), Err(Reason::Cycle));
        assert_eq!(resolve(&d.join("chain0")), Err(Reason::TooDeep));
        assert_eq!(resolve(&d.join("chain1")).unwrap().hops, MAX_HOPS);
        let rel = d.join("rel");
        symlink("real/../real", &rel).unwrap();
        assert_eq!(resolve(&rel).unwrap().canonical, d.join("real"));
    }

    /// #80 (c): links whose targets are made of steps that look nothing up.
    /// Expected verdict: each takes the length of its target beside the lookups, and is
    /// not followed when the work left is one byte short of what it takes.
    #[test]
    fn every_step_of_a_link_takes_work() {
        let t = Tmp::new("steps");
        for (name, step) in [("up", "../"), ("here", "./"), ("slash", "/")] {
            let target = format!("{}tmp", step.repeat(900 / step.len()));
            let link = t.0.join(name);
            symlink(&target, &link).unwrap();
            let all = 1 << 20;
            let mut work = all;
            let found = resolve_within(&link, &mut work);
            assert_eq!(found, Some(resolve(&link)));
            let took = all - work;
            let mut work = all;
            let _ = resolve_within(&t.0, &mut work);
            let lookups = all - work + link.as_os_str().len() as u64;
            assert!(took >= lookups + target.len() as u64, "{name}: {took}");
            let mut short = took - 1;
            assert_eq!((resolve_within(&link, &mut short), short), (None, 0));
        }
    }

    #[test]
    fn open_canonical_refuses_a_swapped_link() {
        let t = Tmp::new("swap");
        let d = &t.0;
        std::fs::create_dir(d.join("a")).unwrap();
        std::fs::write(d.join("a/f"), b"x").unwrap();
        let resolved = resolve(&d.join("a/f")).unwrap();
        // Swap the checked directory for a link after resolution.
        std::fs::rename(d.join("a"), d.join("b")).unwrap();
        symlink(d.join("b"), d.join("a")).unwrap();
        assert_eq!(
            open_canonical(&resolved.canonical, false).err(),
            Some(Reason::ChangedDuringScan)
        );
        assert_eq!(
            open_canonical(&d.join("b"), false).err(),
            Some(Reason::NotRegularFile)
        );
        assert_eq!(
            open_canonical(&d.join("b/f"), true).err(),
            Some(Reason::NotDirectory)
        );
        let outside = Policy::new(vec![d.join("elsewhere")], vec![]);
        assert_eq!(
            open_checked(&d.join("b/f"), &outside, false).err(),
            Some(Reason::OutsideRoots)
        );
        let denied = Policy::new(vec![d.clone()], vec![d.join("b")]);
        assert_eq!(
            open_checked(&d.join("b/f"), &denied, false).err(),
            Some(Reason::SensitivePath)
        );
        let token = Policy::new(vec![PathBuf::from("/")], vec![]);
        assert!(token.sensitive(Path::new("/h/.config/My-Token-Store/x")));
        assert!(token.sensitive(Path::new("/h/.CONFIG/TOKENS/x")));
        assert!(!token.sensitive(Path::new("/h/.config/tools/x")));
    }

    /// #70: `readdir` returns null for an error as for the end of the directory. The
    /// stream's descriptor is replaced by `/dev/null`, so its first read fails; that must
    /// be an error, not an empty listing.
    #[test]
    fn list_dir_reports_a_read_error() {
        let t = Tmp::new("readerr");
        std::fs::write(t.0.join("file"), b"").unwrap();
        let dir = open_canonical(&t.0, true).unwrap();
        let null = File::open("/dev/null").unwrap();
        // SAFETY: the duplicate is handed to `fdopendir`, which owns it; `dup2` keeps
        // that descriptor number open, and `read_entries` closes the stream.
        let stream = unsafe {
            let dup = libc::dup(dir.as_raw_fd());
            let stream = libc::fdopendir(dup);
            assert!(!stream.is_null());
            assert_eq!(libc::dup2(null.as_raw_fd(), dup), dup);
            stream
        };
        let failed = read_entries(&dir, stream, 10);
        assert!(failed.is_err(), "{failed:?}");
        assert_eq!(list_dir(&dir, 10).unwrap().0.len(), 1);
    }

    #[test]
    fn list_dir_reports_entry_types() {
        let t = Tmp::new("list");
        let d = &t.0;
        std::fs::create_dir(d.join("dir")).unwrap();
        std::fs::write(d.join("file"), b"").unwrap();
        symlink(d.join("dir"), d.join("link")).unwrap();
        let dir = open_canonical(d, true).unwrap();
        let (entries, truncated) = list_dir(&dir, 10).unwrap();
        let got: Vec<(String, EntryType)> = entries
            .into_iter()
            .map(|(n, t)| (n.to_string_lossy().into_owned(), t.unwrap()))
            .collect();
        assert!(!truncated);
        assert_eq!(
            got,
            vec![
                ("dir".to_string(), EntryType::Dir),
                ("file".to_string(), EntryType::File),
                ("link".to_string(), EntryType::Link),
            ]
        );
        let (two, truncated) = list_dir(&dir, 2).unwrap();
        assert_eq!((two.len(), truncated), (2, true));
    }
}
