//! Directory-relative file operations that never follow a link and never replace a name.
//!
//! Why: issue #9. The pilot command writes into a repository's `.git/hooks`; a link there,
//! or one swapped in after a check, must not send a read or write outside the repository,
//! and no existing file may be replaced or removed unless it is still the one checked.
//! What: every call takes an open directory handle and one name in it (`openat`,
//! `fstatat`, `unlinkat`, and `renameat2` / `renameatx_np` with no-replace), with
//! `O_NOFOLLOW` on every open.
//! Limits: `unlink_same` compares the device and inode of the name with those of the file
//! it read, then unlinks the name; a file swapped in between those two calls would be
//! removed. POSIX has no unlink-if-same-inode call, so the window stays one system call.
//! Test: `hostile_hooks_are_refused_without_writes`, `renames_never_replace` in
//! `pilot_tests.rs`.
// See #9

use std::ffi::CString;
use std::fs::File;
use std::io::{self, ErrorKind, Read, Write};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::fs::{MetadataExt, PermissionsExt};

/// One name in a directory, as found without following a link.
#[derive(Debug, PartialEq, Eq)]
pub(super) enum Entry {
    Absent,
    /// A regular file: up to `max + 1` bytes of it, and its (device, inode).
    File(Vec<u8>, (u64, u64)),
    /// A link, directory, FIFO or anything else.
    Other,
}

fn c_name(name: &str) -> io::Result<CString> {
    CString::new(name).map_err(|_| io::Error::from(ErrorKind::InvalidInput))
}

/// Opens `name` in `dir` as a directory, failing on a link.
pub(super) fn open_dir_at(dir: &OwnedFd, name: &str) -> io::Result<OwnedFd> {
    let flags = libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC;
    open_at(dir, name, flags, 0)
}

fn open_at(dir: &OwnedFd, name: &str, flags: i32, mode: libc::c_uint) -> io::Result<OwnedFd> {
    let c = c_name(name)?;
    // SAFETY: `c` is NUL-terminated and `dir` is an open descriptor.
    let fd = unsafe { libc::openat(dir.as_raw_fd(), c.as_ptr(), flags, mode) };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `fd` was just returned by openat and is owned by nobody else.
    Ok(unsafe { OwnedFd::from_raw_fd(fd) })
}

/// Reads `name` in `dir` without following a link and without blocking on a FIFO.
///
/// Test: `hostile_hooks_are_refused_without_writes`.
pub(super) fn inspect(dir: &OwnedFd, name: &str, max: usize) -> io::Result<Entry> {
    // #9: O_NOFOLLOW, so a link (even one swapped in after a check) is never read through.
    let flags = libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC;
    let fd = match open_at(dir, name, flags, 0) {
        Ok(fd) => fd,
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(Entry::Absent),
        // ELOOP on Linux and macOS, EMLINK on the BSDs: a link; ENXIO: a socket.
        Err(e)
            if matches!(
                e.raw_os_error(),
                Some(libc::ELOOP) | Some(libc::EMLINK) | Some(libc::ENXIO)
            ) =>
        {
            return Ok(Entry::Other);
        }
        Err(e) => return Err(e),
    };
    let f = File::from(fd);
    let m = f.metadata()?;
    if !m.is_file() {
        return Ok(Entry::Other);
    }
    let mut b = Vec::new();
    f.take(max as u64 + 1).read_to_end(&mut b)?;
    Ok(Entry::File(b, identity(&m)))
}

fn identity(m: &std::fs::Metadata) -> (u64, u64) {
    (m.dev(), m.ino())
}

/// `lstat` of `name` in `dir`: its (device, inode), or `None` when absent.
fn stat_at(dir: &OwnedFd, name: &str) -> io::Result<Option<(u64, u64)>> {
    let c = c_name(name)?;
    // SAFETY: zeroed `stat` is a valid out-buffer for fstatat.
    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    // SAFETY: `c` is NUL-terminated, `dir` is open and `st` is writable.
    let rc = unsafe {
        libc::fstatat(
            dir.as_raw_fd(),
            c.as_ptr(),
            &mut st,
            libc::AT_SYMLINK_NOFOLLOW,
        )
    };
    if rc != 0 {
        let e = io::Error::last_os_error();
        return if e.kind() == ErrorKind::NotFound {
            Ok(None)
        } else {
            Err(e)
        };
    }
    #[allow(clippy::unnecessary_cast)]
    let id = (st.st_dev as u64, st.st_ino as u64);
    Ok(Some(id))
}

/// Whether `name` exists in `dir`, a link counted as itself.
pub(super) fn exists(dir: &OwnedFd, name: &str) -> io::Result<bool> {
    stat_at(dir, name).map(|s| s.is_some())
}

/// Unlinks `name` when it still is the file `id`; `Ok(false)` when it is not.
pub(super) fn unlink_same(dir: &OwnedFd, name: &str, id: (u64, u64)) -> io::Result<bool> {
    if stat_at(dir, name)? != Some(id) {
        return Ok(false);
    }
    let c = c_name(name)?;
    // SAFETY: `c` is NUL-terminated and `dir` is open.
    if unsafe { libc::unlinkat(dir.as_raw_fd(), c.as_ptr(), 0) } != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(true)
}

/// Creates `name` in `dir` (never an existing name, never through a link), writes
/// `bytes`, makes it 0755 and syncs it.
pub(super) fn write_new(dir: &OwnedFd, name: &str, bytes: &[u8]) -> io::Result<()> {
    let flags = libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL | libc::O_NOFOLLOW | libc::O_CLOEXEC;
    let mut f = File::from(open_at(dir, name, flags, 0o600)?);
    f.write_all(bytes)?;
    f.set_permissions(std::fs::Permissions::from_mode(0o755))?;
    f.sync_all()
}

/// Renames `from` to `to` in `dir`, failing with `AlreadyExists` when `to` exists.
///
/// Test: `renames_never_replace`.
pub(super) fn rename_noreplace(dir: &OwnedFd, from: &str, to: &str) -> io::Result<()> {
    let (a, b) = (c_name(from)?, c_name(to)?);
    let d = dir.as_raw_fd();
    // SAFETY: both names are NUL-terminated and `d` is open.
    #[cfg(target_os = "macos")]
    let rc = unsafe { libc::renameatx_np(d, a.as_ptr(), d, b.as_ptr(), libc::RENAME_EXCL) };
    // SAFETY: as above.
    #[cfg(not(target_os = "macos"))]
    let rc = unsafe { libc::renameat2(d, a.as_ptr(), d, b.as_ptr(), libc::RENAME_NOREPLACE) };
    if rc != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// Fsyncs a directory so a create, rename or unlink in it is durable.
pub(super) fn sync(dir: &OwnedFd) -> io::Result<()> {
    // SAFETY: `dir` is an open descriptor.
    if unsafe { libc::fsync(dir.as_raw_fd()) } != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}
