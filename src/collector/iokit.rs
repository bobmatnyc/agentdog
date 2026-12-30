//! The few IOKit and CoreFoundation calls that read disk and GPU counters on macOS.
//!
//! The registry is read only; no device is opened.
// See #97

use std::ffi::{CStr, c_char, c_int, c_long, c_uint, c_void};
use std::ptr;

use super::raw::{DEVICES, Pair};
use crate::health::Reason;

type Ref = *const c_void;

const UTF8: u32 = 0x0800_0100;
const SINT64: c_long = 4;

#[link(name = "CoreFoundation", kind = "framework")]
unsafe extern "C" {
    fn CFRelease(cf: Ref);
    fn CFGetTypeID(cf: Ref) -> usize;
    fn CFDictionaryGetTypeID() -> usize;
    fn CFNumberGetTypeID() -> usize;
    fn CFDictionaryGetValue(dict: Ref, key: Ref) -> Ref;
    fn CFNumberGetValue(number: Ref, kind: c_long, out: *mut c_void) -> u8;
    fn CFStringCreateWithCString(alloc: Ref, text: *const c_char, encoding: u32) -> Ref;
}

#[link(name = "IOKit", kind = "framework")]
unsafe extern "C" {
    fn IOServiceMatching(name: *const c_char) -> Ref;
    fn IOServiceGetMatchingServices(port: c_uint, matching: Ref, found: *mut c_uint) -> c_int;
    fn IOIteratorNext(iterator: c_uint) -> c_uint;
    fn IOObjectRelease(object: c_uint) -> c_int;
    fn IORegistryEntryGetRegistryEntryID(entry: c_uint, id: *mut u64) -> c_int;
    fn IORegistryEntryCreateCFProperty(entry: c_uint, key: Ref, alloc: Ref, options: u32) -> Ref;
}

/// A CoreFoundation object this code owns.
struct Owned(Ref);

impl Owned {
    fn new(cf: Ref) -> Option<Owned> {
        (!cf.is_null()).then_some(Owned(cf))
    }
}

impl Drop for Owned {
    fn drop(&mut self) {
        // SAFETY: the reference is not null and this value holds one count of it.
        unsafe { CFRelease(self.0) }
    }
}

/// An IOKit object this code owns.
struct Object(c_uint);

impl Drop for Object {
    fn drop(&mut self) {
        // SAFETY: the handle is not 0 and this value holds one reference to it.
        unsafe { IOObjectRelease(self.0) };
    }
}

fn string(text: &CStr) -> Option<Owned> {
    // SAFETY: a null allocator is the default one; text is NUL-terminated.
    Owned::new(unsafe { CFStringCreateWithCString(ptr::null(), text.as_ptr(), UTF8) })
}

fn number(dict: &Owned, key: &Owned) -> Option<i64> {
    // SAFETY: dict was checked to be a dictionary; the result is borrowed from it.
    let value = unsafe { CFDictionaryGetValue(dict.0, key.0) };
    // SAFETY: value is not null when its type is asked.
    if value.is_null() || unsafe { CFGetTypeID(value) != CFNumberGetTypeID() } {
        return None;
    }
    let mut out = 0i64;
    // SAFETY: value is a CFNumber and out is writable for the 64 bits asked for.
    let exact = unsafe { CFNumberGetValue(value, SINT64, (&raw mut out).cast()) };
    (exact != 0).then_some(out)
}

/// Keys made once and kept; a failed creation makes the metric a read error.
pub struct Registry {
    statistics: Option<Owned>,
    read: Option<Owned>,
    written: Option<Owned>,
    performance: Option<Owned>,
    busy: Option<Owned>,
}

impl Registry {
    pub fn new() -> Registry {
        Registry {
            statistics: string(c"Statistics"),
            read: string(c"Bytes (Read)"),
            written: string(c"Bytes (Write)"),
            performance: string(c"PerformanceStatistics"),
            busy: string(c"Device Utilization %"),
        }
    }

    /// Bytes read and written per disk driver. A mounted disk image has a driver of its
    /// own, so its bytes count there and on the disk that holds it.
    pub fn disks(&self, out: &mut Vec<Pair>) -> Result<(), Reason> {
        out.clear();
        let keys = (&self.statistics, &self.read, &self.written);
        let (Some(statistics), Some(read), Some(written)) = keys else {
            return Err(Reason::ReadError);
        };
        each(c"IOBlockStorageDriver", statistics, |id, dict| {
            let get = |key| number(dict, key).and_then(|n| u64::try_from(n).ok());
            if let (Some(r), Some(w)) = (get(read), get(written))
                && out.len() < DEVICES
            {
                out.push(Pair { id, bytes: [r, w] });
            }
        })?;
        (!out.is_empty()).then_some(()).ok_or(Reason::Unsupported)
    }

    /// Percent in use of the busiest GPU.
    pub fn gpu(&self) -> Result<f64, Reason> {
        let (Some(performance), Some(busy)) = (&self.performance, &self.busy) else {
            return Err(Reason::ReadError);
        };
        let mut top: Option<i64> = None;
        each(c"IOAccelerator", performance, |_, dict| {
            top = top.max(number(dict, busy).filter(|n| (0..=100).contains(n)));
        })?;
        top.map(|n| n as f64).ok_or(Reason::Unsupported)
    }
}

/// Calls `f` with the identity and the dictionary `key` of each service of `class`.
fn each(class: &CStr, key: &Owned, mut f: impl FnMut(u64, &Owned)) -> Result<(), Reason> {
    let mut found = 0;
    // SAFETY: class is NUL-terminated; the call returns null or an owned dictionary.
    let matching = unsafe { IOServiceMatching(class.as_ptr()) };
    if matching.is_null() {
        return Err(Reason::ReadError);
    }
    // SAFETY: port 0 is the default port; the call takes over the dictionary; found is
    // writable for one handle.
    let rc = unsafe { IOServiceGetMatchingServices(0, matching, &mut found) };
    if rc != 0 {
        return Err(Reason::ReadError);
    }
    if found == 0 {
        return Err(Reason::Unsupported);
    }
    let found = Object(found);
    loop {
        // SAFETY: found is a live iterator.
        let entry = unsafe { IOIteratorNext(found.0) };
        if entry == 0 {
            return Ok(());
        }
        let entry = Object(entry);
        let mut id = 0u64;
        // SAFETY: entry is a live registry entry; id is writable for 64 bits.
        if unsafe { IORegistryEntryGetRegistryEntryID(entry.0, &mut id) } != 0 {
            continue;
        }
        // SAFETY: entry and key are live; a null allocator is the default one; the result
        // is null or owned by the caller.
        let value = unsafe { IORegistryEntryCreateCFProperty(entry.0, key.0, ptr::null(), 0) };
        let Some(value) = Owned::new(value) else {
            continue;
        };
        // SAFETY: value is a live CoreFoundation object.
        if unsafe { CFGetTypeID(value.0) == CFDictionaryGetTypeID() } {
            f(id, &value);
        }
    }
}
