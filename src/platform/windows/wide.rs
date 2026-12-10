//! UTF-16 text and owned handles for the Win32 calls.

use std::ffi::OsStr;
use std::os::windows::ffi::OsStrExt;
use std::os::windows::io::{FromRawHandle, OwnedHandle};
use windows::Win32::Foundation::{HANDLE, HLOCAL, LocalFree};
use windows::core::PWSTR;

/// A string as the API wants it: UTF-16 with a closing zero.
pub fn wide(s: impl AsRef<OsStr>) -> Vec<u16> {
    s.as_ref().encode_wide().chain(std::iter::once(0)).collect()
}

/// Takes a string the system allocated with `LocalAlloc` and frees it.
///
/// SAFETY: `p` is null or a zero-terminated string from `LocalAlloc`.
pub unsafe fn take_local(p: PWSTR) -> String {
    if p.is_null() {
        return String::new();
    }
    let s = unsafe { p.to_string() }.unwrap_or_default();
    unsafe { LocalFree(Some(HLOCAL(p.0 as _))) };
    s
}

/// The handle closes when the value is dropped.
///
/// SAFETY: `h` is a valid handle nobody else closes.
pub unsafe fn own(h: HANDLE) -> OwnedHandle {
    unsafe { OwnedHandle::from_raw_handle(h.0) }
}

pub fn raw(h: &OwnedHandle) -> HANDLE {
    use std::os::windows::io::AsRawHandle;
    HANDLE(h.as_raw_handle())
}
