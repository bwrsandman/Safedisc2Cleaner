#![cfg(windows)]
//! Minimal file logger.  Writes to safedisc2cleaner.log in current dir.
//! Avoids std::fs (less XP-runtime surface); uses raw Win32 CreateFileA/WriteFile.

use std::sync::atomic::{AtomicIsize, Ordering};

use windows_sys::Win32::{
    Foundation::{CloseHandle, HANDLE, INVALID_HANDLE_VALUE},
    Storage::FileSystem::{CreateFileA, WriteFile, CREATE_ALWAYS},
    System::SystemInformation::GetTickCount,
};

// FILE_ATTRIBUTE_NORMAL | FILE_FLAG_WRITE_THROUGH (so each log line hits disk
// before next call returns; survives process termination mid-run).
const LOG_FLAGS: u32 = 0x8000_0080;

static LOG_HANDLE: AtomicIsize = AtomicIsize::new(0);

/// Open (or truncate + reopen) the log file.  Call once at process start.
pub unsafe fn open() {
    let path = b"safedisc2cleaner-rust.log\0".as_ptr();
    let h = CreateFileA(
        path,
        0x4000_0000, // GENERIC_WRITE
        0x1,         // FILE_SHARE_READ (so user can tail while it runs)
        std::ptr::null(),
        CREATE_ALWAYS,
        LOG_FLAGS,
        0,
    );
    if h == INVALID_HANDLE_VALUE { return; }
    LOG_HANDLE.store(h, Ordering::SeqCst);
    msg("--- safedisc2cleaner log open ---");
}

unsafe fn write_raw(buf: &[u8]) {
    let h = LOG_HANDLE.load(Ordering::SeqCst);
    if h == 0 || h == INVALID_HANDLE_VALUE { return; }
    let mut w = 0u32;
    WriteFile(h as HANDLE, buf.as_ptr() as *const _, buf.len() as u32,
              &mut w, std::ptr::null_mut());
}

/// Log a plain text message with timestamp prefix and newline.
pub unsafe fn msg(s: &str) {
    let tick = GetTickCount();
    let line = format!("[{:08}] {}\r\n", tick, s);
    write_raw(line.as_bytes());
}

/// Log "name = 0xVAL".
pub unsafe fn hex(name: &str, val: u32) {
    let line = format!("    {} = {:#010x}\r\n", name, val);
    write_raw(line.as_bytes());
}

/// Log small byte buffer as hex.
pub unsafe fn bytes(name: &str, buf: &[u8]) {
    let mut s = String::with_capacity(name.len() + buf.len() * 3 + 8);
    s.push_str("    ");
    s.push_str(name);
    s.push_str(" =");
    for b in buf { s.push_str(&format!(" {:02x}", b)); }
    s.push_str("\r\n");
    write_raw(s.as_bytes());
}

/// Flush and close.  Optional -- ExitProcess flushes Win32 handles.
pub unsafe fn close() {
    let h = LOG_HANDLE.swap(0, Ordering::SeqCst);
    if h != 0 && h != INVALID_HANDLE_VALUE {
        CloseHandle(h as HANDLE);
    }
}
