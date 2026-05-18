#![cfg(windows)]
//! Minimal file logger.  Writes to safedisc2cleaner-rust.log in current dir.

use std::fs::File;
use std::io::Write;
use std::sync::{Mutex, OnceLock};
use std::time::Instant;

static LOG: OnceLock<Mutex<Option<File>>> = OnceLock::new();
static START: OnceLock<Instant> = OnceLock::new();

fn log_cell() -> &'static Mutex<Option<File>> {
    LOG.get_or_init(|| Mutex::new(None))
}

/// Open (or truncate + reopen) the log file.  Call once at process start.
pub fn open() {
    let _ = START.set(Instant::now());
    let f = File::create("safedisc2cleaner-rust.log").ok();
    *log_cell().lock().unwrap() = f;
    msg("--- safedisc2cleaner log open ---");
}

fn write_raw(buf: &[u8]) {
    if let Ok(mut guard) = log_cell().lock() {
        if let Some(f) = guard.as_mut() {
            let _ = f.write_all(buf);
            let _ = f.flush();
        }
    }
}

/// Log a plain text message with elapsed-ms prefix and newline.
pub fn msg(s: &str) {
    let ms = START.get().map(|t| t.elapsed().as_millis() as u64).unwrap_or(0);
    let line = format!("[+{:07}ms] {}\r\n", ms, s);
    write_raw(line.as_bytes());
}

/// Log "name = 0xVAL".
pub fn hex(name: &str, val: u32) {
    let line = format!("    {} = {:#010x}\r\n", name, val);
    write_raw(line.as_bytes());
}

/// Log small byte buffer as hex.
pub fn bytes(name: &str, buf: &[u8]) {
    let mut s = String::with_capacity(name.len() + buf.len() * 3 + 8);
    s.push_str("    ");
    s.push_str(name);
    s.push_str(" =");
    for b in buf { s.push_str(&format!(" {:02x}", b)); }
    s.push_str("\r\n");
    write_raw(s.as_bytes());
}

/// Drop the file handle (flushes + closes via Drop).  Optional.
pub fn close() {
    *log_cell().lock().unwrap() = None;
}
