#![cfg(windows)]
//! Minimal stdout logger for the command-line tool.

use std::ffi::CStr;
use std::sync::OnceLock;
use std::time::Instant;

static START: OnceLock<Instant> = OnceLock::new();

/// Initialize the elapsed-time clock. Call once at process start.
pub fn open() {
    let _ = START.set(Instant::now());
    msg("--- safedisc2cleaner ---");
}

fn elapsed_ms() -> u64 {
    START.get().map(|t| t.elapsed().as_millis() as u64).unwrap_or(0)
}

/// Log a plain text message with an elapsed-ms prefix.
pub fn msg(s: &str) {
    println!("[+{:07}ms] {}", elapsed_ms(), s);
}

/// Log "name = 0xVAL".
pub fn hex(name: &str, val: u32) {
    println!("    {} = {:#010x}", name, val);
}

/// Log a small byte buffer as hex.
pub fn bytes(name: &str, buf: &[u8]) {
    let mut s = String::with_capacity(name.len() + buf.len() * 3 + 8);
    s.push_str("    ");
    s.push_str(name);
    s.push_str(" =");
    for b in buf {
        s.push_str(&format!(" {:02x}", b));
    }
    println!("{s}");
}

/// Progress/status line (formerly the GUI status bar).
pub fn set_status_text(s: &CStr) {
    if let Ok(t) = s.to_str() {
        msg(t);
    }
}
