#![cfg(windows)]
//! Diagnostic logging. Quiet by default; `--verbose` emits the trace to stderr.
//! Results (e.g. "ok: wrote ...") are printed to stdout directly by callers.

use std::ffi::CStr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::OnceLock;
use std::time::Instant;

static START: OnceLock<Instant> = OnceLock::new();
static VERBOSE: AtomicBool = AtomicBool::new(false);

/// Initialize the elapsed-time clock. Call once at process start.
pub fn open() {
    let _ = START.set(Instant::now());
}

pub fn set_verbose(b: bool) {
    VERBOSE.store(b, Ordering::SeqCst);
}
fn verbose() -> bool {
    VERBOSE.load(Ordering::SeqCst)
}
fn elapsed_ms() -> u64 {
    START.get().map(|t| t.elapsed().as_millis() as u64).unwrap_or(0)
}

/// Diagnostic line (stderr, only with --verbose).
pub fn msg(s: &str) {
    if verbose() {
        eprintln!("[+{:07}ms] {}", elapsed_ms(), s);
    }
}

/// Diagnostic "name = 0xVAL".
pub fn hex(name: &str, val: u32) {
    if verbose() {
        eprintln!("    {} = {:#010x}", name, val);
    }
}

/// Diagnostic byte buffer as hex.
pub fn bytes(name: &str, buf: &[u8]) {
    if !verbose() {
        return;
    }
    let mut s = String::with_capacity(name.len() + buf.len() * 3 + 8);
    s.push_str("    ");
    s.push_str(name);
    s.push_str(" =");
    for b in buf {
        s.push_str(&format!(" {:02x}", b));
    }
    eprintln!("{s}");
}

/// Progress/status line (diagnostic, stderr, only with --verbose).
pub fn set_status_text(s: &CStr) {
    if let Ok(t) = s.to_str() {
        msg(t);
    }
}
