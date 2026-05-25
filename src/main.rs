#![cfg_attr(windows, windows_subsystem = "windows")]

mod crypto;
mod imports;
mod keys;
mod md5;
mod pe;
mod pe_scan;
mod relocs;
mod sort;

#[cfg(windows)]
mod big_decrypt;
#[cfg(windows)]
mod data;
#[cfg(windows)]
mod dump;
#[cfg(windows)]
mod file_write;
#[cfg(windows)]
mod gui;
#[cfg(windows)]
mod inject;
#[cfg(windows)]
mod inject_phase1;
#[cfg(windows)]
mod log;
#[cfg(windows)]
mod patches_fn;
#[cfg(windows)]
mod proc_ctrl;
#[cfg(windows)]
mod state;
#[cfg(windows)]
mod panda;

#[cfg(windows)]
fn main() {
    let args: Vec<String> = std::env::args().collect();
    log::open();
    install_panic_hook();
    panda::mark(panda::Tag::CleanerStart);

    // CLI: first non-flag arg = target path.  Flags are dump toggles.
    let mut target: Option<String> = None;
    for a in &args[1..] {
        match a.as_str() {
            "--dump-sd"        => dump::set_flag_dump_sd(true),
            "--dump-decryptor" => dump::set_flag_dump_decryptor(true),
            "--dump-text"      => dump::set_flag_dump_text(true),
            "--trace-eip"      => dump::set_flag_trace_eip(true),
            "--trace-cipher"   => dump::set_flag_trace_cipher(true),
            "--trace-vfs"      => dump::set_flag_trace_vfs(true),
            "--trace-leaf"     => dump::set_flag_trace_leaf(true),
            "--taint-window"   => dump::set_flag_taint_window(true),
            s if s.starts_with("--") => {
                eprintln!("unknown flag: {s}");
            }
            s => {
                if target.is_none() { target = Some(s.to_string()); }
            }
        }
    }

    panda::mark(panda::Tag::ArgsParsed);
    if let Some(path) = target {
        headless_run(&path);
    } else {
        gui::run();
    }
    panda::mark(panda::Tag::CleanerExit);
}

#[cfg(windows)]
fn headless_run(target_path: &str) {
    use std::sync::Arc;
    use parking_lot::Mutex;

    dump::set_headless(true);
    let state = Arc::new(Mutex::new(state::State::new()));
    {
        let mut st = state.lock();
        st.ui_ver_a = 1;            // keep full file (matches GUI default "version A")
        let bytes = target_path.as_bytes();
        let n = bytes.len().min(254);
        st.sz_target_path[..n].copy_from_slice(&bytes[..n]);
        st.sz_target_path[n] = 0;
    }
    inject::unwrap_thread_proc(state);
}

#[cfg(windows)]
fn install_panic_hook() {
    use std::ffi::CString;
    use std::panic;
    panic::set_hook(Box::new(|info| {
        // Strip any interior NULs so CString::new can't fail on a panic message.
        let raw = format!("Panic: {info}");
        let msg = CString::new(raw.replace('\0', "?"))
            .unwrap_or_else(|_| CString::new("Panic (unprintable)").unwrap());
        unsafe {
            windows_sys::Win32::UI::WindowsAndMessaging::MessageBoxA(
                0,
                msg.as_ptr() as *const u8,
                c"Safedisc 2 Cleaner -- crash".as_ptr() as *const u8,
                windows_sys::Win32::UI::WindowsAndMessaging::MB_OK
                    | windows_sys::Win32::UI::WindowsAndMessaging::MB_ICONERROR,
            );
        }
    }));
}

#[cfg(not(windows))]
fn main() {}
