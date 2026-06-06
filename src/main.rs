// Console-subsystem command-line utility.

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
mod secdrv_shim;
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
            "--verbose" | "-v" => log::set_verbose(true),
            "--dump-key"       => dump::set_flag_dump_key(true),
            "--dump-sd"        => dump::set_flag_dump_sd(true),
            "--dump-decryptor" => dump::set_flag_dump_decryptor(true),
            "--dump-text"      => dump::set_flag_dump_text(true),
            "--trace-eip"      => dump::set_flag_trace_eip(true),
            "--trace-cipher"   => dump::set_flag_trace_cipher(true),
            "--trace-vfs"      => dump::set_flag_trace_vfs(true),
            "--trace-leaf"     => dump::set_flag_trace_leaf(true),
            "--taint-window"   => dump::set_flag_taint_window(true),
            "--dump-tables"    => dump::set_flag_dump_tables(true),
            s if s.starts_with("--") => {
                eprintln!("unknown flag: {s}");
            }
            s => {
                if target.is_none() { target = Some(s.to_string()); }
            }
        }
    }

    panda::mark(panda::Tag::ArgsParsed);
    let Some(path) = target else {
        usage();
        std::process::exit(2);
    };
    run(&path);
    panda::mark(panda::Tag::CleanerExit);
    // Exit code: 0 if a cleaned file was written, 1 otherwise.
    if inject::succeeded() {
        std::process::exit(0);
    } else {
        eprintln!("error: no cleaned file produced (see safedisc2cleaner-rust.log)");
        std::process::exit(1);
    }
}

#[cfg(windows)]
fn usage() {
    eprintln!(
        "Safedisc 2 Cleaner -- command-line unwrapper\n\
         \n\
         usage: safedisc2cleaner <target.exe|.dll> [flags]\n\
         \n\
         Writes SD2cleaned.exe / SD2cleaned.dll in the current directory.\n\
         Run from a directory containing the target's runtime DLLs.\n\
         \n\
         flags:\n\
         \x20 -v, --verbose     print the diagnostic trace to stderr\n\
         \x20 --dump-key        print the 16-byte TEA key to stdout, then stop (no rebuild)\n\
         \x20 --dump-sd --dump-decryptor --dump-text --dump-tables\n\
         \x20 --trace-eip --trace-cipher --trace-vfs --trace-leaf --taint-window"
    );
}

#[cfg(windows)]
fn run(target_path: &str) {
    use std::sync::Arc;
    use parking_lot::Mutex;

    let state = Arc::new(Mutex::new(state::State::new()));
    {
        let mut st = state.lock();
        st.ui_ver_a = 1; // keep full file ("version A")
        let bytes = target_path.as_bytes();
        let n = bytes.len().min(254);
        st.sz_target_path[..n].copy_from_slice(&bytes[..n]);
        st.sz_target_path[n] = 0;
    }
    inject::unwrap_thread_proc(state);
}

#[cfg(windows)]
fn install_panic_hook() {
    std::panic::set_hook(Box::new(|info| {
        eprintln!("panic: {info}");
    }));
}

#[cfg(not(windows))]
fn main() {}
