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
fn main() {
    unsafe { log::open(); }
    install_panic_hook();
    gui::run();
}

#[cfg(windows)]
fn install_panic_hook() {
    use std::panic;
    panic::set_hook(Box::new(|info| {
        let msg = format!("Panic: {info}\0");
        unsafe {
            windows_sys::Win32::UI::WindowsAndMessaging::MessageBoxA(
                0,
                msg.as_ptr(),
                b"Safedisc 2 Cleaner -- crash\0".as_ptr(),
                windows_sys::Win32::UI::WindowsAndMessaging::MB_OK
                    | windows_sys::Win32::UI::WindowsAndMessaging::MB_ICONERROR,
            );
        }
    }));
}

#[cfg(not(windows))]
fn main() {}
