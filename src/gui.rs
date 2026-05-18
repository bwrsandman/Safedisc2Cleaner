#![cfg(windows)]

use std::ffi::CStr;
use std::sync::Arc;
use std::sync::OnceLock;
use std::sync::atomic::{AtomicIsize, AtomicU32, Ordering};
use parking_lot::Mutex;

use windows_sys::Win32::{
    Foundation::{HINSTANCE, HWND, LPARAM, LRESULT, WPARAM},
    System::{
        LibraryLoader::GetModuleHandleA,
        SystemInformation::GetTickCount,
        Threading::ExitProcess,
    },
    UI::{
        Controls::{CheckDlgButton, CheckRadioButton},
        WindowsAndMessaging::{
            DialogBoxParamA, GetDesktopWindow, GetWindowRect,
            LoadIconA, MessageBoxA, MoveWindow, SendDlgItemMessageA, SendMessageA,
            MB_ICONINFORMATION,
        },
    },
};

use crate::state::State;

// Dialog and control IDs from the .rc resource
const WM_CLOSE: u32 = 0x10;
const WM_SETICON: u32 = 0x80;
const WM_SETTEXT: u32 = 0x0C;
const WM_INITDIALOG: u32 = 0x110;
const WM_COMMAND: u32 = 0x111;

const IDC_STATUS: i32 = 0x3F2;
const IDC_BTN_UNWRAP: i32 = 0x3E9;
const IDC_BTN_ABOUT: i32 = 0x3EA;
const IDC_BTN_CLOSE: i32 = 0x3EB;
const IDC_RADIO_VER_A: i32 = 0x401;
const IDC_RADIO_VER_B: i32 = 0x402;
const IDC_RADIO_OPT_A: i32 = 0x3FC;
const IDC_RADIO_OPT_B: i32 = 0x3FD;
const IDC_CHK_OPT: i32 = 0x406;
const IDI_APP: u32 = 0x80;
const MB_INFO: u32 = MB_ICONINFORMATION;


// Global GUI state -- matches the assembly's hWndMain, hInstance, etc.
// HWND/HINSTANCE are isize-sized on x86 Windows; store as AtomicIsize.
static H_WND_MAIN: AtomicIsize = AtomicIsize::new(0);
static H_INSTANCE: AtomicIsize = AtomicIsize::new(0);
static B_ABOUT_OPEN: AtomicU32 = AtomicU32::new(0);
static B_THREAD_RUNNING: AtomicU32 = AtomicU32::new(0);
static B_CLOSING: AtomicU32 = AtomicU32::new(0);
static APP_STATE: OnceLock<Arc<Mutex<State>>> = OnceLock::new();

fn h_wnd_main() -> HWND { H_WND_MAIN.load(Ordering::SeqCst) as HWND }
fn h_instance() -> HINSTANCE { H_INSTANCE.load(Ordering::SeqCst) as HINSTANCE }

pub fn run() {
    // Resolve ExitProcess address for injection use (mirrors WinMain key byte derivation)
    let tick = unsafe { GetTickCount() };
    let tick_byte = ((tick % 3) + 0x82) as u8;
    // Store timing-derived byte into patches data at offset 439AF0 - 400000 = 0x39AF0
    // In Rust we store it in the patches blob via the State.
    let state = Arc::new(Mutex::new(State::new()));
    {
        let mut s = state.lock();
        s.patches[0x39AF0 & 0xFF] = tick_byte; // partial; full offset unused in Rust build
    }
    let _ = APP_STATE.set(state);

    let h_inst = unsafe { GetModuleHandleA(std::ptr::null()) } as HINSTANCE;
    H_INSTANCE.store(h_inst as isize, Ordering::SeqCst);

    // Run modal dialog -- blocks until dialog closes
    let exit_code = unsafe {
        DialogBoxParamA(h_inst, c"MAINDLG".as_ptr() as *const u8, 0, Some(main_dlg_proc), 0)
    };
    unsafe { ExitProcess(exit_code as u32) };
}

pub fn set_status_text(text: &CStr) {
    unsafe {
        SendDlgItemMessageA(h_wnd_main(), IDC_STATUS, WM_SETTEXT, 0, text.as_ptr() as LPARAM);
    }
}

unsafe extern "system" fn main_dlg_proc(
    hwnd: HWND,
    msg: u32,
    wparam: WPARAM,
    _lparam: LPARAM,
) -> LRESULT {
    match msg {
        WM_INITDIALOG => on_init_dialog(hwnd),
        WM_CLOSE => on_close(hwnd),
        WM_COMMAND => on_command(hwnd, wparam),
        _ => 0,
    }
}

fn on_init_dialog(hwnd: HWND) -> LRESULT {
    H_WND_MAIN.store(hwnd as isize, Ordering::SeqCst);

    unsafe {
        // Set idle status text
        SendDlgItemMessageA(
            hwnd,
            IDC_STATUS,
            WM_SETTEXT,
            0,
            c"Press Unwrap to open protected file.".as_ptr() as LPARAM,
        );

        // Load and set window icon
        let hicon = LoadIconA(h_instance(), IDI_APP as *const u8);
        SendMessageA(hwnd, WM_SETICON, IDI_APP as WPARAM, hicon as LPARAM);

        // Center dialog on desktop
        let mut rc_dlg = windows_sys::Win32::Foundation::RECT {
            left: 0,
            top: 0,
            right: 0,
            bottom: 0,
        };
        let mut rc_desk = rc_dlg;
        GetWindowRect(hwnd, &mut rc_dlg);
        GetWindowRect(GetDesktopWindow(), &mut rc_desk);
        let dlg_w = rc_dlg.right - rc_dlg.left;
        let dlg_h = rc_dlg.bottom - rc_dlg.top;
        let x = (rc_desk.right - dlg_w) / 2;
        let y = (rc_desk.bottom - dlg_h) / 2;
        MoveWindow(hwnd, x, y, dlg_w, dlg_h, 0);

        // Set default radio button states
        CheckRadioButton(hwnd, IDC_RADIO_VER_A, IDC_RADIO_VER_B, IDC_RADIO_VER_A);
        CheckRadioButton(hwnd, IDC_RADIO_OPT_A, IDC_RADIO_OPT_B, IDC_RADIO_OPT_B);
        CheckDlgButton(hwnd, IDC_CHK_OPT, 0);
    }

    1
}

fn on_command(hwnd: HWND, wparam: WPARAM) -> LRESULT {
    let control_id = (wparam & 0xFFFF) as i32;
    match control_id {
        IDC_BTN_UNWRAP => on_unwrap(hwnd),
        IDC_BTN_ABOUT => on_about(hwnd),
        IDC_BTN_CLOSE => on_close(hwnd),
        _ => 0,
    }
}

fn on_unwrap(_hwnd: HWND) -> LRESULT {
    if B_THREAD_RUNNING.load(Ordering::SeqCst) != 0 {
        return 0;
    }
    B_THREAD_RUNNING.store(1, Ordering::SeqCst);
    std::thread::spawn(|| {
        if let Some(state_arc) = APP_STATE.get() {
            let state = Arc::clone(state_arc);
            crate::inject::unwrap_thread_proc(state);
        }
        B_THREAD_RUNNING.store(0, Ordering::SeqCst);
    });
    0
}

fn on_about(_hwnd: HWND) -> LRESULT {
    if B_ABOUT_OPEN.load(Ordering::SeqCst) != 0 {
        return 0;
    }
    B_ABOUT_OPEN.store(1, Ordering::SeqCst);
    let text = c"Safedisc 2 Cleaner (c) r!sc, waste_me & bOOls eYe, 9 feb - 16 oct 2002\n\nMost code by r!sc, SD v2.51.2x key stuff by waste_me & CirKutz\nHas also some code by dec0de12 (from his Safedisc Analyser)\nSo BIG thanks to these guys !\n\nGUI, support for some versions, additional code & improvements by bOOls eYe\n\nPlease note:\nThis tool is intented to make PERSONAL BACKUPS ONLY !\nRead the Legal Notice in the readme file before using this program.\nI am NOT responsible for any damage this tool may cause.\nUse it at your own risk.\n\nRead Safedisc2Cleaner.html for use & troubleshooting.";
    unsafe { MessageBoxA(0, text.as_ptr() as *const u8, c"About".as_ptr() as *const u8, MB_INFO) };
    B_ABOUT_OPEN.store(0, Ordering::SeqCst);
    0
}

fn on_close(_hwnd: HWND) -> LRESULT {
    // Kill any spawned target process before exiting so we don't leave it
    // running suspended.  try_lock so a hung worker thread can't deadlock us.
    if let Some(state_arc) = APP_STATE.get() {
        use windows_sys::Win32::{
            Foundation::HANDLE,
            System::Threading::TerminateProcess,
        };
        if let Some(st) = state_arc.try_lock() {
            if st.process_info != 0 {
                unsafe { TerminateProcess(st.process_info as usize as HANDLE, 1) };
            }
        }
    }
    B_CLOSING.store(1, Ordering::SeqCst);
    unsafe { ExitProcess(0) };
}

pub fn get_h_wnd_main() -> HWND {
    h_wnd_main()
}
pub fn set_b_closing(v: u32) {
    B_CLOSING.store(v, Ordering::SeqCst);
}
