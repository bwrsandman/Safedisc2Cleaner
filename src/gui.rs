#![cfg(windows)]

use std::sync::Arc;
use parking_lot::Mutex;

use windows_sys::Win32::{
    Foundation::{HINSTANCE, HWND, LPARAM, LRESULT, WPARAM},
    System::{
        LibraryLoader::GetModuleHandleA,
        SystemInformation::GetTickCount,
        Threading::{CreateThread, ExitProcess},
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

static ABOUT_TEXT: &[u8] = b"Safedisc 2 Cleaner (c) r!sc, waste_me & bOOls eYe, 9 feb - 16 oct 2002\n\nMost code by r!sc, SD v2.51.2x key stuff by waste_me & CirKutz\nHas also some code by dec0de12 (from his Safedisc Analyser)\nSo BIG thanks to these guys !\n\nGUI, support for some versions, additional code & improvements by bOOls eYe\n\nPlease note:\nThis tool is intented to make PERSONAL BACKUPS ONLY !\nRead the Legal Notice in the readme file before using this program.\nI am NOT responsible for any damage this tool may cause.\nUse it at your own risk.\n\nRead Safedisc2Cleaner.html for use & troubleshooting.\0";
static ABOUT_TITLE: &[u8] = b"About\0";
static MAIN_DLG: &[u8] = b"MAINDLG\0";
static STATUS_IDLE: &[u8] = b"Press Unwrap to open protected file.\0";

// Global GUI state -- matches the assembly's hWndMain, hInstance, etc.
static mut H_WND_MAIN: HWND = 0;
static mut H_INSTANCE: HINSTANCE = 0;
static mut B_ABOUT_OPEN: u32 = 0;
static mut B_THREAD_RUNNING: u32 = 0;
static mut B_CLOSING: u32 = 0;
static mut DW_THREAD_ID: u32 = 0;
static mut APP_STATE: Option<Arc<Mutex<State>>> = None;

pub fn run() {
    unsafe {
        // Resolve ExitProcess address for injection use (mirrors WinMain key byte derivation)
        let tick = GetTickCount();
        let tick_byte = ((tick % 3) + 0x82) as u8;
        // Store timing-derived byte into patches data at offset 439AF0 - 400000 = 0x39AF0
        // In Rust we store it in the patches blob via the State.
        let state = Arc::new(Mutex::new(State::new()));
        {
            let mut s = state.lock();
            s.patches[0x39AF0 & 0xFF] = tick_byte; // partial; full offset unused in Rust build
        }
        APP_STATE = Some(state);

        H_INSTANCE = GetModuleHandleA(std::ptr::null()) as HINSTANCE;

        // Run modal dialog -- blocks until dialog closes
        let exit_code = DialogBoxParamA(H_INSTANCE, MAIN_DLG.as_ptr(), 0, Some(main_dlg_proc), 0);
        ExitProcess(exit_code as u32);
    }
}

pub unsafe fn set_status_text(text: *const u8) {
    SendDlgItemMessageA(H_WND_MAIN, IDC_STATUS, WM_SETTEXT, 0, text as LPARAM);
}

unsafe extern "system" fn main_dlg_proc(
    hwnd: HWND,
    msg: u32,
    wparam: WPARAM,
    lparam: LPARAM,
) -> LRESULT {
    match msg {
        WM_INITDIALOG => on_init_dialog(hwnd),
        WM_CLOSE => on_close(hwnd),
        WM_COMMAND => on_command(hwnd, wparam),
        _ => 0,
    }
}

unsafe fn on_init_dialog(hwnd: HWND) -> LRESULT {
    H_WND_MAIN = hwnd;

    // Set idle status text
    SendDlgItemMessageA(
        hwnd,
        IDC_STATUS,
        WM_SETTEXT,
        0,
        STATUS_IDLE.as_ptr() as LPARAM,
    );

    // Load and set window icon
    let hicon = LoadIconA(H_INSTANCE, IDI_APP as *const u8);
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

    1
}

unsafe fn on_command(hwnd: HWND, wparam: WPARAM) -> LRESULT {
    let control_id = (wparam & 0xFFFF) as i32;
    match control_id {
        IDC_BTN_UNWRAP => on_unwrap(hwnd),
        IDC_BTN_ABOUT => on_about(hwnd),
        IDC_BTN_CLOSE => on_close(hwnd),
        _ => 0,
    }
}

unsafe fn on_unwrap(hwnd: HWND) -> LRESULT {
    if B_THREAD_RUNNING != 0 {
        return 0;
    }
    let mut tid: u32 = 0;
    CreateThread(
        std::ptr::null(),
        0,
        Some(unwrap_thread_entry),
        std::ptr::null_mut(),
        0,
        &mut tid,
    );
    DW_THREAD_ID = tid;
    B_THREAD_RUNNING = 1;
    0
}

unsafe fn on_about(hwnd: HWND) -> LRESULT {
    if B_ABOUT_OPEN != 0 {
        return 0;
    }
    B_ABOUT_OPEN = 1;
    MessageBoxA(0, ABOUT_TEXT.as_ptr(), ABOUT_TITLE.as_ptr(), MB_INFO);
    B_ABOUT_OPEN = 0;
    0
}

unsafe fn on_close(_hwnd: HWND) -> LRESULT {
    // Kill any spawned target process before exiting so we don't leave it
    // running suspended.  try_lock so a hung worker thread can't deadlock us.
    if let Some(ref state_arc) = APP_STATE {
        use windows_sys::Win32::{
            Foundation::HANDLE,
            System::Threading::TerminateProcess,
        };
        if let Some(st) = state_arc.try_lock() {
            if st.process_info != 0 {
                TerminateProcess(st.process_info as usize as HANDLE, 1);
            }
        }
    }
    B_CLOSING = 1;
    ExitProcess(0);
}

// Thread entry point -- calls the main unwrap procedure
unsafe extern "system" fn unwrap_thread_entry(_param: *mut std::ffi::c_void) -> u32 {
    if let Some(ref state_arc) = APP_STATE {
        let state = Arc::clone(state_arc);
        crate::inject::unwrap_thread_proc(state);
    }
    B_THREAD_RUNNING = 0;
    0
}

pub unsafe fn get_h_wnd_main() -> HWND {
    H_WND_MAIN
}
pub unsafe fn set_b_closing(v: u32) {
    B_CLOSING = v;
}
