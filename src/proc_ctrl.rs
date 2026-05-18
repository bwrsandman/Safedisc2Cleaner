#![cfg(windows)]
//! Helpers shared by all inject_sdXXX functions:
//! spawning the target, polling thread context, reading/writing process memory.

use std::sync::Arc;
use parking_lot::Mutex;

use windows_sys::Win32::{
    Foundation::HANDLE,
    System::{
        Diagnostics::Debug::{
            GetThreadContext, ReadProcessMemory, SetThreadContext, WriteProcessMemory, CONTEXT,
        },
        Threading::{ResumeThread, Sleep, CREATE_SUSPENDED},
    },
};

use crate::state::State;

pub const CONTEXT_FLAGS: u32 = 0x1001F; // CONTEXT_FULL on x86

// Spawn the target EXE suspended.  Returns true on success, false if
// CreateProcessA failed (target's dependencies missing, file gone, etc.).
// Matches spawn_target in entry.asm.
pub fn spawn_target(state: &Arc<Mutex<State>>) -> bool {
    use crate::gui::{get_h_wnd_main, set_status_text};
    use windows_sys::Win32::{
        Foundation::GetLastError,
        System::Threading::{CreateProcessA, PROCESS_INFORMATION, STARTUPINFOA},
        UI::WindowsAndMessaging::{MessageBoxA, MB_ICONERROR, MB_OK},
    };

    unsafe { set_status_text(c"Creating process...") };

    let mut si: STARTUPINFOA = unsafe { std::mem::zeroed() };
    si.cb = std::mem::size_of::<STARTUPINFOA>() as u32;
    let mut pi: PROCESS_INFORMATION = unsafe { std::mem::zeroed() };

    let mut st = state.lock();
    let ok = unsafe {
        CreateProcessA(
            st.sz_target_path.as_ptr(),
            std::ptr::null_mut(),
            std::ptr::null(),
            std::ptr::null(),
            0,
            CREATE_SUSPENDED,
            std::ptr::null(),
            std::ptr::null(),
            &si,
            &mut pi,
        )
    };
    if ok == 0 {
        let err = unsafe { GetLastError() };
        crate::log::msg("spawn_target: CreateProcessA failed");
        crate::log::hex("GetLastError", err);
        drop(st);
        let msg = format!(
            "Cannot launch target process.\nWindows error {} ({:#x}).\n\nLikely the target depends on a DLL that isn't available\non this system (common for SafeDisc-protected files\nrun outside their original CD/install context).\0",
            err, err
        );
        unsafe {
            MessageBoxA(get_h_wnd_main(), msg.as_ptr(),
                c"Safedisc 2 Cleaner".as_ptr() as *const u8, MB_OK | MB_ICONERROR);
        }
        return false;
    }
    crate::log::hex("spawn_target: process_info", pi.hProcess as u32);
    crate::log::hex("spawn_target: h_thread", pi.hThread as u32);
    crate::log::hex("spawn_target: dwProcessId", pi.dwProcessId);
    st.process_info = pi.hProcess as u32;
    st.h_thread = pi.hThread as u32;
    st.dw_process_id = pi.dwProcessId;
    st.dw_thread_id = pi.dwThreadId;
    st.l_004105b4 = pi.hThread as u32;
    unsafe { set_status_text(c"Gathering information...") };
    true
}

// Read `len` bytes from `va` in target process into `dst`.
//
// SAFETY: `dst` must point to at least `len` writable bytes.
pub unsafe fn read_proc(state: &State, va: u32, dst: *mut u8, len: usize) -> bool {
    read_proc_h(state.process_info, va, dst, len)
}

// SAFETY: `dst` must point to at least `len` writable bytes.
pub unsafe fn read_proc_h(process_h: u32, va: u32, dst: *mut u8, len: usize) -> bool {
    ReadProcessMemory(
        process_h as usize as HANDLE,
        va as *const _,
        dst as *mut _,
        len,
        std::ptr::null_mut(),
    ) != 0
}

// Write `len` bytes from `src` to `va` in target process.
//
// SAFETY: `src` must point to at least `len` readable bytes.
pub unsafe fn write_proc(state: &State, va: u32, src: *const u8, len: usize) -> bool {
    WriteProcessMemory(
        state.process_info as usize as HANDLE,
        va as *const _,
        src as *const _,
        len,
        std::ptr::null_mut(),
    ) != 0
}

// Write `len` bytes from `src` to `va` using a MutexGuard for shared state.
pub fn write_proc_st(st: &State, va: u32, src: &[u8]) -> bool {
    unsafe { write_proc(st, va, src.as_ptr(), src.len()) }
}

// Poll GetThreadContext until EIP == target_va, with 100ms sleeps.
// Returns false on GetThreadContext failure or timeout (30s -- target hung).
// ExitProcess from on_close kills the worker; no cancel flag needed.
pub fn wait_for_eip(state: &Arc<Mutex<State>>, target_va: u32) -> bool {
    const MAX_ITERS: u32 = 300; // 300 * 100ms = 30s
    for _ in 0..MAX_ITERS {
        let h_thread = state.lock().l_004105b4 as usize as HANDLE;
        let mut ctx: CONTEXT = unsafe { std::mem::zeroed() };
        ctx.ContextFlags = CONTEXT_FLAGS;
        if unsafe { GetThreadContext(h_thread, &mut ctx) } == 0 {
            return false;
        }
        if ctx.Eip == target_va {
            let mut st = state.lock();
            st.ctx_eip = ctx.Eip;
            st.ctx_eax = ctx.Eax;
            return true;
        }
        unsafe { Sleep(100) };
    }
    false
}

// Poll with a 1ms sleep -- used for tight inner loops.  30s timeout.
pub fn wait_for_eip_1ms(state: &Arc<Mutex<State>>, target_va: u32) -> bool {
    const MAX_ITERS: u32 = 30_000; // 30s
    for _ in 0..MAX_ITERS {
        let h_thread = state.lock().l_004105b4 as usize as HANDLE;
        let mut ctx: CONTEXT = unsafe { std::mem::zeroed() };
        ctx.ContextFlags = CONTEXT_FLAGS;
        if unsafe { GetThreadContext(h_thread, &mut ctx) } == 0 {
            return false;
        }
        if ctx.Eip == target_va {
            let mut st = state.lock();
            st.ctx_eip = ctx.Eip;
            st.ctx_eax = ctx.Eax;
            copy_ctx(&mut st.ctx_esp_area, &ctx);
            return true;
        }
        unsafe { Sleep(1) };
    }
    false
}

// 400ms poll variant.  30s timeout (75 iterations).
pub fn wait_for_eip_400ms(state: &Arc<Mutex<State>>, target_va: u32) -> bool {
    const MAX_ITERS: u32 = 75;
    for _ in 0..MAX_ITERS {
        let h_thread = state.lock().l_004105b4 as usize as HANDLE;
        let mut ctx: CONTEXT = unsafe { std::mem::zeroed() };
        ctx.ContextFlags = CONTEXT_FLAGS;
        if unsafe { GetThreadContext(h_thread, &mut ctx) } == 0 {
            return false;
        }
        if ctx.Eip == target_va {
            let mut st = state.lock();
            st.ctx_eip = ctx.Eip;
            st.ctx_eax = ctx.Eax;
            return true;
        }
        unsafe { Sleep(400) };
    }
    false
}

// Set EIP in the target thread's context to redirect execution.
pub fn set_eip(state: &Arc<Mutex<State>>, new_eip: u32) {
    let h_thread = state.lock().l_004105b4 as usize as HANDLE;
    let mut ctx: CONTEXT = unsafe { std::mem::zeroed() };
    ctx.ContextFlags = CONTEXT_FLAGS;
    unsafe {
        GetThreadContext(h_thread, &mut ctx);
        ctx.Eip = new_eip;
        SetThreadContext(h_thread, &ctx);
    }
}

// Resume the target thread.
pub fn resume(state: &Arc<Mutex<State>>) {
    let h = state.lock().l_004105b4 as usize as HANDLE;
    unsafe { ResumeThread(h) };
}

// Convenience: write 2-byte infinite-loop trap (EB FE) to va.
pub fn write_jmp_self(st: &State, va: u32) {
    write_proc_st(st, va, &[0xEB, 0xFE]);
}

// Read a u32 from target process at va.
pub fn read_u32(st: &State, va: u32) -> u32 {
    let mut v = 0u32;
    unsafe { read_proc(st, va, &mut v as *mut u32 as *mut u8, 4) };
    v
}

// Read a u16 from target process at va.
pub fn read_u16(st: &State, va: u32) -> u16 {
    let mut v = 0u16;
    unsafe { read_proc(st, va, &mut v as *mut u16 as *mut u8, 2) };
    v
}

fn copy_ctx(dst: &mut [u8; 828], ctx: &CONTEXT) {
    // The assembly's ctx_esp_area is the full CONTEXT starting from ContextFlags.
    // sizeof(CONTEXT) on x86 = 716 bytes; we keep the first 828.
    unsafe {
        std::ptr::copy_nonoverlapping(
            ctx as *const CONTEXT as *const u8,
            dst.as_mut_ptr(),
            std::cmp::min(std::mem::size_of::<CONTEXT>(), 828),
        );
    }
}
