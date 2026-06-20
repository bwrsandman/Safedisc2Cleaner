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
        LibraryLoader::{GetModuleHandleA, GetProcAddress},
        Memory::{MEM_COMMIT, MEM_RELEASE, MEM_RESERVE, PAGE_READWRITE, VirtualAllocEx, VirtualFreeEx},
        Threading::{
            CreateRemoteThread, ResumeThread, Sleep, WaitForSingleObject,
            CREATE_SUSPENDED, INFINITE,
        },
    },
};

use crate::state::State;

pub const CONTEXT_FLAGS: u32 = 0x1001F; // CONTEXT_FULL on x86

use std::sync::atomic::{AtomicUsize, Ordering};
// Job object the target tree is assigned to, so we can kill it all at teardown.
static JOB: AtomicUsize = AtomicUsize::new(0);

// Put the target into a kill-on-close job. SafeDisc spawns a `~*.tmp` cleanup
// child (and may relaunch the game); without this they outlive the cleaner,
// crash, and pop Wine's debugger. Children inherit the job unless they break away.
unsafe fn setup_job(h_process: HANDLE) {
    use windows_sys::Win32::System::JobObjects::{
        AssignProcessToJobObject, CreateJobObjectW, JobObjectExtendedLimitInformation,
        SetInformationJobObject, JOBOBJECT_EXTENDED_LIMIT_INFORMATION,
        JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
    };
    let job = CreateJobObjectW(std::ptr::null(), std::ptr::null());
    if job == 0 {
        return;
    }
    let mut info: JOBOBJECT_EXTENDED_LIMIT_INFORMATION = std::mem::zeroed();
    info.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
    SetInformationJobObject(
        job,
        JobObjectExtendedLimitInformation,
        &info as *const _ as *const _,
        std::mem::size_of_val(&info) as u32,
    );
    AssignProcessToJobObject(job, h_process);
    JOB.store(job as usize, Ordering::SeqCst);
}

/// Terminate the target's whole process tree (and close the job).
pub fn kill_job() {
    let job = JOB.swap(0, Ordering::SeqCst);
    if job != 0 {
        unsafe {
            windows_sys::Win32::System::JobObjects::TerminateJobObject(job as HANDLE, 1);
            windows_sys::Win32::Foundation::CloseHandle(job as HANDLE);
        }
    }
}

// Spawn the target EXE suspended.  Returns true on success, false if
// CreateProcessA failed (target's dependencies missing, file gone, etc.).
// Matches spawn_target in entry.asm.
pub fn spawn_target(state: &Arc<Mutex<State>>) -> bool {
    use crate::log::set_status_text;
    use windows_sys::Win32::{
        Foundation::GetLastError,
        System::Threading::{CreateProcessA, PROCESS_INFORMATION, STARTUPINFOA},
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
        eprintln!(
            "error: cannot launch target process (Windows error {err} {err:#x}). \
             Likely a missing dependency DLL -- run from the target's own directory.");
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
    drop(st);
    // Assign to a kill-on-close job before resuming, so the whole tree dies at teardown.
    unsafe { setup_job(pi.hProcess) };
    inject_shim(state);
    // Experimental no-DLL secdrv shim: a built-in compiled-Rust code blob injected
    // directly into the target (see secdrv_shim.rs). Off unless SD2_SHIM_BLOB is set,
    // so the working DLL path (SD2_SHIM_DLL) above is unaffected.
    if std::env::var("SD2_SHIM_BLOB").is_ok() {
        // Parent gets CreateProcess-only hooks (full=false): enough to catch+suspend
        // the SafeDisc cleanup child, without the secdrv hooks the main-exe anti-debug
        // detects. poll_child() then installs the FULL secdrv shim into the child.
        unsafe { crate::secdrv_shim::install(pi.hProcess, false); }
    }
    unsafe { set_status_text(c"Gathering information...") };
    true
}

// Remote-load a shim DLL into the (still-suspended) target process.
// Reads the DLL path from SD2_SHIM_DLL; no-op if unset.
// Must be called while the target is suspended (before any ResumeThread).
fn inject_shim(state: &Arc<Mutex<State>>) {
    let path = match std::env::var("SD2_SHIM_DLL") {
        Ok(p) => p,
        Err(_) => return,
    };

    crate::log::msg(&format!("inject_shim: loading {}", path));

    let hproc = state.lock().process_info as usize as HANDLE;

    // Write the DLL path (NUL-terminated) into target address space.
    let path_bytes = {
        let mut b = path.into_bytes();
        b.push(0);
        b
    };

    let remote_buf = unsafe {
        VirtualAllocEx(
            hproc,
            std::ptr::null(),
            path_bytes.len(),
            MEM_COMMIT | MEM_RESERVE,
            PAGE_READWRITE,
        )
    };
    if remote_buf.is_null() {
        crate::log::msg("inject_shim: VirtualAllocEx failed");
        return;
    }

    let ok = unsafe {
        WriteProcessMemory(
            hproc,
            remote_buf,
            path_bytes.as_ptr() as *const _,
            path_bytes.len(),
            std::ptr::null_mut(),
        )
    };
    if ok == 0 {
        crate::log::msg("inject_shim: WriteProcessMemory failed");
        unsafe { VirtualFreeEx(hproc, remote_buf, 0, MEM_RELEASE) };
        return;
    }

    // Resolve LoadLibraryA in this process (same address in target due to ASLR
    // not applying on Windows XP / Wine x86 for system DLLs).
    let k32 = unsafe { GetModuleHandleA(c"kernel32.dll".as_ptr() as *const u8) };
    let load_lib = unsafe { GetProcAddress(k32, c"LoadLibraryA".as_ptr() as *const u8) };
    if load_lib.is_none() {
        crate::log::msg("inject_shim: GetProcAddress(LoadLibraryA) failed");
        unsafe { VirtualFreeEx(hproc, remote_buf, 0, MEM_RELEASE) };
        return;
    }

    let thread_start: unsafe extern "system" fn(*mut std::ffi::c_void) -> u32 =
        unsafe { std::mem::transmute(load_lib) };

    let h_thread = unsafe {
        CreateRemoteThread(
            hproc,
            std::ptr::null(),
            0,
            Some(thread_start),
            remote_buf,
            0,
            std::ptr::null_mut(),
        )
    };
    if h_thread == 0 {
        crate::log::msg("inject_shim: CreateRemoteThread failed");
        unsafe { VirtualFreeEx(hproc, remote_buf, 0, MEM_RELEASE) };
        return;
    }

    unsafe {
        WaitForSingleObject(h_thread as usize as HANDLE, INFINITE);
        windows_sys::Win32::Foundation::CloseHandle(h_thread as usize as HANDLE);
        VirtualFreeEx(hproc, remote_buf, 0, MEM_RELEASE);
    }
    crate::log::msg("inject_shim: done");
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

// Handle-based write (for the OEP stepper, which juggles several process handles).
pub unsafe fn write_proc_h(process_h: u32, va: u32, src: &[u8]) -> bool {
    WriteProcessMemory(
        process_h as usize as HANDLE,
        va as *const _,
        src.as_ptr() as *const _,
        src.len(),
        std::ptr::null_mut(),
    ) != 0
}

// Poll GetThreadContext until EIP == target_va, with 100ms sleeps.
// Returns false on GetThreadContext failure or timeout (30s -- target hung).
// ExitProcess from on_close kills the worker; no cancel flag needed.
pub fn wait_for_eip(state: &Arc<Mutex<State>>, target_va: u32) -> bool {
    const MAX_ITERS: u32 = 300; // 300 * 100ms = 30s
    for _ in 0..MAX_ITERS {
        // Adopt any SafeDisc-spawned child the blob shim forced suspended.
        unsafe { crate::secdrv_shim::poll_child(); }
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
