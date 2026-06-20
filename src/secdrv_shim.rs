#![cfg(windows)]
//! Built-in secdrv user-mode shim (no driver, no separate DLL).
//!
//! SafeDisc 2's loader talks to a kernel driver (`secdrv`) that cannot load under
//! Wine, so the protected target self-terminates during key derivation. This
//! installs inline hooks directly into the target so the loader runs to completion:
//!   * `ntdll!NtLoadDriver`        -> report success (Wine can't load the driver)
//!   * `kernel32!CreateFileA`      -> `\\.\Secdrv` open returns a dummy handle
//!   * `ntdll!NtDeviceIoControlFile`-> synthesize the driver's expected replies
//!   * `kernel32!CreateProcessA/W` -> force children suspended and post their
//!                                     PID/TID to a mailbox so the cleaner can
//!                                     inject the shim into them too (SafeDisc
//!                                     spawns a `~*.tmp` cleanup child).
//!
//! Hook bodies are a freestanding, relocation-free blob compiled from
//! `secdrv_shim_blob.rs.txt`. Cross-process writes to a shared system-DLL code
//! page don't reach the target's executing view under Wine, so the entry detours
//! are applied from inside the target by a remote thread running the blob's
//! `apply_patches` (in-process VirtualProtect+copy is COW-safe).

use std::sync::atomic::{AtomicU32, AtomicUsize, Ordering::SeqCst};

use windows_sys::Win32::{
    Foundation::{CloseHandle, HANDLE},
    System::{
        Diagnostics::Debug::{FlushInstructionCache, ReadProcessMemory, WriteProcessMemory},
        LibraryLoader::{GetModuleHandleA, GetProcAddress},
        Memory::{VirtualAllocEx, MEM_COMMIT, MEM_RESERVE, PAGE_EXECUTE_READWRITE},
        Threading::{
            CreateRemoteThread, OpenProcess, OpenThread, ResumeThread, WaitForSingleObject,
            PROCESS_ALL_ACCESS, THREAD_ALL_ACCESS,
        },
    },
};

const BLOB: &[u8] = include_bytes!("secdrv_shim_blob.bin");
const OFF_CFA_HOOK: u32 = 0x000;
const OFF_NDIO_HOOK: u32 = 0x040;
const OFF_NDLD_HOOK: u32 = 0x1F0;
const OFF_APPLY: u32 = 0x200;
const OFF_CPA_HOOK: u32 = 0x280;
const OFF_CPW_HOOK: u32 = 0x2F0;
const SENT_TRAMP_CFA: u32 = 0xAAAA_AAAA;
const SENT_TRAMP_NDIO: u32 = 0xBBBB_BBBB;
const SENT_TRAMP_CPA: u32 = 0x11AA_22BB;
const SENT_TRAMP_CPW: u32 = 0x33CC_44DD;
const SENT_MAILBOX: u32 = 0x55EE_66FF;

// Mailbox of the process currently being watched for child spawns, plus its
// handle. install() updates these so the cleaner follows the spawn chain.
static MAILBOX_VA: AtomicU32 = AtomicU32::new(0);
static MAILBOX_PROC: AtomicUsize = AtomicUsize::new(0);
static POLL_DEBUG: AtomicU32 = AtomicU32::new(0);

unsafe fn read(h: HANDLE, va: u32, dst: &mut [u8]) -> bool {
    ReadProcessMemory(h, va as *const _, dst.as_mut_ptr() as *mut _, dst.len(), std::ptr::null_mut()) != 0
}
unsafe fn write(h: HANDLE, va: u32, src: &[u8]) -> bool {
    WriteProcessMemory(h, va as *const _, src.as_ptr() as *const _, src.len(), std::ptr::null_mut()) != 0
}
unsafe fn resolve(module: *const u8, name: *const u8) -> Option<u32> {
    GetProcAddress(GetModuleHandleA(module), name).map(|p| p as usize as u32)
}

fn patch_dword(buf: &mut [u8], sentinel: u32, value: u32) {
    let s = sentinel.to_le_bytes();
    let v = value.to_le_bytes();
    let mut i = 0;
    while i + 4 <= buf.len() {
        if buf[i..i + 4] == s {
            buf[i..i + 4].copy_from_slice(&v);
            i += 4;
        } else {
            i += 1;
        }
    }
}

// jmp rel32 from `at` to `dest`: E9 + (dest - (at + 5)).
fn jmp_rel32(at: u32, dest: u32) -> [u8; 5] {
    let rel = dest.wrapping_sub(at.wrapping_add(5));
    let mut b = [0xE9u8, 0, 0, 0, 0];
    b[1..5].copy_from_slice(&rel.to_le_bytes());
    b
}

/// Install the shim into a (suspended) process. Returns true on success.
///
/// `full` = hook the secdrv path (CreateFileA + NtDeviceIoControlFile) as well as
/// CreateProcessA/W. SafeDisc 2.30.033's anti-debug, run in the MAIN exe, detects
/// hooks on its secdrv functions ("debugger detected"). SafeDiscShim works because
/// it never hooks the main exe -- only the cleanup child (~ef7194.tmp) where secdrv
/// actually runs. So: parent gets `full=false` (CreateProcess only, just to catch +
/// suspend the child); the child gets `full=true` (the real secdrv shim).
pub unsafe fn install(h_process: HANDLE, full: bool) -> bool {
    // CREATE_SUSPENDED: main thread hasn't run, kernel32 isn't mapped yet. A
    // throwaway remote `ret` thread triggers loader-init, mapping kernel32.
    force_loader_init(h_process);

    let cfa = match resolve(c"kernel32.dll".as_ptr() as _, c"CreateFileA".as_ptr() as _) {
        Some(v) => v, None => { log("resolve CreateFileA failed"); return false; }
    };
    let ndio = match resolve(c"ntdll.dll".as_ptr() as _, c"NtDeviceIoControlFile".as_ptr() as _) {
        Some(v) => v, None => { log("resolve NtDeviceIoControlFile failed"); return false; }
    };
    let cpa = match resolve(c"kernel32.dll".as_ptr() as _, c"CreateProcessA".as_ptr() as _) {
        Some(v) => v, None => { log("resolve CreateProcessA failed"); return false; }
    };
    let cpw = match resolve(c"kernel32.dll".as_ptr() as _, c"CreateProcessW".as_ptr() as _) {
        Some(v) => v, None => { log("resolve CreateProcessW failed"); return false; }
    };
    let ndld = resolve(c"ntdll.dll".as_ptr() as _, c"NtLoadDriver".as_ptr() as _);

    // Read original prologues (for trampolines) and sanity-check them.
    let mut o_cfa = [0u8; 6]; // 6 bytes: CreateFileA may be an `FF 25 <abs32>` thunk
    let mut o_ndio = [0u8; 5];
    let mut o_cpa = [0u8; 5];
    let mut o_cpw = [0u8; 5];
    if !read(h_process, cfa, &mut o_cfa) || !read(h_process, ndio, &mut o_ndio)
        || !read(h_process, cpa, &mut o_cpa) || !read(h_process, cpw, &mut o_cpw) {
        log("read target prologues failed");
        return false;
    }
    crate::log::bytes("secdrv_shim: prologue CreateFileA", &o_cfa);
    crate::log::bytes("secdrv_shim: prologue NtDeviceIoControlFile", &o_ndio);
    // CreateFileA prologue shapes we handle: 0xFF 0x25 = `jmp [abs32]` import thunk
    // (kernel32 -> KERNELBASE on Win10/11), 0x8B = hotpatch (`mov edi,edi`; XP/Wine),
    // 0xE9 = jmp rel32. NtDeviceIoControlFile must be a `B8 <syscall#>` (clean 5-byte steal).
    let cfa_ok = o_cfa[0] == 0x8B || o_cfa[0] == 0xE9 || (o_cfa[0] == 0xFF && o_cfa[1] == 0x25);
    if !cfa_ok || o_ndio[0] != 0xB8 {
        log("unexpected prologue; skipping shim");
        return false;
    }

    // Region: [blob][tramp_cfa][tramp_ndio][tramp_cpa][tramp_cpw][mailbox][param].
    let region = VirtualAllocEx(h_process, std::ptr::null(), 0x1000,
        MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE);
    if region.is_null() { log("VirtualAllocEx failed"); return false; }
    let region = region as usize as u32;
    let mut o = (BLOB.len() as u32 + 15) & !15;
    let tramp_cfa = region + o; o += 16;
    let tramp_ndio = region + o; o += 16;
    let tramp_cpa = region + o; o += 16;
    let tramp_cpw = region + o; o += 16;
    let mailbox = region + o; o += 16;
    let param_va = region + o;

    // Patch sentinels and write the blob into fresh memory (executes correctly).
    let mut blob = BLOB.to_vec();
    patch_dword(&mut blob, SENT_TRAMP_CFA, tramp_cfa);
    patch_dword(&mut blob, SENT_TRAMP_NDIO, tramp_ndio);
    patch_dword(&mut blob, SENT_TRAMP_CPA, tramp_cpa);
    patch_dword(&mut blob, SENT_TRAMP_CPW, tramp_cpw);
    patch_dword(&mut blob, SENT_MAILBOX, mailbox);
    if !write(h_process, region, &blob) { log("write blob failed"); return false; }

    // Trampolines: original 5 bytes + jmp back to func+5.
    let write_tramp = |t_addr: u32, orig: &[u8; 5], func: u32| {
        let mut t = Vec::with_capacity(10);
        t.extend_from_slice(orig);
        t.extend_from_slice(&jmp_rel32(t_addr + 5, func + 5));
        write(h_process, t_addr, &t);
    };
    // CreateFileA: for the `FF 25 <abs32>` import thunk, replay the whole 6-byte
    // indirect jump as the trampoline (tail-jumps to the real CreateFileA, which
    // returns to the hook's caller). The generic 5-byte-steal trampoline would
    // corrupt this 6-byte instruction. Other prologues use the generic path.
    if o_cfa[0] == 0xFF && o_cfa[1] == 0x25 {
        write(h_process, tramp_cfa, &o_cfa);
    } else {
        let o_cfa5: [u8; 5] = o_cfa[..5].try_into().unwrap();
        write_tramp(tramp_cfa, &o_cfa5, cfa);
    }
    write_tramp(tramp_ndio, &o_ndio, ndio);
    write_tramp(tramp_cpa, &o_cpa, cpa);
    write_tramp(tramp_cpw, &o_cpw, cpw);

    // Entry detours, applied in-process by a remote thread (COW-safe).
    // Parent (full=false): CreateProcess only -- enough to catch+suspend the cleanup
    // child, but NOT the secdrv functions the main-exe anti-debug checks.
    let mut patches: Vec<(u32, u32)> = if full {
        vec![
            (cfa, OFF_CFA_HOOK), (ndio, OFF_NDIO_HOOK),
            (cpa, OFF_CPA_HOOK), (cpw, OFF_CPW_HOOK),
        ]
    } else {
        // Parent: CreateProcess is safe (no anti-debug trigger). CreateFileA /
        // NtDeviceIoControlFile are opt-in for bisecting which one SafeDisc detects.
        let mut p = vec![(cpa, OFF_CPA_HOOK), (cpw, OFF_CPW_HOOK)];
        if std::env::var("SD2_PARENT_CFA").is_ok()  { p.push((cfa,  OFF_CFA_HOOK));  }
        if std::env::var("SD2_PARENT_NDIO").is_ok() { p.push((ndio, OFF_NDIO_HOOK)); }
        p
    };
    // SafeDiscShim (which runs B&W) does NOT hook NtLoadDriver. Hooking it is an
    // extra detectable code modification, so leave it off unless SD2_HOOK_NDLD is set.
    let mut ndld_done = false;
    if std::env::var("SD2_HOOK_NDLD").is_ok() {
        if let Some(ndld) = ndld {
            let mut p = [0u8; 1];
            if read(h_process, ndld, &mut p) && p[0] == 0xB8 {
                patches.push((ndld, OFF_NDLD_HOOK));
                ndld_done = true;
            }
        }
    }
    let vprotect = resolve(c"kernel32.dll".as_ptr() as _, c"VirtualProtect".as_ptr() as _).unwrap_or(0);
    let flush = resolve(c"kernel32.dll".as_ptr() as _, c"FlushInstructionCache".as_ptr() as _).unwrap_or(0);
    if vprotect == 0 || flush == 0 { log("resolve VirtualProtect/Flush failed"); return false; }

    // PatchParam: { vp:u32, flush:u32, count:u32, [{addr:u32,len:u32,bytes:[u8;8]}] }
    let mut param = Vec::new();
    param.extend_from_slice(&vprotect.to_le_bytes());
    param.extend_from_slice(&flush.to_le_bytes());
    param.extend_from_slice(&(patches.len() as u32).to_le_bytes());
    for (addr, off_hook) in &patches {
        param.extend_from_slice(&addr.to_le_bytes());
        param.extend_from_slice(&5u32.to_le_bytes());
        let mut b8 = [0u8; 8];
        b8[..5].copy_from_slice(&jmp_rel32(*addr, region + off_hook));
        param.extend_from_slice(&b8);
    }
    write(h_process, param_va, &param);

    let apply: unsafe extern "system" fn(*mut std::ffi::c_void) -> u32 =
        std::mem::transmute((region + OFF_APPLY) as usize);
    let h = CreateRemoteThread(h_process, std::ptr::null(), 0, Some(apply),
        param_va as *const _, 0, std::ptr::null_mut());
    if h == 0 { log("CreateRemoteThread(apply_patches) failed"); return false; }
    WaitForSingleObject(h, 5000);
    CloseHandle(h);

    // Watch this process's mailbox for child spawns.
    MAILBOX_VA.store(mailbox, SeqCst);
    MAILBOX_PROC.store(h_process as usize, SeqCst);
    let _ = FlushInstructionCache; // (used inside the target via the param block)

    // The IsDebuggerPresent code patch is an extra modification SafeDisc may detect;
    // only apply the anti-debug neutralization if explicitly requested.
    if std::env::var("SD2_ANTIDBG").is_ok() {
        neutralize_antidebug(h_process);
    }

    crate::log::msg(&format!(
        "secdrv_shim: installed CreateFileA={:#010x} Nt={:#010x} CreateProcessA={:#010x} NtLoadDriver={} region={:#010x} mailbox={:#010x}",
        cfa, ndio, cpa, ndld_done, region, mailbox));
    // Confirm the entry detours actually landed (in-process apply via remote thread).
    let mut e = [0u8; 5];
    read(h_process, cpa, &mut e); crate::log::bytes("secdrv_shim: cpa entry", &e);
    read(h_process, cpw, &mut e); crate::log::bytes("secdrv_shim: cpw entry", &e);
    true
}

/// Poll the watched process's mailbox; if a child was spawned (forced suspended
/// by the CreateProcess hook), inject the shim into it and resume it. Call this
/// from the cleaner's wait loops. Cheap no-op when nothing is pending.
pub unsafe fn poll_child() {
    let mb = MAILBOX_VA.load(SeqCst);
    let proc = MAILBOX_PROC.load(SeqCst) as HANDLE;
    if mb == 0 || proc == 0 { return; }
    let mut m = [0u8; 16];
    if !read(proc, mb, &mut m) { return; }
    let flag = u32::from_le_bytes([m[0], m[1], m[2], m[3]]);
    // Trace the first handful of polls so we can see the mailbox state.
    let n = POLL_DEBUG.fetch_add(1, SeqCst);
    if n < 5 {
        crate::log::msg(&format!("secdrv_shim: poll #{n} mb={mb:#010x} flag={flag}"));
    }
    if flag == 0 { return; }
    let pid = u32::from_le_bytes([m[4], m[5], m[6], m[7]]);
    let tid = u32::from_le_bytes([m[8], m[9], m[10], m[11]]);
    let was_suspended = u32::from_le_bytes([m[12], m[13], m[14], m[15]]) != 0;
    // Clear the flag first so a re-entrant poll doesn't double-handle it.
    write(proc, mb, &[0u8; 4]);

    crate::log::msg(&format!("secdrv_shim: child spawned pid={pid:#x} tid={tid:#x} (suspended); shimming"));
    let child = OpenProcess(PROCESS_ALL_ACCESS, 0, pid);
    if child == 0 { log("OpenProcess(child) failed"); return; }
    let ok = install(child, true); // child gets the FULL secdrv shim (re-points MAILBOX_* too)
    if !was_suspended {
        let th = OpenThread(THREAD_ALL_ACCESS, 0, tid);
        if th != 0 { ResumeThread(th); CloseHandle(th); }
    }
    crate::log::msg(&format!("secdrv_shim: child shim installed={ok}"));
    // Note: `child` handle is intentionally leaked for the run's duration so the
    // child stays openable; the OS reclaims it at cleaner exit.
}

/// Cheap, classic anti-debug neutralization in the target (no blob change):
///   * PEB.BeingDebugged (PEB+0x02) = 0
///   * PEB.NtGlobalFlag  (PEB+0x68) = 0  (heap debug-flag tell)
///   * kernel32!IsDebuggerPresent -> `xor eax,eax; ret`
/// SafeDisc 2.x consults these; harmless if already clean. Does NOT address
/// code-checksum / API-hook detection (see notes in module docs).
unsafe fn neutralize_antidebug(h_process: HANDLE) {
    // PEB base via NtQueryInformationProcess(ProcessBasicInformation=0), called
    // locally with the target handle. PROCESS_BASIC_INFORMATION (x86): u32[6],
    // PebBaseAddress at index 1.
    type NtQip = unsafe extern "system" fn(HANDLE, u32, *mut u8, u32, *mut u32) -> i32;
    let ntdll = GetModuleHandleA(c"ntdll.dll".as_ptr() as _);
    if let Some(p) = GetProcAddress(ntdll, c"NtQueryInformationProcess".as_ptr() as _) {
        let f: NtQip = std::mem::transmute(p);
        let mut pbi = [0u32; 6];
        let status = f(h_process, 0, pbi.as_mut_ptr() as *mut u8, 24, std::ptr::null_mut());
        if status == 0 && pbi[1] != 0 {
            let peb = pbi[1];
            let _ = write(h_process, peb + 0x02, &[0u8]);          // BeingDebugged
            let _ = write(h_process, peb + 0x68, &0u32.to_le_bytes()); // NtGlobalFlag
            crate::log::hex("secdrv_shim: target PEB", peb);
        } else {
            crate::log::msg("secdrv_shim: NtQueryInformationProcess(PBI) failed");
        }
    }
    // kernel32!IsDebuggerPresent -> xor eax,eax; ret (same VA in target, like LoadLibraryA).
    if let Some(idp) = resolve(c"kernel32.dll".as_ptr() as _, c"IsDebuggerPresent".as_ptr() as _) {
        if write(h_process, idp, &[0x33u8, 0xC0, 0xC3]) {
            FlushInstructionCache(h_process, idp as *const _, 3);
        }
    }
    crate::log::msg("secdrv_shim: anti-debug neutralized (PEB + IsDebuggerPresent)");
}

// Run a one-shot remote thread whose entry is a single `ret` to force loader init.
unsafe fn force_loader_init(h_process: HANDLE) {
    let stub = VirtualAllocEx(h_process, std::ptr::null(), 16,
        MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE);
    if stub.is_null() { return; }
    let _ = write(h_process, stub as usize as u32, &[0xC3u8]);
    let start: unsafe extern "system" fn(*mut std::ffi::c_void) -> u32 =
        std::mem::transmute(stub);
    let h = CreateRemoteThread(h_process, std::ptr::null(), 0, Some(start),
        std::ptr::null(), 0, std::ptr::null_mut());
    if h != 0 {
        WaitForSingleObject(h, 5000);
        CloseHandle(h);
    }
}

fn log(s: &str) {
    crate::log::msg(&format!("secdrv_shim: {}", s));
}
