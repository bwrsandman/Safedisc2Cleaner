#![cfg(windows)]
//! Phase 0 / 0b / 0c dumps for offline RE of SafeDisc decryption.
//!
//! Triggered by CLI flags (set in main.rs):
//!   --dump-sd          -> dump SafeDisc loader + tables (Phase 0)
//!   --dump-decryptor   -> trap inside bulk decryptor function (Phase 0b)
//!   --dump-text        -> dump decrypted target .text + xor with on-disk
//!                         encrypted bytes (Phase 0c, black-box cryptanalysis)
//!
//! All dumps abort the unwrap (no rebuild, no output exe).

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU16, AtomicU32, Ordering};
use parking_lot::Mutex;

use windows_sys::Win32::{
    Foundation::HANDLE,
    System::Diagnostics::Debug::{
        FlushInstructionCache, GetThreadContext, ReadProcessMemory, SetThreadContext,
        WriteProcessMemory, CONTEXT,
    },
    System::Threading::{ResumeThread, Sleep, SuspendThread},
};

use crate::state::State;

// ---- flags (set from main() based on CLI args) -----------------------------

static FLAG_DUMP_SD:     AtomicBool = AtomicBool::new(false);
static FLAG_DUMP_DEC:    AtomicBool = AtomicBool::new(false);
static FLAG_DUMP_TEXT:   AtomicBool = AtomicBool::new(false);
static FLAG_TRACE_EIP:   AtomicBool = AtomicBool::new(false);
static FLAG_TRACE_CIPHER: AtomicBool = AtomicBool::new(false);
static FLAG_TRACE_VFS:    AtomicBool = AtomicBool::new(false);
static FLAG_TRACE_LEAF:   AtomicBool = AtomicBool::new(false);
/// When set, cleaner emits TaintWindowBegin / TaintWindowEnd hypercalls
/// around a deliberately-short cipher execution window (suspends target
/// after only a few ms) so a PANDA recording can fit LLVM+taint without
/// OOM.  Aborts unwrap after the short window -- this is for cipher RE,
/// not for producing a working SD2Cleaned.exe.
static FLAG_TAINT_WINDOW: AtomicBool = AtomicBool::new(false);
static FLAG_DUMP_TABLES: AtomicBool = AtomicBool::new(false);
static FLAG_DUMP_KEY:    AtomicBool = AtomicBool::new(false);

pub fn set_flag_dump_key(b: bool)         { FLAG_DUMP_KEY.store(b, Ordering::SeqCst); }
pub fn dump_key_enabled() -> bool         { FLAG_DUMP_KEY.load(Ordering::SeqCst) }

/// With --dump-key: print the 16-byte decryption key to stdout, then tear down
/// the target tree and exit immediately -- before SafeDisc's child runs on and
/// faults under Wine. "Get the key and stop" mode; no rebuild.
pub fn dump_key(key: &[u8]) -> ! {
    use std::io::Write;
    let hex: String = key.iter().map(|b| format!("{b:02x}")).collect();
    println!("key (TEA, 16 bytes): {hex}");
    let _ = std::io::stdout().flush();
    crate::proc_ctrl::kill_job();
    std::process::exit(0);
}

pub fn set_flag_dump_sd(b: bool)          { FLAG_DUMP_SD.store(b, Ordering::SeqCst); }
pub fn set_flag_dump_decryptor(b: bool)   { FLAG_DUMP_DEC.store(b, Ordering::SeqCst); }
pub fn set_flag_dump_text(b: bool)        { FLAG_DUMP_TEXT.store(b, Ordering::SeqCst); }
pub fn set_flag_trace_eip(b: bool)        { FLAG_TRACE_EIP.store(b, Ordering::SeqCst); }
pub fn set_flag_trace_cipher(b: bool)     { FLAG_TRACE_CIPHER.store(b, Ordering::SeqCst); }
pub fn set_flag_trace_vfs(b: bool)        { FLAG_TRACE_VFS.store(b, Ordering::SeqCst); }
pub fn set_flag_trace_leaf(b: bool)       { FLAG_TRACE_LEAF.store(b, Ordering::SeqCst); }
pub fn set_flag_taint_window(b: bool)     { FLAG_TAINT_WINDOW.store(b, Ordering::SeqCst); }
pub fn taint_window_enabled() -> bool     { FLAG_TAINT_WINDOW.load(Ordering::SeqCst) }
pub fn set_flag_dump_tables(b: bool)      { FLAG_DUMP_TABLES.store(b, Ordering::SeqCst); }
pub fn dump_tables_enabled() -> bool      { FLAG_DUMP_TABLES.load(Ordering::SeqCst) }
pub fn enabled() -> bool                  { FLAG_DUMP_SD.load(Ordering::SeqCst) }
pub fn decryptor_enabled() -> bool        { FLAG_DUMP_DEC.load(Ordering::SeqCst) }
pub fn text_dump_enabled() -> bool        { FLAG_DUMP_TEXT.load(Ordering::SeqCst) }
pub fn trace_eip_enabled() -> bool        { FLAG_TRACE_EIP.load(Ordering::SeqCst) }
pub fn trace_cipher_enabled() -> bool     { FLAG_TRACE_CIPHER.load(Ordering::SeqCst) }
pub fn trace_vfs_enabled() -> bool        { FLAG_TRACE_VFS.load(Ordering::SeqCst) }
pub fn trace_leaf_enabled() -> bool       { FLAG_TRACE_LEAF.load(Ordering::SeqCst) }

/// Returns true if any dump flag is set -- callers can use this to skip rebuild.
pub fn any_enabled() -> bool {
    enabled() || decryptor_enabled() || text_dump_enabled() || trace_eip_enabled()
        || trace_cipher_enabled() || trace_vfs_enabled() || trace_leaf_enabled()
}

// ---- shared FFI wrappers (single unsafe block per call) --------------------

fn rpm(h_proc: HANDLE, va: u32, dst: &mut [u8]) -> usize {
    // Even on failure, ReadProcessMemory may have populated `br` bytes (ERROR_PARTIAL_COPY).
    // Returns whatever was actually read.
    let mut br: usize = 0;
    let len = dst.len();
    let _ = unsafe {
        ReadProcessMemory(h_proc, va as *const _, dst.as_mut_ptr() as *mut _, len, &mut br)
    };
    br
}

fn wpm(h_proc: HANDLE, va: u32, src: &[u8]) -> usize {
    let mut wr: usize = 0;
    let len = src.len();
    let ok = unsafe {
        WriteProcessMemory(h_proc, va as *const _, src.as_ptr() as *const _, len, &mut wr)
    };
    if ok == 0 { 0 } else { wr }
}

fn flush_icache(h_proc: HANDLE, va: u32, len: usize) {
    unsafe { FlushInstructionCache(h_proc, va as *const _, len); }
}

fn suspend(h_thread: HANDLE) -> u32 { unsafe { SuspendThread(h_thread) } }
fn resume(h_thread: HANDLE)  -> u32 { unsafe { ResumeThread(h_thread)  } }
fn sleep(ms: u32)                   { unsafe { Sleep(ms); } }

fn get_eip(h_thread: HANDLE) -> Option<u32> {
    let mut ctx: CONTEXT = unsafe { std::mem::zeroed() };
    ctx.ContextFlags = 0x10007; // CONTEXT_FULL
    let ok = unsafe { GetThreadContext(h_thread, &mut ctx) };
    if ok == 0 { None } else { Some(ctx.Eip) }
}

// ---- Phase 0b: trap inside bulk decryptor ----------------------------------

static TRAP_ORIG_BYTES: AtomicU16 = AtomicU16::new(0);
static TRAP_VA:         AtomicU32 = AtomicU32::new(0);

/// Step 1: write EB FE at sd+0x4D02 while target is suspended.  Called after
/// BP1 (sd_base known) and before BP2 fires.
pub fn install_decryptor_trap(state: &Arc<Mutex<State>>) {
    if !decryptor_enabled() { return; }
    let (h_proc, h_thread, sd_base) = {
        let st = state.lock();
        (
            st.process_info as usize as HANDLE,
            st.l_004105b4 as usize as HANDLE,
            st.safedisc_base,
        )
    };
    let trap_va = sd_base.wrapping_add(0x4D02);
    TRAP_VA.store(trap_va, Ordering::SeqCst);

    suspend(h_thread);
    sleep(20);

    let mut orig = [0u8; 2];
    let _ = rpm(h_proc, trap_va, &mut orig);
    TRAP_ORIG_BYTES.store(u16::from_le_bytes(orig), Ordering::SeqCst);
    crate::log::msg(&format!(
        "decrypt_dump: install trap @{:#010x} orig={:02x} {:02x}",
        trap_va, orig[0], orig[1]));

    let trap: [u8; 2] = [0xEB, 0xFE];
    let _ = wpm(h_proc, trap_va, &trap);
    flush_icache(h_proc, trap_va, 2);

    let mut verify = [0u8; 2];
    let _ = rpm(h_proc, trap_va, &mut verify);
    crate::log::msg(&format!(
        "decrypt_dump: verify after write = {:02x} {:02x}", verify[0], verify[1]));

    resume(h_thread);
}

/// Step 2: poll for EIP at trap, dump function bytes, restore original.
pub fn wait_trap_and_dump(state: &Arc<Mutex<State>>) {
    if !decryptor_enabled() { return; }
    let (h_proc, h_thread, sd_base) = {
        let st = state.lock();
        (
            st.process_info as usize as HANDLE,
            st.l_004105b4 as usize as HANDLE,
            st.safedisc_base,
        )
    };
    let trap_va = TRAP_VA.load(Ordering::SeqCst);
    let orig = TRAP_ORIG_BYTES.load(Ordering::SeqCst).to_le_bytes();
    crate::log::msg(&format!("decrypt_dump: waiting for EIP at trap {:#010x}", trap_va));

    let mut tries = 0u32;
    let max_tries = 200;
    let mut last_eip = 0u32;
    loop {
        sleep(50);
        let eip = match get_eip(h_thread) {
            Some(v) => v,
            None => {
                crate::log::msg("decrypt_dump: GetThreadContext failed");
                return;
            }
        };
        last_eip = eip;
        if eip == trap_va {
            crate::log::msg(&format!("decrypt_dump: EIP hit trap at {:#010x}", eip));
            break;
        }
        tries += 1;
        if tries >= max_tries {
            crate::log::msg(&format!(
                "decrypt_dump: timed out (last eip={:#010x}); restoring + bailing", last_eip));
            let _ = wpm(h_proc, trap_va, &orig);
            return;
        }
    }

    let _ = wpm(h_proc, trap_va, &orig);
    crate::log::msg("decrypt_dump: restored original bytes");

    let regions: &[(&str, u32, u32)] = &[
        ("decryptor_entry", trap_va.wrapping_sub(0x100), 0x4000),
        ("sd_callee_4520", sd_base.wrapping_add(0x4520), 0x1000),
    ];

    let mut out: Vec<u8> = Vec::with_capacity(0x8000);
    out.extend_from_slice(b"SDDDEC\0\0");
    out.extend_from_slice(&1u32.to_le_bytes());
    out.extend_from_slice(&(regions.len() as u32).to_le_bytes());

    for (name, va, sz) in regions {
        let mut buf = vec![0u8; *sz as usize];
        let n = rpm(h_proc, *va, &mut buf);
        buf.truncate(n);
        crate::log::msg(&format!(
            "decrypt_dump: {} @{:#010x} size={:#x}", name, va, n));

        let mut name_buf = [0u8; 32];
        let nb = name.as_bytes();
        let k = nb.len().min(32);
        name_buf[..k].copy_from_slice(&nb[..k]);
        out.extend_from_slice(&name_buf);
        out.extend_from_slice(&va.to_le_bytes());
        out.extend_from_slice(&(buf.len() as u32).to_le_bytes());
        out.extend_from_slice(&buf);
    }

    match std::fs::write("sd_decryptor.bin", &out) {
        Ok(()) => crate::log::msg(&format!(
            "decrypt_dump: wrote {} bytes to sd_decryptor.bin", out.len())),
        Err(e) => crate::log::msg(&format!("decrypt_dump: write failed: {}", e)),
    }
}

/// Pragmatic offline path: after the target's SafeDisc loader has derived its
/// runtime bulk-decrypt TEA key, locate that 16-byte key in target heap and
/// dump it to disk.
///
/// Strategy: scan a candidate VA range in the target process for a 16-byte
/// window that, when XOR-folded into one of the documented per-version
/// XOR-deltas, equals the `key_post` we already know.  If found, that 16-byte
/// window IS the live TEA key.
///
/// The 0x89E0AD7D delta we observed for one runblack.exe run is the first
/// candidate to try.  Future versions may use a different delta -- expand the
/// list as more samples are characterised.
pub fn find_and_dump_tea_key(
    state: &Arc<Mutex<crate::state::State>>,
    key_post: &[u8; 16],
) -> Option<(u32, [u8; 16])> {
    const CANDIDATE_DELTAS: &[u32] = &[
        0x89E0AD7D,    // runblack.exe / Black & White SD 2.05 (observed)
    ];
    let h_proc = state.lock().process_info as usize as HANDLE;
    let kp: [u32; 4] = [
        u32::from_le_bytes(key_post[0..4].try_into().unwrap()),
        u32::from_le_bytes(key_post[4..8].try_into().unwrap()),
        u32::from_le_bytes(key_post[8..12].try_into().unwrap()),
        u32::from_le_bytes(key_post[12..16].try_into().unwrap()),
    ];
    // Build candidate target-keys per delta (key_post XOR delta_dword for each
    // of the 4 LE u32s).
    let candidates: Vec<(u32, [u8; 16])> = CANDIDATE_DELTAS
        .iter()
        .map(|&d| {
            let mut buf = [0u8; 16];
            for i in 0..4 {
                let w = kp[i] ^ d;
                buf[i*4..i*4+4].copy_from_slice(&w.to_le_bytes());
            }
            (d, buf)
        })
        .collect();
    // Sweep typical SafeDisc-allocated heap region.  0x02000000..0x03000000
    // covers the area where runblack-era SD loader places its key/state.
    // 4 KB stride, 4 KB read (16 KB would be wasteful here).
    let mut scratch = vec![0u8; 0x1000];
    for base in (0x02000000u32..0x03000000u32).step_by(0x1000) {
        let n = rpm(h_proc, base, &mut scratch);
        if n < 16 { continue; }
        for off in 0..n.saturating_sub(15) {
            let window = &scratch[off..off + 16];
            for (delta, candidate) in &candidates {
                if window == candidate {
                    let va = base + off as u32;
                    let mut found = [0u8; 16];
                    found.copy_from_slice(window);
                    crate::log::msg(&format!(
                        "tea_key: live key found @{:#010x} (delta={:#010x}) = {}",
                        va, delta,
                        found.iter().map(|b| format!("{:02x}", b)).collect::<String>(),
                    ));
                    let _ = std::fs::write("tea_key_live.bin", &found);
                    return Some((va, found));
                }
            }
        }
    }
    crate::log::msg("tea_key: live key NOT found in target heap scan");
    None
}

// ---- Phase 0: dump SafeDisc loader regions at BP3 --------------------------

const MAGIC: &[u8; 8] = b"SDDUMP\0\0";
const VERSION: u32 = 1;

pub fn dump_at_bp3(state: &Arc<Mutex<State>>) {
    if !enabled() { return; }
    let (h_proc, sd_base, keys_va, image_base, ep_byte, target_path) = {
        let st = state.lock();
        (
            st.process_info as usize as HANDLE,
            st.safedisc_base,
            st.safedisc_keys_va,
            st.image_base,
            st.ep_byte,
            st.sz_target_path,
        )
    };

    crate::log::hex("dump: --dump-sd, sd_base", sd_base);
    crate::log::hex("dump: safedisc_keys_va", keys_va);

    // Decode JMP at sd+0x4D02 to find runtime decryptor address.
    // Expected: E9 rel32  ->  target = sd+0x4D02+5+rel32.
    let mut jmp_bytes = [0u8; 5];
    let _ = rpm(h_proc, sd_base.wrapping_add(0x4D02), &mut jmp_bytes);
    let decryptor_va: Option<u32> = if jmp_bytes[0] == 0xE9 {
        let rel = i32::from_le_bytes([jmp_bytes[1], jmp_bytes[2], jmp_bytes[3], jmp_bytes[4]]);
        let target = sd_base.wrapping_add(0x4D02).wrapping_add(5).wrapping_add(rel as u32);
        crate::log::msg(&format!(
            "dump: sd+0x4D02 JMP rel32={:#x} -> decryptor @{:#010x}", rel, target));
        Some(target)
    } else {
        crate::log::msg(&format!(
            "dump: sd+0x4D02 not E9 JMP (first byte={:#04x}); skipping decryptor region",
            jmp_bytes[0]));
        None
    };

    let mut regions: Vec<(&str, u32, u32)> = vec![
        ("sd_loader_lo",    sd_base.wrapping_add(0x00000), 0x10000),
        ("sd_loader_mid",   sd_base.wrapping_add(0x10000), 0x20000),
        ("sd_loader_hi",    sd_base.wrapping_add(0x30000), 0x18000),
        ("sd_tables_47000", sd_base.wrapping_add(0x47000), 0x06000),
        ("sd_section1",     sd_base.wrapping_add(0xB3000), 0x05000),
        ("sd_section2",     sd_base.wrapping_add(0xB5000), 0x05000),
        ("sd_keys_lo",      keys_va.wrapping_add(0x00000), 0x10000),
        ("sd_keys_mid",     keys_va.wrapping_add(0x10000), 0x10000),
    ];
    if let Some(dva) = decryptor_va {
        // Read a couple of smaller chunks; the runtime decryptor region may
        // be tightly committed with adjacent uncommitted pages, so a big
        // read fails ERROR_PARTIAL_COPY.  Try entry + small windows nearby.
        regions.push(("decryptor_runtime", dva, 0x2000));
        regions.push(("decryptor_prev",    dva.wrapping_sub(0x1000), 0x1000));
        regions.push(("decryptor_next",    dva.wrapping_add(0x2000), 0x2000));
    }

    // State-captured buffers (cleaner-side scratch).
    let st = state.lock();
    let buf_key_data = st.buf_key_data.to_vec();
    let buf_proc_mem = st.buf_proc_mem.to_vec();
    let buf_api_export = st.buf_api_export.to_vec();
    let buf_import_tbl: Vec<u8> = st.buf_import_tbl.iter()
        .flat_map(|v| v.to_le_bytes()).collect();
    let buf_import_rvas: Vec<u8> = st.buf_import_rvas.iter()
        .flat_map(|v| v.to_le_bytes()).collect();
    drop(st);

    let mut all: Vec<(String, u32, Vec<u8>)> = Vec::new();

    for (name, va, sz) in &regions {
        let mut buf = vec![0u8; *sz as usize];
        let n = rpm(h_proc, *va, &mut buf);
        if n == 0 {
            crate::log::msg(&format!(
                "dump: ReadProcessMemory failed for {} @{:#010x}", name, va));
            continue;
        }
        buf.truncate(n);
        crate::log::msg(&format!("dump: {} @{:#010x} size={:#x}", name, va, n));
        all.push((name.to_string(), *va, buf));
    }

    all.push(("buf_key_data".into(),    0, buf_key_data));
    all.push(("buf_proc_mem".into(),    0, buf_proc_mem));
    all.push(("buf_api_export".into(),  0, buf_api_export));
    all.push(("buf_import_tbl".into(),  0, buf_import_tbl));
    all.push(("buf_import_rvas".into(), 0, buf_import_rvas));

    let mut meta = Vec::new();
    meta.extend_from_slice(&image_base.to_le_bytes());
    meta.extend_from_slice(&sd_base.to_le_bytes());
    meta.extend_from_slice(&keys_va.to_le_bytes());
    meta.extend_from_slice(&ep_byte.to_le_bytes());
    let tp_end = target_path.iter().position(|&b| b == 0).unwrap_or(target_path.len());
    meta.extend_from_slice(&(tp_end as u32).to_le_bytes());
    meta.extend_from_slice(&target_path[..tp_end]);
    all.push(("meta".into(), 0, meta));

    let mut out: Vec<u8> = Vec::with_capacity(1 << 20);
    out.extend_from_slice(MAGIC);
    out.extend_from_slice(&VERSION.to_le_bytes());
    out.extend_from_slice(&(all.len() as u32).to_le_bytes());
    for (name, va, data) in &all {
        let mut name_buf = [0u8; 32];
        let nb = name.as_bytes();
        let k = nb.len().min(32);
        name_buf[..k].copy_from_slice(&nb[..k]);
        out.extend_from_slice(&name_buf);
        out.extend_from_slice(&va.to_le_bytes());
        out.extend_from_slice(&(data.len() as u32).to_le_bytes());
        out.extend_from_slice(data);
    }

    match std::fs::write("sd_dump.bin", &out) {
        Ok(()) => crate::log::msg(&format!(
            "dump: wrote {} bytes to sd_dump.bin", out.len())),
        Err(e) => crate::log::msg(&format!("dump: write failed: {}", e)),
    }
}

// ---- Phase 0c: decrypted vs encrypted .text (black-box cryptanalysis) ------

/// Dump module at 0x30000000 (SafeDisc helper DLL loaded mid-decrypt).
/// EIP trace shows brief execution here during bulk decryption.  Run at
/// proc_ep arrival when module is loaded + decryption complete.
pub fn dump_mod_30000000(state: &Arc<Mutex<State>>) {
    if !any_enabled() { return; }
    let h_proc = state.lock().process_info as usize as HANDLE;
    let regions: &[(&str, u32, u32)] = &[
        ("mod_30000000_a", 0x30000000, 0x10000),
        ("mod_30010000_b", 0x30010000, 0x10000),
        ("mod_30020000_c", 0x30020000, 0x10000),
        ("mod_30030000_d", 0x30030000, 0x10000),
        ("mod_30040000_e", 0x30040000, 0x10000),
    ];
    let mut out: Vec<u8> = Vec::with_capacity(0x50000);
    out.extend_from_slice(b"SDMOD\0\0\0");
    out.extend_from_slice(&1u32.to_le_bytes());
    out.extend_from_slice(&(regions.len() as u32).to_le_bytes());
    let mut hit = 0u32;
    for (name, va, sz) in regions {
        let mut buf = vec![0u8; *sz as usize];
        let n = rpm(h_proc, *va, &mut buf);
        if n == 0 {
            crate::log::msg(&format!(
                "mod_dump: ReadProcessMemory failed for {} @{:#010x}", name, va));
            continue;
        }
        buf.truncate(n);
        hit += 1;
        crate::log::msg(&format!("mod_dump: {} @{:#010x} size={:#x}", name, va, n));
        let mut name_buf = [0u8; 32];
        let nb = name.as_bytes();
        let k = nb.len().min(32);
        name_buf[..k].copy_from_slice(&nb[..k]);
        out.extend_from_slice(&name_buf);
        out.extend_from_slice(&va.to_le_bytes());
        out.extend_from_slice(&(buf.len() as u32).to_le_bytes());
        out.extend_from_slice(&buf);
    }
    if hit == 0 {
        crate::log::msg("mod_dump: no regions captured (module not loaded?)");
        return;
    }
    match std::fs::write("sd_mod30.bin", &out) {
        Ok(()) => crate::log::msg(&format!(
            "mod_dump: wrote {} bytes to sd_mod30.bin ({} regions)", out.len(), hit)),
        Err(e) => crate::log::msg(&format!("mod_dump: write failed: {}", e)),
    }
}

pub fn dump_decrypted_text(state: &Arc<Mutex<State>>) {
    if !text_dump_enabled() { return; }
    let (h_proc, image_base, sec_off, file_data, file_sz) = {
        let st = state.lock();
        (
            st.process_info as usize as HANDLE,
            st.image_base,
            st.section_hdrs_off as usize,
            st.lp_file_data.clone(),
            st.file_size as usize,
        )
    };

    if sec_off + 0x28 > file_data.len() || file_sz > file_data.len() {
        crate::log::msg("text_dump: state offsets out of range");
        return;
    }
    let sec0 = &file_data[sec_off..sec_off + 0x28];
    let sec0_va  = u32::from_le_bytes(sec0[0x0C..0x10].try_into().unwrap());
    let sec0_vsz = u32::from_le_bytes(sec0[0x08..0x0C].try_into().unwrap());
    let sec0_raw = u32::from_le_bytes(sec0[0x14..0x18].try_into().unwrap());
    let sec0_rsz = u32::from_le_bytes(sec0[0x10..0x14].try_into().unwrap());

    // Dump the full .text section so the XOR stream covers all decrypted
    // pages.  Pages SafeDisc hasn't touched yet remain encrypted; the XOR
    // analysis later filters by which 4KB pages differ from on-disk bytes.
    let dump_size: u32 = sec0_vsz.min(sec0_rsz).min(0x400000); // cap 4MB
    let target_va = image_base.wrapping_add(sec0_va);
    crate::log::msg(&format!(
        "text_dump: section[0] VA={:#010x} VSize={:#x} PtrRaw={:#x} SzRaw={:#x}; \
         dumping {:#x} from process @{:#010x}",
        sec0_va, sec0_vsz, sec0_raw, sec0_rsz, dump_size, target_va));

    let mut decrypted = vec![0u8; dump_size as usize];
    let n = rpm(h_proc, target_va, &mut decrypted);
    if n == 0 {
        crate::log::msg("text_dump: ReadProcessMemory(target .text) failed");
        return;
    }
    decrypted.truncate(n);

    let enc_off = sec0_raw as usize;
    let enc_end = (enc_off + n).min(file_data.len());
    let encrypted = &file_data[enc_off..enc_end];

    let _ = std::fs::write("text_decrypted.bin", &decrypted);
    let _ = std::fs::write("text_encrypted.bin", encrypted);
    let xor: Vec<u8> = decrypted.iter().zip(encrypted.iter())
        .map(|(a, b)| a ^ b).collect();
    let _ = std::fs::write("text_xor.bin", &xor);
    crate::log::msg(&format!(
        "text_dump: wrote text_decrypted.bin ({} B), text_encrypted.bin ({} B), text_xor.bin",
        decrypted.len(), encrypted.len()));

    // .rdata cross-reference: read target VA image_base+.rdata_RVA, compare to
    // on-disk encrypted .rdata.  If SafeDisc copied decrypted .rdata in place
    // (bulk decrypt via dispatcher) the XOR stream here uses the SAME cipher
    // primitive as .text -- gives a second known sample to verify any cipher
    // model derived from text_xor.bin.
    if sec_off + 0x28 * 2 <= file_data.len() {
        let sec1 = &file_data[sec_off + 0x28..sec_off + 0x28 * 2];
        let s1_va  = u32::from_le_bytes(sec1[0x0C..0x10].try_into().unwrap());
        let s1_vsz = u32::from_le_bytes(sec1[0x08..0x0C].try_into().unwrap());
        let s1_raw = u32::from_le_bytes(sec1[0x14..0x18].try_into().unwrap());
        let s1_rsz = u32::from_le_bytes(sec1[0x10..0x14].try_into().unwrap());
        let s1_sz: u32 = s1_vsz.min(s1_rsz).min(0x200000); // cap 2MB
        let s1_target = image_base.wrapping_add(s1_va);
        crate::log::msg(&format!(
            "rdata_dump: section[1] VA={:#010x} VSize={:#x} RawOff={:#x} dumping {:#x} from process @{:#010x}",
            s1_va, s1_vsz, s1_raw, s1_sz, s1_target));
        let mut r_dec = vec![0u8; s1_sz as usize];
        let m = rpm(h_proc, s1_target, &mut r_dec);
        r_dec.truncate(m);
        let r_enc_end = (s1_raw as usize + m).min(file_data.len());
        let r_enc = &file_data[s1_raw as usize..r_enc_end];
        let _ = std::fs::write("rdata_decrypted.bin", &r_dec);
        let _ = std::fs::write("rdata_encrypted.bin", r_enc);
        let r_xor: Vec<u8> = r_dec.iter().zip(r_enc.iter())
            .map(|(a, b)| a ^ b).collect();
        let _ = std::fs::write("rdata_xor.bin", &r_xor);
        let nonzero = r_xor.iter().filter(|&&b| b != 0).count();
        crate::log::msg(&format!(
            "rdata_dump: wrote {} B; xor nonzero {}/{} ({:.1}%)",
            r_dec.len(), nonzero, r_xor.len(),
            100.0 * nonzero as f32 / r_xor.len().max(1) as f32));
    }

    // Autocorrelation: identify probable key period.
    if xor.len() >= 0x1000 {
        let mut best = (0usize, 0usize);
        for period in [4usize, 8, 16, 32, 64, 128, 256, 512, 1024, 2048, 4096] {
            if period * 4 > xor.len() { break; }
            let m = (0..xor.len() - period).filter(|&i| xor[i] == xor[i + period]).count();
            if m > best.1 { best = (period, m); }
        }
        crate::log::msg(&format!(
            "text_dump: best autocorrelation period={} matches={}", best.0, best.1));
    }
}

// ---- Phase 0e: EIP trace during bulk decrypt window ------------------------
//
// Between BP3 release and proc_ep arrival, SafeDisc's bulk decryptor runs.
// We poll thread context every ~1ms and record EIP samples.  Output reveals
// which functions execute -- the decryptor entry point + its inner loop.
//
// Read-only: only GetThreadContext, no memory writes -> safe from SD anti-tamper.

pub fn trace_eip_window(state: &Arc<Mutex<State>>, proc_ep: u32) {
    if !trace_eip_enabled() { return; }
    let h_thread = {
        let st = state.lock();
        st.l_004105b4 as usize as HANDLE
    };

    crate::log::msg(&format!(
        "eip_trace: starting (target proc_ep = {:#010x})", proc_ep));

    let mut samples: Vec<(u32, u32, u32, u32, u32, u32, u32, u32, u32)> = Vec::with_capacity(0x4000);
    let start = std::time::Instant::now();
    let deadline = std::time::Duration::from_secs(10);
    let mut iter: u32 = 0;
    loop {
        // Suspend + GetThreadContext + Resume + yield: dense sampling cadence.
        // SuspendThread synchronously stalls target, GetThreadContext returns a
        // consistent snapshot, ResumeThread releases target for one scheduler
        // quantum.  Sleep(0) yields just enough for the target to actually run.
        suspend(h_thread);
        let mut ctx: CONTEXT = unsafe { std::mem::zeroed() };
        ctx.ContextFlags = 0x10007; // CONTEXT_FULL
        let ok = unsafe { GetThreadContext(h_thread, &mut ctx) };
        resume(h_thread);
        if ok == 0 {
            crate::log::msg("eip_trace: GetThreadContext failed");
            break;
        }
        let ms = start.elapsed().as_millis() as u32;
        samples.push((ms, ctx.Eip, ctx.Eax, ctx.Ebx, ctx.Ecx, ctx.Edx, ctx.Esi, ctx.Edi, ctx.Ebp));
        if ctx.Eip == proc_ep {
            crate::log::msg(&format!(
                "eip_trace: target reached proc_ep at sample {} ({}ms)", iter, ms));
            break;
        }
        if start.elapsed() > deadline {
            crate::log::msg(&format!(
                "eip_trace: deadline exceeded at sample {} (last EIP {:#010x})", iter, ctx.Eip));
            break;
        }
        iter += 1;
        sleep(0); // give target a scheduler quantum
    }

    crate::log::msg(&format!(
        "eip_trace: captured {} samples over {}ms", samples.len(), start.elapsed().as_millis()));

    // Serialize: "SDTRC\0\0\0" magic + version + count + records.
    // Each record: ms u32, eip u32, eax u32, ebx u32, ecx u32, edx u32, esi u32, edi u32, ebp u32 = 36B.
    let mut out: Vec<u8> = Vec::with_capacity(16 + samples.len() * 36);
    out.extend_from_slice(b"SDTRC\0\0\0");
    out.extend_from_slice(&1u32.to_le_bytes());
    out.extend_from_slice(&(samples.len() as u32).to_le_bytes());
    for (ms, eip, eax, ebx, ecx, edx, esi, edi, ebp) in &samples {
        for v in &[*ms, *eip, *eax, *ebx, *ecx, *edx, *esi, *edi, *ebp] {
            out.extend_from_slice(&v.to_le_bytes());
        }
    }
    match std::fs::write("eip_trace.bin", &out) {
        Ok(()) => crate::log::msg(&format!(
            "eip_trace: wrote {} bytes to eip_trace.bin", out.len())),
        Err(e) => crate::log::msg(&format!("eip_trace: write failed: {}", e)),
    }

    // Quick analysis: top EIP hotspots, EIP histogram bucketed by 0x100 pages.
    use std::collections::HashMap;
    let mut bucket: HashMap<u32, u32> = HashMap::new();
    for (_, eip, _, _, _, _, _, _, _) in &samples {
        *bucket.entry(eip & !0xFF).or_insert(0) += 1;
    }
    let mut top: Vec<(u32, u32)> = bucket.into_iter().collect();
    top.sort_by(|a, b| b.1.cmp(&a.1));
    crate::log::msg("eip_trace: top EIP hotspots (by 256B page):");
    for (page, cnt) in top.iter().take(10) {
        crate::log::msg(&format!("  {:#010x}: {} hits", page, cnt));
    }
}

// ---- Phase 0f: cipher trace -------------------------------------------------
//
// Snapshots sd_tables_47000 region before+after bulk decrypt, installs a BP
// at sd+0x29d70 (dispatcher) to catch the first stub call, dumps the stub's
// argument frame + target .text chunk pre/post, then writes dense single-step
// samples through the dispatcher via SuspendThread/Resume cadence.

const SD_TABLES_OFF:  u32   = 0x47000;
const SD_TABLES_SIZE: usize = 0x6000;
const DISPATCHER_OFF: u32   = 0x29d70;

pub fn snapshot_tables_pre(state: &Arc<Mutex<State>>) {
    if !trace_cipher_enabled() { return; }
    let (h_proc, sd_base) = {
        let st = state.lock();
        (st.process_info as usize as HANDLE, st.safedisc_base)
    };
    let va = sd_base.wrapping_add(SD_TABLES_OFF);
    let mut buf = vec![0u8; SD_TABLES_SIZE];
    let n = rpm(h_proc, va, &mut buf);
    buf.truncate(n);
    match std::fs::write("tables_pre.bin", &buf) {
        Ok(()) => crate::log::msg(&format!(
            "cipher_trace: tables_pre.bin -- {} bytes from {:#010x}", buf.len(), va)),
        Err(e) => crate::log::msg(&format!("cipher_trace: tables_pre write failed: {}", e)),
    }
}

pub fn snapshot_tables_post(state: &Arc<Mutex<State>>) {
    if !trace_cipher_enabled() { return; }
    let (h_proc, sd_base) = {
        let st = state.lock();
        (st.process_info as usize as HANDLE, st.safedisc_base)
    };
    let va = sd_base.wrapping_add(SD_TABLES_OFF);
    let mut buf = vec![0u8; SD_TABLES_SIZE];
    let n = rpm(h_proc, va, &mut buf);
    buf.truncate(n);
    match std::fs::write("tables_post.bin", &buf) {
        Ok(()) => crate::log::msg(&format!(
            "cipher_trace: tables_post.bin -- {} bytes from {:#010x}", buf.len(), va)),
        Err(e) => crate::log::msg(&format!("cipher_trace: tables_post write failed: {}", e)),
    }
}

/// Install EB FE at sd+0x29d70 (dispatcher entry).  All 20 stubs route through
/// here.  First trigger captures full stub call frame.
pub fn trace_cipher_install_bp(state: &Arc<Mutex<State>>) {
    if !trace_cipher_enabled() { return; }
    let (h_proc, h_thread, sd_base) = {
        let st = state.lock();
        (st.process_info as usize as HANDLE,
         st.l_004105b4 as usize as HANDLE,
         st.safedisc_base)
    };
    let bp_va = sd_base.wrapping_add(DISPATCHER_OFF);

    suspend(h_thread);
    sleep(5);
    let mut orig = [0u8; 2];
    let _ = rpm(h_proc, bp_va, &mut orig);
    CIPHER_BP_VA.store(bp_va, Ordering::SeqCst);
    CIPHER_BP_ORIG.store(u16::from_le_bytes(orig), Ordering::SeqCst);
    let trap: [u8; 2] = [0xEB, 0xFE];
    let _ = wpm(h_proc, bp_va, &trap);
    flush_icache(h_proc, bp_va, 2);
    let mut verify = [0u8; 2];
    let _ = rpm(h_proc, bp_va, &mut verify);
    resume(h_thread);
    crate::log::msg(&format!(
        "cipher_trace: BP installed @{:#010x} orig={:02x} {:02x} verify={:02x} {:02x}",
        bp_va, orig[0], orig[1], verify[0], verify[1]));
}

static CIPHER_BP_VA:   AtomicU32 = AtomicU32::new(0);
static CIPHER_BP_ORIG: AtomicU16 = AtomicU16::new(0);

/// Wait for BP to fire, capture full state, write cipher_trace.bin +
/// chunk0_pre.bin, restore original bytes, single-step the dispatcher via
/// suspend/resume cadence to capture cipher_leaf.bin, then write chunk0_post.bin.
pub fn trace_cipher_run(state: &Arc<Mutex<State>>, proc_ep: u32) {
    if !trace_cipher_enabled() { return; }
    let (h_proc, h_thread, sd_base, image_base) = {
        let st = state.lock();
        (st.process_info as usize as HANDLE,
         st.l_004105b4 as usize as HANDLE,
         st.safedisc_base,
         st.image_base)
    };
    let bp_va = CIPHER_BP_VA.load(Ordering::SeqCst);
    let orig = CIPHER_BP_ORIG.load(Ordering::SeqCst).to_le_bytes();
    crate::log::msg(&format!(
        "cipher_trace: waiting for BP @{:#010x}", bp_va));

    // Poll for BP hit (suspend/resume cadence so target gets cycles).
    let start = std::time::Instant::now();
    let mut hit_ctx: Option<CONTEXT> = None;
    loop {
        suspend(h_thread);
        let mut ctx: CONTEXT = unsafe { std::mem::zeroed() };
        ctx.ContextFlags = 0x10007;
        let ok = unsafe { GetThreadContext(h_thread, &mut ctx) };
        if ok == 0 { resume(h_thread); crate::log::msg("cipher_trace: GTC fail"); return; }
        if ctx.Eip == bp_va {
            hit_ctx = Some(ctx);
            // keep suspended for snapshot work
            break;
        }
        if ctx.Eip == proc_ep {
            resume(h_thread);
            crate::log::msg("cipher_trace: proc_ep reached without BP hit (decrypt may have completed)");
            return;
        }
        resume(h_thread);
        if start.elapsed() > std::time::Duration::from_secs(10) {
            crate::log::msg("cipher_trace: timed out waiting for BP");
            return;
        }
        sleep(0);
    }
    let ctx0 = hit_ctx.unwrap();
    crate::log::msg(&format!(
        "cipher_trace: BP hit at {:#010x} after {}ms (ESP={:#010x})",
        ctx0.Eip, start.elapsed().as_millis(), ctx0.Esp));

    // Read stack frame at ESP for 0x80 bytes.  Stub pushed:
    //   [ESP+0x00..0x04]: return addr -> back into stub (e.g. sd+arg2)
    //   stack-grew-down order: KEY at ESP+0x?? (pushal stored 32 bytes), pushfd 4
    let mut stack = [0u8; 0x80];
    let _ = rpm(h_proc, ctx0.Esp, &mut stack);

    // Read arg2 struct.  Stub layout: push KEY; pushfd; pushal; push esp; push arg2; call.
    // After call: ESP[0] = return addr (post-call site).  Going backward isn't
    // trivial; instead, read the originating stub by parsing call-site delta:
    // [ESP+0] points past the call, so [ESP+0-6..ESP+0-2] = imm32 (call ptr address).
    // Easier: log the raw frame; offline decode via decryptor.bin stub table.
    //
    // For arg2 explicit capture: the dispatcher's [ebp+8] arg is the FIRST push
    // (KEY), and stub also pushed arg2 separately.  Look at stack[0x20..0x30]
    // for pushed-arg fields.
    let arg2_va = u32::from_le_bytes(stack[0x24..0x28].try_into().unwrap());
    crate::log::msg(&format!("cipher_trace: candidate arg2 (stack+0x24) = {:#010x}", arg2_va));

    let mut arg2_buf = [0u8; 0x100];
    let _ = rpm(h_proc, arg2_va, &mut arg2_buf);

    // Write cipher_trace.bin: magic + ctx0 regs + stack + arg2 struct.
    let mut out: Vec<u8> = Vec::with_capacity(0x300);
    out.extend_from_slice(b"SDCIPH\0\0");
    out.extend_from_slice(&1u32.to_le_bytes());
    for v in &[ctx0.Eip, ctx0.Esp, ctx0.Eax, ctx0.Ebx, ctx0.Ecx, ctx0.Edx,
               ctx0.Esi, ctx0.Edi, ctx0.Ebp, ctx0.EFlags, arg2_va] {
        out.extend_from_slice(&v.to_le_bytes());
    }
    out.extend_from_slice(&(stack.len() as u32).to_le_bytes());
    out.extend_from_slice(&stack);
    out.extend_from_slice(&(arg2_buf.len() as u32).to_le_bytes());
    out.extend_from_slice(&arg2_buf);
    let _ = std::fs::write("cipher_trace.bin", &out);
    crate::log::msg(&format!("cipher_trace: wrote cipher_trace.bin ({} bytes)", out.len()));

    // chunk0_pre.bin: read .text VA range likely affected by this stub.  Use
    // image_base + .text RVA (0x1000) + arg2-dependent offset -- conservative
    // 64KB chunk from image_base+0x1000 covers entry of .text.
    let chunk_va = image_base.wrapping_add(0x1000);
    let mut chunk_pre = vec![0u8; 0x10000];
    let n = rpm(h_proc, chunk_va, &mut chunk_pre);
    chunk_pre.truncate(n);
    let _ = std::fs::write("chunk0_pre.bin", &chunk_pre);
    crate::log::msg(&format!("cipher_trace: chunk0_pre.bin -- {} bytes from {:#010x}", chunk_pre.len(), chunk_va));

    // Restore BP bytes so target proceeds.
    let _ = wpm(h_proc, bp_va, &orig);
    flush_icache(h_proc, bp_va, 2);

    // Dense single-step trace through dispatcher: suspend/resume cadence, log
    // each EIP+regs until target leaves sd_base region or hits proc_ep.
    let mut leaf: Vec<(u32, u32, u32, u32, u32, u32, u32, u32, u32, u32)> = Vec::with_capacity(0x4000);
    let ss_start = std::time::Instant::now();
    resume(h_thread); // release from the snapshot-time suspend
    loop {
        suspend(h_thread);
        let mut ctx: CONTEXT = unsafe { std::mem::zeroed() };
        ctx.ContextFlags = 0x10007;
        let ok = unsafe { GetThreadContext(h_thread, &mut ctx) };
        resume(h_thread);
        if ok == 0 { break; }
        let ms = ss_start.elapsed().as_millis() as u32;
        leaf.push((ms, ctx.Eip, ctx.Esp, ctx.Eax, ctx.Ebx, ctx.Ecx, ctx.Edx, ctx.Esi, ctx.Edi, ctx.Ebp));
        if ctx.Eip == proc_ep { break; }
        if ss_start.elapsed() > std::time::Duration::from_secs(5) { break; }
        sleep(0);
    }

    let mut out: Vec<u8> = Vec::with_capacity(16 + leaf.len() * 40);
    out.extend_from_slice(b"SDLEAF\0\0");
    out.extend_from_slice(&1u32.to_le_bytes());
    out.extend_from_slice(&(leaf.len() as u32).to_le_bytes());
    for (ms, eip, esp, eax, ebx, ecx, edx, esi, edi, ebp) in &leaf {
        for v in &[*ms, *eip, *esp, *eax, *ebx, *ecx, *edx, *esi, *edi, *ebp] {
            out.extend_from_slice(&v.to_le_bytes());
        }
    }
    let _ = std::fs::write("single_step.bin", &out);
    crate::log::msg(&format!("cipher_trace: single_step.bin -- {} samples", leaf.len()));

    // chunk0_post.bin: re-read same chunk after the dispatcher body ran once.
    let mut chunk_post = vec![0u8; 0x10000];
    let n = rpm(h_proc, chunk_va, &mut chunk_post);
    chunk_post.truncate(n);
    let _ = std::fs::write("chunk0_post.bin", &chunk_post);
    crate::log::msg(&format!("cipher_trace: chunk0_post.bin -- {} bytes", chunk_post.len()));
}

// ---- Phase 0g: VFS-read trace ----------------------------------------------
//
// Install EB FE at sd+0x25d00 (VFS-read function).  Each invocation of this
// function corresponds to one chunk of decrypted bytes being copied from a
// SafeDisc VFS heap buffer into the target's .text VA.  By snapshotting the
// stack frame (4 args), ESI, EDI, and the first 64 bytes at each candidate
// pointer on every hit, we get a full sequence of (source, dest, size,
// source-bytes-sample) records.  The source-bytes-sample is the already-
// decrypted output of the cipher.  Across ~100 invocations, this maps every
// VFS-read to its source buffer + offset, revealing how SafeDisc lays out
// decrypted data in memory before copying to the target.

const VFS_OFF: u32 = 0x25d00;

static VFS_BP_VA:   AtomicU32 = AtomicU32::new(0);
static VFS_BP_ORIG: AtomicU16 = AtomicU16::new(0);

/// Install EB FE at sd+0x25d00.  Call BEFORE target resumes from BP3 so the
/// very first call to the VFS-read function (bulk decrypt) gets trapped.
pub fn trace_vfs_install_bp(state: &Arc<Mutex<State>>) {
    if !trace_vfs_enabled() { return; }
    let (h_proc, h_thread, sd_base) = {
        let st = state.lock();
        (st.process_info as usize as HANDLE,
         st.l_004105b4 as usize as HANDLE,
         st.safedisc_base)
    };
    let vfs_va = sd_base.wrapping_add(VFS_OFF);

    suspend(h_thread); sleep(5);
    let mut orig = [0u8; 2];
    let _ = rpm(h_proc, vfs_va, &mut orig);
    let trap: [u8; 2] = [0xEB, 0xFE];
    let _ = wpm(h_proc, vfs_va, &trap);
    flush_icache(h_proc, vfs_va, 2);
    let mut verify = [0u8; 2];
    let _ = rpm(h_proc, vfs_va, &mut verify);
    resume(h_thread);
    VFS_BP_VA.store(vfs_va, Ordering::SeqCst);
    VFS_BP_ORIG.store(u16::from_le_bytes(orig), Ordering::SeqCst);
    crate::log::msg(&format!(
        "vfs_trace: BP installed @{:#010x} orig={:02x} {:02x} verify={:02x} {:02x}",
        vfs_va, orig[0], orig[1], verify[0], verify[1]));
}

pub fn trace_vfs_run(state: &Arc<Mutex<State>>, proc_ep: u32) {
    if !trace_vfs_enabled() { return; }
    let (h_proc, h_thread, _sd_base) = {
        let st = state.lock();
        (st.process_info as usize as HANDLE,
         st.l_004105b4 as usize as HANDLE,
         st.safedisc_base)
    };
    let vfs_va = VFS_BP_VA.load(Ordering::SeqCst);
    let orig = VFS_BP_ORIG.load(Ordering::SeqCst).to_le_bytes();
    // Original bytes at sd+0x25d00 are `51 53` = push ecx; push ebx.
    // We KEEP the EB FE trap in place and emulate the prologue on each hit
    // (no race, every entry traps).  If the original bytes ever differ,
    // bail out -- the prologue we emulate would be wrong.
    if orig != [0x51, 0x53] {
        crate::log::msg(&format!(
            "vfs_trace: unexpected orig bytes {:02x} {:02x}, skipping run",
            orig[0], orig[1]));
        return;
    }

    let mut records: Vec<u8> = Vec::with_capacity(0x8000);
    let start = std::time::Instant::now();
    // 8s window: bulk decrypt + early page faults captured; leaves time for
    // subsequent trace_leaf_run to also catch cipher leaf calls before proc_ep.
    let deadline = std::time::Duration::from_secs(8);
    let mut hits: u32 = 0;
    const MAX_HITS: u32 = 300;

    loop {
        sleep(0);
        suspend(h_thread);
        let mut ctx: CONTEXT = unsafe { std::mem::zeroed() };
        ctx.ContextFlags = 0x10007;
        if unsafe { GetThreadContext(h_thread, &mut ctx) } == 0 {
            resume(h_thread); break;
        }
        if ctx.Eip == proc_ep {
            resume(h_thread); break;
        }
        if ctx.Eip != vfs_va {
            resume(h_thread);
            if start.elapsed() > deadline { break; }
            continue;
        }

        // BP hit -- snapshot stack args + sample bytes BEFORE emulating prologue.
        let mut stack = [0u8; 0x20];
        let _ = rpm(h_proc, ctx.Esp, &mut stack);
        let arg1 = u32::from_le_bytes(stack[4..8].try_into().unwrap());
        let arg2 = u32::from_le_bytes(stack[8..12].try_into().unwrap());
        let arg3 = u32::from_le_bytes(stack[12..16].try_into().unwrap());
        let arg4 = u32::from_le_bytes(stack[16..20].try_into().unwrap());
        let mut esi_bytes = [0u8; 64];
        let mut edi_bytes = [0u8; 64];
        let _ = rpm(h_proc, arg1, &mut esi_bytes);
        let _ = rpm(h_proc, arg4, &mut edi_bytes);

        let ms = start.elapsed().as_millis() as u32;
        records.extend_from_slice(&ms.to_le_bytes());
        records.extend_from_slice(&ctx.Esp.to_le_bytes());
        records.extend_from_slice(&arg1.to_le_bytes());
        records.extend_from_slice(&arg2.to_le_bytes());
        records.extend_from_slice(&arg3.to_le_bytes());
        records.extend_from_slice(&arg4.to_le_bytes());
        records.extend_from_slice(&esi_bytes);
        records.extend_from_slice(&edi_bytes);
        hits += 1;

        // Emulate `push ecx; push ebx`: write ECX at [ESP-4], EBX at [ESP-8],
        // ESP -= 8, EIP = vfs_va + 2.  EB FE stays at vfs_va so the next caller
        // hits it again -- no race window.
        let new_esp = ctx.Esp.wrapping_sub(8);
        let _ = wpm(h_proc, ctx.Esp.wrapping_sub(4), &ctx.Ecx.to_le_bytes());
        let _ = wpm(h_proc, new_esp, &ctx.Ebx.to_le_bytes());
        ctx.Esp = new_esp;
        ctx.Eip = vfs_va.wrapping_add(2);
        let _ = unsafe { SetThreadContext(h_thread, &ctx) };
        resume(h_thread);

        if hits >= MAX_HITS { break; }
        if start.elapsed() > deadline { break; }
    }

    // Final cleanup: restore original bytes at vfs_va so target can continue
    // running normally if anything later calls into 0x10025d00.
    suspend(h_thread);
    let _ = wpm(h_proc, vfs_va, &orig);
    flush_icache(h_proc, vfs_va, 2);
    resume(h_thread);

    let mut out: Vec<u8> = Vec::with_capacity(16 + records.len());
    out.extend_from_slice(b"SDVFS\0\0\0");
    out.extend_from_slice(&1u32.to_le_bytes());
    out.extend_from_slice(&hits.to_le_bytes());
    out.extend_from_slice(&records);
    let _ = std::fs::write("vfs_trace.bin", &out);
    crate::log::msg(&format!("vfs_trace: {} hits, wrote {} bytes", hits, out.len()));
}

// ---- Phase 0h: leaf BP at sd+0x29e80 (selector-5 cipher leaf) --------------
//
// Each time selector=5 fires in the dispatcher, control reaches 0x10029e80
// with one argument (DATA[0x60] XOR DATA[0]*7).  This is one level closer
// to the cipher primitive than the dispatcher itself.  We trap, snapshot
// (ctx + caller's stack frame + sample bytes at arg1), emulate the 3-byte
// prologue (push ebp; mov ebp, esp) and continue.  Up to 50 hits captured.

const LEAF_OFF: u32 = 0x29e80;

static LEAF_BP_VA:   AtomicU32 = AtomicU32::new(0);
static LEAF_BP_ORIG: AtomicU16 = AtomicU16::new(0);

pub fn trace_leaf_install_bp(state: &Arc<Mutex<State>>) {
    if !trace_leaf_enabled() { return; }
    let (h_proc, h_thread, sd_base) = {
        let st = state.lock();
        (st.process_info as usize as HANDLE,
         st.l_004105b4 as usize as HANDLE,
         st.safedisc_base)
    };
    let bp_va = sd_base.wrapping_add(LEAF_OFF);
    suspend(h_thread); sleep(5);
    let mut orig = [0u8; 2];
    let _ = rpm(h_proc, bp_va, &mut orig);
    let trap: [u8; 2] = [0xEB, 0xFE];
    let _ = wpm(h_proc, bp_va, &trap);
    flush_icache(h_proc, bp_va, 2);
    let mut verify = [0u8; 2];
    let _ = rpm(h_proc, bp_va, &mut verify);
    resume(h_thread);
    LEAF_BP_VA.store(bp_va, Ordering::SeqCst);
    LEAF_BP_ORIG.store(u16::from_le_bytes(orig), Ordering::SeqCst);
    crate::log::msg(&format!(
        "leaf_trace: BP installed @{:#010x} orig={:02x} {:02x} verify={:02x} {:02x}",
        bp_va, orig[0], orig[1], verify[0], verify[1]));
}

pub fn trace_leaf_run(state: &Arc<Mutex<State>>, proc_ep: u32) {
    if !trace_leaf_enabled() { return; }
    let (h_proc, h_thread) = {
        let st = state.lock();
        (st.process_info as usize as HANDLE, st.l_004105b4 as usize as HANDLE)
    };
    let bp_va = LEAF_BP_VA.load(Ordering::SeqCst);
    let orig = LEAF_BP_ORIG.load(Ordering::SeqCst).to_le_bytes();
    if orig != [0x55, 0x8b] {
        crate::log::msg(&format!(
            "leaf_trace: unexpected orig bytes {:02x} {:02x}, skipping",
            orig[0], orig[1]));
        return;
    }
    let trap: [u8; 2] = [0xEB, 0xFE];

    let mut records: Vec<u8> = Vec::with_capacity(0x8000);
    let start = std::time::Instant::now();
    let deadline = std::time::Duration::from_secs(30);
    let mut hits: u32 = 0;
    const MAX_HITS: u32 = 100;

    let mut diag_logged = 0u32;
    'outer: loop {
        // Wait for entry BP hit.
        let entry_ctx;
        loop {
            sleep(0);
            suspend(h_thread);
            let mut ctx: CONTEXT = unsafe { std::mem::zeroed() };
            ctx.ContextFlags = 0x10007;
            if unsafe { GetThreadContext(h_thread, &mut ctx) } == 0 {
                resume(h_thread); break 'outer;
            }
            // Log first few EIPs so we can see what target is actually doing.
            if diag_logged < 8 {
                crate::log::msg(&format!(
                    "leaf_trace: poll EIP={:#010x} (want bp_va={:#010x} or proc_ep={:#010x})",
                    ctx.Eip, bp_va, proc_ep));
                diag_logged += 1;
            }
            if ctx.Eip == proc_ep { resume(h_thread); break 'outer; }
            if ctx.Eip == bp_va { entry_ctx = ctx; break; }
            resume(h_thread);
            if start.elapsed() > deadline { break 'outer; }
        }

        // Snapshot entry state + EDI source/dest bytes BEFORE the call.
        let ctx0 = entry_ctx;
        let mut stack = [0u8; 0x40];
        let _ = rpm(h_proc, ctx0.Esp, &mut stack);
        let ret_addr = u32::from_le_bytes(stack[0..4].try_into().unwrap());
        let arg1 = u32::from_le_bytes(stack[4..8].try_into().unwrap());
        let mut arg_bytes = [0u8; 128];
        let _ = rpm(h_proc, arg1, &mut arg_bytes);
        let edi_va = ctx0.Edi;
        let mut edi_pre = [0u8; 0x80];
        let _ = rpm(h_proc, edi_va, &mut edi_pre);

        // Restore the 2 stolen bytes at bp_va (the third byte 'ec' is intact).
        let _ = wpm(h_proc, bp_va, &orig);
        flush_icache(h_proc, bp_va, 2);
        // Install shadow BP at the function's return address.
        let mut ret_orig = [0u8; 2];
        let _ = rpm(h_proc, ret_addr, &mut ret_orig);
        let _ = wpm(h_proc, ret_addr, &trap);
        flush_icache(h_proc, ret_addr, 2);
        // Let target run the function naturally.  EIP is already at bp_va
        // (which now holds 55 8b again).  Resume.
        resume(h_thread);

        // Wait for shadow BP hit (function returned).
        let shadow_hit;
        loop {
            sleep(0);
            suspend(h_thread);
            let mut ctx: CONTEXT = unsafe { std::mem::zeroed() };
            ctx.ContextFlags = 0x10007;
            if unsafe { GetThreadContext(h_thread, &mut ctx) } == 0 {
                resume(h_thread); break 'outer;
            }
            if ctx.Eip == ret_addr { shadow_hit = ctx; break; }
            if ctx.Eip == proc_ep { resume(h_thread); break 'outer; }
            resume(h_thread);
            if start.elapsed() > deadline { break 'outer; }
        }

        // Snapshot EDI bytes AFTER the call (use the pre-call EDI VA, since
        // the function may have clobbered EDI on return).
        let mut edi_post = [0u8; 0x80];
        let _ = rpm(h_proc, edi_va, &mut edi_post);

        // Restore shadow BP bytes + flush icache.
        let _ = wpm(h_proc, ret_addr, &ret_orig);
        flush_icache(h_proc, ret_addr, 2);
        // Re-arm entry BP (only if more hits desired).
        if hits + 1 < MAX_HITS {
            let _ = wpm(h_proc, bp_va, &trap);
            flush_icache(h_proc, bp_va, 2);
        }
        resume(h_thread);

        // Record entry ctx + arg_bytes + edi_pre/post + post-return regs (EAX
        // is the typical return value).
        let ms = start.elapsed().as_millis() as u32;
        records.extend_from_slice(&ms.to_le_bytes());
        for v in &[ctx0.Eip, ctx0.Esp, ctx0.Eax, ctx0.Ebx, ctx0.Ecx, ctx0.Edx,
                   ctx0.Esi, ctx0.Edi, ctx0.Ebp, arg1, ret_addr, shadow_hit.Eax] {
            records.extend_from_slice(&v.to_le_bytes());
        }
        records.extend_from_slice(&stack);
        records.extend_from_slice(&arg_bytes);
        records.extend_from_slice(&edi_pre);
        records.extend_from_slice(&edi_post);
        hits += 1;

        if hits >= MAX_HITS { break; }
        if start.elapsed() > deadline { break; }
    }

    // Final cleanup: ensure bytes at bp_va are the original.
    suspend(h_thread);
    let _ = wpm(h_proc, bp_va, &orig);
    flush_icache(h_proc, bp_va, 2);
    resume(h_thread);

    // Record size: 4 + 12*4 + 0x40 + 128 + 0x80 + 0x80 = 4 + 48 + 64 + 128 + 256 = 500.
    let mut out: Vec<u8> = Vec::with_capacity(16 + records.len());
    out.extend_from_slice(b"SDLEF\0\0\0");
    out.extend_from_slice(&2u32.to_le_bytes()); // version 2 (added edi_pre/post)
    out.extend_from_slice(&hits.to_le_bytes());
    out.extend_from_slice(&records);
    let _ = std::fs::write("leaf_trace.bin", &out);
    crate::log::msg(&format!("leaf_trace: {} hits, wrote {} bytes", hits, out.len()));
}
