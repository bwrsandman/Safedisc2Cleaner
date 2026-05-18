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
        FlushInstructionCache, GetThreadContext, ReadProcessMemory, WriteProcessMemory, CONTEXT,
    },
    System::Threading::{ResumeThread, Sleep, SuspendThread},
};

use crate::state::State;

// ---- flags (set from main() based on CLI args) -----------------------------

static HEADLESS:        AtomicBool = AtomicBool::new(false);
static FLAG_DUMP_SD:    AtomicBool = AtomicBool::new(false);
static FLAG_DUMP_DEC:   AtomicBool = AtomicBool::new(false);
static FLAG_DUMP_TEXT:  AtomicBool = AtomicBool::new(false);
static FLAG_TRACE_EIP:  AtomicBool = AtomicBool::new(false);

pub fn set_headless(b: bool)            { HEADLESS.store(b, Ordering::SeqCst); }
pub fn is_headless() -> bool            { HEADLESS.load(Ordering::SeqCst) }
pub fn set_flag_dump_sd(b: bool)        { FLAG_DUMP_SD.store(b, Ordering::SeqCst); }
pub fn set_flag_dump_decryptor(b: bool) { FLAG_DUMP_DEC.store(b, Ordering::SeqCst); }
pub fn set_flag_dump_text(b: bool)      { FLAG_DUMP_TEXT.store(b, Ordering::SeqCst); }
pub fn set_flag_trace_eip(b: bool)      { FLAG_TRACE_EIP.store(b, Ordering::SeqCst); }
pub fn enabled() -> bool                { FLAG_DUMP_SD.load(Ordering::SeqCst) }
pub fn decryptor_enabled() -> bool      { FLAG_DUMP_DEC.load(Ordering::SeqCst) }
pub fn text_dump_enabled() -> bool      { FLAG_DUMP_TEXT.load(Ordering::SeqCst) }
pub fn trace_eip_enabled() -> bool      { FLAG_TRACE_EIP.load(Ordering::SeqCst) }

/// Returns true if any dump flag is set -- callers can use this to skip rebuild.
pub fn any_enabled() -> bool {
    enabled() || decryptor_enabled() || text_dump_enabled() || trace_eip_enabled()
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

    let dump_size: u32 = 0x10000.min(sec0_vsz).min(sec0_rsz);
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
        let mut ctx: CONTEXT = unsafe { std::mem::zeroed() };
        ctx.ContextFlags = 0x10007; // CONTEXT_FULL
        let ok = unsafe { GetThreadContext(h_thread, &mut ctx) };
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
        // No Sleep -- tight poll, captures more samples per ms.  GetThreadContext
        // itself yields enough.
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
