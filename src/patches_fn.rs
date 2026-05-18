#![cfg(windows)]
//! Rebuild variant dispatch -- calls through the version-specific patch tables.

use std::sync::Arc;
use parking_lot::Mutex;

use windows_sys::Win32::Storage::FileSystem::{
    CreateFileA, SetFileTime, WriteFile, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL,
};
use windows_sys::Win32::Foundation::{CloseHandle, GetLastError};
use windows_sys::Win32::UI::WindowsAndMessaging::{MessageBoxA, MB_OK};

use crate::{data::*, gui::set_status_text, state::State};

// ---- Slice helpers ----------------------------------------------------------

fn read_u32(buf: &[u8], off: usize) -> u32 {
    u32::from_le_bytes(buf[off..off + 4].try_into().unwrap())
}
fn write_u32(buf: &mut [u8], off: usize, val: u32) {
    buf[off..off + 4].copy_from_slice(&val.to_le_bytes());
}
fn write_u16(buf: &mut [u8], off: usize, val: u16) {
    buf[off..off + 2].copy_from_slice(&val.to_le_bytes());
}

// ---- Shared helpers ---------------------------------------------------------

/// Zero file buffer from sd_data_rva to EOF, clear second-to-last section header,
/// align, copy shellcode stub, stamp TimeDateStamp, subtract 2 from NumberOfSections,
/// then call set_output_size.  Mirrors patches.asm remove_obso_data.
fn remove_obso_data(state: &Arc<Mutex<State>>) {
    crate::log::msg("remove_obso_data: enter");
    unsafe { set_status_text(c"Removing obsolete data...") };
    let mut st = state.lock();

    let data_start = st.sd_data_rva as usize;
    let file_sz    = st.file_size as usize;
    let pe_off     = st.pe_hdr_off as usize;
    let sec_off    = st.section_hdrs_off as usize;
    let n          = st.num_sections as usize;
    crate::log::hex("  sd_data_rva", data_start as u32);
    crate::log::hex("  file_size pre-zero", file_sz as u32);
    crate::log::hex("  num_sections", n as u32);

    let d = &mut st.lp_file_data[..file_sz];
    d[data_start..].fill(0);

    // Zero section[n-2] header (8 dwords = 0x20 bytes), then align DOWN to a 16-byte
    // boundary (asm: rep stosd advances edi by 0x20, then `and di, 0xFFF0`).
    let sec_nm2_off = sec_off + (n - 2) * 0x28;
    d[sec_nm2_off..sec_nm2_off + 0x20].fill(0);
    let aligned = (sec_nm2_off + 0x20) & !0xF;
    let stub: [u8; 0x50] = {
        let mut s = [0u8; 0x50];
        let sig = b"Safedisc2Cleaner (c) bOOls eYe, waste_me & r!sc boolseye.cjb.net";
        s[..sig.len()].copy_from_slice(sig);
        s
    };
    d[aligned..aligned + 0x50].copy_from_slice(&stub);

    // TimeDateStamp = 'eYes'.
    write_u32(d, pe_off + 8, u32::from_le_bytes(*b"eYes"));
    // NumberOfSections -= 2
    let ns_off = pe_off + 6;
    let ns = u16::from_le_bytes([d[ns_off], d[ns_off + 1]]);
    write_u16(d, ns_off, ns.wrapping_sub(2));

    let last_off = n * 0x28 - 0x78;
    drop(st);
    set_output_size(state, last_off);
}

/// Compute SizeOfImage, optionally truncate file, write output.
/// Mirrors patches.asm set_output_size + create_output_exe/dll + write_and_close.
fn set_output_size(state: &Arc<Mutex<State>>, last_off: usize) {
    crate::log::msg("set_output_size: enter");
    crate::log::hex("  last_off", last_off as u32);
    unsafe { set_status_text(c"Writing file...") };
    let mut st = state.lock();

    let pe_off = st.pe_hdr_off as usize;
    // last_off in asm is relative to pPEHdr; section[last] dwords sit at
    // pe_off + last_off + 0x100..0x10C in the file buffer.
    let va  = read_u32(&st.lp_file_data, pe_off + last_off + 0x104);
    let vsz = read_u32(&st.lp_file_data, pe_off + last_off + 0x100);
    let rsz = read_u32(&st.lp_file_data, pe_off + last_off + 0x108);
    let sz  = if vsz != 0 { vsz } else { rsz };
    write_u32(&mut st.lp_file_data, pe_off + 0x50, va.wrapping_add(sz)); // SizeOfImage
    crate::log::hex("  last_sec_VA", va);
    crate::log::hex("  last_sec_VSize", vsz);
    crate::log::hex("  last_sec_SzRaw", rsz);

    st.last_section_off = last_off as u32;

    crate::log::hex("  ui_ver_a", st.ui_ver_a);
    if st.ui_ver_a != 1 {
        // Truncate: file ends after last section raw data
        let raw_off = read_u32(&st.lp_file_data, pe_off + last_off + 0x10C);
        let raw_sz  = read_u32(&st.lp_file_data, pe_off + last_off + 0x108);
        st.file_size = raw_off.wrapping_add(raw_sz);
        crate::log::hex("  last_sec_PtrRaw", raw_off);
        crate::log::hex("  new file_size", st.file_size);
    }

    let is_dll = st.is_dll != 0;
    let file_size = st.file_size;
    crate::log::hex("  is_dll", is_dll as u32);
    crate::log::hex("  file_size final", file_size);
    crate::log::hex("  lp_file_data", st.lp_file_data.as_ptr() as u32);

    let name = if is_dll {
        c"SD2cleaned.dll".as_ptr() as *const u8
    } else {
        c"SD2cleaned.exe".as_ptr() as *const u8
    };
    let file_ptr = st.lp_file_data.as_ptr();
    drop(st);

    let h = unsafe {
        CreateFileA(
            name,
            0x4000_0000, // GENERIC_WRITE
            0,
            std::ptr::null(),
            CREATE_ALWAYS,
            FILE_ATTRIBUTE_NORMAL,
            0,
        )
    };
    crate::log::hex("  CreateFileA hFile", h as u32);
    if h == 0 || h == -1 {
        let cf_err = unsafe { GetLastError() };
        crate::log::hex("  GetLastError after CreateFileA", cf_err);
    }
    let mut w = 0u32;
    let wf_rc = unsafe {
        WriteFile(h, file_ptr as *const _, file_size, &mut w, std::ptr::null_mut())
    };
    let wf_err = if wf_rc == 0 { unsafe { GetLastError() } } else { 0 };
    crate::log::hex("  WriteFile rc", wf_rc as u32);
    crate::log::hex("  bytes_written", w);
    crate::log::hex("  GetLastError after WriteFile", wf_err);

    {
        let st = state.lock();
        unsafe {
            SetFileTime(
                h,
                &st.ft_creation[0] as *const u64 as *const _,
                &st.ft_access[0]   as *const u64 as *const _,
                &st.ft_write[0]    as *const u64 as *const _,
            );
        }
    }
    unsafe { CloseHandle(h) };

    unsafe { set_status_text(c"Done!") };

    let st = state.lock();
    let (msg, title) = if st.is_dll != 0 {
        (
            b"SD2Cleaned.dll created. Please rename it & test it !\n\nIf you want to unwrap another file, please restart the program.\0" as &[u8],
            b"Woohoo\0" as &[u8],
        )
    } else {
        (b"SD2Cleaned.exe created. Please test it !\0" as &[u8], b"Woohoo\0" as &[u8])
    };
    drop(st);
    unsafe {
        MessageBoxA(
            crate::gui::get_h_wnd_main(),
            msg.as_ptr(),
            title.as_ptr(),
            MB_OK,
        );
    }

    crate::inject::cleanup_and_reset(state);
}

/// Rebase 256 import RVA entries: subtract (sd_text_rva + image_base) from each,
/// and from dw_import_misc.  Used by rebuild_c/d/e/g.
fn rebase_import_rvas(state: &Arc<Mutex<State>>) {
    let mut st = state.lock();
    let base = st.sd_text_rva.wrapping_add(st.image_base);
    for i in 0..256usize {
        st.buf_import_rvas[i] = st.buf_import_rvas[i].wrapping_sub(base);
    }
    st.dw_import_misc = st.dw_import_misc.wrapping_sub(base);
}

/// Check jumptable sentinel matches sd_text_rva; show error if not.
fn check_jumptable(state: &Arc<Mutex<State>>) -> bool {
    let st = state.lock();
    if st.buf_import_tbl[0] != st.sd_text_rva {
        drop(st);
        unsafe {
            MessageBoxA(
                crate::gui::get_h_wnd_main(),
                c"stxt774 jump table error.\nPlease report this.".as_ptr() as *const u8,
                c"Safedisc 2 Cleaner".as_ptr() as *const u8,
                MB_OK,
            );
        }
        crate::inject::cleanup_and_reset(state);
        return false;
    }
    true
}

/// Fix jump table calls for rebuild_b (jump to remove_obso_data on null entry).
/// Mirrors fix_calls_b loop in patches.asm rebuild_exe_b.
fn fix_jumptbl_calls(
    state: &Arc<Mutex<State>>,
    pass: u8,
) {
    // Snapshot fields, then operate on file buffer slice.
    let (sec_off, image_base, sd_text_rva, sd_text_size, saved_sec_flags, tbl_copy) = {
        let st = state.lock();
        let sec_off = st.section_hdrs_off as usize;
        let needed_dwords = 1 + 2 * ((st.sd_text_size.wrapping_sub(8) / 0x1D) as usize);
        let tbl: Vec<u32> = st.buf_import_tbl[..needed_dwords.min(st.buf_import_tbl.len())].to_vec();
        (sec_off, st.image_base, st.sd_text_rva, st.sd_text_size, st.saved_sec_flags as usize, tbl)
    };

    let mut st = state.lock();
    // section[0] dwords at sec_off + 0x14 (PointerToRawData) and 0x0C (VirtualAddress)
    let raw_ptr  = read_u32(&st.lp_file_data, sec_off + 0x14);
    let virt_adr = read_u32(&st.lp_file_data, sec_off + 0x0C);
    // VA -> file-offset: file_off = (va - image_base) - virt_adr + raw_ptr.
    // Asm form: ebx = file_data_ptr + raw_ptr - virt_adr (so ebx + (va - image_base) = file_ptr).
    // In file-offset terms: offset = (va_minus_image_base) + raw_ptr - virt_adr.
    let va_to_off = |va_no_base: u32| -> i64 {
        va_no_base as i64 + raw_ptr as i64 - virt_adr as i64
    };
    // ebp limit corresponds to sd_text_rva region; asm: ecx <= ebx || ecx > ebp.
    // In file-offset terms the bounds collapse to a check on (va_no_base) being inside [0..sd_text_rva].
    // Replicating asm semantics: ebx represents file_off_for_va==0; ecx_raw + ebx is file_off.
    // We re-derive: ecx_raw is "VA - image_base" (since asm adds ebx == file_ptr at va==image_base).
    // pass != 'b': skip if ecx <= ebx (i.e. ecx_raw <= 0) OR ecx > ebp (i.e. ecx_raw > sd_text_rva).
    let edx = image_base;
    let count = (sd_text_size.wrapping_sub(8) / 0x1D) as usize;

    crate::log::msg(&format!("fix_jumptbl_calls: pass={} count={}",
        pass as char, count));
    crate::log::hex("  raw_ptr", raw_ptr);
    crate::log::hex("  virt_adr", virt_adr);

    let mut warn_count: u32 = 0;
    let file_len = st.lp_file_data.len() as i64;
    let d = &mut st.lp_file_data[..];

    for i in 0..count {
        let pair_idx = 1 + 2 * i;
        if pair_idx + 1 >= tbl_copy.len() { break; }
        let ecx_raw = tbl_copy[pair_idx];
        let iat_rva = tbl_copy[pair_idx + 1];
        if pass != b'b' {
            // ecx <= ebx means ecx_raw == 0 (i.e. va_no_base <= 0); > ebp means > sd_text_rva
            if ecx_raw == 0 || ecx_raw > sd_text_rva { continue; }
        }

        let file_off = va_to_off(ecx_raw);
        if file_off < 6 || file_off + 4 > file_len { continue; }
        let off = file_off as usize;
        let opcode_m6 = d[off - 6];
        let opcode_m5 = d[off - 5];

        if opcode_m6 == 0xE9 {
            // E9 (jmp) at -6: rewrite as FF 15 (indirect call) + IAT ptr at -4
            d[off - 6] = 0xFF;
            d[off - 5] = 0x15;
            write_u32(d, off - 4, iat_rva.wrapping_add(edx));
        } else if pass >= b'd' && opcode_m5 == 0xE9 {
            // E9 at -5: scan for matching FF 25 and rewrite as E8 (call)
            fix_indirect(d, off, iat_rva.wrapping_add(edx), saved_sec_flags, pass);
        } else {
            warn_count += 1;
            crate::log::msg(&format!(
                "  WARN stxt774 entry {}: bad opcodes at va={:#010x} off={:#x} (m6={:#04x} m5={:#04x})",
                i, ecx_raw, off, opcode_m6, opcode_m5));
        }
    }
    crate::log::msg(&format!(
        "fix_jumptbl_calls: complete ({} entries processed, {} warns)",
        count, warn_count));
    if warn_count > 0 {
        unsafe {
            MessageBoxA(
                crate::gui::get_h_wnd_main(),
                format!(
                    "{} entries in the stxt774 jump table had unexpected opcodes.\nSee log for details.\0",
                    warn_count
                ).as_ptr(),
                c"Safedisc 2 Cleaner".as_ptr() as *const u8,
                MB_OK,
            );
        }
    }
}

/// Scan for FF 25 [target] pattern and rewrite E9 at off-5 as E8 (call).
/// Pass 'f' scans backwards; all other passes scan forwards.
fn fix_indirect(d: &mut [u8], off: usize, target: u32, saved_sec_flags: usize, pass: u8) {
    // Asm: eax = ebx - ecx (file_off_for_va0 - file_off_of_call_site).
    // We model the search position as a signed offset from `off`.
    let mut delta: i64 = -(off as i64);
    if pass == b'f' {
        delta = delta.wrapping_add(saved_sec_flags as i64);
    }
    let len = d.len() as i64;
    let mut steps: usize = 0;
    loop {
        let addr = off as i64 + delta;
        if addr < 2 || addr + 4 > len {
            return;
        }
        let a = addr as usize;
        let candidate_u32 = read_u32(d, a);
        if candidate_u32 == target && d[a - 2] == 0xFF && d[a - 1] == 0x25 {
            // rel = eax - 2 (matches asm: `sub eax, 2` before storing).
            let rel = (delta - 2) as u32;
            d[off - 5] = 0xE8;
            write_u32(d, off - 4, rel);
            return;
        }
        if pass == b'f' {
            delta = delta.wrapping_sub(1);
        } else {
            delta = delta.wrapping_add(1);
        }
        steps += 1;
        if steps > 0x0100_0000 { return; }
    }
}

// ---- Rebuild variants -------------------------------------------------------

/// SD 2.11: decrypt_imports_v1 + demangle_api + fix_calls_v1, remove 1 section.
pub fn rebuild_a(state: &Arc<Mutex<State>>) {
    unsafe { set_status_text(c"Preparing to rebuild...") };
    {
        let mut st = state.lock();
        let pe_off = st.pe_hdr_off as usize;
        st.ep_byte = st.proc_loader_va;
        st.pe_dir_size = read_u32(&st.lp_file_data, pe_off + 0x80);
        write_u32(&mut st.lp_file_data, pe_off + 0xD8, 0); // clear BoundImport
        write_u32(&mut st.lp_file_data, pe_off + 0xDC, 0); // clear IAT directory
    }
    crate::relocs::win::decrypt_imports_v1(state);
    crate::relocs::win::demangle_api(state);
    crate::relocs::win::fix_calls_v1(state);

    unsafe { set_status_text(c"Removing obsolete data...") };
    {
        let mut st = state.lock();
        let pe_off  = st.pe_hdr_off as usize;
        let sec_off = st.section_hdrs_off as usize;
        let n       = st.num_sections as usize;
        let file_sz = st.file_size as usize;

        // data_sec_rawoff = section[n-1].PointerToRawData
        let sec_nm1 = sec_off + (n - 1) * 0x28;
        let raw_ptr = read_u32(&st.lp_file_data, sec_nm1 + 0x14);
        st.data_sec_rawoff = raw_ptr;

        let d = &mut st.lp_file_data[..file_sz];
        d[raw_ptr as usize..].fill(0);

        // Zero section[n-1] header (8 dwords), align DOWN to 16 (asm: rep stosd
        // advances edi by 0x20, then `and di, 0xFFF0`).
        d[sec_nm1..sec_nm1 + 0x20].fill(0);
        let aligned = (sec_nm1 + 0x20) & !0xF;
        let stub: [u8; 0x50] = {
            let mut s = [0u8; 0x50];
            let sig = b"Safedisc2Cleaner (c) bOOls eYe, waste_me & r!sc boolseye.cjb.net";
            s[..sig.len()].copy_from_slice(sig);
            s
        };
        d[aligned..aligned + 0x50].copy_from_slice(&stub);

        write_u32(d, pe_off + 8, u32::from_le_bytes(*b"eYes"));
        let ns_off = pe_off + 6;
        let ns = u16::from_le_bytes([d[ns_off], d[ns_off + 1]]);
        write_u16(d, ns_off, ns.wrapping_sub(1));

        let last_off = n * 0x28 - 0x50;
        drop(st);
        set_output_size(state, last_off);
    }
}

/// SD 2.30 variant B: decrypt_imports_v1 + demangle_api + fix_calls_v2 + jump table.
pub fn rebuild_b(state: &Arc<Mutex<State>>) {
    unsafe { set_status_text(c"Preparing to rebuild...") };
    {
        let mut st = state.lock();
        let pe_off = st.pe_hdr_off as usize;
        st.ep_byte = st.proc_loader_va;
        st.pe_dir_size = read_u32(&st.lp_file_data, pe_off + 0x80);
        write_u32(&mut st.lp_file_data, pe_off + 0xD8, 0);
        write_u32(&mut st.lp_file_data, pe_off + 0xDC, 0);
    }
    if !check_jumptable(state) { return; }
    crate::relocs::win::decrypt_imports_v1(state);
    crate::relocs::win::demangle_api(state);
    crate::relocs::win::fix_calls_v2(state);
    unsafe { set_status_text(c"Fixing references to stxt774 jump table...") };
    fix_jumptbl_calls(state, b'b');
    remove_obso_data(state);
}

/// SD 2.40 variant C: rebase + decrypt_imports_v2 + demangle_imports + fix_calls_v3 + jump table.
pub fn rebuild_c(state: &Arc<Mutex<State>>) {
    unsafe { set_status_text(c"Preparing to rebuild...") };
    {
        let mut st = state.lock();
        let pe_off = st.pe_hdr_off as usize;
        st.ep_byte = st.proc_loader_va;
        st.pe_dir_size = read_u32(&st.lp_file_data, pe_off + 0x80);
        write_u32(&mut st.lp_file_data, pe_off + 0xD8, 0);
        write_u32(&mut st.lp_file_data, pe_off + 0xDC, 0);
    }
    if !check_jumptable(state) { return; }
    rebase_import_rvas(state);
    crate::relocs::win::decrypt_imports_v2(state);
    crate::relocs::win::demangle_imports(state);
    {
        let st = state.lock();
        crate::log::msg("after demangle_imports:");
        crate::log::hex("  import_base_adj", st.import_base_adj);
        crate::log::hex("  dw_import_misc", st.dw_import_misc);
        crate::log::hex("  sd_data_rva", st.sd_data_rva);
        crate::log::hex("  buf_proc_mem_dw0",
            u32::from_le_bytes(st.buf_proc_mem[0..4].try_into().unwrap()));
        for i in 0..16 {
            let lo = st.import_lo_rvas[i];
            let hi = st.import_hi_rvas[i];
            if lo == 0 && hi == 0 { continue; }
            crate::log::msg(&format!(
                "  slot {:02} lo={:#010x} hi={:#010x}", i, lo, hi));
        }
        for i in 0..16 {
            let v = st.section_map[i];
            if v == 0 { continue; }
            crate::log::msg(&format!("  section_map[{:02}]={:#x}", i, v));
        }
    }
    crate::relocs::win::fix_calls_v3(state);
    unsafe { set_status_text(c"Fixing references to stxt774 jump table...") };
    fix_jumptbl_calls(state, b'c');
    remove_obso_data(state);
}

/// SD 2.51 variant D: rebase + decrypt_imports_v3 + demangle_imports + fix_calls_v4 + jump table.
pub fn rebuild_d(state: &Arc<Mutex<State>>) {
    unsafe { set_status_text(c"Preparing to rebuild...") };
    {
        let mut st = state.lock();
        let pe_off = st.pe_hdr_off as usize;
        st.ep_byte = st.proc_loader_va;
        st.pe_dir_size = read_u32(&st.lp_file_data, pe_off + 0x80);
        write_u32(&mut st.lp_file_data, pe_off + 0xD8, 0);
        write_u32(&mut st.lp_file_data, pe_off + 0xDC, 0);
    }
    if !check_jumptable(state) { return; }
    rebase_import_rvas(state);
    crate::relocs::win::decrypt_imports_v3(state);
    crate::relocs::win::demangle_imports(state);
    crate::relocs::win::fix_calls_v4(state);
    unsafe { set_status_text(c"Fixing references to stxt774 jump table...") };
    fix_jumptbl_calls(state, b'd');
    remove_obso_data(state);
}

/// SD 2.60 variant E: rebase + decrypt_imports_v4 + demangle_imports + fix_calls_v5 + jump table.
/// Falls through to rebuild_f if L_00410556 != 0.
pub fn rebuild_e(state: &Arc<Mutex<State>>) {
    unsafe { set_status_text(c"Preparing to rebuild...") };
    {
        let mut st = state.lock();
        let pe_off = st.pe_hdr_off as usize;
        st.ep_byte = st.proc_loader_va;
        st.pe_dir_size = read_u32(&st.lp_file_data, pe_off + 0x80);
        write_u32(&mut st.lp_file_data, pe_off + 0xD8, 0);
        write_u32(&mut st.lp_file_data, pe_off + 0xDC, 0);
        st.l_00410556 = 0;
    }
    if !check_jumptable(state) { return; }
    rebase_import_rvas(state);
    crate::relocs::win::decrypt_imports_v4(state);
    crate::relocs::win::demangle_imports(state);
    crate::relocs::win::fix_calls_v5(state);
    unsafe { set_status_text(c"Fixing references to stxt774 jump table...") };
    if state.lock().l_00410556 != 0 {
        rebuild_f(state);
        return;
    }
    fix_jumptbl_calls(state, b'e');
    remove_obso_data(state);
}

/// SD 2.60 no-CD variant F: jump table with backwards FF25 scan.
/// Mirrors patches.asm rebuild_exe_f.
pub fn rebuild_f(state: &Arc<Mutex<State>>) {
    // saved_sec_flags = section[0] + 0x34 (custom SafeDisc field at section[1].VA position)
    {
        let mut st = state.lock();
        let sec_off = st.section_hdrs_off as usize;
        st.saved_sec_flags = read_u32(&st.lp_file_data, sec_off + 0x34);
    }
    fix_jumptbl_calls(state, b'f');
    remove_obso_data(state);
}

/// SD 2.60 variant G: fix_opcodes pass before fix_calls_v5, then falls into rebuild_f.
pub fn rebuild_g(state: &Arc<Mutex<State>>) {
    unsafe { set_status_text(c"Preparing to rebuild...") };
    {
        let mut st = state.lock();
        let pe_off = st.pe_hdr_off as usize;
        st.ep_byte = st.proc_loader_va;
        st.pe_dir_size = read_u32(&st.lp_file_data, pe_off + 0x80);
        write_u32(&mut st.lp_file_data, pe_off + 0xD8, 0);
        write_u32(&mut st.lp_file_data, pe_off + 0xDC, 0);
        st.l_00410556 = 0;
    }
    rebase_import_rvas(state);
    crate::relocs::win::decrypt_imports_v4(state);
    crate::relocs::win::demangle_imports(state);
    crate::relocs::win::fix_opcodes(state);
    crate::relocs::win::fix_calls_v5(state);
    unsafe { set_status_text(c"Fixing references to stxt774 jump table...") };
    rebuild_f(state);
}
