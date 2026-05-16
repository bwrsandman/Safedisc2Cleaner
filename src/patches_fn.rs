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

// ---- Shared helpers ---------------------------------------------------------

/// Zero file buffer from sd_data_rva to EOF, clear second-to-last section header,
/// align, copy shellcode stub, stamp TimeDateStamp, subtract 2 from NumberOfSections,
/// then call set_output_size.  Mirrors patches.asm remove_obso_data.
unsafe fn remove_obso_data(state: &Arc<Mutex<State>>) {
    crate::log::msg("remove_obso_data: enter");
    set_status_text(b"Removing obsolete data...\0".as_ptr());
    let mut st = state.lock();

    // Zero from sd_data_rva to EOF
    let data_start = st.sd_data_rva as usize;
    let file_sz    = st.file_size as usize;
    crate::log::hex("  sd_data_rva", data_start as u32);
    crate::log::hex("  file_size pre-zero", file_sz as u32);
    let d = std::slice::from_raw_parts_mut(st.lp_file_data, file_sz);
    d[data_start..].fill(0);

    let p_pe  = st.p_pe_hdr;
    let p_sec = st.p_section_hdrs;
    let n     = st.num_sections as usize;
    crate::log::hex("  num_sections", n as u32);

    // Zero section[n-2] header (8 dwords = 0x20 bytes), then align to 16, copy 0x50 shellcode
    let sec_nm2_off = (n - 2) * 0x28;
    let sec_ptr = p_sec.add(sec_nm2_off);
    std::ptr::write_bytes(sec_ptr, 0, 0x20);
    // Mirrors `and di, 0FFFFFFF0h` applied to edi after `rep stosd` advanced it by 0x20.
    let aligned = sec_ptr.add(0x20) as usize & !0xF;
    // L_0040C450 from data/shellcode.asm: 64-char author signature + 16 zero bytes = 0x50 bytes.
    // SHELLCODE_DATA didn't capture this, so hardcode the bytes here.
    let stub: [u8; 0x50] = {
        let mut s = [0u8; 0x50];
        let sig = b"Safedisc2Cleaner (c) bOOls eYe, waste_me & r!sc boolseye.cjb.net";
        s[..sig.len()].copy_from_slice(sig);
        s
    };
    std::ptr::copy_nonoverlapping(stub.as_ptr(), aligned as *mut u8, 0x50);

    // TimeDateStamp = 'eYes' (MASM 'seYe' -> memory LE = 'e','Y','e','s')
    *(p_pe.add(8) as *mut u32) = u32::from_le_bytes(*b"eYes");
    // NumberOfSections -= 2
    let ns = p_pe.add(6) as *mut u16;
    *ns = (*ns).wrapping_sub(2);

    // eax = n*0x28 - 0x78  then fall into set_output_size
    let last_off = n * 0x28 - 0x78;
    drop(st);
    set_output_size(state, last_off);
}

/// Compute SizeOfImage, optionally truncate file, write output.
/// Mirrors patches.asm set_output_size + create_output_exe/dll + write_and_close.
unsafe fn set_output_size(state: &Arc<Mutex<State>>, last_off: usize) {
    crate::log::msg("set_output_size: enter");
    crate::log::hex("  last_off", last_off as u32);
    set_status_text(b"Writing file...\0".as_ptr());
    let mut st = state.lock();

    let p_pe = st.p_pe_hdr;

    // last section VirtualAddress and size
    let va   = *(p_pe.add(last_off + 0x104) as *const u32); // section[last].VirtualAddress
    let vsz  = *(p_pe.add(last_off + 0x100) as *const u32); // section[last].VirtualSize
    let rsz  = *(p_pe.add(last_off + 0x108) as *const u32); // section[last].SizeOfRawData
    let sz   = if vsz != 0 { vsz } else { rsz };
    // SizeOfImage = VirtualAddress + effective size
    *(p_pe.add(0x50) as *mut u32) = va.wrapping_add(sz);
    crate::log::hex("  last_sec_VA", va);
    crate::log::hex("  last_sec_VSize", vsz);
    crate::log::hex("  last_sec_SzRaw", rsz);

    st.last_section_off = last_off as u32;

    crate::log::hex("  ui_ver_a", st.ui_ver_a);
    if st.ui_ver_a != 1 {
        // Truncate: file ends after last section raw data
        let raw_off = *(p_pe.add(last_off + 0x10C) as *const u32); // PointerToRawData
        let raw_sz  = *(p_pe.add(last_off + 0x108) as *const u32); // SizeOfRawData
        st.file_size = raw_off.wrapping_add(raw_sz);
        crate::log::hex("  last_sec_PtrRaw", raw_off);
        crate::log::hex("  new file_size", st.file_size);
    }

    let is_dll = st.is_dll != 0;
    let file_size = st.file_size;
    let lp_file_data = st.lp_file_data;
    crate::log::hex("  is_dll", is_dll as u32);
    crate::log::hex("  file_size final", file_size);
    crate::log::hex("  lp_file_data", lp_file_data as u32);

    let name = if is_dll {
        b"SD2cleaned.dll\0".as_ptr()
    } else {
        b"SD2cleaned.exe\0".as_ptr()
    };
    drop(st);

    let h = CreateFileA(
        name,
        0x4000_0000, // GENERIC_WRITE
        0,
        std::ptr::null(),
        CREATE_ALWAYS,
        FILE_ATTRIBUTE_NORMAL,
        0,
    );
    crate::log::hex("  CreateFileA hFile", h as u32);
    if h == 0 || h == -1 {
        let cf_err = GetLastError();
        crate::log::hex("  GetLastError after CreateFileA", cf_err);
    }
    let mut w = 0u32;
    let wf_rc = WriteFile(h, lp_file_data as *const _, file_size, &mut w, std::ptr::null_mut());
    let wf_err = if wf_rc == 0 { GetLastError() } else { 0 };
    crate::log::hex("  WriteFile rc", wf_rc as u32);
    crate::log::hex("  bytes_written", w);
    crate::log::hex("  GetLastError after WriteFile", wf_err);

    let st = state.lock();
    SetFileTime(
        h,
        &st.ft_creation[0] as *const u64 as *const _,
        &st.ft_access[0]   as *const u64 as *const _,
        &st.ft_write[0]    as *const u64 as *const _,
    );
    drop(st);
    CloseHandle(h);

    set_status_text(b"Done!\0".as_ptr());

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
    MessageBoxA(
        crate::gui::get_h_wnd_main(),
        msg.as_ptr(),
        title.as_ptr(),
        MB_OK,
    );

    crate::inject::cleanup_and_reset(state);
}

/// Rebase 256 import RVA entries: subtract (sd_text_rva + image_base) from each,
/// and from dw_import_misc.  Used by rebuild_c/d/e/g.
unsafe fn rebase_import_rvas(state: &Arc<Mutex<State>>) {
    let mut st = state.lock();
    let base = st.sd_text_rva.wrapping_add(st.image_base);
    for i in 0..256usize {
        st.buf_import_rvas[i] = st.buf_import_rvas[i].wrapping_sub(base);
    }
    st.dw_import_misc = st.dw_import_misc.wrapping_sub(base);
}

/// Check jumptable sentinel matches sd_text_rva; show error if not.
unsafe fn check_jumptable(state: &Arc<Mutex<State>>) -> bool {
    let st = state.lock();
    if st.buf_import_tbl[0] != st.sd_text_rva {
        drop(st);
        MessageBoxA(
            crate::gui::get_h_wnd_main(),
            b"stxt774 jump table error.\nPlease report this.\0".as_ptr(),
            b"Safedisc 2 Cleaner\0".as_ptr(),
            MB_OK,
        );
        crate::inject::cleanup_and_reset(state);
        return false;
    }
    true
}

/// Fix jump table calls for rebuild_b (jump to remove_obso_data on null entry).
/// Mirrors fix_calls_b loop in patches.asm rebuild_exe_b.
unsafe fn fix_jumptbl_calls(
    state: &Arc<Mutex<State>>,
    // eax: iteration count after div; ebx/edx/ebp from assembly
    pass: u8,
) {
    let st = state.lock();
    let p_sec = st.p_section_hdrs;
    let file_data = st.lp_file_data;
    let image_base = st.image_base;
    let sd_text_rva = st.sd_text_rva;
    let sd_text_size = st.sd_text_size;
    let saved_sec_flags = st.saved_sec_flags as usize;

    // ebx = pSectionHdrs[0].PointerToRawData + lpFileData - pSectionHdrs[0].VirtualAddress
    let raw_ptr  = *(p_sec.add(0x14) as *const u32); // section[0].PointerToRawData
    let virt_adr = *(p_sec.add(0x0C) as *const u32); // section[0].VirtualAddress
    let ebx = file_data.add(raw_ptr as usize).wrapping_sub(virt_adr as usize) as usize;
    let edx = image_base;

    // count = (sd_text_size - 8) / 0x1D
    let count = (sd_text_size.wrapping_sub(8) / 0x1D) as usize;
    // ebp (for pass c/d/e/f/g) = sd_text_rva + ebx
    let ebp = sd_text_rva as usize + ebx;

    // Asm reads PAIRS of dwords from buf_import_tbl: at &buf_import_tbl[1],
    // advancing by 8 bytes (2 dwords) per iteration.  Each pair is
    // (call_site_offset, iat_rva).  buf_import_rvas is a SEPARATE 256-entry
    // RVA array used elsewhere (decrypt_imports / rebase), NOT here.
    let needed_dwords = 1 + 2 * count;
    let tbl_copy: Vec<u32> = std::slice::from_raw_parts(
        st.buf_import_tbl.as_ptr(),
        needed_dwords.min(st.buf_import_tbl.len()),
    ).to_vec();
    drop(st);

    crate::log::msg(&format!("fix_jumptbl_calls: pass={} count={}",
        pass as char, count));
    crate::log::hex("  ebx (VA->file adj)", ebx as u32);
    crate::log::hex("  ebp (sd_text_rva + ebx)", ebp as u32);

    let mut warn_count: u32 = 0;
    for i in 0..count {
        let pair_idx = 1 + 2 * i;
        if pair_idx + 1 >= tbl_copy.len() { break; }
        let ecx_raw = tbl_copy[pair_idx] as usize;
        let iat_rva = tbl_copy[pair_idx + 1];
        // pass b: ecx = ecx_raw + ebx (no bounds check)
        // pass c/d/e/f/g: skip if ecx <= ebx or ecx > ebp
        let ecx = ecx_raw.wrapping_add(ebx);
        if pass != b'b' {
            if ecx <= ebx || ecx > ebp { continue; }
        }

        let ptr = ecx as *mut u8;
        let opcode_m6 = *ptr.sub(6);
        let opcode_m5 = *ptr.sub(5);

        if opcode_m6 == 0xE9 {
            // E9 (jmp) at -6: rewrite as FF 15 (indirect call)
            // Asm: `mov word ptr [ecx-6], 15FFh` -> memory bytes FF 15 (CALL [mem32]).
            // u16 value 0x15FF stored LE on x86 = bytes [FF, 15].
            *(ptr.sub(6) as *mut u16) = 0x15FFu16.to_le();
            // write IAT ptr
            *(ptr.sub(4) as *mut u32) = iat_rva.wrapping_add(edx);
        } else if pass >= b'd' && opcode_m5 == 0xE9 {
            // E9 at -5: scan for matching FF 25 and rewrite as E8 (call)
            fix_indirect(ptr, ebx, iat_rva.wrapping_add(edx) as usize,
                         saved_sec_flags, pass);
        } else {
            // unexpected: log diagnostic
            warn_count += 1;
            crate::log::msg(&format!(
                "  WARN stxt774 entry {}: bad opcodes at ecx={:#010x} (m6={:#04x} m5={:#04x})",
                i, ecx as u32, opcode_m6, opcode_m5));
            // Suppress the per-entry MessageBox -- spammy when many entries mismatch.
        }
    }
    crate::log::msg(&format!(
        "fix_jumptbl_calls: complete ({} entries processed, {} warns)",
        count, warn_count));
    if warn_count > 0 {
        MessageBoxA(
            crate::gui::get_h_wnd_main(),
            format!(
                "{} entries in the stxt774 jump table had unexpected opcodes.\nSee log for details.\0",
                warn_count
            ).as_ptr(),
            b"Safedisc 2 Cleaner\0".as_ptr(),
            MB_OK,
        );
    }
}

/// Scan for FF 25 [target] pattern and rewrite E9 at ptr-5 as E8 (call).
/// Mirrors fix_indirect_d/e/f.  Pass 'f' (SD 2.60 no-CD) scans BACKWARDS; all
/// other passes scan FORWARDS.  Asm initial `eax = ebx - ecx`; first check
/// happens before any inc/dec, so use check-then-advance loop.
unsafe fn fix_indirect(ptr: *mut u8, ebx: usize, target: usize, saved_sec_flags: usize, pass: u8) {
    let mut eax = ebx.wrapping_sub(ptr as usize);
    // Pass 'f' starts further back: `add eax, [saved_sec_flags]`.
    if pass == b'f' {
        eax = eax.wrapping_add(saved_sec_flags);
    }
    let mut steps: usize = 0;
    loop {
        let addr = eax.wrapping_add(ptr as usize);
        let candidate = addr as *const u8;
        if *(candidate as *const u32) as usize == target
            && *candidate.sub(2) == 0xFF
            && *candidate.sub(1) == 0x25
        {
            let rel = eax.wrapping_sub(2);
            *ptr.sub(5) = 0xE8;
            *(ptr.sub(4) as *mut u32) = rel as u32;
            return;
        }
        if pass == b'f' {
            eax = eax.wrapping_sub(1);
        } else {
            eax = eax.wrapping_add(1);
        }
        steps += 1;
        // Safety bound: asm has no bound and relies on an AV to terminate;
        // we cap at file-buffer size to avoid wild reads.
        if steps > 0x0100_0000 { return; }
    }
}

// ---- Rebuild variants -------------------------------------------------------

/// SD 2.11: decrypt_imports_v1 + demangle_api + fix_calls_v1, remove 1 section.
pub fn rebuild_a(state: &Arc<Mutex<State>>) {
    unsafe {
        set_status_text(b"Preparing to rebuild...\0".as_ptr());
        {
            let mut st = state.lock();
            let p_pe = st.p_pe_hdr;
            st.ep_byte = st.proc_loader_va;
            st.pe_dir_size = *(p_pe.add(0x80) as *const u32); // SizeOfStackReserve holds import dir RVA
            *(p_pe.add(0xD8) as *mut u32) = 0; // clear BoundImport data directory
            *(p_pe.add(0xDC) as *mut u32) = 0; // clear IAT data directory
        }
        crate::relocs::win::decrypt_imports_v1(state);
        crate::relocs::win::demangle_api(state);
        crate::relocs::win::fix_calls_v1(state);

        set_status_text(b"Removing obsolete data...\0".as_ptr());
        {
            let mut st = state.lock();
            let p_pe  = st.p_pe_hdr;
            let p_sec = st.p_section_hdrs;
            let n     = st.num_sections as usize;
            let file_sz = st.file_size as usize;

            // data_sec_rawoff = section[n-1].PointerToRawData
            let sec_nm1 = p_sec.add((n - 1) * 0x28);
            let raw_ptr = *(sec_nm1.add(0x14) as *const u32);
            st.data_sec_rawoff = raw_ptr;

            // Zero from data_sec_rawoff to EOF
            let d = std::slice::from_raw_parts_mut(st.lp_file_data, file_sz);
            d[raw_ptr as usize..].fill(0);

            // Zero section[n-1] header (8 dwords), align to 16, copy shellcode.
            // Mirrors `and di, 0FFFFFFF0h` on edi after `rep stosd` advanced by 0x20.
            let sec_ptr = sec_nm1;
            std::ptr::write_bytes(sec_ptr, 0, 0x20);
            let aligned = sec_ptr.add(0x20) as usize & !0xF;
            let stub: [u8; 0x50] = {
                let mut s = [0u8; 0x50];
                let sig = b"Safedisc2Cleaner (c) bOOls eYe, waste_me & r!sc boolseye.cjb.net";
                s[..sig.len()].copy_from_slice(sig);
                s
            };
            std::ptr::copy_nonoverlapping(stub.as_ptr(), aligned as *mut u8, 0x50);

            // TimeDateStamp = 'eYes'
            *(p_pe.add(8) as *mut u32) = u32::from_le_bytes(*b"eYes");
            // NumberOfSections -= 1
            let ns = p_pe.add(6) as *mut u16;
            *ns = (*ns).wrapping_sub(1);

            let last_off = n * 0x28 - 0x50;
            drop(st);
            set_output_size(state, last_off);
        }
    }
}

/// SD 2.30 variant B: decrypt_imports_v1 + demangle_api + fix_calls_v2 + jump table.
pub fn rebuild_b(state: &Arc<Mutex<State>>) {
    unsafe {
        set_status_text(b"Preparing to rebuild...\0".as_ptr());
        {
            let mut st = state.lock();
            let p_pe = st.p_pe_hdr;
            st.ep_byte = st.proc_loader_va;
            st.pe_dir_size = *(p_pe.add(0x80) as *const u32);
            *(p_pe.add(0xD8) as *mut u32) = 0;
            *(p_pe.add(0xDC) as *mut u32) = 0;
        }
        if !check_jumptable(state) { return; }
        crate::relocs::win::decrypt_imports_v1(state);
        crate::relocs::win::demangle_api(state);
        crate::relocs::win::fix_calls_v2(state);
        set_status_text(b"Fixing references to stxt774 jump table...\0".as_ptr());
        fix_jumptbl_calls(state, b'b');
        remove_obso_data(state);
    }
}

/// SD 2.40 variant C: rebase + decrypt_imports_v2 + demangle_imports + fix_calls_v3 + jump table.
pub fn rebuild_c(state: &Arc<Mutex<State>>) {
    unsafe {
        set_status_text(b"Preparing to rebuild...\0".as_ptr());
        {
            let mut st = state.lock();
            let p_pe = st.p_pe_hdr;
            st.ep_byte = st.proc_loader_va;
            st.pe_dir_size = *(p_pe.add(0x80) as *const u32);
            *(p_pe.add(0xD8) as *mut u32) = 0;
            *(p_pe.add(0xDC) as *mut u32) = 0;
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
        set_status_text(b"Fixing references to stxt774 jump table...\0".as_ptr());
        fix_jumptbl_calls(state, b'c');
        remove_obso_data(state);
    }
}

/// SD 2.51 variant D: rebase + decrypt_imports_v3 + demangle_imports + fix_calls_v4 + jump table.
pub fn rebuild_d(state: &Arc<Mutex<State>>) {
    unsafe {
        set_status_text(b"Preparing to rebuild...\0".as_ptr());
        {
            let mut st = state.lock();
            let p_pe = st.p_pe_hdr;
            st.ep_byte = st.proc_loader_va;
            st.pe_dir_size = *(p_pe.add(0x80) as *const u32);
            *(p_pe.add(0xD8) as *mut u32) = 0;
            *(p_pe.add(0xDC) as *mut u32) = 0;
        }
        if !check_jumptable(state) { return; }
        rebase_import_rvas(state);
        crate::relocs::win::decrypt_imports_v3(state);
        crate::relocs::win::demangle_imports(state);
        crate::relocs::win::fix_calls_v4(state);
        set_status_text(b"Fixing references to stxt774 jump table...\0".as_ptr());
        fix_jumptbl_calls(state, b'd');
        remove_obso_data(state);
    }
}

/// SD 2.60 variant E: rebase + decrypt_imports_v4 + demangle_imports + fix_calls_v5 + jump table.
/// Falls through to rebuild_f if L_00410556 != 0.
pub fn rebuild_e(state: &Arc<Mutex<State>>) {
    unsafe {
        set_status_text(b"Preparing to rebuild...\0".as_ptr());
        {
            let mut st = state.lock();
            let p_pe = st.p_pe_hdr;
            st.ep_byte = st.proc_loader_va;
            st.pe_dir_size = *(p_pe.add(0x80) as *const u32);
            *(p_pe.add(0xD8) as *mut u32) = 0;
            *(p_pe.add(0xDC) as *mut u32) = 0;
            st.l_00410556 = 0;
        }
        if !check_jumptable(state) { return; }
        rebase_import_rvas(state);
        crate::relocs::win::decrypt_imports_v4(state);
        crate::relocs::win::demangle_imports(state);
        crate::relocs::win::fix_calls_v5(state);
        set_status_text(b"Fixing references to stxt774 jump table...\0".as_ptr());
        if state.lock().l_00410556 != 0 {
            rebuild_f(state);
            return;
        }
        fix_jumptbl_calls(state, b'e');
        remove_obso_data(state);
    }
}

/// SD 2.60 no-CD variant F: jump table with backwards FF25 scan.
/// Mirrors patches.asm rebuild_exe_f.
pub fn rebuild_f(state: &Arc<Mutex<State>>) {
    unsafe {
        // saved_sec_flags = section[0] + 0x34 (custom SafeDisc field at section[1].VA position)
        {
            let mut st = state.lock();
            let val = *(st.p_section_hdrs.add(0x34) as *const u32);
            st.saved_sec_flags = val;
        }
        fix_jumptbl_calls(state, b'f');
        remove_obso_data(state);
    }
}

/// SD 2.60 variant G: fix_opcodes pass before fix_calls_v5, then falls into rebuild_f.
pub fn rebuild_g(state: &Arc<Mutex<State>>) {
    unsafe {
        set_status_text(b"Preparing to rebuild...\0".as_ptr());
        {
            let mut st = state.lock();
            let p_pe = st.p_pe_hdr;
            st.ep_byte = st.proc_loader_va;
            st.pe_dir_size = *(p_pe.add(0x80) as *const u32);
            *(p_pe.add(0xD8) as *mut u32) = 0;
            *(p_pe.add(0xDC) as *mut u32) = 0;
            st.l_00410556 = 0;
        }
        rebase_import_rvas(state);
        crate::relocs::win::decrypt_imports_v4(state);
        crate::relocs::win::demangle_imports(state);
        crate::relocs::win::fix_opcodes(state);
        crate::relocs::win::fix_calls_v5(state);
        set_status_text(b"Fixing references to stxt774 jump table...\0".as_ptr());
        rebuild_f(state);
    }
}
