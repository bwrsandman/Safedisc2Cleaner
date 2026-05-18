// Pure-function port of pe_scan.asm: xor_decrypt_struct and walk_api_chain_v1..v3.
// All functions are cross-platform; Win32 ReadProcessMemory is injected as a closure.

// Offsets within the api_struct layout (see data/variables.asm):
// 0x00 api_struct[0]  (key dword for xor_decrypt_struct)
// 0x08 api_s_next
// 0x14 api_s_flags
// 0x2C api_s_field6
// 0x34 api_va
// 0x40 api_s_field9
// 0x44 api_chain_ptr
// 0x50 api_lib_idx
// 0x68 api_result
// 0x70 api_iat_idx
// 0x78 api_struct_data

const OFF_NEXT:        usize = 0x08;
const OFF_FLAGS:       usize = 0x14;
const OFF_FIELD6:      usize = 0x2C;
const OFF_API_VA:      usize = 0x34;
const OFF_FIELD9:      usize = 0x40;
const OFF_CHAIN_PTR:   usize = 0x44;
const OFF_LIB_IDX:     usize = 0x50;
const OFF_RESULT:      usize = 0x68;
const OFF_STRUCT_DATA: usize = 0x78;

fn r32(buf: &[u8], off: usize) -> u32 {
    u32::from_le_bytes(buf[off..off + 4].try_into().unwrap())
}

fn w32(buf: &mut [u8], off: usize, val: u32) {
    buf[off..off + 4].copy_from_slice(&val.to_le_bytes());
}

/// Decrypt api_struct in place.
/// key = first dword; for i in 1..=0x1A: buf[i*4] ^= key * i (wrapping u32).
pub fn xor_decrypt_struct(buf: &mut [u8]) {
    debug_assert!(buf.len() >= 0x1A * 4 + 4);
    let key = r32(buf, 0);
    let mut i = 0x1Au32;
    loop {
        let off = (i * 4) as usize;
        let v = r32(buf, off);
        w32(buf, off, v ^ key.wrapping_mul(i));
        if i == 1 {
            break;
        }
        i -= 1;
    }
}

/// Walk SafeDisc API chain (v1).
/// Reads 0x190 bytes from (api_node_va + ebx_base) via read_proc into api_struct,
/// then applies xor_decrypt_struct. Loops while api_s_next != 0.
/// If api_s_flags & 0x40000000: buf_api_decrypt[api_s_field6] = api_lib_key.
/// Returns api_result.
pub fn walk_api_chain_v1(
    api_node_va: u32,
    ebx_base: u32,
    api_lib_key: u32,
    api_struct: &mut [u8],
    buf_api_decrypt: &mut [u32],
    read_proc: &mut impl FnMut(u32, &mut [u8]) -> bool,
) -> u32 {
    let mut node_va = api_node_va;
    loop {
        let addr = node_va.wrapping_add(ebx_base);
        read_proc(addr, &mut api_struct[..0x190]);

        xor_decrypt_struct(api_struct);

        let next_va = r32(api_struct, OFF_NEXT);
        let flags   = r32(api_struct, OFF_FLAGS);

        if flags & 0x40000000 != 0 {
            let field6 = r32(api_struct, OFF_FIELD6) as usize;
            if field6 < buf_api_decrypt.len() {
                buf_api_decrypt[field6] = api_lib_key;
            }
        }

        node_va = next_va;
        if next_va == 0 {
            break;
        }
    }
    r32(api_struct, OFF_RESULT)
}

/// Walk SafeDisc API chain (v2).
/// Like v1 but derives XOR seed from api_struct[0] and api_s_field9 before decryption.
/// If flags bit 30: buf_api_decrypt[api_lib_idx] = api_struct_data.
/// Returns esi (derived seed).
pub fn walk_api_chain_v2(
    api_node_va: u32,
    ebx_base: u32,
    api_struct: &mut [u8],
    buf_api_decrypt: &mut [u32],
    read_proc: &mut impl FnMut(u32, &mut [u8]) -> bool,
) -> u32 {
    let mut node_va = api_node_va;
    let esi_out;
    loop {
        let addr = node_va.wrapping_add(ebx_base);
        read_proc(addr, &mut api_struct[..0x190]);

        let api_struct_data = r32(api_struct, OFF_STRUCT_DATA);
        let v0              = r32(api_struct, 0);
        let field9          = r32(api_struct, OFF_FIELD9);
        let esi             = (v0 << 4) ^ field9;

        xor_decrypt_struct(api_struct);

        let next_va = r32(api_struct, OFF_NEXT);
        let flags   = r32(api_struct, OFF_FLAGS);

        if flags & 0x40000000 != 0 {
            let lib_idx = r32(api_struct, OFF_LIB_IDX) as usize;
            if lib_idx < buf_api_decrypt.len() {
                buf_api_decrypt[lib_idx] = api_struct_data;
            }
        }

        node_va = next_va;
        if next_va == 0 {
            esi_out = esi;
            break;
        }
    }
    esi_out
}

/// Walk SafeDisc API chain (v3).
/// Reads 0x190 bytes directly from api_node_va (no ebx_base).
/// Applies three XOR transforms to specific fields of api_struct.
/// Loops while api_chain_ptr (at +0x44) != 0 after transform.
/// If flags bit 30: buf_api_decrypt[api_iat_idx] = outer edx (api_struct_data).
/// Returns esi (derived from api_va ^ 0xFF150003 ^ api_s_next*0xA).
pub fn walk_api_chain_v3(
    api_node_va: u32,
    api_struct: &mut [u8],
    buf_api_decrypt: &mut [u32],
    read_proc: &mut impl FnMut(u32, &mut [u8]) -> bool,
) -> u32 {
    const XOR_C: u32 = 0xFF150003;
    let mut node_va = api_node_va;
    let esi_out;
    loop {
        read_proc(node_va, &mut api_struct[..0x190]);

        let api_struct_data = r32(api_struct, OFF_STRUCT_DATA);
        let api_va          = r32(api_struct, OFF_API_VA);
        let api_s_next      = r32(api_struct, OFF_NEXT);

        let esi_base = api_va ^ XOR_C;
        let esi      = esi_base ^ api_s_next.wrapping_mul(0xA);

        // Inner transform (pusha block): XOR three fields of api_struct.
        // edi_val = api_struct[8..12] (a pointer/value used as multiplier).
        let edi_val = r32(api_struct, 8);

        let v14 = r32(api_struct, 0x14);
        w32(api_struct, 0x14, v14 ^ XOR_C ^ (edi_val << 2));

        let v44 = r32(api_struct, 0x44);
        w32(api_struct, 0x44, v44 ^ XOR_C ^ edi_val.wrapping_mul(0xD));

        let v70 = r32(api_struct, 0x70);
        w32(api_struct, 0x70, v70 ^ XOR_C ^ edi_val.wrapping_mul(0x16));

        let next_va = r32(api_struct, OFF_CHAIN_PTR);
        let flags   = r32(api_struct, OFF_FLAGS);

        if flags & 0x40000000 != 0 {
            let iat_idx = r32(api_struct, 0x70) as usize; // api_iat_idx at 0x70
            if iat_idx < buf_api_decrypt.len() {
                buf_api_decrypt[iat_idx] = api_struct_data;
            }
        }

        node_va = next_va;
        if next_va == 0 {
            esi_out = esi;
            break;
        }
    }
    esi_out
}

/// Scan a flat byte buffer for the SafeDisc API export table (v1 layout).
/// Looks for the '.bss' name marker, then walks backward 0x100 bytes to find
/// a struct where [0] = count (1..=6), [-4] = 0, and each entry has equal
/// [+4] and [+8] fields, both non-zero and different from [+0].
/// On success, writes found VAs to the start of buf (null-terminated array)
/// and returns true.  Mirrors pe_scan.asm find_api_table_v1.
pub fn find_api_table_v1_pure(buf: &mut [u8]) -> bool {
    let end = buf.len();
    if end < 8 { return false; }

    // Find '.bss' marker (first 4 bytes: '.', 'b', 's', 's')
    let bss_tag = u32::from_le_bytes(*b".bss");
    let mut bss_off = None;
    for i in 1..end.saturating_sub(3) {
        if u32::from_le_bytes(buf[i..i + 4].try_into().unwrap()) == bss_tag {
            bss_off = Some(i);
            break;
        }
    }
    let bss_pos = match bss_off {
        Some(p) => p,
        None => return false,
    };

    // Scan from bss_pos - 0x100, looking for the count struct
    let scan_start = bss_pos.saturating_sub(0x100);
    let mut i = scan_start;
    loop {
        i += 1;
        if i + 8 > end { return false; }

        let count = u32::from_le_bytes(buf[i..i + 4].try_into().unwrap());
        if count < 1 || count > 6 { continue; }
        if i < 4 { continue; }
        let prev = u32::from_le_bytes(buf[i - 4..i].try_into().unwrap());
        if prev != 0 { continue; }

        // Validate all count entries: [+4] == [+8], non-zero, != [+0]
        let entries = count as usize;
        let needed = i + entries * 8 + 8;
        if needed > end { continue; }

        let mut ok = true;
        for e in 0..entries {
            let a = u32::from_le_bytes(buf[i + e * 8 + 4..i + e * 8 + 8].try_into().unwrap());
            let b = u32::from_le_bytes(buf[i + e * 8 + 8..i + e * 8 + 12].try_into().unwrap());
            if a != b || a == 0 { ok = false; break; }
            let c = u32::from_le_bytes(buf[i + e * 8..i + e * 8 + 4].try_into().unwrap());
            if a == c { ok = false; break; }
        }
        if !ok { continue; }

        // Extract: copy VA from [+4] of each entry to output at start of buf
        // Need to stage values since we write into the same slice
        let mut vals = [0u32; 6];
        for e in 0..entries {
            vals[e] = u32::from_le_bytes(buf[i + e * 8 + 4..i + e * 8 + 8].try_into().unwrap());
        }
        for e in 0..entries {
            buf[e * 4..e * 4 + 4].copy_from_slice(&vals[e].to_le_bytes());
        }
        buf[entries * 4..entries * 4 + 4].fill(0);
        return true;
    }
}

/// Like find_api_table_v1_pure but allows count up to 16 and returns 0x40 bytes.
/// Mirrors pe_scan.asm find_api_table_v2.
pub fn find_api_table_v2_pure(buf: &mut [u8]) -> bool {
    let end = buf.len();
    if end < 8 { return false; }
    let bss_tag = u32::from_le_bytes(*b".bss");
    let mut bss_off = None;
    for i in 1..end.saturating_sub(3) {
        if u32::from_le_bytes(buf[i..i + 4].try_into().unwrap()) == bss_tag {
            bss_off = Some(i);
            break;
        }
    }
    let bss_pos = match bss_off { Some(p) => p, None => return false };
    let scan_start = bss_pos.saturating_sub(0x100);
    let mut i = scan_start;
    loop {
        i += 1;
        if i + 8 > end { return false; }
        let count = u32::from_le_bytes(buf[i..i + 4].try_into().unwrap());
        if count < 1 || count > 16 { continue; }
        if i < 4 { continue; }
        let prev = u32::from_le_bytes(buf[i - 4..i].try_into().unwrap());
        if prev != 0 { continue; }
        let entries = count as usize;
        let needed = i + entries * 8 + 8;
        if needed > end { continue; }
        let mut ok = true;
        for e in 0..entries {
            let a = u32::from_le_bytes(buf[i + e * 8 + 4..i + e * 8 + 8].try_into().unwrap());
            let b = u32::from_le_bytes(buf[i + e * 8 + 8..i + e * 8 + 12].try_into().unwrap());
            if a != b || a == 0 { ok = false; break; }
            let c = u32::from_le_bytes(buf[i + e * 8..i + e * 8 + 4].try_into().unwrap());
            if a == c { ok = false; break; }
        }
        if !ok { continue; }
        let mut vals = [0u32; 16];
        for e in 0..entries { vals[e] = u32::from_le_bytes(buf[i + e * 8 + 4..i + e * 8 + 8].try_into().unwrap()); }
        for e in 0..entries { buf[e * 4..e * 4 + 4].copy_from_slice(&vals[e].to_le_bytes()); }
        buf[entries * 4..entries * 4 + 4].fill(0);
        return true;
    }
}

// ---- Windows-only stateful wrappers -----------------------------------------

#[cfg(windows)]
pub mod win {
    use std::sync::Arc;
use parking_lot::Mutex;
    use windows_sys::Win32::System::Diagnostics::Debug::ReadProcessMemory;
    use crate::state::State;

    /// Walk API chain v1 using the State's api_struct + process handle.
    pub fn walk_api_chain_v1(state: &Arc<Mutex<State>>, ebx_base: u32) {
        use super::*;
        let mut st = state.lock();
        let h_process = st.process_info as usize
            as windows_sys::Win32::Foundation::HANDLE;
        let api_lib_key = st.api_lib_key();
        let node_va = st.api_node_va;
        let mut api_struct_local = st.api_struct;
        let n = st.buf_api_decrypt.len() / 4;
        let mut decrypt_words: Vec<u32> = st.buf_api_decrypt
            .chunks_exact(4)
            .map(|c| u32::from_le_bytes(c.try_into().unwrap()))
            .collect();
        drop(st);

        let result = walk_api_chain_v1(
            node_va, ebx_base, api_lib_key,
            &mut api_struct_local,
            &mut decrypt_words,
            &mut |addr: u32, buf: &mut [u8]| unsafe {
                ReadProcessMemory(
                    h_process, addr as *const _, buf.as_mut_ptr() as *mut _, buf.len(),
                    std::ptr::null_mut(),
                ) != 0
            },
        );

        let mut st = state.lock();
        st.api_struct = api_struct_local;
        for i in 0..n {
            st.buf_api_decrypt[i * 4..i * 4 + 4]
                .copy_from_slice(&decrypt_words[i].to_le_bytes());
        }
        st.api_node_save = result;
    }

    /// Walk API chain v2 using State; stores return value (esi) in api_node_save.
    pub fn walk_api_chain_v2(state: &Arc<Mutex<State>>, ebx_base: u32) {
        use super::*;
        let mut st = state.lock();
        let h_process = st.process_info as usize
            as windows_sys::Win32::Foundation::HANDLE;
        let node_va = st.api_node_va;
        let mut api_struct_local = st.api_struct;
        let n = st.buf_api_decrypt.len() / 4;
        let mut decrypt_words: Vec<u32> = st.buf_api_decrypt
            .chunks_exact(4)
            .map(|c| u32::from_le_bytes(c.try_into().unwrap()))
            .collect();
        drop(st);

        let result = walk_api_chain_v2(
            node_va, ebx_base,
            &mut api_struct_local,
            &mut decrypt_words,
            &mut |addr: u32, buf: &mut [u8]| unsafe {
                ReadProcessMemory(
                    h_process, addr as *const _, buf.as_mut_ptr() as *mut _, buf.len(),
                    std::ptr::null_mut(),
                ) != 0
            },
        );

        let mut st = state.lock();
        st.api_struct = api_struct_local;
        for i in 0..n {
            st.buf_api_decrypt[i * 4..i * 4 + 4]
                .copy_from_slice(&decrypt_words[i].to_le_bytes());
        }
        st.api_node_save = result;
    }

    /// Return the result VA stored by the most recent walk_api_chain_v* call.
    pub fn last_walk_result(state: &Arc<Mutex<State>>) -> u32 {
        state.lock().api_node_save
    }

    /// Walk API chain v3 using State.
    pub fn walk_api_chain_v3(state: &Arc<Mutex<State>>, _kv: u32) {
        use super::*;
        let mut st = state.lock();
        let h_process = st.process_info as usize
            as windows_sys::Win32::Foundation::HANDLE;
        let node_va = st.api_node_va;
        let mut api_struct_local = st.api_struct;
        let n = st.buf_api_decrypt.len() / 4;
        let mut decrypt_words: Vec<u32> = st.buf_api_decrypt
            .chunks_exact(4)
            .map(|c| u32::from_le_bytes(c.try_into().unwrap()))
            .collect();
        drop(st);

        let result = walk_api_chain_v3(
            node_va,
            &mut api_struct_local,
            &mut decrypt_words,
            &mut |addr: u32, buf: &mut [u8]| unsafe {
                ReadProcessMemory(
                    h_process, addr as *const _, buf.as_mut_ptr() as *mut _, buf.len(),
                    std::ptr::null_mut(),
                ) != 0
            },
        );

        let mut st = state.lock();
        st.api_struct = api_struct_local;
        for i in 0..n {
            st.buf_api_decrypt[i * 4..i * 4 + 4]
                .copy_from_slice(&decrypt_words[i].to_le_bytes());
        }
        st.api_node_save = result;
    }

    /// Read non-standard PE sections from target process into file buffer.
    /// Mirrors pe_scan.asm read_proc_sections.
    pub fn read_proc_sections(state: &Arc<Mutex<State>>) {
        unsafe {
            use windows_sys::Win32::System::{
                Diagnostics::Debug::ReadProcessMemory,
                Threading::Sleep,
            };
            use crate::gui::set_status_text;

            set_status_text(c"Reading sections (Your system may freeze for a while)");

            {
                let mut st = state.lock();
                // Save ctx_esp_area[0..4] into api_node_save
                st.api_node_save = u32::from_le_bytes(st.ctx_esp_area[0..4].try_into().unwrap());
            }

            Sleep(1);

            let (h_process, image_base, n, pe_off, sec_off, proc_loader_va) = {
                let st = state.lock();
                (
                    st.process_info as usize as windows_sys::Win32::Foundation::HANDLE,
                    st.image_base,
                    st.num_sections as usize,
                    st.pe_hdr_off as usize,
                    st.section_hdrs_off as usize,
                    st.proc_loader_va,
                )
            };

            let mut st = state.lock();
            // Process sections 0..n-2 (skip last section = .sdat)
            for i in 0..n.saturating_sub(1) {
                let sec = sec_off + i * 0x28;
                let name4 = u32::from_le_bytes(st.lp_file_data[sec..sec + 4].try_into().unwrap());
                if name4 == u32::from_le_bytes(*b".rda")
                    || name4 == u32::from_le_bytes(*b".ida")
                    || name4 == u32::from_le_bytes(*b".rsr")
                {
                    continue;
                }

                let raw_ptr = u32::from_le_bytes(st.lp_file_data[sec + 0x14..sec + 0x18].try_into().unwrap());
                if raw_ptr == 0 {
                    continue;
                }

                let va   = u32::from_le_bytes(st.lp_file_data[sec + 0x0C..sec + 0x10].try_into().unwrap());
                let size = u32::from_le_bytes(st.lp_file_data[sec + 0x10..sec + 0x14].try_into().unwrap());
                let proc_va = va.wrapping_add(image_base);
                let dst = st.lp_file_data[raw_ptr as usize..].as_mut_ptr();

                ReadProcessMemory(
                    h_process,
                    proc_va as *const _,
                    dst as *mut _,
                    size as usize,
                    std::ptr::null_mut(),
                );
            }

            // Rewrite OptionalHeader.AddressOfEntryPoint (pe_off + 0x28)
            let new_ep = proc_loader_va.wrapping_sub(image_base);
            st.lp_file_data[pe_off + 0x28..pe_off + 0x2C].copy_from_slice(&new_ep.to_le_bytes());

            // Read stack hints from last section's raw data
            let last_sec = sec_off + (n - 1) * 0x28;
            let last_raw = u32::from_le_bytes(st.lp_file_data[last_sec + 0x14..last_sec + 0x18].try_into().unwrap()) as usize;
            let stack_reserve = u32::from_le_bytes(st.lp_file_data[last_raw + 9..last_raw + 13].try_into().unwrap());
            let stack_commit  = u32::from_le_bytes(st.lp_file_data[last_raw + 0xD..last_raw + 0x11].try_into().unwrap());
            st.lp_file_data[pe_off + 0x80..pe_off + 0x84].copy_from_slice(&stack_reserve.to_le_bytes());
            st.lp_file_data[pe_off + 0x84..pe_off + 0x88].copy_from_slice(&stack_commit.to_le_bytes());
        }
    }

    /// Read 0x10 bytes from rr, call read_proc_sections, read 0x50000 bytes from
    /// safedisc_base+0x1000, find the API export table, store first 0x20 bytes in
    /// buf_api_export, then call rebuild_exe_a.
    /// Mirrors file_write.asm read_and_rebuild.
    pub fn read_and_rebuild(state: &Arc<Mutex<State>>, rr: u32) {
        unsafe {
            use windows_sys::Win32::System::Diagnostics::Debug::ReadProcessMemory;
            use crate::gui::set_status_text;

            // Read 0x10 bytes from rr to check completion sentinel
            {
                let mut st = state.lock();
                let h = st.process_info as usize as windows_sys::Win32::Foundation::HANDLE;
                ReadProcessMemory(
                    h,
                    rr as *const _,
                    st.buf_proc_mem.as_mut_ptr() as *mut _,
                    0x10,
                    std::ptr::null_mut(),
                );
                if u32::from_le_bytes(st.buf_proc_mem[0..4].try_into().unwrap()) == 0x0302_0100 {
                    crate::inject::err_not_done(state);
                    return;
                }
            }

            read_proc_sections(state);

            set_status_text(c"Gathering information to rebuild...");

            // Read 0x50000 bytes from safedisc_base+0x1000 into a local buffer
            let (h_process, sd_base) = {
                let st = state.lock();
                (
                    st.process_info as usize as windows_sys::Win32::Foundation::HANDLE,
                    st.safedisc_base,
                )
            };

            let mut big_buf = vec![0u8; 0x50000];
            ReadProcessMemory(
                h_process,
                sd_base.wrapping_add(0x1000) as *const _,
                big_buf.as_mut_ptr() as *mut _,
                0x50000,
                std::ptr::null_mut(),
            );

            // Find API export table in big_buf, write results to start of buffer
            super::find_api_table_v1_pure(&mut big_buf);

            // Copy first 0x20 bytes of results to buf_api_export
            {
                let mut st = state.lock();
                st.buf_api_export[..0x20].copy_from_slice(&big_buf[..0x20]);
            }

            crate::inject::rebuild_exe_a(state);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(bytes: &[u8]) -> String {
        bytes.iter().map(|b| format!("{:02x}", b)).collect::<Vec<_>>().join(" ")
    }

    fn reset_fixture(fixture: &mut [u8]) {
        fixture.fill(0);
        write_u32(fixture, 0x0C, 0x1000);
        write_u32(fixture, 0x10, 0x1000);
        write_u32(fixture, 0x14, 0x400);
    }

    fn write_u32(buf: &mut [u8], off: usize, val: u32) {
        buf[off..off + 4].copy_from_slice(&val.to_le_bytes());
    }

    /// Closure that reads from a fixed slice indexed by address.
    fn make_rpm<'a>(src: &'a [u8]) -> impl FnMut(u32, &mut [u8]) -> bool + 'a {
        |addr: u32, buf: &mut [u8]| {
            let off = addr as usize;
            buf.copy_from_slice(&src[off..off + buf.len()]);
            true
        }
    }

    #[test]
    fn test_walk_api_chain_v1_t1() {
        let mut fixture = vec![0u8; 0x1000];
        reset_fixture(&mut fixture);
        let mut api_struct = vec![0u8; 0x200];
        let mut buf_api_decrypt = vec![0u32; 1024];

        walk_api_chain_v1(
            0, 0, 0,
            &mut api_struct,
            &mut buf_api_decrypt,
            &mut make_rpm(&fixture),
        );

        assert_eq!(
            hex(&api_struct[..0x40]),
            hex(&fixture[..0x40]),
            "v1: api_struct should be a copy of fixture"
        );
    }

    #[test]
    fn test_walk_api_chain_v2_t1() {
        let mut fixture = vec![0u8; 0x1000];
        reset_fixture(&mut fixture);
        let mut api_struct = vec![0u8; 0x200];
        let mut buf_api_decrypt = vec![0u32; 1024];

        walk_api_chain_v2(
            0, 0,
            &mut api_struct,
            &mut buf_api_decrypt,
            &mut make_rpm(&fixture),
        );

        assert_eq!(
            hex(&api_struct[..0x40]),
            hex(&fixture[..0x40]),
            "v2: api_struct should be a copy of fixture"
        );
    }

    #[test]
    fn test_walk_api_chain_v3_t1() {
        let mut fixture = vec![0u8; 0x1000];
        reset_fixture(&mut fixture);
        // v3-specific: set [+0x14] and [+0x44] to craft zero chain_ptr and clear bit 30
        write_u32(&mut fixture, 0x14, 0x40000000);
        write_u32(&mut fixture, 0x44, 0xFF150003);

        let mut api_struct = vec![0u8; 0x200];
        let mut buf_api_decrypt = vec![0u32; 1024];

        walk_api_chain_v3(
            0,
            &mut api_struct,
            &mut buf_api_decrypt,
            &mut make_rpm(&fixture),
        );

        // Expected: fixture copy, then XOR transforms applied.
        // [0..0xB] = 0
        // [0xC..0x10] = 0x1000 LE
        // [0x10..0x14] = 0x1000 LE
        // [0x14..0x18] = 0x40000000 ^ 0xFF150003 ^ 0 = 0xBF150003 LE
        // [0x18..0x3F] = 0
        let expected = concat!(
            "00 00 00 00 00 00 00 00 00 00 00 00 ",
            "00 10 00 00 ",
            "00 10 00 00 ",
            "03 00 15 bf ",
            "00 00 00 00 00 00 00 00 00 00 00 00 ",
            "00 00 00 00 00 00 00 00 00 00 00 00 ",
            "00 00 00 00 00 00 00 00 00 00 00 00 ",
            "00 00 00 00"
        )
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ");

        assert_eq!(hex(&api_struct[..0x40]), expected);
    }
}
