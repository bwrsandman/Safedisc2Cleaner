#![cfg(windows)]
//! SD 2.05 / 2.11 DLL injection + output writing.

use std::sync::Arc;
use parking_lot::Mutex;

use windows_sys::Win32::{
    Foundation::HANDLE,
    System::{
        Diagnostics::Debug::{
            GetThreadContext, ReadProcessMemory, SetThreadContext, WriteProcessMemory, CONTEXT,
        },
        Memory::{HeapAlloc, HeapCreate, HEAP_NONE},
        Threading::{ResumeThread, Sleep, SuspendThread},
    },
};

use crate::{data::*, gui::set_status_text, proc_ctrl::*, state::State};

fn r32s(s: &[u8], off: usize) -> u32 {
    u32::from_le_bytes(s[off..off + 4].try_into().unwrap())
}

unsafe fn rpm(state: &Arc<Mutex<State>>, va: u32, dst: *mut u8, len: usize) {
    let h = state.lock().process_info as usize as HANDLE;
    ReadProcessMemory(h, va as *const _, dst as *mut _, len, std::ptr::null_mut());
}

unsafe fn wpm_patch(state: &Arc<Mutex<State>>, va: u32, off: usize, len: usize) {
    let src = state.lock().patches[off..off + len].to_vec();
    let h = state.lock().process_info as usize as HANDLE;
    WriteProcessMemory(h, va as *const _, src.as_ptr() as *const _, len, std::ptr::null_mut());
}

fn patches_read_u32(state: &Arc<Mutex<State>>, off: usize) -> u32 {
    u32::from_le_bytes(state.lock().patches[off..off + 4].try_into().unwrap())
}

fn patches_write_u32(state: &Arc<Mutex<State>>, off: usize, val: u32) {
    let mut st = state.lock();
    st.patches[off..off + 4].copy_from_slice(&val.to_le_bytes());
}

fn patches_add_u32(state: &Arc<Mutex<State>>, off: usize, val: u32) {
    let v = patches_read_u32(state, off);
    patches_write_u32(state, off, v.wrapping_add(val));
}

unsafe fn wait_eip(state: &Arc<Mutex<State>>, target: u32) -> bool {
    loop {
        let h = state.lock().l_004105b4 as usize as HANDLE;
        let mut ctx: CONTEXT = std::mem::zeroed();
        ctx.ContextFlags = CONTEXT_FLAGS;
        if GetThreadContext(h, &mut ctx) == 0 { return false; }
        if ctx.Eip == target {
            let mut st = state.lock();
            st.ctx_eip = ctx.Eip;
            st.ctx_eax = ctx.Eax;
            st.ctx_esp_area[0..4].copy_from_slice(&ctx.Esp.to_le_bytes());
            return true;
        }
        Sleep(100);
    }
}

unsafe fn redirect_eip_suspend(state: &Arc<Mutex<State>>, new_eip: u32) {
    let h = state.lock().l_004105b4 as usize as HANDLE;
    SuspendThread(h);
    let mut ctx: CONTEXT = std::mem::zeroed();
    ctx.ContextFlags = CONTEXT_FLAGS;
    GetThreadContext(h, &mut ctx);
    ctx.Eip = new_eip;
    SetThreadContext(h, &ctx);
    ResumeThread(h);
}

/// Restore both EIP and ESP (from `new_esp`) then resume.
/// Mirrors asm sequence: mov [ctx_eip], eip; mov [ctx_esp_area], esp; SuspendThread;
/// SetThreadContext; ResumeThread.
unsafe fn redirect_eip_esp_suspend(state: &Arc<Mutex<State>>, new_eip: u32, new_esp: u32) {
    let h = state.lock().l_004105b4 as usize as HANDLE;
    SuspendThread(h);
    let mut ctx: CONTEXT = std::mem::zeroed();
    ctx.ContextFlags = CONTEXT_FLAGS;
    GetThreadContext(h, &mut ctx);
    ctx.Eip = new_eip;
    ctx.Esp = new_esp;
    SetThreadContext(h, &ctx);
    ResumeThread(h);
}

// ---- inject_sd205_dll -------------------------------------------------------

/// SD 2.05 DLL injection.
/// Mirrors inject_sd205_dll in file_write.asm.
pub fn inject_sd205_dll(state: &Arc<Mutex<State>>) {
    unsafe {
        crate::log::msg("inject_sd205_dll: start");
        if !spawn_target(state) { crate::inject::cleanup_and_reset(state); return; }

        let (ep, proc_ep, bp1) = {
            let mut st = state.lock();
            let ep = st.ep_byte.wrapping_sub(0x1FD);
            read_proc_h(st.process_info, ep, st.api_struct.as_mut_ptr(), 0x1000);
            let off = r32s(&st.api_struct, 0x27C);
            let loader = ep.wrapping_add(0x27C).wrapping_add(4).wrapping_add(off);
            st.proc_loader_va = loader;
            let proc_ep = ep.wrapping_add(0x27B);
            st.proc_ep_va = proc_ep;
            write_proc_st(&st, proc_ep, &st.patches[L_0040F3CC_OFF..L_0040F3CC_OFF + 2]);
            let bp1 = ep.wrapping_add(0xF4B);
            st.cur_bp_va = bp1;
            write_proc_st(&st, bp1, &st.patches[L_0040F3CC_OFF..L_0040F3CC_OFF + 2]);
            drop(st);
            resume(state);
            (ep, proc_ep, bp1)
        };
        crate::log::hex("ep_base", ep);
        crate::log::hex("proc_ep_va", proc_ep);
        crate::log::hex("BP1 (loader_va)", bp1);
        crate::log::msg("waiting for BP1 (safedisc_base in EAX)");

        if !wait_eip(state, bp1) {
            crate::log::msg("BP1 timeout (target never reached loader)");
            crate::inject::cleanup_and_reset(state);
            return;
        }
        crate::log::msg("BP1 hit");
        let (sd_base, bp2) = {
            let mut st = state.lock();
            let base = st.ctx_eax;
            st.safedisc_base = base;
            let bp2 = base.wrapping_add(0x19CD);
            write_proc_st(&st, bp2, &st.patches[L_0040F3CC_OFF..L_0040F3CC_OFF + 2]);
            write_proc_st(&st, bp1, &st.patches[L_0040F3EE_OFF..L_0040F3EE_OFF + 2]);
            st.cur_bp_va = bp2;
            (base, bp2)
        };
        crate::log::hex("safedisc_base (ctx_eax)", sd_base);
        crate::log::hex("BP2 addr (sd_base+0x19CD)", bp2);
        crate::log::msg("waiting for BP2 (safedisc_keys_va in EAX)");

        if !wait_eip(state, bp2) {
            crate::log::msg("BP2 timeout");
            crate::inject::cleanup_and_reset(state);
            return;
        }
        crate::log::msg("BP2 hit");
        let (keys_va, bp3, f42e_post, f445_post, f438_post, f43d_val) = {
            let mut st = state.lock();
            let keys = st.ctx_eax;
            st.safedisc_keys_va = keys;
            set_status_text(b"Creating keys...\0".as_ptr());

            // Patch key addresses directly via guard (avoid re-locking helpers).
            let f42e = st.patches_read_u32(L_0040F42E_OFF).wrapping_add(keys);
            st.patches_write_u32(L_0040F42E_OFF, f42e);
            let f445 = st.patches_read_u32(L_0040F445_OFF).wrapping_add(keys);
            st.patches_write_u32(L_0040F445_OFF, f445);
            let f438 = st.patches_read_u32(L_0040F438_OFF).wrapping_add(keys);
            st.patches_write_u32(L_0040F438_OFF, f438);

            // L_0040F43D = safedisc_base + 0x4D02 - (keys + 0xF7FE + 0x15)
            let sub_val = keys.wrapping_add(0xF7FE).wrapping_add(0x15);
            let f43d = sd_base.wrapping_add(0x4D02).wrapping_sub(sub_val);
            st.patches_write_u32(L_0040F43D_OFF, f43d);

            // Write 0x27 bytes of stub to keys+0xF7FE
            let dst = keys.wrapping_add(0xF7FE);
            write_proc(&st, dst, st.patches[L_0040F42C_OFF..].as_ptr(), 0x27);
            // Restore BP2
            write_proc_st(&st, bp2, &st.patches[L_0040F3FE_OFF..L_0040F3FE_OFF + 2]);
            let bp3 = dst.wrapping_add(0x25);
            st.cur_bp_va = bp3;
            (keys, bp3, f42e, f445, f438, f43d)
        };
        crate::log::hex("safedisc_keys_va (raw ctx_eax)", keys_va);
        crate::log::hex("L_0040F42E post-add", f42e_post);
        crate::log::hex("L_0040F445 post-add", f445_post);
        crate::log::hex("L_0040F438 post-add", f438_post);
        crate::log::hex("L_0040F43D (sd_base+0x4D02 - (keys+0xF813))", f43d_val);
        crate::log::hex("stub dest addr (keys+0xF7FE)", keys_va.wrapping_add(0xF7FE));
        crate::log::hex("BP3 addr (stub+0x25)", bp3);
        // Read back stub to verify what's in target memory
        {
            let mut verify = [0u8; 0x28];
            let dst = keys_va.wrapping_add(0xF7FE);
            read_proc_h(state.lock().process_info, dst, verify.as_mut_ptr(), 0x27);
            crate::log::bytes("stub bytes read back from target", &verify[..0x27]);
        }
        crate::log::msg("waiting for BP3 (keys init done)");

        if !wait_eip(state, bp3) {
            crate::log::msg("BP3 timeout -- target keys-init code did not reach stub");
            crate::inject::cleanup_and_reset(state);
            return;
        }
        crate::log::msg("BP3 hit -- keys ready to read");

        // Read key data from process
        let (src_va_log, dw_bec_log, key_pre_log, key_post_log, key_data16_log) = {
            let mut st = state.lock();
            let h = st.process_info as usize as HANDLE;

            // Read 0x100 bytes from L_0040F445 (keys_va + something) into buf_key_data
            let src_va = st.patches_read_u32(L_0040F445_OFF);
            ReadProcessMemory(h, src_va as *const _, st.buf_key_data.as_mut_ptr() as *mut _, 0x100, std::ptr::null_mut());
            let key_data16: [u8; 16] = st.buf_key_data[..16].try_into().unwrap();

            // Read dw_bec from sd_base+0x4C56C
            let bec_va = sd_base.wrapping_add(0x4C56C);
            ReadProcessMemory(h, bec_va as *const _, &mut st.dw_bec as *mut u32 as *mut _, 4, std::ptr::null_mut());

            // Read 0x10 bytes from dw_bec into buf_key_table (= L_004105C0)
            let dw_bec = st.dw_bec;
            let mut key_block = [0u32; 4];
            ReadProcessMemory(h, dw_bec as *const _, key_block.as_mut_ptr() as *mut _, 0x10, std::ptr::null_mut());
            let key_pre: [u8; 16] = key_block.iter().flat_map(|v| v.to_le_bytes()).collect::<Vec<u8>>().try_into().unwrap();

            // decrypt_key_block
            let src_dwords: Vec<u32> = st.buf_key_data[0..48].chunks_exact(4)
                .map(|c| u32::from_le_bytes(c.try_into().unwrap()))
                .collect();
            crate::pe::decrypt_key_block(&mut key_block, &src_dwords);
            let key_post: [u8; 16] = key_block.iter().flat_map(|v| v.to_le_bytes()).collect::<Vec<u8>>().try_into().unwrap();

            // Write decrypted block back to dw_bec
            WriteProcessMemory(h, dw_bec as *const _, key_post.as_ptr() as *const _, 0x10, std::ptr::null_mut());

            // Restore BP3 with 2-byte stub
            drop(st);
            wpm_patch(state, bp3, L_0040F404_OFF, 2);
            set_status_text(b"Decrypting code & data...\0".as_ptr());
            (src_va, dw_bec, key_pre, key_post, key_data16)
        };
        crate::log::hex("L_0040F445 src VA", src_va_log);
        crate::log::bytes("L_004105E0 src (first 16 of 0x100 read)", &key_data16_log);
        crate::log::hex("dw_bec (sd_base+0x4C56C)", dw_bec_log);
        crate::log::bytes("key_block pre-decrypt (read from dw_bec)", &key_pre_log);
        crate::log::bytes("key_block post-decrypt (written to dw_bec)", &key_post_log);

        // Wait for proc_ep_va
        if !wait_for_eip_400ms(state, proc_ep) {
            crate::inject::cleanup_and_reset(state);
            return;
        }

        // read_proc_sections + gather info
        crate::pe_scan::win::read_proc_sections(state);
        set_status_text(b"Gathering information to rebuild...\0".as_ptr());

        {
            let mut st = state.lock();
            let h = st.process_info as usize as HANDLE;
            let sd_base_v = st.safedisc_base;

            // Read buf_proc_mem from dw_bec
            let dw_bec = st.dw_bec;
            ReadProcessMemory(h, dw_bec as *const _, st.buf_proc_mem.as_mut_ptr() as *mut _, 0x10, std::ptr::null_mut());

            // Read buf_key_data from sd_base+0x1BDBE
            ReadProcessMemory(h, sd_base_v.wrapping_add(0x1BDBE) as *const _, st.buf_key_data.as_mut_ptr() as *mut _, 0x22A, std::ptr::null_mut());

            // Read 0x400 import table from sd_base+0x472A0
            ReadProcessMemory(h, sd_base_v.wrapping_add(0x472A0) as *const _, st.buf_import_tbl.as_mut_ptr() as *mut _, 0x400, std::ptr::null_mut());

            // Read import RVAs VA from sd_base+0x4C55C
            let imp_rva_va_va = sd_base_v.wrapping_add(0x4C55C);
            let mut imp_rva_ptr = 0u32;
            ReadProcessMemory(h, imp_rva_va_va as *const _, &mut imp_rva_ptr as *mut u32 as *mut _, 4, std::ptr::null_mut());
            st.cur_bp_va = imp_rva_ptr;

            // Read 0x400 buf_import_rvas
            ReadProcessMemory(h, imp_rva_ptr as *const _, st.buf_import_rvas.as_mut_ptr() as *mut _, 0x400, std::ptr::null_mut());

            // Read dw_import_misc from sd_base+0x4C558
            ReadProcessMemory(h, sd_base_v.wrapping_add(0x4C558) as *const _, &mut st.dw_import_misc as *mut u32 as *mut _, 4, std::ptr::null_mut());

            // Read api_node_va from sd_base+0x47D00
            ReadProcessMemory(h, sd_base_v.wrapping_add(0x47D00) as *const _, &mut st.api_node_va as *mut u32 as *mut _, 4, std::ptr::null_mut());
        }

        // Read 0x50000 bytes from sd_base+0x1000 for API table
        {
            let mut st = state.lock();
            let h = st.process_info as usize as HANDLE;
            let sd_base_v = st.safedisc_base;
            drop(st);

            let mut big_buf = vec![0u8; 0x50000];
            ReadProcessMemory(
                state.lock().process_info as usize as HANDLE,
                sd_base_v.wrapping_add(0x1000) as *const _,
                big_buf.as_mut_ptr() as *mut _, 0x50000, std::ptr::null_mut(),
            );
            crate::pe_scan::find_api_table_v2_pure(&mut big_buf);
            let mut st = state.lock();
            // v2 copies 0x40 bytes
            let copy_len = 0x40usize.min(big_buf.len()).min(st.buf_api_export.len());
            st.buf_api_export[..copy_len].copy_from_slice(&big_buf[..copy_len]);
        }

        let api_node_va_val = state.lock().api_node_va;
        if api_node_va_val == 0 {
            crate::patches_fn::rebuild_c(state);
            return;
        }

        // API decryption loop (mirrors sd205d_api_next)
        set_status_text(b"Decrypting API stuff...\0".as_ptr());
        let sd_cf_va = state.lock().safedisc_base.wrapping_add(0x2A356);
        wpm_patch(state, sd_cf_va, L_0040F3CF_OFF, 2);
        {
            let p_pe = state.lock().p_pe_hdr;
            *(p_pe.sub(4) as *mut u16) = 0;
        }

        loop {
            {
                let p_pe = state.lock().p_pe_hdr;
                let v = u16::from_le_bytes([*(p_pe.sub(4)), *(p_pe.sub(3))]);
                *(p_pe.sub(4) as *mut u16) = v.wrapping_add(1);
                *(p_pe.sub(2) as *mut u16) = 0xAD2B;
            }

            let (node_va, image_base) = {
                let st = state.lock();
                (st.api_node_va, st.image_base)
            };
            let addr = node_va.wrapping_add(image_base);
            {
                let mut st = state.lock();
                let h = st.process_info as usize as HANDLE;
                ReadProcessMemory(h, addr as *const _, st.api_struct.as_mut_ptr() as *mut _, 0x190, std::ptr::null_mut());
                crate::pe_scan::xor_decrypt_struct(&mut st.api_struct);
            }

            // Fields: api_s_next=0x08, api_rva=0x30, api_va=0x34
            let (next, api_rva_v, api_va_v) = {
                let st = state.lock();
                (r32s(&st.api_struct, 0x08), r32s(&st.api_struct, 0x30), r32s(&st.api_struct, 0x34))
            };
            {
                let mut st = state.lock();
                st.next_api_va    = next;
                let entry_va = api_rva_v.wrapping_add(st.image_base);
                let entry_sz = api_va_v;
                st.api_entry_va   = entry_va;
                st.api_entry_size = entry_sz;
                drop(st);
                patches_write_u32(state, L_0040F3DD_OFF, entry_va);
                let f3d8 = entry_va.wrapping_add(api_va_v).wrapping_add(0x10);
                patches_write_u32(state, L_0040F3D8_OFF, f3d8);
            }

            // Install BP at sd_base+0x2A1C7 and write stub to proc_ep
            let sd_bp_va = state.lock().safedisc_base.wrapping_add(0x2A1C7);
            wpm_patch(state, sd_bp_va, L_0040F3CC_OFF, 2);
            wpm_patch(state, proc_ep, L_0040F3D7_OFF, 0xC);

            // Asm sd205d_xor1 / xor2 / xor3: wait BP, read ESP, validate match.
            // On mismatch, redirect EIP and re-wait (do NOT re-enter sd205d_api_next).
            let mut api_entry_va_now: u32;
            'inner: loop {
                // sd205d_xor1: wait until EIP == sd_bp_va
                loop {
                    let h = state.lock().l_004105b4 as usize as HANDLE;
                    let mut ctx: CONTEXT = std::mem::zeroed();
                    ctx.ContextFlags = CONTEXT_FLAGS;
                    if GetThreadContext(h, &mut ctx) == 0 {
                        crate::inject::cleanup_and_reset(state);
                        return;
                    }
                    if ctx.Eip == sd_bp_va {
                        let mut st = state.lock();
                        st.ctx_esp_area[0..4].copy_from_slice(&ctx.Esp.to_le_bytes());
                        break;
                    }
                    Sleep(100);
                }

                // sd205d_xor2: read 0x190 bytes from ESP into api_struct
                let esp_va = u32::from_le_bytes(
                    state.lock().ctx_esp_area[0..4].try_into().unwrap());
                {
                    let mut st = state.lock();
                    let h = st.process_info as usize as HANDLE;
                    ReadProcessMemory(h, esp_va as *const _,
                        st.api_struct.as_mut_ptr() as *mut _, 0x190,
                        std::ptr::null_mut());
                }

                let api_s_field1 = r32s(&state.lock().api_struct, 0x04);
                api_entry_va_now = state.lock().api_entry_va;
                if api_s_field1 == api_entry_va_now {
                    break 'inner;  // sd205d_xor3
                }

                // Mismatch: redirect to sd_base+0x2A356, then re-wait BP.
                let sd_cf2_va = state.lock().safedisc_base.wrapping_add(0x2A356);
                redirect_eip_suspend(state, sd_cf2_va);
            }

            // Read decrypted API
            let file_ptr = {
                let st = state.lock();
                let n = st.num_sections as usize;
                let p_sec = st.p_section_hdrs;
                let lp = st.lp_file_data;
                let ib = st.image_base;
                let va = st.api_entry_va;
                drop(st);
                let rva = va.wrapping_sub(ib);
                let mut out = lp;
                for i in 0..n {
                    // Asm rva_to_fileofs reads section[i]+0x34 (past 0x28-byte std hdr).
                    // Use raw pointer reads to mirror; in practice this lands in next
                    // section's header.  Bounds: avoid for last section.
                    let p = p_sec.add(i * 0x28);
                    let sva = *(p.add(0x0C) as *const u32);
                    let ssz = *(p.add(0x10) as *const u32);
                    let raw = *(p.add(0x14) as *const u32);
                    let ext = if i + 1 < n { *(p.add(0x34) as *const u32) } else { 0 };
                    if rva > sva.wrapping_add(ssz) || rva < sva || ext == rva { continue; }
                    out = lp.add((rva.wrapping_sub(sva).wrapping_add(raw)) as usize);
                    break;
                }
                out
            };
            let ent_sz = state.lock().api_entry_size;
            rpm(state, api_entry_va_now, file_ptr, ent_sz as usize);

            if next == 0 { break; }
            state.lock().api_node_va = next;
            let node_save = state.lock().api_node_save;
            let proc_ep_va2 = state.lock().proc_ep_va;
            wpm_patch(state, proc_ep_va2, L_0040F3CC_OFF, 2);
            // Restore saved ESP (from api_node_save) AND set EIP = proc_ep before resume.
            redirect_eip_esp_suspend(state, proc_ep_va2, node_save);
        }

        // sd205d_done
        let entry_va_final = state.lock().api_entry_va;
        wpm_patch(state, entry_va_final, L_0040F3D1_OFF, 7);
        let sd_cf3_va = state.lock().safedisc_base.wrapping_add(0x2A1C7);
        wpm_patch(state, sd_cf3_va, L_0040F3CF_OFF, 2);
        state.lock().l_0041054a = 0;
        crate::patches_fn::rebuild_c(state);
    }
}

// ---- inject_sd211_dll -------------------------------------------------------

/// SD 2.11 DLL: two-stage breakpoints, then read_and_rebuild.
/// Mirrors inject_sd211_dll in file_write.asm.
pub fn inject_sd211_dll(state: &Arc<Mutex<State>>) {
    unsafe {
        if !spawn_target(state) { crate::inject::cleanup_and_reset(state); return; }

        let (ep, proc_ep, bp1) = {
            let mut st = state.lock();
            let ep = st.ep_byte.wrapping_sub(0x4A);
            read_proc_h(st.process_info, ep, st.api_struct.as_mut_ptr(), 0x1000);
            let off = r32s(&st.api_struct, 0xBA);
            let loader = ep.wrapping_add(0xBA).wrapping_add(4).wrapping_add(off);
            st.proc_loader_va = loader;
            let proc_ep = ep.wrapping_add(0xB9);
            st.proc_ep_va = proc_ep;
            write_proc_st(&st, proc_ep, &st.patches[L_0040F3CC_OFF..L_0040F3CC_OFF + 2]);
            let bp1 = ep.wrapping_add(0xE0B);
            st.cur_bp_va = bp1;
            write_proc_st(&st, bp1, &st.patches[L_0040F3CC_OFF..L_0040F3CC_OFF + 2]);
            drop(st);
            resume(state);
            (ep, proc_ep, bp1)
        };

        if !wait_eip(state, bp1) {
            crate::inject::cleanup_and_reset(state);
            return;
        }
        let sd_base = {
            let mut st = state.lock();
            let base = st.ctx_eax;
            st.safedisc_base = base;
            // Restore 1 byte at ep+0x91, rewrite BP1 as 89 45
            write_proc_st(&st, ep.wrapping_add(0x91),
                          &st.patches[L_0040F3CC_OFF..L_0040F3CC_OFF + 1]);
            set_status_text(b"Waiting for user intervention to finish...\0".as_ptr());
            write_proc_st(&st, bp1, &st.patches[L_0040F3EE_OFF..L_0040F3EE_OFF + 2]);
            st.cur_bp_va = base;
            base
        };

        if !wait_for_eip_400ms(state, proc_ep) {
            crate::inject::cleanup_and_reset(state);
            return;
        }

        let rr = sd_base.wrapping_add(0x28F70);
        crate::pe_scan::win::read_and_rebuild(state, rr);
    }
}

// ---- inject_sd211_dll_v2 ----------------------------------------------------

/// SD 2.11 DLL v2: set up loader VA, heap-copy, patch stubs, LoadLibrary.
/// Mirrors inject_sd211_dll_v2 in file_write.asm.
pub fn inject_sd211_dll_v2(state: &Arc<Mutex<State>>) {
    unsafe {
        set_status_text(b"Loading & decrypting...\0".as_ptr());

        let (_p_pe, p_sec, n, lp_fd, file_sz, image_base) = {
            let st = state.lock();
            (st.p_pe_hdr, st.p_section_hdrs, st.num_sections as usize,
             st.lp_file_data, st.file_size, st.image_base)
        };

        // last section (n-1) fields
        let last_sec = p_sec.add((n - 1) * 0x28);
        let data_sec_rawoff = *(last_sec.add(0x14) as *const u32); // PointerToRawData
        let dw_data_sec_e8  = *(last_sec.add(0x0C) as *const u32); // VirtualAddress
        {
            let mut st = state.lock();
            st.data_sec_rawoff = data_sec_rawoff;
            st.dw_data_sec_e8  = dw_data_sec_e8;
        }

        // Compute proc_loader_va from file data at data_sec_rawoff+0xBAh
        let ptr = lp_fd.add(data_sec_rawoff as usize + 0xBA);
        let off = *(ptr as *const u32);
        let loader_va = dw_data_sec_e8.wrapping_add(image_base)
            .wrapping_add(0xBA).wrapping_add(4).wrapping_add(off);
        state.lock().proc_loader_va = loader_va;

        // Heap-copy
        let copy_size = file_sz;
        state.lock().copy_file_size = copy_size;
        let h_heap = HeapCreate(HEAP_NONE, copy_size as usize, 0);
        if h_heap == 0 {
            crate::inject::err_heap_create(state);
            return;
        }
        state.lock().h_heap = h_heap;
        let lp_copy = HeapAlloc(h_heap, 0, copy_size as usize) as *mut u8;
        if lp_copy.is_null() {
            crate::inject::err_heap_alloc(state);
            return;
        }
        state.lock().lp_file_copy = lp_copy;
        std::ptr::copy_nonoverlapping(lp_fd, lp_copy, file_sz as usize);

        // Patch 6 bytes at data_sec_rawoff+0xB1 from L_0040F40A/L_0040F40E
        let patch_ptr = lp_fd.add(data_sec_rawoff as usize + 0xB1);
        let (p40a, p40e) = {
            let st = state.lock();
            (u32::from_le_bytes(st.patches[L_0040F40A_OFF..L_0040F40A_OFF + 4].try_into().unwrap()),
             u16::from_le_bytes(st.patches[L_0040F40E_OFF..L_0040F40E_OFF + 2].try_into().unwrap()))
        };
        *(patch_ptr as *mut u32) = p40a;
        *(patch_ptr.add(4) as *mut u16) = p40e;

        // Copy 0xB-byte getip stub at data_sec_rawoff+0xE0B
        let stub_ptr = lp_fd.add(data_sec_rawoff as usize + 0xE0B);
        let getip_bytes: [u8; 0xB] = [
            0xE8, 0x01, 0x00, 0x00, 0x00,
            0x68, 0x00, 0x00, 0x00, 0x00,
            0xC3,
        ];
        std::ptr::copy_nonoverlapping(getip_bytes.as_ptr(), stub_ptr, 0xB);

        crate::inject_phase1::load_via_library(state);
    }
}
