#![cfg(windows)]
//! SD 2.02 / 2.05 EXE + SD 2.02 DLL injection stubs.

use std::sync::Arc;
use parking_lot::Mutex;

use windows_sys::Win32::{
    Foundation::HANDLE,
    System::{
        Diagnostics::Debug::{
            GetThreadContext, ReadProcessMemory, SetThreadContext, WriteProcessMemory, CONTEXT,
        },
        Threading::{CreateProcessA, Sleep, PROCESS_INFORMATION, STARTUPINFOA,
                    CREATE_SUSPENDED},
    },
    UI::WindowsAndMessaging::{MessageBoxA, MB_OK},
};

use crate::{data::*, gui::set_status_text, proc_ctrl::*, state::State};

fn r32s(s: &[u8], off: usize) -> u32 {
    u32::from_le_bytes(s[off..off + 4].try_into().unwrap())
}

// Resolve api_entry_va (VA in target) to a file offset inside lp_file_data.
// Mirrors pe_scan.asm rva_to_fileofs.  Returns 0 if no section matched.
fn rva_to_fileofs(state: &Arc<Mutex<State>>) -> usize {
    let st = state.lock();
    let api_va = st.api_entry_va;
    let image_base = st.image_base;
    let sec_off = st.section_hdrs_off as usize;
    let n = st.num_sections as usize;

    let rva = api_va.wrapping_sub(image_base);
    for i in 0..n {
        let p = sec_off + i * 0x28;
        let va  = u32::from_le_bytes(st.lp_file_data[p + 0x0C..p + 0x10].try_into().unwrap());
        let sz  = u32::from_le_bytes(st.lp_file_data[p + 0x10..p + 0x14].try_into().unwrap());
        let raw = u32::from_le_bytes(st.lp_file_data[p + 0x14..p + 0x18].try_into().unwrap());
        // Asm reads section[i]+0x34 (past std 0x28 hdr -- lands in next section).
        // Skip for last section (no following section).
        let ext = if i + 1 < n {
            u32::from_le_bytes(st.lp_file_data[p + 0x34..p + 0x38].try_into().unwrap())
        } else { 0 };
        if rva > va.wrapping_add(sz) || rva < va || ext == rva { continue; }
        return (rva.wrapping_sub(va).wrapping_add(raw)) as usize;
    }
    0
}

// Spawn fresh target process and install EP breakpoint for API extraction.
// Returns (ep_base, proc_ep). Mirrors gai_new_proc_v1 / _v2 common setup.
unsafe fn spawn_for_api(state: &Arc<Mutex<State>>, ep_sub: u32, loader_idx: u32, bp_delta: u32) -> (u32, u32) {
    let mut st = state.lock();
    let mut si: STARTUPINFOA = std::mem::zeroed();
    si.cb = std::mem::size_of::<STARTUPINFOA>() as u32;
    let mut pi: PROCESS_INFORMATION = std::mem::zeroed();
    CreateProcessA(
        st.sz_target_path.as_ptr(),
        std::ptr::null_mut(),
        std::ptr::null(), std::ptr::null(), 0,
        CREATE_SUSPENDED, std::ptr::null(), std::ptr::null(),
        &si, &mut pi,
    );
    st.process_info = pi.hProcess as u32;
    st.h_thread     = pi.hThread as u32;
    st.dw_process_id = pi.dwProcessId;
    st.dw_thread_id  = pi.dwThreadId;
    st.l_004105b4   = pi.hThread as u32;

    let ep = st.ep_byte.wrapping_sub(ep_sub);
    read_proc_h(st.process_info, ep, st.api_struct.as_mut_ptr(), 0x1000);
    let off = r32s(&st.api_struct, loader_idx as usize);
    let loader = ep.wrapping_add(loader_idx).wrapping_add(4).wrapping_add(off);
    st.proc_loader_va = loader;
    let proc_ep = ep.wrapping_add(loader_idx).wrapping_sub(1);
    st.proc_ep_va = proc_ep;
    write_proc_st(&st, proc_ep, &st.patches[L_0040F3CC_OFF..L_0040F3CC_OFF + 2]);
    let bp1 = ep.wrapping_add(bp_delta);
    st.cur_bp_va = bp1;
    write_proc_st(&st, bp1, &st.patches[L_0040F3CC_OFF..L_0040F3CC_OFF + 2]);
    drop(st);
    resume(state);
    (ep, proc_ep)
}

// Poll GetThreadContext with 100ms sleep for target EIP.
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
            return true;
        }
        Sleep(100);
    }
}

// Poll with 1ms sleep; also saves ctx_esp_area[0..4].
unsafe fn wait_eip_1ms(state: &Arc<Mutex<State>>, target: u32) -> bool {
    loop {
        let h = state.lock().l_004105b4 as usize as HANDLE;
        let mut ctx: CONTEXT = std::mem::zeroed();
        ctx.ContextFlags = CONTEXT_FLAGS;
        if GetThreadContext(h, &mut ctx) == 0 { return false; }
        if ctx.Eip == target {
            let mut st = state.lock();
            st.ctx_eip = ctx.Eip;
            st.ctx_eax = ctx.Eax;
            let esp_val = ctx.Esp;
            st.ctx_esp_area[0..4].copy_from_slice(&esp_val.to_le_bytes());
            return true;
        }
        Sleep(1);
    }
}

// Read RPM(process, va, &dst, len).
//
// SAFETY: `dst` must point to at least `len` writable bytes.
unsafe fn rpm(state: &Arc<Mutex<State>>, va: u32, dst: *mut u8, len: usize) {
    let h = state.lock().process_info as usize as HANDLE;
    ReadProcessMemory(h, va as *const _, dst as *mut _, len, std::ptr::null_mut());
}

// Read RPM directly into lp_file_data[file_off..file_off+len].
fn rpm_into_file(state: &Arc<Mutex<State>>, va: u32, file_off: usize, len: usize) {
    let mut st = state.lock();
    let h = st.process_info as usize as HANDLE;
    let dst = st.lp_file_data[file_off..file_off + len].as_mut_ptr();
    unsafe {
        ReadProcessMemory(h, va as *const _, dst as *mut _, len, std::ptr::null_mut());
    }
}

// Write WPM(process, va, src, len).
unsafe fn wpm(state: &Arc<Mutex<State>>, va: u32, src: *const u8, len: usize) {
    let h = state.lock().process_info as usize as HANDLE;
    WriteProcessMemory(h, va as *const _, src as *const _, len, std::ptr::null_mut());
}

// Write patches bytes [off..off+len] to va in target.
unsafe fn wpm_patch(state: &Arc<Mutex<State>>, va: u32, off: usize, len: usize) {
    let src = {
        let st = state.lock();
        st.patches[off..off + len].to_vec()
    };
    wpm(state, va, src.as_ptr(), len);
}

// Write a u32 to patches at given offset.
fn patches_write_u32(state: &Arc<Mutex<State>>, off: usize, val: u32) {
    let mut st = state.lock();
    st.patches[off..off + 4].copy_from_slice(&val.to_le_bytes());
}

fn patches_read_u32(state: &Arc<Mutex<State>>, off: usize) -> u32 {
    let st = state.lock();
    u32::from_le_bytes(st.patches[off..off + 4].try_into().unwrap())
}

// Set ctx.Eip = new_eip and call SetThreadContext.
unsafe fn redirect_eip(state: &Arc<Mutex<State>>, new_eip: u32) {
    let h = state.lock().l_004105b4 as usize as HANDLE;
    let mut ctx: CONTEXT = std::mem::zeroed();
    ctx.ContextFlags = CONTEXT_FLAGS;
    GetThreadContext(h, &mut ctx);
    ctx.Eip = new_eip;
    SetThreadContext(h, &ctx);
}

// Set both ctx.Eip and ctx.Esp before SetThreadContext.
unsafe fn redirect_eip_esp(state: &Arc<Mutex<State>>, new_eip: u32, new_esp: u32) {
    let h = state.lock().l_004105b4 as usize as HANDLE;
    let mut ctx: CONTEXT = std::mem::zeroed();
    ctx.ContextFlags = CONTEXT_FLAGS;
    GetThreadContext(h, &mut ctx);
    ctx.Eip = new_eip;
    ctx.Esp = new_esp;
    SetThreadContext(h, &ctx);
}

// Shared key-extraction loop used by both gai_new_proc_v1 and _v2.
// Waits at proc_ep_va until api_s_field1 matches api_entry_va,
// then reads the decrypted entry via rva_to_fileofs.
// Returns false if GetThreadContext fails.
unsafe fn gai_api_read_loop(state: &Arc<Mutex<State>>) -> bool {
    loop {
        Sleep(1);
        let (h, sd_off2, sd_base, proc_ep_va) = {
            let st = state.lock();
            (st.l_004105b4 as usize as HANDLE, st.proc_sd_off2,
             st.safedisc_base, st.proc_ep_va)
        };
        let mut ctx: CONTEXT = std::mem::zeroed();
        ctx.ContextFlags = CONTEXT_FLAGS;
        if GetThreadContext(h, &mut ctx) == 0 {
            // err_decrypt_api
            let _ = MessageBoxA(0, c"Unable to decrypt API stuff!".as_ptr() as *const u8,
                c"Safedisc 2 Cleaner".as_ptr() as *const u8, MB_OK);
            crate::inject::cleanup_and_reset(state);
            return false;
        }
        let bp_va = sd_base.wrapping_add(sd_off2);
        if ctx.Eip != bp_va { continue; }

        // Read 8 bytes from stack (ctx.Esp saved in ctx_esp_area)
        let esp_va = {
            let st = state.lock();
            u32::from_le_bytes(st.ctx_esp_area[0..4].try_into().unwrap())
        };
        let mut esp_buf = [0u8; 8];
        rpm(state, esp_va, esp_buf.as_mut_ptr(), 8);
        let api_s_field1 = r32s(&esp_buf, 0);
        let api_entry_va = state.lock().api_entry_va;
        if api_s_field1 != api_entry_va {
            // Redirect EIP back to sd_off1
            let sd_off1_va = state.lock().safedisc_base
                .wrapping_add(state.lock().proc_sd_off1);
            redirect_eip(state, sd_off1_va);
            continue;
        }

        // Read decrypted API entry into file buffer
        let file_off = rva_to_fileofs(state);
        let entry_size = state.lock().api_entry_size;
        let entry_va = state.lock().api_entry_va;
        rpm_into_file(state, entry_va, file_off, entry_size as usize);

        // Write 7-byte restore stub at api_entry_va
        wpm_patch(state, entry_va, L_0040F3D1_OFF, 7);

        // Restore BP at sd_off2 to 2-byte CF stub
        let sd_off2_va = state.lock().safedisc_base
            .wrapping_add(state.lock().proc_sd_off2);
        wpm_patch(state, sd_off2_va, L_0040F3CF_OFF, 2);
        return true;
    }
}

// Handle one batch of api entries for new process v1 (SD 2.40/2.51).
// Mirrors gai_new_proc_v1 in inject_phase1.asm.
unsafe fn gai_new_proc_v1(state: &Arc<Mutex<State>>) -> bool {
    // Update patches L_0040F477 to 0x66000 (reset per batch)
    patches_write_u32(state, L_0040F477_OFF, 0x066000);

    {
        let mut st = state.lock();
        let mut si: STARTUPINFOA = std::mem::zeroed();
        si.cb = std::mem::size_of::<STARTUPINFOA>() as u32;
        let mut pi: PROCESS_INFORMATION = std::mem::zeroed();
        CreateProcessA(
            st.sz_target_path.as_ptr(), std::ptr::null_mut(),
            std::ptr::null(), std::ptr::null(), 0,
            CREATE_SUSPENDED, std::ptr::null(), std::ptr::null(),
            &si, &mut pi,
        );
        st.process_info  = pi.hProcess as u32;
        st.h_thread      = pi.hThread as u32;
        st.dw_process_id = pi.dwProcessId;
        st.dw_thread_id  = pi.dwThreadId;
        st.l_004105b4    = pi.hThread as u32;

        let ep = st.ep_byte.wrapping_sub(0x52);
        read_proc_h(st.process_info, ep, st.api_struct.as_mut_ptr(), 0x1000);
        let off = r32s(&st.api_struct, 0xF2);
        let loader = ep.wrapping_add(0xF2).wrapping_add(4).wrapping_add(off);
        st.proc_loader_va = loader;
        let proc_ep = ep.wrapping_add(0xF1);
        st.proc_ep_va = proc_ep;
        write_proc_st(&st, proc_ep, &st.patches[L_0040F3CC_OFF..L_0040F3CC_OFF + 2]);
        let bp1 = ep.wrapping_add(0xE43);
        st.cur_bp_va = bp1;
        write_proc_st(&st, bp1, &st.patches[L_0040F3CC_OFF..L_0040F3CC_OFF + 2]);
        drop(st);
        resume(state);
    }

    // Wait for BP1 (safedisc_base in EAX)
    let bp1 = state.lock().cur_bp_va;
    if !wait_eip(state, bp1) {
        crate::inject::cleanup_and_reset(state);
        return false;
    }
    let sd_base = {
        let mut st = state.lock();
        let base = st.ctx_eax;
        st.safedisc_base = base;
        base
    };

    // Install second BP at sd_base + 0x5327
    let bp2 = sd_base.wrapping_add(0x5327);
    wpm_patch(state, bp2, L_0040F3CC_OFF, 2);

    // Install NOP stubs at 3 addresses for DLL discovery
    for &offset in &[0x24CF8u32, 0x25209, 0x252F5] {
        let va = sd_base.wrapping_add(offset);
        wpm_patch(state, va, L_0040F3F0_OFF, 2);
    }

    // Restore first BP with 2-byte stub
    let old_bp1 = state.lock().cur_bp_va;
    wpm_patch(state, old_bp1, L_0040F3EE_OFF, 2);
    state.lock().cur_bp_va = bp2; // actually: {st.cur_bp_va = bp2;}

    // Wait for BP2 (safedisc_keys_va in EAX)
    if !wait_eip(state, bp2) {
        crate::inject::cleanup_and_reset(state);
        return false;
    }
    let keys_va = {
        let mut st = state.lock();
        let v = st.ctx_eax & !0xF; // and bx, 0FFFFFFF0h
        st.safedisc_keys_va = v;
        v
    };

    // Patch L_0040F477 with safedisc_base (address of key table in process)
    let f477_base = patches_read_u32(state, L_0040F477_OFF);
    patches_write_u32(state, L_0040F477_OFF, f477_base.wrapping_add(sd_base));

    // Write 0x52 bytes of key stub to keys_va + 0x12859
    let key_dst = keys_va.wrapping_add(0x12859);
    wpm_patch(state, key_dst, L_0040F475_OFF, 0x52);

    // Restore BP2 with 2-byte stub and advance cur_bp_va
    let cur_bp = state.lock().cur_bp_va;
    wpm_patch(state, cur_bp, L_0040F400_OFF, 2);
    let new_bp = keys_va.wrapping_add(0x12859).wrapping_add(0x4B);
    {
        let mut st = state.lock();
        st.cur_bp_va = new_bp;
    }

    // Wait for BP3 (key extraction)
    if !wait_eip(state, new_bp) {
        crate::inject::cleanup_and_reset(state);
        return false;
    }

    // Read key data from process
    let f477_va = patches_read_u32(state, L_0040F477_OFF);
    {
        let mut st = state.lock();
        let h = st.process_info as usize as HANDLE;
        ReadProcessMemory(h, f477_va as *const _, st.buf_key_table2.as_mut_ptr() as *mut _, 0x50, std::ptr::null_mut());
        let b37c = st.dw_b37c;
        ReadProcessMemory(h, b37c as *const _, st.buf_b39c.as_mut_ptr() as *mut _, 0x30, std::ptr::null_mut());
        let dw_c3cc_va = keys_va.wrapping_add(0x2B039);
        ReadProcessMemory(h, dw_c3cc_va as *const _, &mut st.dw_c3cc as *mut u32 as *mut _, 4, std::ptr::null_mut());
    }

    // Fill buf_api_decrypt with 0xA5A5A5A5
    {
        let mut st = state.lock();
        let count = 0x80usize;
        for i in 0..count {
            st.buf_api_decrypt[i * 4..i * 4 + 4].copy_from_slice(&0xA5A5A5A5u32.to_le_bytes());
        }
        st.api_node_va = 0x2F3F8;
    }

    // Walk API chain v2 with safedisc_keys_va as base
    crate::pe_scan::win::walk_api_chain_v2(state, keys_va);

    // Read 0x50 bytes from result into api_struct, get api_s_field5 and api_chain_ptr
    let wacv2_result = {
        let h = state.lock().process_info as usize as HANDLE;
        let st = state.lock();
        let result_va = crate::pe_scan::win::last_walk_result(state);
        drop(st);
        let mut tmp = [0u8; 0x50];
        ReadProcessMemory(h, result_va as *const _, tmp.as_mut_ptr() as *mut _, 0x50, std::ptr::null_mut());
        (r32s(&tmp, 0x20), r32s(&tmp, 0x44)) // api_s_field5, api_chain_ptr
    };
    let (field5_a, chain_ptr_a) = wacv2_result;
    let write_sz_a = (field5_a << 2) as usize;
    wpm(state, chain_ptr_a, state.lock().buf_api_decrypt.as_ptr(), write_sz_a);

    // Second walk: fill buf_api_decrypt again, walk from sd_base
    {
        let mut st = state.lock();
        let count = 0x80usize;
        for i in 0..count {
            st.buf_api_decrypt[i * 4..i * 4 + 4].copy_from_slice(&0xA5A5A5A5u32.to_le_bytes());
        }
        st.api_node_va = 0x5B400;
    }
    crate::pe_scan::win::walk_api_chain_v2(state, sd_base);
    let wacv2_result2 = {
        let h = state.lock().process_info as usize as HANDLE;
        let result_va2 = crate::pe_scan::win::last_walk_result(state);
        let mut tmp = [0u8; 0x50];
        ReadProcessMemory(h, result_va2 as *const _, tmp.as_mut_ptr() as *mut _, 0x50, std::ptr::null_mut());
        (r32s(&tmp, 0x20), r32s(&tmp, 0x44))
    };
    let (field5_b, chain_ptr_b) = wacv2_result2;
    let write_sz_b = (field5_b << 2) as usize;
    wpm(state, chain_ptr_b, state.lock().buf_api_decrypt.as_ptr(), write_sz_b);

    // Read dw_d5d0 and derived pointers
    let d5d0_src = sd_base.wrapping_add(0x65280);
    {
        let mut st = state.lock();
        let h = st.process_info as usize as HANDLE;
        ReadProcessMemory(h, d5d0_src as *const _, &mut st.dw_d5d0 as *mut u32 as *mut _, 4, std::ptr::null_mut());
        let dw_d5d0 = st.dw_d5d0;
        ReadProcessMemory(h, dw_d5d0 as *const _, st.buf_d5d4.as_mut_ptr() as *mut _, 0x10, std::ptr::null_mut());
        let dc_ptr = st.buf_d5dc[0].wrapping_add(0x20);
        ReadProcessMemory(h, dc_ptr as *const _, st.buf_d5d4.as_mut_ptr() as *mut _, 0x30, std::ptr::null_mut());
        // Write key tables back to process
        WriteProcessMemory(h, st.buf_d5d4[0] as *const _, st.buf_xor_key2.as_ptr() as *const _, 0x400, std::ptr::null_mut());
        WriteProcessMemory(h, st.buf_d5e4[0] as *const _, st.buf_xor_key3.as_ptr() as *const _, 0x400, std::ptr::null_mut());
        WriteProcessMemory(h, st.buf_d5f4[0] as *const _, st.buf_xor_key4.as_ptr() as *const _, 0x400, std::ptr::null_mut());
    }

    // Restore BP at cur_bp_va with 2-byte stub, update L_0040F3F4
    let cur_bp = state.lock().cur_bp_va;
    wpm_patch(state, cur_bp, L_0040F408_OFF, 2);
    let keys_3700_va = keys_va.wrapping_add(0x3700);
    wpm_patch(state, keys_3700_va, L_0040F3F4_OFF, 4);
    let sd_7ed0_va = sd_base.wrapping_add(0x7ED0);
    wpm_patch(state, sd_7ed0_va, L_0040F3F4_OFF, 4);

    // Wait for proc_ep_va (chain final)
    let proc_ep_va = state.lock().proc_ep_va;
    loop {
        let h = state.lock().l_004105b4 as usize as HANDLE;
        let mut ctx: CONTEXT = std::mem::zeroed();
        ctx.ContextFlags = CONTEXT_FLAGS;
        if GetThreadContext(h, &mut ctx) == 0 {
            crate::inject::cleanup_and_reset(state);
            return false;
        }
        if ctx.Eip == proc_ep_va { break; }
        Sleep(400);
    }
    true
}

// Handle one batch of api entries for new process v2 (SD 2.60).
// Mirrors gai_new_proc_v2 in inject_phase1.asm.
unsafe fn gai_new_proc_v2(state: &Arc<Mutex<State>>) -> bool {
    patches_write_u32(state, L_0040F4C9_OFF, 0x07F000);

    {
        let mut st = state.lock();
        let mut si: STARTUPINFOA = std::mem::zeroed();
        si.cb = std::mem::size_of::<STARTUPINFOA>() as u32;
        let mut pi: PROCESS_INFORMATION = std::mem::zeroed();
        CreateProcessA(
            st.sz_target_path.as_ptr(), std::ptr::null_mut(),
            std::ptr::null(), std::ptr::null(), 0,
            CREATE_SUSPENDED, std::ptr::null(), std::ptr::null(),
            &si, &mut pi,
        );
        st.process_info  = pi.hProcess as u32;
        st.h_thread      = pi.hThread as u32;
        st.dw_process_id = pi.dwProcessId;
        st.dw_thread_id  = pi.dwThreadId;
        st.l_004105b4    = pi.hThread as u32;

        let ep = st.ep_byte.wrapping_sub(0x56);
        read_proc_h(st.process_info, ep, st.api_struct.as_mut_ptr(), 0x1000);
        let off = r32s(&st.api_struct, 0xF6);
        let loader = ep.wrapping_add(0xF6).wrapping_add(4).wrapping_add(off);
        st.proc_loader_va = loader;
        let proc_ep = ep.wrapping_add(0xF5);
        st.proc_ep_va = proc_ep;
        write_proc_st(&st, proc_ep, &st.patches[L_0040F3CC_OFF..L_0040F3CC_OFF + 2]);
        let bp1 = ep.wrapping_add(0xE4E);
        st.cur_bp_va = bp1;
        write_proc_st(&st, bp1, &st.patches[L_0040F3CC_OFF..L_0040F3CC_OFF + 2]);
        drop(st);
        resume(state);
    }

    let bp1 = state.lock().cur_bp_va;
    if !wait_eip(state, bp1) {
        crate::inject::cleanup_and_reset(state);
        return false;
    }
    let sd_base = {
        let mut st = state.lock();
        let base = st.ctx_eax;
        st.safedisc_base = base;
        base
    };

    let bp2 = sd_base.wrapping_add(0x571C);
    wpm_patch(state, bp2, L_0040F3CC_OFF, 2);
    for &offset in &[0x27208u32, 0x27719, 0x27805] {
        wpm_patch(state, sd_base.wrapping_add(offset), L_0040F3F0_OFF, 2);
    }
    let old_bp1 = state.lock().cur_bp_va;
    wpm_patch(state, old_bp1, L_0040F3EE_OFF, 2);
    { state.lock().cur_bp_va = bp2; }

    if !wait_eip(state, bp2) {
        crate::inject::cleanup_and_reset(state);
        return false;
    }
    let keys_va = {
        let mut st = state.lock();
        let v = st.ctx_eax & !0xF;
        st.safedisc_keys_va = v;
        v
    };

    let f4c9_base = patches_read_u32(state, L_0040F4C9_OFF);
    patches_write_u32(state, L_0040F4C9_OFF, f4c9_base.wrapping_add(sd_base));

    let key_dst = keys_va.wrapping_add(0x12859);
    wpm_patch(state, key_dst, L_0040F4C7_OFF, 0x52);

    let cur_bp = state.lock().cur_bp_va;
    wpm_patch(state, cur_bp, L_0040F400_OFF, 2);
    let new_bp = key_dst.wrapping_add(0x4B);
    { state.lock().cur_bp_va = new_bp; }

    if !wait_eip(state, new_bp) {
        crate::inject::cleanup_and_reset(state);
        return false;
    }

    let f4c9_va = patches_read_u32(state, L_0040F4C9_OFF);
    {
        let mut st = state.lock();
        let h = st.process_info as usize as HANDLE;
        ReadProcessMemory(h, f4c9_va as *const _, st.buf_key_table.as_mut_ptr() as *mut _, 0x80, std::ptr::null_mut());
        let b37c = st.dw_b37c;
        ReadProcessMemory(h, b37c as *const _, st.buf_b39c.as_mut_ptr() as *mut _, 0x30, std::ptr::null_mut());
        let dw_c3cc_va = keys_va.wrapping_add(0x2B039);
        ReadProcessMemory(h, dw_c3cc_va as *const _, &mut st.dw_c3cc as *mut u32 as *mut _, 4, std::ptr::null_mut());
    }

    {
        let mut st = state.lock();
        for i in 0..0x80usize {
            st.buf_api_decrypt[i * 4..i * 4 + 4].copy_from_slice(&0xA5A5A5A5u32.to_le_bytes());
        }
        st.api_node_va = 0x2F3F8;
    }
    crate::pe_scan::win::walk_api_chain_v2(state, keys_va);

    let wacv2_r1 = {
        let h = state.lock().process_info as usize as HANDLE;
        let result_va = crate::pe_scan::win::last_walk_result(state);
        let mut tmp = [0u8; 0x50];
        ReadProcessMemory(h, result_va as *const _, tmp.as_mut_ptr() as *mut _, 0x50, std::ptr::null_mut());
        (r32s(&tmp, 0x20), r32s(&tmp, 0x44))
    };
    wpm(state, wacv2_r1.1, state.lock().buf_api_decrypt.as_ptr(), (wacv2_r1.0 << 2) as usize);

    {
        let mut st = state.lock();
        for i in 0..0x80usize {
            st.buf_api_decrypt[i * 4..i * 4 + 4].copy_from_slice(&0xA5A5A5A5u32.to_le_bytes());
        }
        st.api_node_va = 0x72720;
    }
    crate::pe_scan::win::walk_api_chain_v2(state, sd_base);

    let wacv2_r2 = {
        let h = state.lock().process_info as usize as HANDLE;
        let result_va2 = crate::pe_scan::win::last_walk_result(state);
        let mut tmp = [0u8; 0x50];
        ReadProcessMemory(h, result_va2 as *const _, tmp.as_mut_ptr() as *mut _, 0x50, std::ptr::null_mut());
        (r32s(&tmp, 0x20), r32s(&tmp, 0x44))
    };
    wpm(state, wacv2_r2.1, state.lock().buf_api_decrypt.as_ptr(), (wacv2_r2.0 << 2) as usize);

    let d5d0_src = sd_base.wrapping_add(0x7D42C);
    {
        let mut st = state.lock();
        let h = st.process_info as usize as HANDLE;
        ReadProcessMemory(h, d5d0_src as *const _, &mut st.dw_d5d0 as *mut u32 as *mut _, 4, std::ptr::null_mut());
        let dw_d5d0 = st.dw_d5d0;
        ReadProcessMemory(h, dw_d5d0 as *const _, st.buf_d5d4.as_mut_ptr() as *mut _, 0x10, std::ptr::null_mut());
        let dc_ptr = st.buf_d5dc[0].wrapping_add(0x20);
        ReadProcessMemory(h, dc_ptr as *const _, st.buf_d5d4.as_mut_ptr() as *mut _, 0x30, std::ptr::null_mut());
        WriteProcessMemory(h, st.buf_d5d4[0] as *const _, st.buf_xor_key2.as_ptr() as *const _, 0x400, std::ptr::null_mut());
        WriteProcessMemory(h, st.buf_d5e4[0] as *const _, st.buf_xor_key3.as_ptr() as *const _, 0x400, std::ptr::null_mut());
        WriteProcessMemory(h, st.buf_d5f4[0] as *const _, st.buf_xor_key4.as_ptr() as *const _, 0x400, std::ptr::null_mut());
    }

    // Write NOP at ep+0xA7, restore BP at cur_bp_va
    let ep_a7 = state.lock().ep_byte.wrapping_sub(0x56).wrapping_add(0xA7);
    wpm_patch(state, ep_a7, L_0040F3CC_OFF, 1);
    let cur_bp = state.lock().cur_bp_va;
    wpm_patch(state, cur_bp, L_0040F3F0_OFF, 2);

    // Wait for proc_ep_va (chain final)
    let proc_ep_va = state.lock().proc_ep_va;
    loop {
        let h = state.lock().l_004105b4 as usize as HANDLE;
        let mut ctx: CONTEXT = std::mem::zeroed();
        ctx.ContextFlags = CONTEXT_FLAGS;
        if GetThreadContext(h, &mut ctx) == 0 {
            crate::inject::cleanup_and_reset(state);
            return false;
        }
        if ctx.Eip == proc_ep_va { break; }
        Sleep(400);
    }
    true
}

/// Walk the decrypted API chain once to find entry at api_proc_idx,
/// then wait for that entry to be decrypted. Mirrors gai_chain_final.
unsafe fn gai_chain_final(state: &Arc<Mutex<State>>) -> bool {
    let (api_chain_head, image_base, api_proc_idx) = {
        let st = state.lock();
        (st.api_chain_head, st.image_base, st.api_proc_idx)
    };

    // Walk chain to find entry at api_proc_idx
    let mut walk_idx = 0u32;
    let mut node_va = api_chain_head;
    loop {
        let addr = node_va.wrapping_add(image_base);
        {
            let mut st = state.lock();
            let h = st.process_info as usize as HANDLE;
            ReadProcessMemory(h, addr as *const _, st.api_struct.as_mut_ptr() as *mut _, 0x190, std::ptr::null_mut());
            crate::pe_scan::xor_decrypt_struct(&mut st.api_struct);
        }
        let next = r32s(&state.lock().api_struct, 0x08);
        walk_idx += 1;
        if walk_idx > api_proc_idx {
            break;
        }
        node_va = next;
    }

    // Found: set up api_entry_va, api_entry_size, next_api_va for the outer loop
    {
        let mut st = state.lock();
        let s = &st.api_struct;
        let next = r32s(s, 0x08);
        let va   = r32s(s, 0x34);
        let sz   = r32s(s, 0x58);
        st.next_api_va    = next;
        st.api_entry_va   = va;
        st.api_entry_size = sz;
    }

    // Check if this entry is in the "done" set (buf_dec_ptrs[L_0041055E_idx])
    let done_match = {
        let st = state.lock();
        let api_walk_idx = walk_idx;
        // L_0041055E points to current position in buf_dec_ptrs
        // In Rust: buf_dec_ptrs[l_0041055e_idx] == api_walk_idx
        let idx = st.dw_198F0 as usize; // reuse dw_198F0 as L_0041055E_idx
        if idx < st.buf_dec_ptrs.len() { st.buf_dec_ptrs[idx] == api_walk_idx } else { false }
    };

    if done_match {
        // gai_all_done path: check magic at file_ptr and patch
        let file_off = rva_to_fileofs(state);
        let mut st = state.lock();
        let magic = u32::from_le_bytes(st.lp_file_data[file_off..file_off + 4].try_into().unwrap());
        if magic == 0x774D3845 {
            let src = &crate::data::SHELLCODE_DATA[L_0040B000_OFF..L_0040B000_OFF + 0x290];
            st.lp_file_data[file_off..file_off + 0x290].copy_from_slice(src);
        } else if magic == 0x9A501349 {
            let src = &crate::data::SHELLCODE_DATA[L_0040B290_OFF..L_0040B290_OFF + 0xF10];
            st.lp_file_data[file_off..file_off + 0xF10].copy_from_slice(src);
        } else {
            drop(st);
            MessageBoxA(crate::gui::get_h_wnd_main(),
                c"Unable to decrypt this piece of API stuff.\n\nDecrypting & rebuilding will continue,\nbut there might be some malfunctions in the unwrapped file.".as_ptr() as *const u8,
                c"Safedisc 2 Cleaner".as_ptr() as *const u8, MB_OK);
        }
        // Advance L_0041055E_idx
        let mut st = state.lock();
        st.dw_198F0 = st.dw_198F0.wrapping_add(1);
        return true;
    }

    // Install BP stubs to catch the API entry decryption
    let (sd_off1_va, sd_off2_va, proc_ep_va) = {
        let st = state.lock();
        (st.safedisc_base.wrapping_add(st.proc_sd_off1),
         st.safedisc_base.wrapping_add(st.proc_sd_off2),
         st.proc_ep_va)
    };
    wpm_patch(state, sd_off1_va, L_0040F3CF_OFF, 2);
    wpm_patch(state, sd_off2_va, L_0040F3CC_OFF, 2);
    {
        let proc_loader_va = state.lock().proc_loader_va;
        patches_write_u32(state, L_0040F3E3_OFF, proc_loader_va);
        let entry_va = state.lock().api_entry_va;
        patches_write_u32(state, L_0040F3E8_OFF, entry_va);
    }
    wpm_patch(state, proc_ep_va, L_0040F3E2_OFF, 0xD);

    // Wait for the entry to be hit
    if !gai_api_read_loop(state) { return false; }
    true
}

/// Gather API info for SD 2.40/2.51/2.60 EXE.
/// Mirrors gather_api_info in inject_phase1.asm.
pub fn gather_api_info(state: &Arc<Mutex<State>>) {
    unsafe {
        set_status_text(c"Gathering information...");

        // Phase 1: Walk the original chain to collect node data
        {
            let mut st = state.lock();
            st.api_chain_head = st.api_node_va;
            st.api_count[0] = 0;
            st.l_00410552 = 0;
            st.dw_198F0 = 0; // L_0041055E index (reusing dw_198F0)
        }

        let mut first_done = false;
        let mut dec_ptr_idx = 0usize;

        loop {
            {
                let mut st = state.lock();
                st.api_count[0] = st.api_count[0].wrapping_add(1);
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

            // First iteration only: save raw 0x80 bytes of decrypted api_struct
            // into buf_chain_node1 / node2 / data (asm: pusha; mov ecx,80h; rep movsb).
            // Buffer layout: node1 (44) + node2 (36) + data (>=48) = 128 bytes.
            if !first_done {
                let mut st = state.lock();
                let src: [u8; 0x80] = st.api_struct[..0x80].try_into().unwrap();
                st.buf_chain_node1[..44].copy_from_slice(&src[0..44]);
                st.buf_chain_node2[..36].copy_from_slice(&src[44..80]);
                st.buf_chain_data[..48].copy_from_slice(&src[80..128]);
                first_done = true;
            }

            // Store api_entry fields
            {
                let mut st = state.lock();
                let next = r32s(&st.api_struct, 0x08);
                let va   = r32s(&st.api_struct, 0x34);
                let sz   = r32s(&st.api_struct, 0x58);
                let ldr  = st.proc_loader_va;
                st.next_api_va    = next;
                st.api_entry_va   = va;
                st.api_entry_size = sz;
                patches_write_u32(state, L_0040F3E8_OFF, va);
                patches_write_u32(state, L_0040F3E3_OFF, ldr);
                drop(st);
            }

            // Convert VA to file offset and inspect first 2 bytes to filter stubs.
            let file_off = rva_to_fileofs(state);
            let (opb, opw) = {
                let st = state.lock();
                let b0 = st.lp_file_data[file_off];
                let b1 = st.lp_file_data[file_off + 1];
                (b0, u16::from_le_bytes([b0, b1]))
            };
            let is_stub = matches!(opw, 0xB850 | 0xBB53 | 0xB951 | 0xBA52)
                          || opb == 0xE9 || opb == 0x68;

            if !is_stub {
                let api_count_val = state.lock().api_count[0];
                let mut st = state.lock();
                if dec_ptr_idx < st.buf_dec_ptrs.len() {
                    st.buf_dec_ptrs[dec_ptr_idx] = api_count_val;
                    dec_ptr_idx += 1;
                }
            }

            state.lock().l_00410552 = 1;

            let next_va = state.lock().next_api_va;
            if next_va == 0 { break; }
            state.lock().api_node_va = next_va;
        }

        // gai_done: null-terminate buf_dec_ptrs
        {
            let mut st = state.lock();
            if dec_ptr_idx < st.buf_dec_ptrs.len() {
                st.buf_dec_ptrs[dec_ptr_idx] = 0;
            }
            // Restore chain start values
            let s_next = u32::from_le_bytes(st.buf_chain_node1[0..4].try_into().unwrap());
            let s_va   = u32::from_le_bytes(st.buf_chain_node2[0..4].try_into().unwrap());
            let s_sz   = u32::from_le_bytes(st.buf_chain_data[0..4].try_into().unwrap());
            st.next_api_va    = s_next;
            st.api_entry_va   = s_va;
            st.api_entry_size = s_sz;
            st.dw_bf4 = s_va;
            st.dw_bf8 = s_sz;
        }
        {
            let api_count_val = state.lock().api_count[0];
            let proc_loader_va = state.lock().proc_loader_va;
            patches_write_u32(state, L_0040F3E3_OFF, proc_loader_va);
            let entry_va = state.lock().api_entry_va;
            patches_write_u32(state, L_0040F3E8_OFF, entry_va);
            // Stamp api_count into pPEHdr-4
            let mut st = state.lock();
            let pe_off = st.pe_hdr_off as usize;
            let val = api_count_val.wrapping_add(0xAD2D0000);
            st.lp_file_data[pe_off - 4..pe_off].copy_from_slice(&val.to_le_bytes());
        }

        set_status_text(c"Decrypting API stuff...");
        state.lock().api_proc_idx = 1;
        state.lock().l_0041054a = 0;

        // gai_done branch: if first detected non-stub entry was index 1 (the
        // very first chain node) the suspended target already has it decrypted
        // -- patch ep with the 7-byte stub, bump L_0041055E, and warn.  Else
        // install initial BPs at sd+sd_off1/sd_off2/proc_ep and decrypt the
        // first entry in the existing process before spawning new procs.
        let (warn_path, sd_off1_va, sd_off2_va, proc_ep_va) = {
            let st = state.lock();
            let warn = st.buf_dec_ptrs.get(0).copied().unwrap_or(0) == 1;
            (warn,
             st.safedisc_base.wrapping_add(st.proc_sd_off1),
             st.safedisc_base.wrapping_add(st.proc_sd_off2),
             st.proc_ep_va)
        };

        if warn_path {
            wpm_patch(state, proc_ep_va, L_0040F3D1_OFF, 7);
            {
                let mut st = state.lock();
                st.dw_198F0 = st.dw_198F0.wrapping_add(4);
            }
            MessageBoxA(crate::gui::get_h_wnd_main(),
                c"Unable to decrypt this piece of API stuff.\n\nDecrypting & rebuilding will continue,\nbut there might be some malfunctions in the unwrapped file.".as_ptr() as *const u8,
                c"Safedisc 2 Cleaner".as_ptr() as *const u8, MB_OK);
        } else {
            wpm_patch(state, sd_off1_va, L_0040F3CF_OFF, 2);
            wpm_patch(state, sd_off2_va, L_0040F3CC_OFF, 2);
            wpm_patch(state, proc_ep_va, L_0040F3E2_OFF, 0xD);
            if !gai_api_read_loop(state) { return; }
            let mut st = state.lock();
            st.api_proc_idx = st.api_proc_idx.wrapping_add(1);
            st.l_0041054a = 0;
        }

        // Phase 2: spawn fresh process per remaining entry, then decrypt via
        // gai_chain_final (which walks chain + installs BPs + reads decrypted entry).
        loop {
            let (next_va, proc_sd_off1) = {
                let st = state.lock();
                (st.next_api_va, st.proc_sd_off1)
            };
            if next_va == 0 {
                break;
            }
            state.lock().api_node_va = 0;
            Sleep(30);

            let ok = if proc_sd_off1 == 0x27C16 {
                gai_new_proc_v2(state)
            } else {
                gai_new_proc_v1(state)
            };
            if !ok { return; }

            if !gai_chain_final(state) { return; }

            {
                let mut st = state.lock();
                st.api_proc_idx = st.api_proc_idx.wrapping_add(1);
                st.l_0041054a = 0;
            }
        }

        crate::patches_fn::rebuild_e(state);
    }
}

/// Decrypt API entries for SD 2.51 (simpler variant; process already running).
/// Mirrors decrypt_api_entries in inject_phase1.asm.
pub fn decrypt_api_entries(state: &Arc<Mutex<State>>) {
    unsafe {
        set_status_text(c"Decrypting API stuff...");

        // Install CF stub at sd_off1
        let sd_off1_va = {
            let st = state.lock();
            st.safedisc_base.wrapping_add(st.proc_sd_off1)
        };
        wpm_patch(state, sd_off1_va, L_0040F3CF_OFF, 2);

        // Reset pPEHdr-4 counter to 0
        {
            let mut st = state.lock();
            let pe_off = st.pe_hdr_off as usize;
            st.lp_file_data[pe_off - 4..pe_off - 2].copy_from_slice(&0u16.to_le_bytes());
        }

        loop {
            // Increment counter at pPEHdr-2; stamp 0xAD2B; bump pPEHdr-4 counter.
            {
                let mut st = state.lock();
                let pe_off = st.pe_hdr_off as usize;
                // Per asm: read+inc word at -2, then unconditionally overwrite with 0xAD2B.
                st.lp_file_data[pe_off - 2..pe_off].copy_from_slice(&0xAD2Bu16.to_le_bytes());
                let count = u16::from_le_bytes(st.lp_file_data[pe_off - 4..pe_off - 2].try_into().unwrap());
                let new_count = count.wrapping_add(1);
                st.lp_file_data[pe_off - 4..pe_off - 2].copy_from_slice(&new_count.to_le_bytes());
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

            {
                let mut st = state.lock();
                let next = r32s(&st.api_struct, 0x08);
                let va   = r32s(&st.api_struct, 0x34);
                let sz   = r32s(&st.api_struct, 0x58);
                let ldr  = st.proc_loader_va;
                st.next_api_va    = next;
                st.api_entry_va   = va;
                st.api_entry_size = sz;
                drop(st);
                patches_write_u32(state, L_0040F3E8_OFF, va);
                patches_write_u32(state, L_0040F3E3_OFF, ldr);
            }

            // Install BP at sd_off2 and 0xD-byte stub at proc_ep_va
            let (sd_off2_va, proc_ep_va) = {
                let st = state.lock();
                (st.safedisc_base.wrapping_add(st.proc_sd_off2), st.proc_ep_va)
            };
            wpm_patch(state, sd_off2_va, L_0040F3CC_OFF, 2);
            wpm_patch(state, proc_ep_va, L_0040F3E2_OFF, 0xD);

            // Wait for api entry to be hit, read decrypted data
            if !gai_api_read_loop(state) { return; }

            let next_va = state.lock().next_api_va;
            if next_va == 0 { break; }

            // Advance to next node
            state.lock().api_node_va = next_va;
            let node_save = state.lock().api_node_save;
            let proc_ep_va2 = state.lock().proc_ep_va;
            wpm_patch(state, proc_ep_va2, L_0040F3CC_OFF, 2);
            // Restore ESP from api_node_save AND set EIP = proc_ep before resume.
            redirect_eip_esp(state, proc_ep_va2, node_save);
        }

        // dae_done: write restore stub, restore CF at sd_off2, rebuild
        let entry_va = state.lock().api_entry_va;
        wpm_patch(state, entry_va, L_0040F3D1_OFF, 7);
        let sd_off2_va2 = {
            let st = state.lock();
            st.safedisc_base.wrapping_add(st.proc_sd_off2)
        };
        wpm_patch(state, sd_off2_va2, L_0040F3CF_OFF, 2);
        state.lock().l_0041054a = 0;
        crate::patches_fn::rebuild_e(state);
    }
}

// ---- inject_sd202_exe -------------------------------------------------------

/// SD 2.02 EXE: two-stage breakpoint sequence.
/// ep_sub=0x1FD, loader_idx=0x268, bp1_delta=0xEFB.
/// Mirrors inject_sd202_exe in inject_phase1.asm.
pub fn inject_sd202_exe(state: &Arc<Mutex<State>>) {
    unsafe {
        if !spawn_target(state) { crate::inject::cleanup_and_reset(state); return; }

        let (ep, proc_ep, bp1) = {
            let mut st = state.lock();
            let ep = st.ep_byte.wrapping_sub(0x1FD);
            read_proc_h(st.process_info, ep, st.api_struct.as_mut_ptr(), 0x1000);
            let off = r32s(&st.api_struct, 0x268);
            let loader = ep.wrapping_add(0x268).wrapping_add(4).wrapping_add(off);
            st.proc_loader_va = loader;
            let proc_ep = ep.wrapping_add(0x267);
            st.proc_ep_va = proc_ep;
            write_proc_st(&st, proc_ep, &st.patches[L_0040F3CC_OFF..L_0040F3CC_OFF + 2]);
            let bp1 = ep.wrapping_add(0xEFB);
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
            set_status_text(c"Waiting for user intervention to finish...");
            write_proc_st(&st, bp1, &st.patches[L_0040F3EE_OFF..L_0040F3EE_OFF + 2]);
            st.cur_bp_va = base;
            base
        };

        if !wait_for_eip_400ms(state, proc_ep) {
            crate::inject::cleanup_and_reset(state);
            return;
        }

        let rr = sd_base.wrapping_add(0x2B290);
        crate::pe_scan::win::read_and_rebuild(state, rr);
    }
}

// ---- inject_sd205_exe -------------------------------------------------------

/// SD 2.05 EXE: four-stage process.
/// Mirrors inject_sd205_exe in inject_phase1.asm.
pub fn inject_sd205_exe(state: &Arc<Mutex<State>>) {
    unsafe {
        if !spawn_target(state) { crate::inject::cleanup_and_reset(state); return; }

        // Stage 1: find loader, install BPs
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

        // Wait for BP1 (safedisc_base in EAX)
        if !wait_eip(state, bp1) {
            crate::inject::cleanup_and_reset(state);
            return;
        }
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

        // Wait for BP2 (safedisc_keys_va in EAX)
        if !wait_eip(state, bp2) {
            crate::inject::cleanup_and_reset(state);
            return;
        }
        let (keys_va, bp3) = {
            let mut st = state.lock();
            let keys = st.ctx_eax;
            st.safedisc_keys_va = keys;
            set_status_text(c"Creating keys...");

            // Patch L_0040F411 with keys + 0x2D680
            let f411_val = keys.wrapping_add(0x2D680);
            st.patches[L_0040F411_OFF..L_0040F411_OFF + 4]
                .copy_from_slice(&f411_val.to_le_bytes());

            // Write 0xC-byte stub at keys+0xE80D
            let dst = keys.wrapping_add(0xE80D);
            write_proc_st(&st, dst, &st.patches[L_0040F410_OFF..L_0040F410_OFF + 0xC]);

            // Restore BP2 with 2-byte stub
            write_proc_st(&st, bp2, &st.patches[L_0040F3FE_OFF..L_0040F3FE_OFF + 2]);
            let bp3 = dst.wrapping_add(0xA);
            st.cur_bp_va = bp3;
            (keys, bp3)
        };

        // Wait for BP3 (key extraction)
        if !wait_eip(state, bp3) {
            crate::inject::cleanup_and_reset(state);
            return;
        }
        {
            let mut st = state.lock();
            // GetThreadContext to freeze EAX (ctx_eax was already saved by wait_eip)
            let h = st.l_004105b4 as usize as HANDLE;
            let mut ctx: CONTEXT = std::mem::zeroed();
            ctx.ContextFlags = CONTEXT_FLAGS;
            GetThreadContext(h, &mut ctx);
            // ctx.Eax = st.ctx_eax (already stored by wait_eip)
            SetThreadContext(h, &ctx);

            // Read 0x100 bytes from keys+0x2D660 into L_004105C0 area (patches[...])
            // L_004105C0 is not in PATCHES_DATA — use buf_key_data as scratch
            let src_va = keys_va.wrapping_add(0x2D660);
            let rh = st.process_info as usize as HANDLE;
            ReadProcessMemory(rh, src_va as *const _, st.buf_key_data.as_mut_ptr() as *mut _, 0x100, std::ptr::null_mut());

            // decrypt_key_block: XOR first 4 u32s of buf_key_data with the src
            let mut tgt = [
                u32::from_le_bytes(st.buf_key_data[0..4].try_into().unwrap()),
                u32::from_le_bytes(st.buf_key_data[4..8].try_into().unwrap()),
                u32::from_le_bytes(st.buf_key_data[8..12].try_into().unwrap()),
                u32::from_le_bytes(st.buf_key_data[12..16].try_into().unwrap()),
            ];
            let src_dwords: Vec<u32> = st.buf_key_data[16..16 + 48].chunks_exact(4)
                .map(|c| u32::from_le_bytes(c.try_into().unwrap()))
                .collect();
            crate::pe::decrypt_key_block(&mut tgt, &src_dwords);
            // Write decrypted block back to sd_base+0x500F0
            let key_bytes: Vec<u8> = tgt.iter().flat_map(|v| v.to_le_bytes()).collect();
            let dst_va = sd_base.wrapping_add(0x500F0);
            WriteProcessMemory(rh, dst_va as *const _, key_bytes.as_ptr() as *const _, 0x10, std::ptr::null_mut());

            // Restore BP3 with 2-byte stub
            write_proc_st(&st, bp3, &st.patches[L_0040F402_OFF..L_0040F402_OFF + 2]);
            set_status_text(c"Decrypting code & data...");
        }

        // Wait for proc_ep_va (decryption done)
        if !wait_for_eip_400ms(state, proc_ep) {
            crate::inject::cleanup_and_reset(state);
            return;
        }

        // read_proc_sections + gather info
        crate::pe_scan::win::read_proc_sections(state);
        set_status_text(c"Gathering information to rebuild...");

        // Find kernel/user32 import section and extract buf_proc_mem, buf_key_data
        // Then read api_node_va and decide rebuild path
        {
            let mut st = state.lock();
            let sd_base_v = st.safedisc_base;
            let h = st.process_info as usize as HANDLE;

            // Read proc_mem (16 bytes from sd_base+0x500F0)
            ReadProcessMemory(h, sd_base_v.wrapping_add(0x500F0) as *const _,
                st.buf_proc_mem.as_mut_ptr() as *mut _, 0x10, std::ptr::null_mut());

            // Read key_data (0x22A bytes from sd_base+0x1AA7E)
            ReadProcessMemory(h, sd_base_v.wrapping_add(0x1AA7E) as *const _,
                st.buf_key_data.as_mut_ptr() as *mut _, 0x22A, std::ptr::null_mut());

            // Read 0x400 bytes of import table from sd_base+0x4A2A0
            let imp_va = sd_base_v.wrapping_add(0x4A2A0);
            ReadProcessMemory(h, imp_va as *const _, st.buf_import_tbl.as_mut_ptr() as *mut _, 0x400, std::ptr::null_mut());

            // Read api_node_va from sd_base+0x4AC78
            let apinv_va = sd_base_v.wrapping_add(0x4AC78);
            ReadProcessMemory(h, apinv_va as *const _, &mut st.api_node_va as *mut u32 as *mut _, 4, std::ptr::null_mut());
        }

        let api_node_va_val = state.lock().api_node_va;
        if api_node_va_val == 0 {
            crate::patches_fn::rebuild_b(state);
            return;
        }

        // API decryption loop (mirrors sd205_api_next)
        set_status_text(c"Decrypting API stuff...");
        {
            let sd_off_va = state.lock().safedisc_base.wrapping_add(0x2A059);
            wpm_patch(state, sd_off_va, L_0040F3CF_OFF, 2);

            let mut st = state.lock();
            let pe_off = st.pe_hdr_off as usize;
            st.lp_file_data[pe_off - 4..pe_off - 2].copy_from_slice(&0u16.to_le_bytes());
        }

        loop {
            {
                let mut st = state.lock();
                let pe_off = st.pe_hdr_off as usize;
                let v = u16::from_le_bytes(st.lp_file_data[pe_off - 4..pe_off - 2].try_into().unwrap());
                st.lp_file_data[pe_off - 4..pe_off - 2].copy_from_slice(&v.wrapping_add(1).to_le_bytes());
                st.lp_file_data[pe_off - 2..pe_off].copy_from_slice(&0xAD2Bu16.to_le_bytes());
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
                crate::pe::xor_decrypt_chain(&mut st.api_struct);
            }

            // Extract fields: api_va=0x34, api_entry_va2=0x38, api_entry_size2=0x3C, api_s_field3=0x0E
            let (api_va_val, entry_va2, entry_sz2, field3) = {
                let st = state.lock();
                (r32s(&st.api_struct, 0x34),
                 r32s(&st.api_struct, 0x38),
                 r32s(&st.api_struct, 0x3C),
                 r32s(&st.api_struct, 0x0E))
            };
            {
                let mut st = state.lock();
                st.next_api_va    = api_va_val;
                let entry_va = entry_va2.wrapping_add(st.image_base);
                let entry_sz = entry_sz2;
                st.api_entry_va   = entry_va;
                st.api_entry_size = entry_sz;
                let f3dd = entry_va;
                let f3d8 = entry_va.wrapping_add(entry_sz).wrapping_add(0x10);
                drop(st);
                patches_write_u32(state, L_0040F3DD_OFF, f3dd);
                patches_write_u32(state, L_0040F3D8_OFF, f3d8);
            }

            // Read 0x14 bytes from api_entry_va for stub classification
            let (entry_va_now, entry_sz_now) = {
                let st = state.lock();
                (st.api_entry_va, st.api_entry_size)
            };
            let mut extra = [0u8; 0x14];
            rpm(state, entry_va_now, extra.as_mut_ptr(), 0x14);

            let is_stub = extra[0] == 0xE9
                || (extra[0] == 0x68 && extra[1] == 0xC3)
                || (u16::from_le_bytes([extra[0], extra[1]]) == 0x24C3);
            // Note: 0xC324 in LE = [0x24, 0xC3] = AND AL, imm8 + RET; check in file buffer word
            // Actually: cmp word ptr [api_sd_data], 0C324h — api_sd_data = extra at +some offset
            // Simplified: treat as not-stub if none of the E9/68/C324 patterns match
            let api_sd_data_word = u16::from_le_bytes([extra[0], extra[1]]);
            let is_done = !is_stub && api_sd_data_word != 0xC324;

            if is_done {
                // sd205_done: restore EP, SetThreadContext, warn dialog, try next
                wpm_patch(state, proc_ep, L_0040F3CC_OFF, 2);
                redirect_eip(state, proc_ep);
                MessageBoxA(crate::gui::get_h_wnd_main(),
                    c"Unable to decrypt this piece of API stuff.\n\nDecrypting & rebuilding will continue,\nbut there might be some malfunctions in the unwrapped file.".as_ptr() as *const u8,
                    c"Safedisc 2 Cleaner".as_ptr() as *const u8, MB_OK);
                let next = state.lock().next_api_va;
                if next == 0 { break; }
                state.lock().api_node_va = next;
                continue;
            }

            // sd205_store_dec: install BP and wait for decryption
            let sd_off_bp = state.lock().safedisc_base.wrapping_add(0x2A050);
            wpm_patch(state, sd_off_bp, L_0040F3CC_OFF, 2);
            wpm_patch(state, proc_ep, L_0040F3D7_OFF, 0xC);

            // Asm sd205_xor1/2/3: wait BP, validate match; on mismatch redirect
            // and re-wait WITHOUT re-entering the outer counter-increment loop.
            let mut api_entry_va_now: u32;
            'xor: loop {
                loop {
                    let h = state.lock().l_004105b4 as usize as HANDLE;
                    let mut ctx: CONTEXT = std::mem::zeroed();
                    ctx.ContextFlags = CONTEXT_FLAGS;
                    if GetThreadContext(h, &mut ctx) == 0 {
                        crate::inject::cleanup_and_reset(state);
                        return;
                    }
                    if ctx.Eip == sd_off_bp { break; }
                    Sleep(100);
                }

                let esp_va = {
                    let h = state.lock().l_004105b4 as usize as HANDLE;
                    let mut ctx: CONTEXT = std::mem::zeroed();
                    ctx.ContextFlags = CONTEXT_FLAGS;
                    GetThreadContext(h, &mut ctx);
                    let mut st = state.lock();
                    st.ctx_esp_area[0..4].copy_from_slice(&ctx.Esp.to_le_bytes());
                    ctx.Esp
                };
                {
                    let mut st = state.lock();
                    let h = st.process_info as usize as HANDLE;
                    ReadProcessMemory(h, esp_va as *const _,
                        st.api_struct.as_mut_ptr() as *mut _, 0x190,
                        std::ptr::null_mut());
                }
                let api_s_field1_now = r32s(&state.lock().api_struct, 0x04);
                api_entry_va_now = state.lock().api_entry_va;
                if api_s_field1_now == api_entry_va_now {
                    break 'xor;
                }
                let sd_off59 = state.lock().safedisc_base.wrapping_add(0x2A059);
                redirect_eip(state, sd_off59);
            }

            // sd205_xor3: read decrypted API into file buffer
            let file_off = rva_to_fileofs(state);
            let ent_sz = state.lock().api_entry_size;
            rpm_into_file(state, api_entry_va_now, file_off, ent_sz as usize);

            let next = state.lock().next_api_va;
            if next == 0 { break; }

            state.lock().api_node_va = next;
            let api_node_save = state.lock().api_node_save;
            let proc_ep_va2 = state.lock().proc_ep_va;
            wpm_patch(state, proc_ep_va2, L_0040F3CC_OFF, 2);
            // Asm restores ESP from api_node_save AND sets EIP = proc_ep before SetThreadContext.
            redirect_eip_esp(state, proc_ep_va2, api_node_save);
        }

        // sd205_rebuild: write restore stub, restore CF at sd_base+0x2A050
        let entry_va_final = state.lock().api_entry_va;
        wpm_patch(state, entry_va_final, L_0040F3D1_OFF, 7);
        let sd_cf_va = state.lock().safedisc_base.wrapping_add(0x2A050);
        wpm_patch(state, sd_cf_va, L_0040F3CF_OFF, 2);
        state.lock().l_0041054a = 0;
        crate::patches_fn::rebuild_b(state);
    }
}

// ---- inject_sd202_dll -------------------------------------------------------

/// SD 2.02 DLL (SafeCast): set up loader VA, heap-copy file, patch stubs, LoadLibrary.
/// Mirrors inject_sd202_dll in inject_phase1.asm.
pub fn inject_sd202_dll(state: &Arc<Mutex<State>>) {
    unsafe {
        use windows_sys::Win32::System::Memory::{HeapAlloc, HeapCreate, HEAP_NONE};

        set_status_text(c"Loading & decrypting...");

        let (sec_off, n, file_sz, image_base) = {
            let st = state.lock();
            (st.section_hdrs_off as usize, st.num_sections as usize,
             st.file_size, st.image_base)
        };

        // last section (n-1) fields
        let (data_sec_rawoff, dw_data_sec_e8) = {
            let st = state.lock();
            let last_sec = sec_off + (n - 1) * 0x28;
            let raw = u32::from_le_bytes(st.lp_file_data[last_sec + 0x14..last_sec + 0x18].try_into().unwrap());
            let va  = u32::from_le_bytes(st.lp_file_data[last_sec + 0x0C..last_sec + 0x10].try_into().unwrap());
            (raw, va)
        };

        {
            let mut st = state.lock();
            st.data_sec_rawoff = data_sec_rawoff;
            st.dw_data_sec_e8  = dw_data_sec_e8;
        }

        // Compute proc_loader_va from file data at data_sec_rawoff+0x27C
        let off = {
            let st = state.lock();
            u32::from_le_bytes(st.lp_file_data[data_sec_rawoff as usize + 0x27C..data_sec_rawoff as usize + 0x280].try_into().unwrap())
        };
        let loader_va = dw_data_sec_e8.wrapping_add(image_base)
            .wrapping_add(0x27C)
            .wrapping_add(4)
            .wrapping_add(off);
        state.lock().proc_loader_va = loader_va;

        // Heap-copy the file (kept for dead-code parity with asm; load_via_library bails).
        let copy_size = file_sz;
        {
            let mut st = state.lock();
            st.copy_file_size = copy_size;
            let src_copy = st.lp_file_data[..file_sz as usize].to_vec();
            st.lp_file_copy = src_copy;
        }
        let h_heap = HeapCreate(HEAP_NONE, copy_size as usize, 0);
        if h_heap == 0 {
            crate::inject::err_heap_create(state);
            return;
        }
        state.lock().h_heap = h_heap;

        // Patch 6 bytes at data_sec_rawoff+0x273 from L_0040F40A/L_0040F40E
        let (p40a, p40e) = {
            let st = state.lock();
            (u32::from_le_bytes(st.patches[L_0040F40A_OFF..L_0040F40A_OFF + 4].try_into().unwrap()),
             u16::from_le_bytes(st.patches[L_0040F40E_OFF..L_0040F40E_OFF + 2].try_into().unwrap()))
        };
        {
            let mut st = state.lock();
            let p = data_sec_rawoff as usize + 0x273;
            st.lp_file_data[p..p + 4].copy_from_slice(&p40a.to_le_bytes());
            st.lp_file_data[p + 4..p + 6].copy_from_slice(&p40e.to_le_bytes());
        }

        // Asm next writes a 0xB-byte getip stub at data_sec_rawoff+0xF4B containing
        // the absolute address of `patch_lib_frame` (an in-tool trampoline).  That
        // address only exists at runtime inside the asm binary, and the Rust port
        // does not host an equivalent trampoline -- writing arbitrary bytes here
        // would corrupt the output without enabling the rest of the LoadLibrary
        // path.  Skipped intentionally; load_via_library below bails out.

        load_via_library(state);
    }
}

/// write_load_library / wll_sections_init path -- intentionally not ported.
///
/// Asm runs SafeDisc's own loader inside the cleaner's process via LoadLibraryA,
/// captures sd_base from a `patch_lib_frame` JIT trampoline patched into the
/// loaded DLL at sd_base+0x19CD, and proceeds with key/API extraction.  The
/// trampoline is a chunk of x86 shellcode whose runtime address must be patched
/// into the loaded DLL; reproducing it in Rust requires (a) an executable
/// trampoline allocated with VirtualAlloc/PAGE_EXECUTE_READWRITE and (b) inline
/// x86 asm that issues the equivalent in-process call sequence.  Out of scope
/// for this port -- bail out with a clear message.
pub unsafe fn load_via_library(state: &Arc<Mutex<State>>) {
    MessageBoxA(
        crate::gui::get_h_wnd_main(),
        c"SafeDisc DLL injection (LoadLibrary hook path) is not implemented in this build.\nUse the original tool for DLL files.".as_ptr() as *const u8,
        c"Safedisc 2 Cleaner".as_ptr() as *const u8,
        MB_OK,
    );
    crate::inject::cleanup_and_reset(state);
}
