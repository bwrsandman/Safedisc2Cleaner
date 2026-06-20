#![cfg(windows)]
//! Version-specific EXE injection routines: SD 2.11, 2.30, 2.40, 2.51, 2.60-nocd.

use std::sync::Arc;
use parking_lot::Mutex;

use crate::{data::*, log::set_status_text, proc_ctrl::*, state::State};

// ---- inject_sd211 -----------------------------------------------------------
// SD 2.1.1 EXE: two-stage breakpoint sequence.
// EP stub offset = 0x4A; loader at [ep-0x4A + 0xBA + 4 + api_struct[0xBA]].
pub fn inject_sd211(state: &Arc<Mutex<State>>) {
    unsafe {
        if !spawn_target(state) { crate::inject::cleanup_and_reset(state); return; }
        let (ep_base, proc_ep, proc_loader, bp2) = {
            let mut st = state.lock();
            let ep = st.ep_byte.wrapping_sub(0x4A);
            // Read 0x1000 bytes from ep_base to find loader offset
            read_proc_h(st.process_info, ep, st.api_struct.as_mut_ptr(), 0x1000);
            let loader_off = u32::from_le_bytes(st.api_struct[0xBA..0xBA + 4].try_into().unwrap());
            let loader = ep
                .wrapping_add(0xBA)
                .wrapping_add(4)
                .wrapping_add(loader_off);
            st.proc_loader_va = loader;
            let proc_ep = ep.wrapping_add(0xB9);
            st.proc_ep_va = proc_ep;

            // Write EB FE (loop trap) at proc_ep
            write_proc_st(
                &st,
                proc_ep,
                &st.patches[L_0040F3CC_OFF..L_0040F3CC_OFF + 2],
            );

            // Check for alternate EP address pattern (45 89 vs 89 45)
            let bp2_candidate = ep.wrapping_add(0xE0B);
            read_proc_h(
                st.process_info,
                bp2_candidate,
                &mut st.buf_2bytes as *mut u16 as *mut u8,
                2,
            );
            let bp2 = if st.buf_2bytes == 0x4589 {
                bp2_candidate
            } else {
                bp2_candidate.wrapping_add(0x15F)
            };
            st.cur_bp_va = bp2;
            write_proc_st(&st, bp2, &st.patches[L_0040F3CC_OFF..L_0040F3CC_OFF + 2]);
            (ep, proc_ep, loader, bp2)
        };

        // Resume and wait for BP1 (safedisc_base in EAX)
        resume(state);
        if !wait_for_eip(state, bp2) {
            crate::inject::cleanup_and_reset(state);
            return;
        }

        let (sd_base, ep_sub_off) = {
            let mut st = state.lock();
            let sd_base = st.ctx_eax;
            st.safedisc_base = sd_base;
            set_status_text(c"Waiting for user intervention to finish...");
            // Restore byte at ep+0x91 (single byte 0 -> EB FE was 2 bytes, restore 1)
            write_proc_st(
                &st,
                ep_base.wrapping_add(0x91),
                &st.patches[L_0040F3CC_OFF..L_0040F3CC_OFF + 1],
            );
            // Rewrite BP as 89 45 (MOV [EBP+xx], EAX)
            write_proc_st(&st, bp2, &st.patches[L_0040F3EE_OFF..L_0040F3EE_OFF + 2]);
            st.cur_bp_va = sd_base;
            (sd_base, proc_ep)
        };

        // Wait for BP2 (proc_ep_va)
        if !wait_for_eip_400ms(state, ep_sub_off) {
            crate::inject::cleanup_and_reset(state);
            return;
        }

        {
            let st = state.lock();
            let rr = sd_base.wrapping_add(0x28F48);
            crate::pe_scan::win::read_and_rebuild(state, rr);
        }
    }
}

// ---- inject_sd230 -----------------------------------------------------------
// SD 2.3.0 EXE: 3-stage breakpoints + 5-pass key derivation + API chain walk.
pub fn inject_sd230(state: &Arc<Mutex<State>>) {
    unsafe {
        crate::log::msg("inject_sd230: start");
        if !spawn_target(state) { crate::inject::cleanup_and_reset(state); return; }

        // Isolation test: shim is installed by spawn_target, but do NO cleaner
        // instrumentation (no breakpoints at all). Resume and observe. If the
        // "debugger detected" dialog still appears, the SHIM's API hooks are the
        // trigger, not the cleaner's breakpoints.
        if std::env::var("SD2_SPAWN_ONLY").is_ok() {
            crate::log::msg("SD2_SPAWN_ONLY: shim only, no breakpoints; resuming + observing");
            resume(state);
            diag_wait_bp3(state, 0);
            crate::log::msg("SD2_SPAWN_ONLY: done observing");
            return;
        }

        let (ep_base, proc_ep, bp1) = setup_ep_stub(state, 0x4A, 0xBA, 0xE0B);
        crate::log::hex("ep_base", ep_base);
        crate::log::hex("proc_ep_va", proc_ep);
        crate::log::hex("BP1 (loader_va)", bp1);
        resume(state);
        crate::log::msg("waiting for BP1 (safedisc_base in EAX)");

        // Stage 1: safedisc_base from EAX.
        // 1ms poll (not 100ms): the EB FE breakpoint is a busy-loop, so the target
        // spins until our next poll restores it. A ~100ms stall trips SD 2.30.033's
        // timing anti-debug ("debugger detected"); 1ms keeps the stall ~100x shorter.
        if !wait_for_eip_1ms(state, bp1) {
            crate::log::msg("BP1 timeout (target never reached loader)");
            return;
        }
        crate::log::msg("BP1 hit");
        let sd_base = {
            let mut st = state.lock();
            let base = st.ctx_eax;
            st.safedisc_base = base;
            crate::log::hex("safedisc_base (ctx_eax)", base);
            // Check for alternate offset (83 C4 vs something)
            let bp2_cand = base.wrapping_add(0x4E57);
            read_proc_h(st.process_info, bp2_cand, &mut st.buf_2bytes as *mut u16 as *mut u8, 2);
            crate::log::hex("probe at sd_base+0x4E57 (want 0xC483)", st.buf_2bytes as u32);
            let bp2 = if st.buf_2bytes == 0xC483 {
                bp2_cand
            } else {
                bp2_cand.wrapping_add(0x50)
            };
            crate::log::hex("BP2 addr", bp2);
            write_proc_st(&st, bp2, &st.patches[L_0040F3CC_OFF..L_0040F3CC_OFF + 2]);
            write_proc_st(&st, bp1, &st.patches[L_0040F3EE_OFF..L_0040F3EE_OFF + 2]);
            st.cur_bp_va = bp2;
            base
        };

        // Late secdrv-hook install at BP1: search for the window between SafeDisc's
        // anti-debug check (passed by BP2-install => it's before BP2) and the parent's
        // secdrv probe (failed by BP2-install => also before BP2). BP1 is earlier.
        if std::env::var("SD2_LATE_HOOK_BP1").is_ok() {
            let hp = state.lock().process_info as usize
                as windows_sys::Win32::Foundation::HANDLE;
            crate::secdrv_shim::install(hp, true);
            crate::log::msg("SD2_LATE_HOOK_BP1: installed full secdrv shim in parent at BP1");
        }

        // Stage 2: safedisc_keys_va from EAX
        let bp2 = state.lock().cur_bp_va;
        crate::log::msg("waiting for BP2 (safedisc_keys_va in EAX)");
        if !wait_for_eip_1ms(state, bp2) {   // 1ms poll: minimize EB FE busy-loop stall (anti-debug)
            crate::log::msg("BP2 timeout");
            return;
        }
        crate::log::msg("BP2 hit");
        // Late secdrv-hook install: SafeDiscShim's drvmgt.dll hooks CreateFileA/
        // NtDeviceIoControlFile from Setup(), which SafeDisc calls AFTER its anti-debug
        // check. Installing them at spawn (before the check) is what gets detected.
        // So install the full secdrv shim in the PARENT here, after BP2.
        if std::env::var("SD2_LATE_HOOK").is_ok() {
            let hp = state.lock().process_info as usize
                as windows_sys::Win32::Foundation::HANDLE;
            crate::secdrv_shim::install(hp, true);
            crate::log::msg("SD2_LATE_HOOK: installed full secdrv shim in parent at BP2");
        }
        let keys_va = {
            let mut st = state.lock();
            let raw_eax = st.ctx_eax;
            let kva = raw_eax & 0xFFFF_FFF0;
            st.safedisc_keys_va = kva;
            crate::log::hex("raw ctx_eax", raw_eax);
            crate::log::hex("safedisc_keys_va (& ~0xF)", kva);
            set_status_text(c"Creating keys...");
            let f467_pre = st.patches_read_u32(L_0040F467_OFF);
            let addr = kva.wrapping_add(f467_pre);
            crate::log::hex("L_0040F467 pre-add", f467_pre);
            crate::log::hex("L_0040F467 post-add (=stub PUSH operand)", addr);
            st.patches_write_u32(L_0040F467_OFF, addr);
            let bp3 = kva.wrapping_add(0xE7E0);
            crate::log::hex("stub dest addr (keys+0xE7E0)", bp3);
            // Write 15-byte patch to bp3 (skip for the SD2_NO_BP3 isolation test).
            if std::env::var("SD2_NO_BP3").is_err() {
                write_proc(&st, bp3, st.patches[L_0040F466_OFF..].as_ptr(), 0x0F);
            }
            write_proc_st(&st, bp2, &st.patches[L_0040F400_OFF..L_0040F400_OFF + 2]);
            // Read back stub to verify
            let mut verify = [0u8; 0x10];
            read_proc_h(st.process_info, bp3, verify.as_mut_ptr(), 0x0F);
            crate::log::bytes("stub bytes read back from target", &verify[..0x0F]);
            st.cur_bp_va = bp3.wrapping_add(0x0D);
            crate::log::hex("BP3 addr (keys+0xE7ED)", st.cur_bp_va);
            kva
        };

        // SD2_NO_BP3 isolation test (path #2): revert our lingering code writes
        // (proc_ep EB FE; the BP3 stub was already skipped above) and just trace
        // where the target goes. If the anti-tamper now passes (target runs on past
        // the win32u-spam window instead of dying), our code writes were the trigger.
        if std::env::var("SD2_NO_BP3").is_ok() {
            {
                let st = state.lock();
                let o = [st.api_struct[0xB9], st.api_struct[0xBA]]; // original proc_ep bytes
                write_proc_st(&st, proc_ep, &o);
            }
            crate::log::msg("SD2_NO_BP3: reverted proc_ep, skipped BP3 stub; tracing target");
            diag_wait_bp3(state, 0); // bp3=0 never matches -> pure trajectory trace (~10s)
            // If it survived the anti-tamper, the loader should have decrypted .text
            // in memory. Snapshot it and XOR against the on-disk encrypted bytes.
            crate::dump::set_flag_dump_text(true);
            crate::dump::dump_decrypted_text(state);
            crate::log::msg("SD2_NO_BP3: dumped decrypted .text for verification");
            return;
        }

        // --dump-sd: snapshot the decrypted loader at BP2 (anti-tamper builds never
        // reach BP3) for offline analysis of the checksum / debugger-dialog code,
        // then abort without leaving the BP3 stub in place.
        if crate::dump::enabled() {
            crate::dump::dump_at_bp3(state);
            crate::log::msg("dumped loader at BP2 (--dump-sd); aborting before BP3 stub");
            return;
        }

        // Stage 3: read key material
        let bp3 = state.lock().cur_bp_va;
        crate::log::msg("waiting for BP3 (keys init done)");
        if std::env::var("SD2_DIAG_BP3").is_ok() { diag_wait_bp3(state, bp3); return; }
        if !wait_for_eip_1ms(state, bp3) {   // 1ms poll: minimize EB FE busy-loop stall (anti-debug)
            crate::log::msg("BP3 timeout -- target keys-init code did not reach stub");
            // Capture current target EIP for diagnostic
            {
                use windows_sys::Win32::System::Diagnostics::Debug::{GetThreadContext, CONTEXT};
                use windows_sys::Win32::Foundation::HANDLE;
                let h_thread = state.lock().l_004105b4 as usize as HANDLE;
                let mut ctx: CONTEXT = std::mem::zeroed();
                ctx.ContextFlags = crate::proc_ctrl::CONTEXT_FLAGS;
                if GetThreadContext(h_thread, &mut ctx) != 0 {
                    crate::log::hex("current EIP at timeout", ctx.Eip);
                    crate::log::hex("current EAX at timeout", ctx.Eax);
                    // Name the module backing EIP so we can tell a wait (ntdll) from
                    // a modal dialog pump (user32/win32u).
                    use windows_sys::Win32::System::LibraryLoader::{GetModuleHandleA, GetProcAddress};
                    let h_proc = state.lock().process_info as usize as HANDLE;
                    let k32 = GetModuleHandleA(c"kernel32.dll".as_ptr() as _);
                    if let Some(g) = GetProcAddress(k32, c"K32GetMappedFileNameA".as_ptr() as _) {
                        type GmfnFn = unsafe extern "system" fn(HANDLE, *const std::ffi::c_void, *mut u8, u32) -> u32;
                        let f: GmfnFn = std::mem::transmute(g);
                        let mut buf = [0u8; 260];
                        let n = f(h_proc, ctx.Eip as *const std::ffi::c_void, buf.as_mut_ptr(), 260);
                        if n > 0 {
                            crate::log::msg(&format!("EIP module: {}",
                                String::from_utf8_lossy(&buf[..n as usize])));
                        }
                    }
                }
            }
            return;
        }
        crate::log::msg("BP3 hit -- keys ready to read");
        {
            let mut st = state.lock();
            let key_src = st.patches_read_u32(L_0040F467_OFF);
            read_proc_h(
                st.process_info,
                key_src,
                st.buf_key_table2.as_mut_ptr() as *mut u8,
                0x30,
            );

            let kv = st.safedisc_keys_va;
            read_proc_h(
                st.process_info,
                kv.wrapping_add(0x26039),
                &mut st.dw_c3cc as *mut u32 as *mut u8,
                4,
            );
            let key2_va = st.dw_c3cc;
            read_proc_h(st.process_info, key2_va, st.buf_xor_key2.as_mut_ptr() as *mut u8, 0x400);
            read_proc_h(
                st.process_info,
                key2_va.wrapping_add(0x555),
                st.buf_xor_key3.as_mut_ptr() as *mut u8,
                0x400,
            );
            read_proc_h(
                st.process_info,
                key2_va.wrapping_add(0xAAA),
                st.buf_xor_key4.as_mut_ptr() as *mut u8,
                0x400,
            );

            // 5-pass key derivation (sd230_xor1..sd230_xor5)
            sd230_derive_keys(&mut st);

            // Fill buf_api_decrypt sentinel (asm: rep stosd 0xA5A5A5A5, ecx=0x40)
            for i in 0..0x40usize {
                st.buf_api_decrypt[i * 4..i * 4 + 4].copy_from_slice(&0xA5A5A5A5u32.to_le_bytes());
            }

            // Walk API chain v1
            let api_node_base_off = 0x2E900u32;
            read_proc_h(
                st.process_info,
                kv.wrapping_add(api_node_base_off),
                &mut st.api_node_va as *mut u32 as *mut u8,
                4,
            );
            drop(st);
            let base = sd_base;
            crate::pe_scan::win::walk_api_chain_v1(state, base);
        }
        // Post-walk: re-read api_struct from result EAX, write api_decrypt back to
        // target [api_chain_ptr], then propagate xor_key2/3/4 via sd+0x63200 chain.
        post_walk_writeback_v1(state, sd_base, 0x63200, 0x2BE86);
        post_chain_sd230(state, sd_base, keys_va, proc_ep);
    }
}

/// Re-read api_struct from last walk result EAX, write 0x100 bytes of
/// buf_api_decrypt to target at [api_chain_ptr], then chase the
/// sd+`chain_root_off` pointer-of-pointer to dump xor_key2/3/4 back to the
/// target process buffers.  Mirrors asm sd230_keys_hit tail.
unsafe fn post_walk_writeback_v1(
    state: &Arc<Mutex<State>>,
    sd_base: u32,
    chain_root_off: u32,
    f453_dest_off: u32,
) {
    let result_eax = crate::pe_scan::win::last_walk_result(state);
    {
        let mut st = state.lock();
        read_proc_h(st.process_info, result_eax, st.api_struct.as_mut_ptr(), 0x50);
    }
    let api_chain_ptr = {
        let st = state.lock();
        u32::from_le_bytes(st.api_struct[0x44..0x48].try_into().unwrap())
    };
    {
        let st = state.lock();
        let buf = st.buf_api_decrypt[..0x100].to_vec();
        write_proc(&st, api_chain_ptr, buf.as_ptr(), 0x100);
    }

    // sd230: write xor_key2/3/4 via [buf_d5dc/d5ec/d5fc] (offsets 0xC, 0x1C, 0x2C).
    writeback_xor_keys_via_chain(state, sd_base, chain_root_off, 0x0C, 0x1C, 0x2C);

    // Patch L_0040F455 += sd_base, then WPM 0x13 bytes L_0040F453 → sd+f453_dest_off.
    {
        let mut st = state.lock();
        let p = st.patches_read_u32(L_0040F455_OFF).wrapping_add(sd_base);
        st.patches_write_u32(L_0040F455_OFF, p);
        write_proc(&st, sd_base.wrapping_add(f453_dest_off),
                   st.patches[L_0040F453_OFF..].as_ptr(), 0x13);
    }
}

/// Re-read api_struct from last walk_v2 result EAX (0x50 bytes), then WPM
/// `api_s_field5 << 2` bytes of buf_api_decrypt to [api_chain_ptr].
/// Mirrors the per-walk tail in sd240 / sd251 asm.
unsafe fn writeback_api_decrypt_v2(state: &Arc<Mutex<State>>) {
    let result_eax = crate::pe_scan::win::last_walk_result(state);
    {
        let mut st = state.lock();
        read_proc_h(st.process_info, result_eax, st.api_struct.as_mut_ptr(), 0x50);
    }
    let (chain_ptr, sz) = {
        let st = state.lock();
        let cp = u32::from_le_bytes(st.api_struct[0x44..0x48].try_into().unwrap());
        let f5 = u32::from_le_bytes(st.api_struct[0x20..0x24].try_into().unwrap()) as usize;
        (cp, f5 << 2)
    };
    if sz == 0 || chain_ptr == 0 { return; }
    let st = state.lock();
    let n = sz.min(st.buf_api_decrypt.len());
    let buf = st.buf_api_decrypt[..n].to_vec();
    write_proc(&st, chain_ptr, buf.as_ptr(), n);
}

/// Chase *(sd+chain_root_off) → p0 (4 bytes); RPM 0x10 from p0 → layout[0..0x10];
/// pivot = layout[0xC..0x10]; RPM 0x30 from pivot+0x20 → layout[0..0x30].
/// Then WPM 0x400 bytes of buf_xor_key2/3/4 to [layout[off_key2..]],
/// [layout[off_key3..]], [layout[off_key4..]].
/// sd230 uses 0xC/0x1C/0x2C; sd240/sd251 use 0x4/0x14/0x24.
unsafe fn writeback_xor_keys_via_chain(
    state: &Arc<Mutex<State>>,
    sd_base: u32,
    chain_root_off: u32,
    off_key2: usize,
    off_key3: usize,
    off_key4: usize,
) {
    let mut layout = [0u8; 0x30];
    let p2;
    let p3;
    let p4;
    {
        let st = state.lock();
        let mut p0 = 0u32;
        read_proc_h(st.process_info, sd_base.wrapping_add(chain_root_off),
                    &mut p0 as *mut u32 as *mut u8, 4);
        read_proc_h(st.process_info, p0, layout.as_mut_ptr(), 0x10);
        let pivot = u32::from_le_bytes(layout[0x0C..0x10].try_into().unwrap());
        read_proc_h(st.process_info, pivot.wrapping_add(0x20),
                    layout.as_mut_ptr(), 0x30);
        p2 = u32::from_le_bytes(layout[off_key2..off_key2 + 4].try_into().unwrap());
        p3 = u32::from_le_bytes(layout[off_key3..off_key3 + 4].try_into().unwrap());
        p4 = u32::from_le_bytes(layout[off_key4..off_key4 + 4].try_into().unwrap());
    }
    let st = state.lock();
    let bytes2: Vec<u8> = st.buf_xor_key2.iter().flat_map(|w| w.to_le_bytes()).collect();
    write_proc(&st, p2, bytes2.as_ptr(), 0x400);
    let bytes3: Vec<u8> = st.buf_xor_key3.iter().flat_map(|w| w.to_le_bytes()).collect();
    write_proc(&st, p3, bytes3.as_ptr(), 0x400);
    let bytes4: Vec<u8> = st.buf_xor_key4.iter().flat_map(|w| w.to_le_bytes()).collect();
    write_proc(&st, p4, bytes4.as_ptr(), 0x400);
}

unsafe fn sd230_derive_keys(st: &mut State) {
    // Pass 1: XOR key2 with 0x59416F75
    let c = 0x59416F75u32;
    for x in &mut st.buf_xor_key2[..0x200] {
        *x ^= c;
    }
    // Pass 2+3: XOR key2/key3 with pairs from key_table2
    let kt2: Vec<u32> = st.buf_key_table2.to_vec();
    xor_buf_pairs(&mut st.buf_xor_key2, kt2[0], kt2[1], 0x3F8);
    xor_buf_pairs(&mut st.buf_xor_key3, kt2[2], kt2[3], 0x3F8);
    // Pass 4+5: XOR key2 with 16-byte groups from kt2[4..11]
    xor_buf_quad(&mut st.buf_xor_key2, &kt2[4..8], 0x7F0);
    xor_buf_quad(&mut st.buf_xor_key2, &kt2[8..12], 0x7F0);
}

unsafe fn post_chain_sd230(state: &Arc<Mutex<State>>, sd_base: u32, _keys_va: u32, proc_ep: u32) {
    let mut st = state.lock();
    // Write 2-byte continue patch at EP
    write_proc_st(
        &st,
        proc_ep,
        &st.patches[L_0040F406_OFF..L_0040F406_OFF + 2],
    );
    set_status_text(c"Decrypting code & data...");
    drop(st);

    if !wait_for_eip_400ms(state, proc_ep) {
        return;
    }

    crate::pe_scan::win::read_proc_sections(state);
    set_status_text(c"Gathering information to rebuild...");

    {
        let mut st = state.lock();
        let pm = sd_base.wrapping_add(0x64FF0);
        read_proc_h(st.process_info, pm, st.buf_proc_mem.as_mut_ptr(), 0x10);
        let kd = sd_base.wrapping_add(0x4397E);
        read_proc_h(st.process_info, kd, st.buf_key_data.as_mut_ptr(), 0x22A);
    }

    // RPM 0x60000 bytes from sd+0x1000 → scratch, run find_api_table_v2, copy
    // first 0x40 bytes to buf_api_export.
    {
        let h_process = state.lock().process_info;
        let mut scratch = vec![0u8; 0x60000];
        read_proc_h(h_process, sd_base.wrapping_add(0x1000),
                    scratch.as_mut_ptr(), 0x60000);
        crate::pe_scan::find_api_table_v2_pure(&mut scratch);
        let mut st = state.lock();
        let copy_len = 0x40usize.min(st.buf_api_export.len());
        st.buf_api_export[..copy_len].copy_from_slice(&scratch[..copy_len]);
    }

    // Import tables + decrypt-flag.
    let needs_decrypt = {
        let mut st = state.lock();
        read_proc_h(st.process_info, sd_base.wrapping_add(0x58458),
                    st.buf_import_tbl.as_mut_ptr() as *mut u8, 0x400);
        let mut imp_rva_ptr = 0u32;
        read_proc_h(st.process_info, sd_base.wrapping_add(0x63194),
                    &mut imp_rva_ptr as *mut u32 as *mut u8, 4);
        st.cur_bp_va = imp_rva_ptr;
        read_proc_h(st.process_info, imp_rva_ptr,
                    st.buf_import_rvas.as_mut_ptr() as *mut u8, 0x400);
        read_proc_h(st.process_info, sd_base.wrapping_add(0x63190),
                    &mut st.dw_import_misc as *mut u32 as *mut u8, 4);
        read_proc_h(st.process_info, sd_base.wrapping_add(0x56D18),
                    &mut st.api_node_va as *mut u32 as *mut u8, 4);
        st.api_node_va != 0
    };

    if !needs_decrypt {
        crate::inject::rebuild_exe_d(state);
    } else {
        api_decrypt_loop_sd230(state, proc_ep);
        crate::inject::rebuild_exe_d(state);
    }
}

unsafe fn api_decrypt_loop_sd230(state: &Arc<Mutex<State>>, proc_ep: u32) {
    set_status_text(c"Decrypting API stuff");
    loop {
        let api_va = {
            let st = state.lock();
            if st.api_node_va == 0 {
                break;
            }
            let va = st.api_node_va.wrapping_add(st.image_base);
            va
        };
        // Read api_struct from process
        {
            let mut st = state.lock();
            read_proc_h(st.process_info, api_va, st.api_struct.as_mut_ptr(), 0x190);
            crate::pe::xor_decrypt_struct(std::slice::from_raw_parts_mut(
                st.api_struct.as_mut_ptr() as *mut u32,
                0x190 / 4,
            ));
            let next = st.api_s_next();
            st.next_api_va = next;
            let rva = st.api_rva();
            let size = st.api_va();
            st.api_entry_va = rva.wrapping_add(st.image_base);
            st.api_entry_size = size;
        }
        // Install breakpoints and wait for decryption
        {
            let st = state.lock();
            write_proc_st(
                &st,
                proc_ep,
                &st.patches[L_0040F3CC_OFF..L_0040F3CC_OFF + 2],
            );
        }
        if !wait_for_eip_1ms(state, proc_ep) {
            break;
        }
        // Read decrypted API from process memory into the file buffer.
        {
            let mut st = state.lock();
            let sec_off = st.section_hdrs_off as usize;
            let section_hdrs: Vec<u8> = st.lp_file_data[sec_off..sec_off + 0x500].to_vec();
            let file_off = crate::pe::rva_to_fileofs(
                st.api_entry_va,
                st.image_base,
                &section_hdrs,
                0,
            ) as usize;
            let h = st.process_info;
            let va = st.api_entry_va;
            let len = st.api_entry_size as usize;
            let dst = st.lp_file_data[file_off..file_off + len].as_mut_ptr();
            read_proc_h(h, va, dst, len);
        }
        let next = state.lock().next_api_va;
        if next == 0 {
            break;
        }
        state.lock().api_node_va = next;
    }
}

// ---- inject_sd240 -----------------------------------------------------------
// SD 2.4.0 EXE: 3-stage breakpoints + inline decrypt_key_table + chain v2.
pub fn inject_sd240(state: &Arc<Mutex<State>>) {
    unsafe {
        if !spawn_target(state) { crate::inject::cleanup_and_reset(state); return; }
        let (ep_base, proc_ep, bp1) = setup_ep_stub(state, 0x52, 0xF2, 0xE43);
        resume(state);

        if !wait_for_eip(state, bp1) {
            return;
        }
        let sd_base = {
            let mut st = state.lock();
            let base = st.ctx_eax;
            st.safedisc_base = base;
            let bp2 = base.wrapping_add(0x5327);
            write_proc_st(&st, bp2, &st.patches[L_0040F3CC_OFF..L_0040F3CC_OFF + 2]);
            // Write 90 90 to three FPU-usage sites
            for &off in &[0x24CF8u32, 0x25209, 0x252F5] {
                write_proc_st(
                    &st,
                    base.wrapping_add(off),
                    &st.patches[L_0040F3F0_OFF..L_0040F3F0_OFF + 2],
                );
            }
            write_proc_st(&st, bp1, &st.patches[L_0040F3EE_OFF..L_0040F3EE_OFF + 2]);
            st.cur_bp_va = bp2;
            base
        };

        let bp2 = state.lock().cur_bp_va;
        if !wait_for_eip(state, bp2) {
            return;
        }
        let keys_va = {
            let mut st = state.lock();
            let kva = st.ctx_eax & 0xFFFF_FFF0;
            st.safedisc_keys_va = kva;
            set_status_text(c"Creating keys...");
            let base = st.safedisc_base;
            let off = st.patches_read_u32(L_0040F477_OFF);
            let patched = base.wrapping_add(off);
            st.patches_write_u32(L_0040F477_OFF, patched);
            let bp3 = kva.wrapping_add(0x12859);
            write_proc(&st, bp3, st.patches[L_0040F475_OFF..].as_ptr(), 0x52);
            write_proc_st(&st, bp2, &st.patches[L_0040F400_OFF..L_0040F400_OFF + 2]);
            st.cur_bp_va = bp3.wrapping_add(0x4B);
            kva
        };

        let bp3 = state.lock().cur_bp_va;
        if !wait_for_eip(state, bp3) {
            return;
        }
        {
            let mut st = state.lock();
            let kv = st.safedisc_keys_va;
            let kt2_src = st.patches_read_u32(L_0040F477_OFF);
            read_proc_h(
                st.process_info,
                kt2_src,
                st.buf_key_table2.as_mut_ptr() as *mut u8,
                0x50,
            );
            read_proc_h(st.process_info, st.dw_b37c, st.buf_b39c.as_mut_ptr() as *mut u8, 0x30);
            read_proc_h(
                st.process_info,
                kv.wrapping_add(0x2B039),
                &mut st.dw_c3cc as *mut u32 as *mut u8,
                4,
            );
            let k2v = st.dw_c3cc;
            read_proc_h(st.process_info, k2v, st.buf_xor_key2.as_mut_ptr() as *mut u8, 0x400);
            read_proc_h(
                st.process_info,
                k2v.wrapping_add(0x555),
                st.buf_xor_key3.as_mut_ptr() as *mut u8,
                0x400,
            );
            read_proc_h(
                st.process_info,
                k2v.wrapping_add(0xAAA),
                st.buf_xor_key4.as_mut_ptr() as *mut u8,
                0x400,
            );

            // Inline key derivation (mirrors sd240_read_api_loop etc.)
            let c1 = 0x9CFE94E0u32 ^ 0xD78A3FE9 ^ 0xA167D52E ^ 0xAB3E1BFC ^ 0x3D42A236;
            for x in &mut st.buf_xor_key2[..0x200] {
                *x ^= c1;
            }
            let c2 = st.dw_b380 ^ st.dw_b384 ^ st.dw_b388 ^ st.dw_b38c;
            for x in &mut st.buf_xor_key2[..0x200] {
                *x ^= c2;
            }
            let kt2: Vec<u32> = st.buf_key_table2.to_vec();
            xor_buf_pairs(&mut st.buf_xor_key2, kt2[0], kt2[1], 0x3F8);
            xor_buf_pairs(&mut st.buf_xor_key3, kt2[2], kt2[3], 0x3F8);
            xor_buf_quad(&mut st.buf_xor_key2, &kt2[4..8], 0x7F0);
            xor_buf_quad(&mut st.buf_xor_key2, &kt2[8..12], 0x7F0);
            // buf_b39c passes
            let b39c: Vec<u32> = st.buf_b39c.to_vec();
            xor_buf_pairs_key2(&mut st.buf_xor_key2, b39c[0], b39c[1], 0x7F8);
            xor_buf_pairs_key2(&mut st.buf_xor_key2, b39c[2], b39c[3], 0x7F8);
            xor_buf_quad(&mut st.buf_xor_key2, &b39c[4..8], 0x7F0);
            xor_buf_quad(&mut st.buf_xor_key2, &b39c[8..12], 0x7F0);

            // Walk API chain v2 twice (asm: rep stosd 0xA5A5A5A5, ecx=0x80)
            for i in 0..0x80usize {
                st.buf_api_decrypt[i * 4..i * 4 + 4].copy_from_slice(&0xA5A5A5A5u32.to_le_bytes());
            }
            st.api_node_va = 0x2F3F8;
            drop(st);
            crate::pe_scan::win::walk_api_chain_v2(state, keys_va);
            writeback_api_decrypt_v2(state);

            let mut st = state.lock();
            for i in 0..0x80usize {
                st.buf_api_decrypt[i * 4..i * 4 + 4].copy_from_slice(&0xA5A5A5A5u32.to_le_bytes());
            }
            st.api_node_va = 0x5B400;
            drop(st);
            crate::pe_scan::win::walk_api_chain_v2(state, sd_base);
            writeback_api_decrypt_v2(state);

            // sd+0x65280 chain: write xor_key2/3/4 via [buf_d5d4/d5e4/d5f4]
            writeback_xor_keys_via_chain(state, sd_base, 0x65280, 0x04, 0x14, 0x24);

            // WPM L_0040F3F4 (4 bytes) → keys+0x3700 and sd_base+0x7ED0
            {
                let st = state.lock();
                write_proc(&st, keys_va.wrapping_add(0x3700),
                           st.patches[L_0040F3F4_OFF..].as_ptr(), 4);
                write_proc(&st, sd_base.wrapping_add(0x7ED0),
                           st.patches[L_0040F3F4_OFF..].as_ptr(), 4);
            }
        }

        // Wait for decryption phase then read and rebuild
        set_status_text(c"Decrypting code & data...");
        {
            let st = state.lock();
            let ebx = sd_base.wrapping_add(0x1FC5);
            write_proc_st(&st, ebx, &st.patches[L_0040F3CC_OFF..L_0040F3CC_OFF + 2]);
            write_proc_st(&st, bp3, &st.patches[L_0040F408_OFF..L_0040F408_OFF + 2]);
            drop(st);
            let ebx2 = sd_base.wrapping_add(0x1FC5);
            if !wait_for_eip_1ms(state, ebx2) {
                return;
            }
        }
        // Read buf_proc_mem from EAX
        {
            let mut st = state.lock();
            let eax = st.ctx_eax;
            read_proc_h(st.process_info, eax, st.buf_proc_mem.as_mut_ptr(), 0x10);
            let ebx = sd_base.wrapping_add(0x1FC5);
            write_proc_st(&st, ebx, &st.patches[L_0040F3FC_OFF..L_0040F3FC_OFF + 2]);
        }
        if !wait_for_eip_400ms(state, proc_ep) {
            return;
        }

        crate::pe_scan::win::read_proc_sections(state);
        set_status_text(c"Gathering information to rebuild...");

        {
            let mut st = state.lock();
            let base = st.safedisc_base;
            read_proc_h(
                st.process_info,
                base.wrapping_add(0x4493E),
                st.buf_key_data.as_mut_ptr(),
                0x22A,
            );
            let xk1_va = base.wrapping_add(0x5AF34);
            read_proc_h(st.process_info, xk1_va, st.buf_xor_key1.as_mut_ptr() as *mut u8, 0x100);
            drop(st);
            crate::keys::copy_key_data_from_state(state);

            let mut st = state.lock();
            // Read import tables
            read_proc_h(
                st.process_info,
                base.wrapping_add(0x5A4C8),
                st.buf_import_tbl.as_mut_ptr() as *mut u8,
                0x400,
            );
            read_proc_h(
                st.process_info,
                base.wrapping_add(0x65214),
                &mut st.cur_bp_va as *mut u32 as *mut u8,
                4,
            );
            let k2va = st.cur_bp_va;
            read_proc_h(st.process_info, k2va, st.buf_import_rvas.as_mut_ptr() as *mut u8, 0x400);
            read_proc_h(
                st.process_info,
                base.wrapping_add(0x65210),
                &mut st.dw_import_misc as *mut u32 as *mut u8,
                4,
            );
            read_proc_h(
                st.process_info,
                base.wrapping_add(0x58D18),
                &mut st.api_node_va as *mut u32 as *mut u8,
                4,
            );

            if st.api_node_va == 0 {
                drop(st);
                crate::inject::rebuild_exe_e(state);
            } else {
                st.proc_sd_off1 = 0x25706;
                st.proc_sd_off2 = 0x256FD;
                let opt_a = st.ui_opt_a;
                drop(st);
                if opt_a == 1 {
                    crate::inject_phase1::decrypt_api_entries(state);
                } else {
                    crate::inject_phase1::gather_api_info(state);
                }
            }
        }
    }
}

// ---- inject_sd251 -----------------------------------------------------------
// SD 2.5.1 EXE: 3-stage breakpoints + decrypt_key_table() + chain v2.
pub fn inject_sd251(state: &Arc<Mutex<State>>) {
    unsafe {
        if !spawn_target(state) { crate::inject::cleanup_and_reset(state); return; }
        let (ep_base, proc_ep, bp1) = setup_ep_stub(state, 0x56, 0xF6, 0xE4E);
        resume(state);

        if !wait_for_eip(state, bp1) {
            return;
        }
        let sd_base = {
            let mut st = state.lock();
            let base = st.ctx_eax;
            st.safedisc_base = base;
            let bp2 = base.wrapping_add(0x571C);
            write_proc_st(&st, bp2, &st.patches[L_0040F3CC_OFF..L_0040F3CC_OFF + 2]);
            for &off in &[0x27208u32, 0x27719, 0x27805] {
                write_proc_st(
                    &st,
                    base.wrapping_add(off),
                    &st.patches[L_0040F3F0_OFF..L_0040F3F0_OFF + 2],
                );
            }
            write_proc_st(&st, bp1, &st.patches[L_0040F3EE_OFF..L_0040F3EE_OFF + 2]);
            st.cur_bp_va = bp2;
            base
        };

        let bp2 = state.lock().cur_bp_va;
        if !wait_for_eip(state, bp2) {
            return;
        }
        let keys_va = {
            let mut st = state.lock();
            let kva = st.ctx_eax & 0xFFFF_FFF0;
            st.safedisc_keys_va = kva;
            set_status_text(c"Creating keys...");
            let base = st.safedisc_base;
            let off = st.patches_read_u32(L_0040F4C9_OFF);
            st.patches_write_u32(L_0040F4C9_OFF, base.wrapping_add(off));
            let bp3 = kva.wrapping_add(0x12859);
            write_proc(&st, bp3, st.patches[L_0040F4C7_OFF..].as_ptr(), 0x52);
            write_proc_st(&st, bp2, &st.patches[L_0040F400_OFF..L_0040F400_OFF + 2]);
            st.cur_bp_va = bp3.wrapping_add(0x4B);
            kva
        };

        let bp3 = state.lock().cur_bp_va;
        if !wait_for_eip(state, bp3) {
            return;
        }
        {
            let mut st = state.lock();
            let kv = st.safedisc_keys_va;
            let kt_src = st.patches_read_u32(L_0040F4C9_OFF);
            read_proc_h(st.process_info, kt_src, st.buf_key_table.as_mut_ptr() as *mut u8, 0x80);
            read_proc_h(st.process_info, st.dw_b37c, st.buf_b39c.as_mut_ptr() as *mut u8, 0x30);
            read_proc_h(
                st.process_info,
                kv.wrapping_add(0x2B039),
                &mut st.dw_c3cc as *mut u32 as *mut u8,
                4,
            );
            let k2v = st.dw_c3cc;
            read_proc_h(st.process_info, k2v, st.buf_xor_key2.as_mut_ptr() as *mut u8, 0x400);
            read_proc_h(
                st.process_info,
                k2v.wrapping_add(0x555),
                st.buf_xor_key3.as_mut_ptr() as *mut u8,
                0x400,
            );
            read_proc_h(
                st.process_info,
                k2v.wrapping_add(0xAAA),
                st.buf_xor_key4.as_mut_ptr() as *mut u8,
                0x400,
            );

            // Use decrypt_key_table (the function, not inline)
            let kt: Vec<u32> = st.buf_key_table.to_vec();
            let b39c: Vec<u32> = st.buf_b39c.to_vec();
            let (dw380, dw384, dw388, dw38c) = (st.dw_b380, st.dw_b384, st.dw_b388, st.dw_b38c);
            {
                let st_ref: &mut crate::state::State = &mut *st;
                crate::keys::decrypt_key_table(
                    &mut st_ref.buf_xor_key2[..0x200],
                    &mut st_ref.buf_xor_key3[..0x200],
                    &kt,
                    &b39c,
                    dw380,
                    dw384,
                    dw388,
                    dw38c,
                );
            }

            // Walk API chain v2 twice
            for i in 0..0x80usize {
                st.buf_api_decrypt[i * 4..i * 4 + 4].copy_from_slice(&0xA5A5A5A5u32.to_le_bytes());
            }
            st.api_node_va = 0x2F3F8;
            drop(st);
            crate::pe_scan::win::walk_api_chain_v2(state, keys_va);
            writeback_api_decrypt_v2(state);

            let mut st = state.lock();
            for i in 0..0x80usize {
                st.buf_api_decrypt[i * 4..i * 4 + 4].copy_from_slice(&0xA5A5A5A5u32.to_le_bytes());
            }
            st.api_node_va = 0x72720;
            drop(st);
            crate::pe_scan::win::walk_api_chain_v2(state, sd_base);
            writeback_api_decrypt_v2(state);

            // sd+0x7D42C chain: write xor_key2/3/4 via [buf_d5d4/d5e4/d5f4]
            writeback_xor_keys_via_chain(state, sd_base, 0x7D42C, 0x04, 0x14, 0x24);
        }

        // Wait for decrypt phase
        set_status_text(c"Decrypting code & data...");
        {
            let st = state.lock();
            let ebx = sd_base.wrapping_add(0x22A5);
            write_proc_st(&st, ebx, &st.patches[L_0040F3CC_OFF..L_0040F3CC_OFF + 2]);
            write_proc_st(&st, bp3, &st.patches[L_0040F3F0_OFF..L_0040F3F0_OFF + 2]);
            drop(st);
            if !wait_for_eip_1ms(state, sd_base.wrapping_add(0x22A5)) {
                return;
            }
        }
        {
            let mut st = state.lock();
            let eax = st.ctx_eax;
            read_proc_h(st.process_info, eax, st.buf_proc_mem.as_mut_ptr(), 0x10);
            // Restore single byte at ep+0xA7 (ep_byte already cached in st).
            let ep_sub = st.ep_byte.wrapping_sub(0x56);
            write_proc_st(
                &st,
                ep_sub.wrapping_add(0xA7),
                &st.patches[L_0040F3CC_OFF..L_0040F3CC_OFF + 1],
            );
            write_proc_st(
                &st,
                sd_base.wrapping_add(0x22A5),
                &st.patches[L_0040F3FC_OFF..L_0040F3FC_OFF + 2],
            );
        }
        if !wait_for_eip_400ms(state, proc_ep) {
            return;
        }

        crate::pe_scan::win::read_proc_sections(state);
        set_status_text(c"Gathering information to rebuild...");
        {
            let mut st = state.lock();
            let base = st.safedisc_base;
            read_proc_h(
                st.process_info,
                base.wrapping_add(0x58A5E),
                st.buf_key_data.as_mut_ptr(),
                0x22A,
            );
            read_proc_h(
                st.process_info,
                base.wrapping_add(0x72254),
                st.buf_xor_key1.as_mut_ptr() as *mut u8,
                0x100,
            );
            drop(st);
            crate::keys::copy_key_data_from_state(state);
            let mut st = state.lock();
            read_proc_h(
                st.process_info,
                base.wrapping_add(0x71570),
                st.buf_import_tbl.as_mut_ptr() as *mut u8,
                0x400,
            );
            read_proc_h(
                st.process_info,
                base.wrapping_add(0x7D3BC),
                &mut st.cur_bp_va as *mut u32 as *mut u8,
                4,
            );
            let k2va = st.cur_bp_va;
            read_proc_h(st.process_info, k2va, st.buf_import_rvas.as_mut_ptr() as *mut u8, 0x400);
            read_proc_h(
                st.process_info,
                base.wrapping_add(0x7D3B8),
                &mut st.dw_import_misc as *mut u32 as *mut u8,
                4,
            );
            read_proc_h(
                st.process_info,
                base.wrapping_add(0x6FDC0),
                &mut st.api_node_va as *mut u32 as *mut u8,
                4,
            );
            if st.api_node_va == 0 {
                drop(st);
                crate::inject::rebuild_exe_e(state);
            } else {
                st.proc_sd_off1 = 0x27C16;
                st.proc_sd_off2 = 0x27C0D;
                let opt_a = st.ui_opt_a;
                drop(st);
                if opt_a == 1 {
                    crate::inject_phase1::decrypt_api_entries(state);
                } else {
                    crate::inject_phase1::gather_api_info(state);
                }
            }
        }
    }
}

// ---- inject_sd260_nocd ------------------------------------------------------
// SD 2.6.0 no-CD variant: optional magic table lookup for key derivation,
// optional commandline dialog, writes NoCD loader file.
pub fn inject_sd260_nocd(state: &Arc<Mutex<State>>) {
    unsafe {
        if !spawn_target(state) { crate::inject::cleanup_and_reset(state); return; }
        let (ep_base, proc_ep, bp1) = setup_ep_stub(state, 0x56, 0x105, 0xFB0);
        resume(state);

        if !wait_for_eip(state, bp1) {
            return;
        }
        let sd_base = {
            let mut st = state.lock();
            let base = st.ctx_eax;
            st.safedisc_base = base;
            let bp2 = base.wrapping_add(0x5FC5);
            write_proc_st(&st, bp2, &st.patches[L_0040F3CC_OFF..L_0040F3CC_OFF + 2]);
            for &off in &[0x5C648u32, 0x5CBC9, 0x5CCC7] {
                write_proc_st(
                    &st,
                    base.wrapping_add(off),
                    &st.patches[L_0040F3F0_OFF..L_0040F3F0_OFF + 2],
                );
            }
            write_proc_st(&st, bp1, &st.patches[L_0040F3EE_OFF..L_0040F3EE_OFF + 2]);
            st.cur_bp_va = bp2;
            base
        };

        let bp2 = state.lock().cur_bp_va;
        if !wait_for_eip(state, bp2) {
            return;
        }
        {
            let mut st = state.lock();
            // Read keys_va from process
            let base = st.safedisc_base;
            read_proc_h(
                st.process_info,
                base.wrapping_add(0xC3804),
                &mut st.safedisc_keys_va as *mut u32 as *mut u8,
                4,
            );
            // Check nocd flags
            read_proc_h(
                st.process_info,
                base.wrapping_add(0xB2928),
                &mut st.dw_ba4 as *mut u32 as *mut u8,
                4,
            );
            if st.dw_ba4 != 0 {
                st.dw_bac = 1;
            } else {
                read_proc_h(
                    st.process_info,
                    base.wrapping_add(0xB6838),
                    &mut st.dw_ba8 as *mut u32 as *mut u8,
                    4,
                );
                if st.dw_ba8 != 0 {
                    st.dw_bac = 1;
                }
            }
            if st.dw_bac == 0 {
                set_status_text(c"Creating keys...");
            }
            let kva = st.safedisc_keys_va;
            let off = st.patches_read_u32(L_0040F51B_OFF);
            st.patches_write_u32(L_0040F51B_OFF, base.wrapping_add(off));
            let bp3 = kva.wrapping_add(0x13805);
            write_proc(&st, bp3, st.patches[L_0040F519_OFF..].as_ptr(), 0x52);
            write_proc_st(&st, bp2, &st.patches[L_0040F400_OFF..L_0040F400_OFF + 2]);
            st.cur_bp_va = bp3.wrapping_add(0x4B);
        }

        let bp3 = state.lock().cur_bp_va;
        if !wait_for_eip(state, bp3) {
            return;
        }
        {
            let mut st = state.lock();
            let kv = st.safedisc_keys_va;
            let kt_src = st.patches_read_u32(L_0040F51B_OFF);
            read_proc_h(st.process_info, kt_src, st.buf_key_table.as_mut_ptr() as *mut u8, 0x80);
            read_proc_h(st.process_info, st.dw_b37c, st.buf_b39c.as_mut_ptr() as *mut u8, 0x30);
            read_proc_h(
                st.process_info,
                kv.wrapping_add(0x2BE19),
                &mut st.dw_c3cc as *mut u32 as *mut u8,
                4,
            );
            let k2v = st.dw_c3cc;
            read_proc_h(st.process_info, k2v, st.buf_xor_key2.as_mut_ptr() as *mut u8, 0x400);
            read_proc_h(
                st.process_info,
                k2v.wrapping_add(0x555),
                st.buf_xor_key3.as_mut_ptr() as *mut u8,
                0x400,
            );
            read_proc_h(
                st.process_info,
                k2v.wrapping_add(0xAAA),
                st.buf_xor_key4.as_mut_ptr() as *mut u8,
                0x400,
            );

            // Key derivation: use decrypt_key_table or magic lookup table
            if st.buf_key_table[0] != 0 {
                let kt: Vec<u32> = st.buf_key_table.to_vec();
                let b39c: Vec<u32> = st.buf_b39c.to_vec();
                let (d380, d384, d388, d38c) = (st.dw_b380, st.dw_b384, st.dw_b388, st.dw_b38c);
                {
                    let st_ref: &mut crate::state::State = &mut *st;
                    crate::keys::decrypt_key_table(
                        &mut st_ref.buf_xor_key2[..0x200],
                        &mut st_ref.buf_xor_key3[..0x200],
                        &kt,
                        &b39c,
                        d380,
                        d384,
                        d388,
                        d38c,
                    );
                }
            } else {
                // Look up in BIG_TABLE by file_size and buf_b39c[0]
                sd260_magic_lookup(&mut st);
            }

            // Walk API chain v3 twice
            for i in 0..0x80usize {
                st.buf_api_decrypt[i * 4..i * 4 + 4].copy_from_slice(&0xA5A5A5A5u32.to_le_bytes());
            }
            st.api_node_va = kv.wrapping_add(0x303F8);
            drop(st);
            crate::pe_scan::win::walk_api_chain_v3(state,kv);
            let mut st = state.lock();
            for i in 0..0x80usize {
                st.buf_api_decrypt[i * 4..i * 4 + 4].copy_from_slice(&0xA5A5A5A5u32.to_le_bytes());
            }
            let sb = st.safedisc_base;
            st.api_node_va = sb.wrapping_add(0xB9788);
            drop(st);
            crate::pe_scan::win::walk_api_chain_v3(state,sd_base);
        }

        // Handle nocd path vs finalize path
        let is_nocd = state.lock().dw_bac != 0;
        if is_nocd {
            // User intervention dialog then write NoCD loader
            do_nocd_path(state, sd_base, proc_ep, bp3);
        } else {
            do_finalize_sd260(state, sd_base, proc_ep, bp3);
        }
    }
}

unsafe fn sd260_magic_lookup(st: &mut State) {
    // Scan BIG_TABLE (L_0040DFA0 in shellcode) for matching file_size + buf_b39c[0].
    // Each entry is 0x408 bytes: [file_size(4), buf_b39c_0(4), key2(0x400)]
    use crate::data::BIG_TABLE;
    let table = &BIG_TABLE[..];
    let target_sz = st.file_size;
    let target_b39c = st.buf_b39c[0];
    let entry_size = 0x408usize;
    let mut offset = 0usize;
    while offset + entry_size <= table.len() {
        let esz = u32::from_le_bytes(table[offset..offset + 4].try_into().unwrap());
        if esz == 0 {
            break;
        }
        let eb39c = u32::from_le_bytes(table[offset + 4..offset + 8].try_into().unwrap());
        if esz == target_sz && eb39c == target_b39c {
            // Found match: copy key2 and key3 from table
            let src2 = &table[offset + 8..offset + 0x408];
            let src3 = &table[offset + 0x408..offset + 0x808];
            for (i, chunk) in src2.chunks_exact(4).enumerate() {
                if i < 0x200 {
                    st.buf_xor_key2[i] = u32::from_le_bytes(chunk.try_into().unwrap());
                }
            }
            for (i, chunk) in src3.chunks_exact(4).enumerate() {
                if i < 0x200 {
                    st.buf_xor_key3[i] = u32::from_le_bytes(chunk.try_into().unwrap());
                }
            }
            return;
        }
        offset += entry_size;
    }
    // No match -- keys remain as-is from process memory reads
}

unsafe fn do_nocd_path(state: &Arc<Mutex<State>>, _sd_base: u32, proc_ep: u32, _bp3: u32) {
    use windows_sys::Win32::{
        Foundation::CloseHandle,
        Storage::FileSystem::{CreateFileA, WriteFile, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL},
    };

    // Wait for process to reach proc_ep (NoCD path)
    {
        let st = state.lock();
        write_proc_st(
            &st,
            proc_ep,
            &st.patches[L_0040F3F0_OFF..L_0040F3F0_OFF + 2],
        );
    }
    if !wait_for_eip_400ms(state, proc_ep) {
        return;
    }

    // Asm shows "ParamDlg" (DialogBoxParamA) here for the user to enter optional
    // commandline args, then either patches three shellcode sites and appends the
    // arg string to L_0040D229, or skips both when input is empty (buf_misc100[0]==0).
    // The Rust port does not implement the dialog and behaves as if the user
    // entered nothing: no args appended, no patches applied.
    set_status_text(c"Creating Loader...");

    // Build output filename from target path
    {
        let mut st = state.lock();
        // Copy base name from buf_filename2 (lowercase copy of target path)
        // Strip directory, change extension to "_NoCD_Loader.exe"
        let path = st.sz_target_path;
        let path_end = path.iter().position(|&b| b == 0).unwrap_or(255);
        // Find last backslash
        let last_bs = path[..path_end]
            .iter()
            .rposition(|&b| b == b'\\')
            .map(|i| i + 1)
            .unwrap_or(0);
        let base = &path[last_bs..path_end];
        // Find last dot in base name
        let last_dot = base.iter().rposition(|&b| b == b'.').unwrap_or(base.len());
        let stem = &base[..last_dot];
        let suffix = b"_NoCD_Loader.exe\0";
        let mut fname = [0u8; 256];
        let n = stem.len().min(256 - suffix.len());
        fname[..n].copy_from_slice(&stem[..n]);
        fname[n..n + suffix.len()].copy_from_slice(suffix);
        st.buf_filename2 = fname;
    }

    // Write NoCD loader (L_0040C1A0 = 0x1E00 bytes of loader shellcode)
    {
        let st = state.lock();
        let h = CreateFileA(
            st.buf_filename2.as_ptr(),
            0x4000_0000,
            0,
            std::ptr::null(),
            CREATE_ALWAYS,
            FILE_ATTRIBUTE_NORMAL,
            0,
        );
        let mut w = 0u32;
        WriteFile(
            h,
            SHELLCODE_DATA.as_ptr().add(L_0040C1A0_OFF) as *const _,
            0x1E00,
            &mut w,
            std::ptr::null_mut(),
        );
        CloseHandle(h);
    }
    set_status_text(c"Done!");
    crate::inject::mark_success();
    println!("ok: wrote *_NoCD_Loader.exe");
}

unsafe fn do_finalize_sd260(state: &Arc<Mutex<State>>, sd_base: u32, proc_ep: u32, bp3: u32) {
    set_status_text(c"Decrypting code & data...");
    let ebx = sd_base.wrapping_add(0x2B6F);
    {
        let st = state.lock();
        write_proc_st(&st, ebx, &st.patches[L_0040F3CC_OFF..L_0040F3CC_OFF + 2]);
        write_proc_st(&st, bp3, &st.patches[L_0040F3F0_OFF..L_0040F3F0_OFF + 2]);
    }
    if !wait_for_eip_1ms(state, ebx) {
        return;
    }
    {
        let mut st = state.lock();
        let eax = st.ctx_eax;
        read_proc_h(st.process_info, eax, st.buf_proc_mem.as_mut_ptr(), 0x10);
        let ep_sub = st.ep_byte.wrapping_add(0x53);
        write_proc_st(&st, ep_sub, &st.patches[L_0040F3CC_OFF..L_0040F3CC_OFF + 1]);
        write_proc_st(&st, ebx, &st.patches[L_0040F3FC_OFF..L_0040F3FC_OFF + 2]);
    }
    if !wait_for_eip_400ms(state, proc_ep) {
        return;
    }

    crate::pe_scan::win::read_proc_sections(state);
    set_status_text(c"Gathering information to rebuild...");
    {
        let mut st = state.lock();
        let base = st.safedisc_base;
        read_proc_h(
            st.process_info,
            base.wrapping_add(0x96A7E),
            st.buf_key_data.as_mut_ptr(),
            0x22A,
        );
        read_proc_h(
            st.process_info,
            base.wrapping_add(0xB92BC),
            st.buf_xor_key1.as_mut_ptr() as *mut u8,
            0x100,
        );
        drop(st);
        crate::keys::copy_key_data_from_state(state);
        let mut st = state.lock();
        read_proc_h(
            st.process_info,
            base.wrapping_add(0xB85D8),
            st.buf_import_tbl.as_mut_ptr() as *mut u8,
            0x400,
        );
        read_proc_h(
            st.process_info,
            base.wrapping_add(0xC4610),
            &mut st.cur_bp_va as *mut u32 as *mut u8,
            4,
        );
        let k2va = st.cur_bp_va;
        read_proc_h(st.process_info, k2va, st.buf_import_rvas.as_mut_ptr() as *mut u8, 0x400);
        read_proc_h(
            st.process_info,
            base.wrapping_add(0xC460C),
            &mut st.dw_import_misc as *mut u32 as *mut u8,
            4,
        );
        // Read section data
        read_proc_h(
            st.process_info,
            base.wrapping_add(0xB5820),
            st.buf_section1.as_mut_ptr(),
            0x1100,
        );
        read_proc_h(st.process_info, base.wrapping_add(0x1C79), st.buf_tiny1.as_mut_ptr(), 4);
        read_proc_h(
            st.process_info,
            base.wrapping_add(0xB3968),
            st.buf_section2.as_mut_ptr(),
            0x1F00,
        );
        drop(st);
        crate::inject::rebuild_exe_g(state);
    }
}

// Diagnostic: poll the target EIP through the BP2->BP3 window, logging module
// transitions, until BP3 is reached or the process dies. Reveals whether the
// target enters user32 (the "debugger detected" MessageBox), calls ExitProcess,
// or stays in the loader. Enabled with SD2_DIAG_BP3.
unsafe fn diag_wait_bp3(state: &Arc<Mutex<State>>, bp3: u32) {
    use windows_sys::Win32::System::Diagnostics::Debug::{GetThreadContext, CONTEXT};
    use windows_sys::Win32::Foundation::HANDLE;
    use windows_sys::Win32::System::LibraryLoader::{GetModuleHandleA, GetProcAddress};
    use windows_sys::Win32::System::Threading::Sleep;

    let (h_thread, h_proc) = {
        let st = state.lock();
        (st.l_004105b4 as usize as HANDLE, st.process_info as usize as HANDLE)
    };
    let k32 = GetModuleHandleA(c"kernel32.dll".as_ptr() as _);
    let gmfn = GetProcAddress(k32, c"K32GetMappedFileNameA".as_ptr() as _);
    type GmfnFn = unsafe extern "system" fn(HANDLE, *const std::ffi::c_void, *mut u8, u32) -> u32;
    let modname = |va: u32| -> String {
        if let Some(g) = gmfn {
            let f: GmfnFn = std::mem::transmute(g);
            let mut buf = [0u8; 260];
            let n = f(h_proc, va as *const std::ffi::c_void, buf.as_mut_ptr(), 260);
            if n > 0 {
                let s = String::from_utf8_lossy(&buf[..n as usize]);
                return s.rsplit(['\\','/']).next().unwrap_or("").to_string();
            }
        }
        String::from("?")
    };

    let mut last_mod = String::new();
    let mut polls = 0u32;
    loop {
        let mut ctx: CONTEXT = std::mem::zeroed();
        ctx.ContextFlags = crate::proc_ctrl::CONTEXT_FLAGS;
        if GetThreadContext(h_thread, &mut ctx) == 0 {
            crate::log::msg(&format!("diag: process DIED after {} polls; last module={}", polls, last_mod));
            return;
        }
        if ctx.Eip == bp3 { crate::log::msg("diag: BP3 reached!"); return; }
        let m = modname(ctx.Eip);
        if m != last_mod {
            crate::log::msg(&format!("diag: EIP {:#010x} entered module [{}] eax={:#x}", ctx.Eip, m, ctx.Eax));
            last_mod = m;
        }
        polls += 1;
        if polls > 600 { crate::log::msg("diag: 600 polls elapsed, stopping"); return; }
        Sleep(15);
    }
}

// ---- Shared helpers ---------------------------------------------------------

// Set up entry stub fields common to SD 2.11/2.30/2.40/2.51/2.60.
// ep_sub = subtracted from ep_byte; loader_off_idx = index into api_struct; bp1_delta = offset to first BP.
// Returns (ep_base, proc_ep_va, first_bp_va).
unsafe fn setup_ep_stub(
    state: &Arc<Mutex<State>>,
    ep_sub: u32,
    loader_idx: u32,
    bp1_delta: u32,
) -> (u32, u32, u32) {
    let mut st = state.lock();
    let ep = st.ep_byte.wrapping_sub(ep_sub);
    read_proc_h(st.process_info, ep, st.api_struct.as_mut_ptr(), 0x1000);
    let off = u32::from_le_bytes(
        st.api_struct[loader_idx as usize..loader_idx as usize + 4]
            .try_into()
            .unwrap(),
    );
    let loader = ep
        .wrapping_add(loader_idx)
        .wrapping_add(4)
        .wrapping_add(off);
    st.proc_loader_va = loader;
    let proc_ep = ep.wrapping_add(loader_idx).wrapping_sub(1);
    st.proc_ep_va = proc_ep;
    write_proc_st(
        &st,
        proc_ep,
        &st.patches[L_0040F3CC_OFF..L_0040F3CC_OFF + 2],
    );
    let bp1 = ep.wrapping_add(bp1_delta);
    st.cur_bp_va = bp1;
    write_proc_st(&st, bp1, &st.patches[L_0040F3CC_OFF..L_0040F3CC_OFF + 2]);
    (ep, proc_ep, bp1)
}

fn xor_buf_pairs(key: &mut [u32], v0: u32, v1: u32, top: usize) {
    let mut off = top;
    loop {
        let i = off / 4;
        if i + 1 < key.len() {
            key[i] ^= v0;
            key[i + 1] ^= v1;
        }
        if off < 8 {
            break;
        }
        off -= 8;
    }
}

fn xor_buf_pairs_key2(key: &mut [u32], v0: u32, v1: u32, top: usize) {
    xor_buf_pairs(key, v0, v1, top);
}

fn xor_buf_quad(key: &mut [u32], src: &[u32], top: usize) {
    let mut off = top;
    loop {
        let i = off / 4;
        if i + 3 < key.len() && src.len() >= 4 {
            key[i] ^= src[0];
            key[i + 1] ^= src[1];
            key[i + 2] ^= src[2];
            key[i + 3] ^= src[3];
        }
        if off < 16 {
            break;
        }
        off -= 16;
    }
}

// State extension methods for reading/writing u32 in patches[]
impl State {
    pub fn patches_read_u32(&self, off: usize) -> u32 {
        u32::from_le_bytes(self.patches[off..off + 4].try_into().unwrap())
    }
    pub fn patches_write_u32(&mut self, off: usize, val: u32) {
        self.patches[off..off + 4].copy_from_slice(&val.to_le_bytes());
    }
}
