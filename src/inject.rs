#![cfg(windows)]

use std::ffi::CStr;
use std::sync::Arc;
use parking_lot::Mutex;

use windows_sys::Win32::{
    Foundation::{CloseHandle, HANDLE, INVALID_HANDLE_VALUE},
    Storage::FileSystem::{
        CreateFileA, GetFileSize, GetFileTime, ReadFile, SetFileAttributesA, SetFileTime,
        WriteFile, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, OPEN_EXISTING,
    },
    System::Memory::{VirtualAlloc, VirtualFree, MEM_COMMIT, MEM_RELEASE, PAGE_READWRITE},
};

use crate::{log::set_status_text, state::State};

#[derive(Debug)]
enum Action {
    Sd202Exe,
    Sd205Exe,
    Sd202Dll,
    Sd205Dll,
    Sd211,
    Sd211Dll,
    Sd211DllV2,
    Sd230,
    Sd240,
    Sd251,
    Sd260Nocd,
    Reset,
}

pub fn unwrap_thread_proc(state: Arc<Mutex<State>>) {
    unsafe {
        // Dump/trace flags and ui_ver_a are set from argv before this runs.
        set_status_text(c"Reading file...");

        // Open the (argv-supplied) target file.
        {
            let mut st = state.lock();
            // Lowercase for the case-insensitive .exe/.dll extension check.
            st.sz_target_path.make_ascii_lowercase();
            SetFileAttributesA(st.sz_target_path.as_ptr(), FILE_ATTRIBUTE_NORMAL);

            let h = CreateFileA(
                st.sz_target_path.as_ptr(),
                0x8000_0000,
                7, // FILE_SHARE_READ|WRITE|DELETE: allow opening runblack.exe while it runs
                std::ptr::null(),
                OPEN_EXISTING,
                FILE_ATTRIBUTE_NORMAL,
                0,
            );
            if h == INVALID_HANDLE_VALUE {
                drop(st);
                err(&state, c"Can't open file!");
                return;
            }
            st.h_file_in = h;
            GetFileTime(
                h,
                &mut st.ft_creation[0] as *mut u64 as *mut _,
                &mut st.ft_access[0] as *mut u64 as *mut _,
                &mut st.ft_write[0] as *mut u64 as *mut _,
            );

            let sz = GetFileSize(h, std::ptr::null_mut());
            st.file_size = sz;
            let alloc = ((sz + 0x10000) & 0x3FFF_0000) as usize;
            st.alloc_size = alloc as u32;
            // Heap-allocated, zero-initialized buffer sized to alloc.
            // Replaces the original VirtualAlloc(PAGE_READWRITE) buffer.
            st.lp_file_data = vec![0u8; alloc];
            let mut nr: u32 = 0;
            ReadFile(h, st.lp_file_data.as_mut_ptr() as *mut _, sz, &mut nr, std::ptr::null_mut());
            CloseHandle(h);
            if nr != sz {
                drop(st);
                err(&state, c"Cannot read from encrypted file.");
                return;
            }

            // Validate MZ/PE headers
            let d = &st.lp_file_data[..sz as usize];
            if d.len() < 0x40 || u16::from_le_bytes([d[0], d[1]]) != 0x5A4D {
                drop(st);
                err(&state, c"This is not a valid PE file.");
                return;
            }
            let pe_off = u32::from_le_bytes(d[0x3C..0x40].try_into().unwrap()) as usize;
            if pe_off + 4 > d.len()
                || u32::from_le_bytes(d[pe_off..pe_off + 4].try_into().unwrap()) != 0x4550
            {
                drop(st);
                err(&state, c"This is not a valid PE file.");
                return;
            }
            let num_sections = u16::from_le_bytes([d[pe_off + 6], d[pe_off + 7]]) as u32;
            let image_base = u32::from_le_bytes(d[pe_off + 0x34..pe_off + 0x38].try_into().unwrap());
            let ep_rva = u32::from_le_bytes(d[pe_off + 0x28..pe_off + 0x2C].try_into().unwrap());
            let opt_sz = u16::from_le_bytes([d[pe_off + 20], d[pe_off + 21]]) as usize;
            st.pe_hdr_off = pe_off as u32;
            st.num_sections = num_sections;
            st.image_base = image_base;
            st.ep_byte = image_base.wrapping_add(ep_rva);
            st.section_hdrs_off = pe_off as u32 + 0x18 + opt_sz as u32;

            // .exe vs .dll
            let path_end = st
                .sz_target_path
                .iter()
                .position(|&b| b == 0)
                .unwrap_or(255);
            let tail = &st.sz_target_path[path_end.saturating_sub(4)..path_end];
            if tail == b".dll" {
                st.is_dll = 1;
            } else if tail == b".exe" {
                st.is_dll = 0;
            } else {
                drop(st);
                err(&state, c"Filename doesn't end with EXE or DLL.\nPlease rename the file and try again.");
                return;
            }
        }

        set_status_text(c"Scanning for version...");

        crate::log::msg("=== Unwrap clicked ===");
        {
            let st = state.lock();
            let path = std::str::from_utf8(
                &st.sz_target_path[..st.sz_target_path.iter().position(|&b| b == 0).unwrap_or(0)],
            ).unwrap_or("?");
            crate::log::msg(&format!("target: {}", path));
            crate::log::hex("file_size", st.file_size);
            crate::log::hex("image_base", st.image_base);
            crate::log::hex("ep_byte (VA)", st.ep_byte);
            crate::log::hex("num_sections", st.num_sections);
            crate::log::hex("is_dll", st.is_dll);
        }

        // OEP-dump mode: with SafeDiscShim installed the loader self-decrypts and
        // runs to the original entry point; just spawn it, wait for the in-memory
        // .text to decrypt, and snapshot the plaintext sections. No breakpoints.
        if std::env::var("SD2_OEP_DUMP").is_ok() {
            oep_dump(&state);
            cleanup_and_reset(&state);
            return;
        }

        let action = match scan_version(&state) {
            Ok(a) => a,
            Err(msg) => {
                crate::log::msg("scan_version returned error");
                err(&state, msg);
                return;
            }
        };
        {
            let st = state.lock();
            crate::log::hex("sd_ver_major", st.sd_ver_major);
            crate::log::hex("sd_ver_minor", st.sd_ver_minor);
            crate::log::hex("sd_ver_build", st.sd_ver_build);
            crate::log::msg(&format!("dispatch -> {:?}", action));
        }

        match action {
            Action::Reset => {}
            Action::Sd202Exe => crate::inject_phase1::inject_sd202_exe(&state),
            Action::Sd205Exe => crate::inject_phase1::inject_sd205_exe(&state),
            Action::Sd202Dll => crate::inject_phase1::inject_sd202_dll(&state),
            Action::Sd205Dll => crate::file_write::inject_sd205_dll(&state),
            Action::Sd211 => crate::big_decrypt::inject_sd211(&state),
            Action::Sd211Dll => crate::file_write::inject_sd211_dll(&state),
            Action::Sd211DllV2 => crate::file_write::inject_sd211_dll_v2(&state),
            Action::Sd230 => crate::big_decrypt::inject_sd230(&state),
            Action::Sd240 => crate::big_decrypt::inject_sd240(&state),
            Action::Sd251 => crate::big_decrypt::inject_sd251(&state),
            Action::Sd260Nocd => crate::big_decrypt::inject_sd260_nocd(&state),
        }

        cleanup_and_reset(&state);
    }
}

// OEP-dump: spawn the target (SafeDiscShim handles secdrv+anti-debug so it
// self-decrypts), wait for the in-memory .text to differ from the on-disk
// (encrypted) copy, then write SD2cleaned.exe with decrypted .text/.rdata plus
// raw text_decrypted.bin etc. for offline RE.
#[cfg(windows)]
unsafe fn oep_dump(state: &Arc<Mutex<State>>) {
    use windows_sys::Win32::System::Threading::{
        Sleep, OpenProcess, TerminateProcess, PROCESS_ALL_ACCESS,
    };
    use windows_sys::Win32::System::Diagnostics::ToolHelp::{
        CreateToolhelp32Snapshot, Process32First, Process32Next, PROCESSENTRY32, TH32CS_SNAPPROCESS,
    };
    use windows_sys::Win32::Foundation::{CloseHandle, HANDLE};

    struct Sec { name: String, va: u32, vsz: u32, raw: u32, rsz: u32 }
    let (image_base, secs) = {
        let st = state.lock();
        let n = st.num_sections as usize;
        let base = st.section_hdrs_off as usize;
        let mut v = Vec::new();
        for i in 0..n {
            let s = &st.lp_file_data[base + i*0x28 .. base + i*0x28 + 0x28];
            v.push(Sec {
                name: String::from_utf8_lossy(&s[0..8]).trim_end_matches('\0').to_string(),
                vsz: u32::from_le_bytes(s[0x08..0x0C].try_into().unwrap()),
                va:  u32::from_le_bytes(s[0x0C..0x10].try_into().unwrap()),
                rsz: u32::from_le_bytes(s[0x10..0x14].try_into().unwrap()),
                raw: u32::from_le_bytes(s[0x14..0x18].try_into().unwrap()),
            });
        }
        (st.image_base, v)
    };

    let s0 = &secs[0];
    let probe = 0x2000usize;
    let minsz = s0.vsz.min(s0.rsz) as usize;
    let end_off = minsz.saturating_sub(0x4000);     // ~end of .text: bulk-decrypt done
    let near_off = minsz.saturating_sub(0x40000);   // ~near end: slow down stepping
    let txt_va = image_base.wrapping_add(s0.va);
    let mid_off = (minsz / 2).min(0x200000);        // ~mid of .text: catch the bulk loop mid-stride
    let (disk_end, disk_near, disk_start, disk_mid) = { let st = state.lock(); (
        st.lp_file_data[s0.raw as usize + end_off .. s0.raw as usize + end_off + probe].to_vec(),
        st.lp_file_data[s0.raw as usize + near_off .. s0.raw as usize + near_off + probe].to_vec(),
        st.lp_file_data[s0.raw as usize .. s0.raw as usize + probe].to_vec(),
        st.lp_file_data[s0.raw as usize + mid_off .. s0.raw as usize + mid_off + probe].to_vec(),
    )};
    let va_end = txt_va.wrapping_add(end_off as u32);
    let va_near = txt_va.wrapping_add(near_off as u32);
    let va_start = txt_va;
    let va_mid = txt_va.wrapping_add(mid_off as u32);

    // Spawn SUSPENDED (AppCompat/SafeDiscShim applies; the CD must be in the drive so
    // SafeDisc's media check passes). Then STEP it under whole-process suspension: a
    // short resume burst, suspend, check .text. The instant .text is plaintext we stop
    // -- so it decrypts but never free-runs into the game code that crashes the PC.
    use windows_sys::Win32::System::LibraryLoader::{GetModuleHandleA, GetProcAddress};
    let ntdll = GetModuleHandleA(c"ntdll.dll".as_ptr() as *const u8);
    type NtP = unsafe extern "system" fn(HANDLE) -> i32;
    let nt_resume: NtP = std::mem::transmute(GetProcAddress(ntdll, c"NtResumeProcess".as_ptr() as *const u8).unwrap());
    let nt_suspend: NtP = std::mem::transmute(GetProcAddress(ntdll, c"NtSuspendProcess".as_ptr() as *const u8).unwrap());

    // (pid, handle) for every runblack we are holding SUSPENDED between bursts.
    let mut procs: Vec<(u32, HANDLE)> = Vec::new();
    let scan_only = std::env::var("SD2_OEP_SCAN").is_ok();
    if scan_only {
        crate::log::msg("oep_dump: SCAN-ONLY -- launch runblack.exe NOW; I'll suspend it the instant it appears, before it can crash");
    } else {
        // Note: cleaner-spawned runblack does NOT get the SafeDiscShim AppCompat shim
        // (it shows the secdrv 'admin' dialog), so spawning won't decrypt. Use SCAN-ONLY
        // with a user (Explorer) launch instead.
        if !crate::proc_ctrl::spawn_target(state) { crate::log::msg("oep_dump: spawn_target failed"); return; }
        let h = state.lock().process_info as usize as HANDLE;
        nt_suspend(h);
        procs.push((state.lock().process_info, h));
    }

    crate::log::msg("oep_dump: stepping ALL runblack instances under suspension (CD must be in drive)");
    let mut found: HANDLE = 0;
    let mut mem = vec![0u8; probe];
    let dump_early = std::env::var("SD2_DUMP_MEM_EARLY").is_ok();
    let mut early_done = false;
    let mut bulk_started = false;
    // SEED mode: snapshot the loader at byte-counter 0 (setup done, before the first
    // .text byte) so an offline emulator can regenerate the whole CFB stream. RVAs are
    // off the loader's own ImageBase (0x10000000); defaults are the B&W 2.60.052 loader.
    let seed_mode = std::env::var("SD2_SEED").is_ok();
    let rva_env = |k: &str, d: u32| std::env::var(k).ok()
        .and_then(|s| u32::from_str_radix(s.trim().trim_start_matches("0x"), 16).ok()).unwrap_or(d);
    let ctr_rva = rva_env("SD2_CTR_RVA", 0xc39d0);   // global byte counter
    let rng_rva = rva_env("SD2_RNG_RVA", 0xc47b0);   // C++ RNG/key-schedule object ptr (set when setup done)
    let code_lo = rva_env("SD2_CODE_LO", 0x3000);    // loader decrypt-code window (driver..cipher..read)
    let code_hi = rva_env("SD2_CODE_HI", 0x21000);
    // The ~df cipher module is identified by PE-header fields present at LOAD time (before
    // its code self-decrypts): several SafeDisc modules share ImageBase 0x10000000, but only
    // ~df has this SizeOfImage + TimeDateStamp (and it's the only one big enough to hold the
    // counter at 0xc39d0). Found by region scan so we catch it before the byte-counter moves.
    let df_size = rva_env("SD2_DF_SIZE", 0xcf000);
    let df_tds  = rva_env("SD2_DF_TDS", 0x3c76503b);
    let cipher_rva = rva_env("SD2_CIPHER_RVA", 0x1cf40); // cipher entry (8b 44 24 08 ...)
    let mut seed_best: u32 = 0xFFFF_FFFF;
    let mut bp: Vec<(u32, u32, u8, u8, bool)> = Vec::new(); // (pid, cipher_va, orig0, orig1, rearm_pending)
    // Skip cipher calls whose length != this (the config/key blob is 0xc6 bytes; a .text page is 0x1000).
    let txt_len = rva_env("SD2_TXT_LEN", 0x1000);
    let mut seed_logged = false;
    let mut seed_locked = false;
    let mut seed_dumped = false;
    let mut loader_bases: Vec<(u32, u32)> = Vec::new(); // (pid, loader base) cache
    let budget = if scan_only { 30000 } else { 1500 };
    'step: for i in 0..budget {
        // Discover new runblack instances (the relaunch) and FREEZE them immediately,
        // before they can free-run into the game code that crashes the PC.
        let snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
        if snap as isize != -1 {
            let mut pe: PROCESSENTRY32 = std::mem::zeroed();
            pe.dwSize = std::mem::size_of::<PROCESSENTRY32>() as u32;
            if Process32First(snap, &mut pe) != 0 {
                loop {
                    let nm: Vec<u8> = pe.szExeFile.iter().take_while(|&&c| c != 0).map(|&c| c as u8).collect();
                    if nm.eq_ignore_ascii_case(b"runblack.exe")
                        && !procs.iter().any(|&(p, _)| p == pe.th32ProcessID) {
                        let h = OpenProcess(PROCESS_ALL_ACCESS, 0, pe.th32ProcessID);
                        if h != 0 {
                            nt_suspend(h);
                            procs.push((pe.th32ProcessID, h));
                            crate::log::msg(&format!("oep_dump: new runblack pid={} -> suspended", pe.th32ProcessID));
                        }
                    }
                    if Process32Next(snap, &mut pe) == 0 { break; }
                }
            }
            CloseHandle(snap);
        }
        // Bulk decrypt is front-to-back: the near-end probe drives burst speed, the
        // end probe means the whole .text is decrypted (still before the OEP/game).
        let mut near_done = false;
        for &(pid, h) in &procs {
            let hu = h as usize as u32;
            // Track when the bulk decrypt has started (first chunk decrypted).
            if !bulk_started
                && crate::proc_ctrl::read_proc_h(hu, va_start, mem.as_mut_ptr(), probe) && mem != disk_start {
                bulk_started = true;
            }
            // EARLY snapshot at ~mid-bulk: the thread is then inside the hot bulk AES
            // loop (not a setup helper). Captures context + code + stack + EBX target.
            if dump_early && !early_done
                && crate::proc_ctrl::read_proc_h(hu, va_mid, mem.as_mut_ptr(), probe) && mem != disk_mid {
                crate::log::msg(&format!("oep_dump: ~mid-bulk decrypted in pid={} -- MID-BULK loader dump", pid));
                log_thread_eips(pid, h);
                dump_loader_mem(h, "keymem_early");
                early_done = true;
            }
            if crate::proc_ctrl::read_proc_h(hu, va_near, mem.as_mut_ptr(), probe) && mem != disk_near { near_done = true; }
            // SEED: while the loader is in its decrypt code with the byte-counter still 0
            // and the key-schedule object set up, snapshot it (overwrite). The LAST such
            // snapshot before the counter increments is the clean byte-0 state.
            if seed_mode && !seed_locked {
                // Find the ~df module by region scan + PE-header match (load-time, before its
                // code decrypts), cache its base, then poll the byte-counter every step and
                // snapshot at the smallest counter seen (== 0 -> the universal byte-0 seed).
                let mut base_opt = loader_bases.iter().find(|&&(p, _)| p == pid).map(|&(_, b)| b);
                if base_opt.is_none() {
                    if let Some(b) = find_df_base(h, df_size, df_tds) {
                        loader_bases.push((pid, b)); base_opt = Some(b);
                        crate::log::msg(&format!("oep_dump: SEED ~df module found pid={} base={:#x} (PE-header match)", pid, b));
                    }
                }
                if let Some(base) = base_opt {
                    let cipher_va = base + cipher_rva;
                    // Arm a jmp-self BP at the cipher entry once decrypted (prologue 8b 44 24 08).
                    // The cipher is REUSED (config/key blob first, then .text pages), so on each hit
                    // we check the length arg ([esp+8]): skip != txt_len (config) and re-arm for the
                    // next call; dump on the first .text page (len 0x1000) = the true .text byte-0.
                    let have = bp.iter().any(|b| b.0 == pid);
                    if !have {
                        let mut pro = [0u8; 4];
                        if crate::proc_ctrl::read_proc_h(hu, cipher_va, pro.as_mut_ptr(), 4) && pro == [0x8b, 0x44, 0x24, 0x08] {
                            if crate::proc_ctrl::write_proc_h(hu, cipher_va, &[0xEB, 0xFE]) {
                                bp.push((pid, cipher_va, pro[0], pro[1], false));
                                crate::log::msg(&format!("oep_dump: SEED BP armed pid={} cipher@{:#x}", pid, cipher_va));
                            }
                        }
                    }
                    if let Some(entry) = bp.iter_mut().find(|b| b.0 == pid) {
                        let (_, cva, o0, o1, rearm) = (entry.0, entry.1, entry.2, entry.3, entry.4);
                        if rearm {
                            // re-arm once the loader thread has left the entry (config call ran)
                            if !thread_eip_at(pid, cva) {
                                crate::proc_ctrl::write_proc_h(hu, cva, &[0xEB, 0xFE]);
                                entry.4 = false;
                            }
                        } else if let Some(esp) = thread_esp_at(pid, cva) {
                            let mut lb = [0u8; 4];
                            let len = if crate::proc_ctrl::read_proc_h(hu, esp + 8, lb.as_mut_ptr(), 4) { u32::from_le_bytes(lb) } else { 0 };
                            crate::proc_ctrl::write_proc_h(hu, cva, &[o0, o1]); // restore so the thread proceeds
                            if len == txt_len {
                                let mut cb = [0u8; 4];
                                let ctr = if crate::proc_ctrl::read_proc_h(hu, base + ctr_rva, cb.as_mut_ptr(), 4) { u32::from_le_bytes(cb) } else { 0 };
                                dump_loader_mem(h, "keymem_seed");
                                seed_dumped = true; seed_locked = true;
                                crate::log::msg(&format!("oep_dump: SEED .text cipher call pid={} len={:#x} counter={} -- BYTE-0 snapshot, restored", pid, len, ctr));
                            } else {
                                entry.4 = true; // skip this (config) call, re-arm for the next
                                crate::log::msg(&format!("oep_dump: SEED skip cipher call pid={} len={:#x} (not .text) -- re-arming", pid, len));
                            }
                        }
                    }
                }
            }
            if crate::proc_ctrl::read_proc_h(hu, va_end, mem.as_mut_ptr(), probe) && mem != disk_end {
                crate::log::msg(&format!("oep_dump: .text bulk decrypt complete in pid={} at step {} -- held suspended", pid, i));
                found = h; break 'step;
            }
        }
        // Big bursts during the loader's bulk decrypt (safe); tiny bursts once near the
        // end so the burst that finishes + jumps into the game over-runs minimally.
        // Patient 50ms poll until runblack appears; fast 30ms through the loader setup
        // (until the bulk starts); then fine 3ms steps through the bulk so the mid-bulk
        // snapshot lands while the hot AES loop is running.
        let burst = if procs.is_empty() { 50 }
            else if seed_mode && !seed_locked && !bulk_started { 1 }
            else if dump_early && !bulk_started { 30 }
            else if dump_early && !early_done { 3 }
            else if near_done { 3 } else { 30 };
        for &(_, h) in &procs { nt_resume(h); }
        Sleep(burst);
        for &(_, h) in &procs { nt_suspend(h); }
        if i % 100 == 0 { crate::log::msg(&format!("oep_dump: step {} ({} runblack held)", i, procs.len())); }
    }
    if found == 0 { crate::log::msg("oep_dump: no instance decrypted within budget"); }

    if found == 0 {
        crate::log::msg("oep_dump: no decrypted runblack found (timeout)");
    } else {
        if std::env::var("SD2_UNPACK").is_ok() {
            let oep = std::env::var("SD2_OEP").ok()
                .and_then(|s| u32::from_str_radix(s.trim().trim_start_matches("0x"), 16).ok())
                .unwrap_or(0);
            if oep != 0 { unpack_at_oep(found, oep, image_base); }
        }
        let mut img = { let st = state.lock(); st.lp_file_data[..st.file_size as usize].to_vec() };
        for s in &secs {
            if s.name == ".text" || s.name == ".rdata" {
                let n = s.vsz.min(s.rsz) as usize;
                if n == 0 || s.raw as usize + n > img.len() { continue; }
                let mut buf = vec![0u8; n];
                if crate::proc_ctrl::read_proc_h(found as u32, image_base.wrapping_add(s.va), buf.as_mut_ptr(), n) {
                    let nz = buf.iter().filter(|&&b| b != 0).count();
                    img[s.raw as usize .. s.raw as usize + n].copy_from_slice(&buf);
                    crate::log::msg(&format!("oep_dump: captured {} ({} bytes, {} nonzero)", s.name, n, nz));
                }
            }
        }
        match std::fs::write("SD2cleaned.exe", &img) {
            Ok(()) => { crate::log::msg(&format!("oep_dump: wrote SD2cleaned.exe ({} bytes)", img.len()));
                        mark_success(); println!("ok: wrote SD2cleaned.exe (OEP-dump; decrypted .text/.rdata)"); }
            Err(e) => crate::log::msg(&format!("oep_dump: write failed: {}", e)),
        }
        // also dump raw decrypted .text/.rdata + xor for RE
        let s_t = &secs[0];
        let n = s_t.vsz.min(s_t.rsz) as usize;
        let mut t = vec![0u8; n];
        if crate::proc_ctrl::read_proc_h(found as u32, txt_va, t.as_mut_ptr(), n) {
            let _ = std::fs::write("text_decrypted.bin", &t);
            let enc = { let st = state.lock(); st.lp_file_data[s_t.raw as usize .. s_t.raw as usize + n].to_vec() };
            let _ = std::fs::write("text_encrypted.bin", &enc);
            let xor: Vec<u8> = t.iter().zip(enc.iter()).map(|(a,b)| a^b).collect();
            let _ = std::fs::write("text_xor.bin", &xor);
            crate::log::msg("oep_dump: wrote text_decrypted.bin / text_encrypted.bin / text_xor.bin");
        }
        // Optional: snapshot the still-suspended loader's memory so we can search it
        // offline for the TEA key (it can't be recovered from the plaintext alone).
        if std::env::var("SD2_DUMP_MEM").is_ok() { dump_loader_mem(found, "keymem"); }
    }

    // Tear down all runblack.exe + ~tmp helpers we (or SafeDisc) spawned.
    let snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if snap as isize != -1 {
        let mut pe: PROCESSENTRY32 = std::mem::zeroed();
        pe.dwSize = std::mem::size_of::<PROCESSENTRY32>() as u32;
        if Process32First(snap, &mut pe) != 0 {
            loop {
                let nm: Vec<u8> = pe.szExeFile.iter().take_while(|&&c| c != 0).map(|&c| c as u8).collect();
                if nm.eq_ignore_ascii_case(b"runblack.exe") || nm.starts_with(b"~e") || nm.starts_with(b"~f") {
                    let h = OpenProcess(PROCESS_ALL_ACCESS, 0, pe.th32ProcessID);
                    if h != 0 { TerminateProcess(h, 1); CloseHandle(h); }
                }
                if Process32Next(snap, &mut pe) == 0 { break; }
            }
        }
        CloseHandle(snap);
    }
    if found != 0 { CloseHandle(found); }
}

// Dump the (suspended) loader's heap (MEM_PRIVATE) + its own image region
// (MEM_IMAGE around runblack's 0x400000 base, which holds the sd_loader section)
// to keymem.bin, with an index of (base u32, len u32) per region in keymem.idx.
// We then search this offline for the 16-byte TEA key.
// Log every thread's EIP in the (suspended) process. At a mid-decrypt suspend, the
// decrypting thread's EIP sits inside the .text decrypt loop -> locates the cipher.
#[cfg(windows)]
unsafe fn log_thread_eips(pid: u32, h_proc: HANDLE) {
    use windows_sys::Win32::System::Diagnostics::ToolHelp::{
        CreateToolhelp32Snapshot, Thread32First, Thread32Next, THREADENTRY32, TH32CS_SNAPTHREAD,
    };
    use windows_sys::Win32::System::Threading::{OpenThread, THREAD_GET_CONTEXT};
    use windows_sys::Win32::System::Diagnostics::Debug::{GetThreadContext, CONTEXT};
    let snap = CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0);
    if snap as isize == -1 { return; }
    let mut te: THREADENTRY32 = std::mem::zeroed();
    te.dwSize = std::mem::size_of::<THREADENTRY32>() as u32;
    if Thread32First(snap, &mut te) != 0 {
        loop {
            if te.th32OwnerProcessID == pid {
                let th = OpenThread(THREAD_GET_CONTEXT, 0, te.th32ThreadID);
                if th != 0 {
                    let mut ctx: CONTEXT = std::mem::zeroed();
                    ctx.ContextFlags = 0x0001_0007; // CONTEXT_FULL (CONTROL|INTEGER|SEGMENTS), i386
                    if GetThreadContext(th, &mut ctx) != 0 {
                        crate::log::msg(&format!(
                            "  thread {} EIP={:#x} ESP={:#x} EAX={:#x} EBX={:#x} ECX={:#x} EDX={:#x} ESI={:#x} EDI={:#x} EBP={:#x}",
                            te.th32ThreadID, ctx.Eip, ctx.Esp, ctx.Eax, ctx.Ebx, ctx.Ecx, ctx.Edx, ctx.Esi, ctx.Edi, ctx.Ebp));
                        // Non-system EIP = the loader/decrypt thread -> dump code, stack, and EBX target.
                        if ctx.Eip != 0 && ctx.Eip < 0x7000_0000 {
                            dump_region_at(h_proc, ctx.Eip);
                            dump_region_at(h_proc, ctx.Esp);
                            if ctx.Ebx > 0x1_0000 && ctx.Ebx < 0x7000_0000 { dump_region_at(h_proc, ctx.Ebx); }
                        }
                    }
                    CloseHandle(th);
                }
            }
            if Thread32Next(snap, &mut te) == 0 { break; }
        }
    }
    CloseHandle(snap);
}

// VirtualQueryEx the region containing `va` and dump it page-by-page (so a
// partially-committed region still yields the committed pages) to eipcode_<base>.bin.
#[cfg(windows)]
unsafe fn dump_region_at(h: HANDLE, va: u32) {
    use windows_sys::Win32::System::Memory::{VirtualQueryEx, MEMORY_BASIC_INFORMATION};
    let mut mbi: MEMORY_BASIC_INFORMATION = std::mem::zeroed();
    if VirtualQueryEx(h, va as *const _, &mut mbi, std::mem::size_of::<MEMORY_BASIC_INFORMATION>()) == 0 { return; }
    let base = mbi.BaseAddress as usize;
    // Dump 2 MB from the region base, page-by-page, so we also capture the adjacent
    // AES T-tables + round-key schedule that live just above the decrypt code.
    let rsz = 0x20_0000usize;
    let mut buf = vec![0u8; rsz];
    let mut off = 0usize;
    while off < rsz {
        let n = 0x1000.min(rsz - off);
        crate::proc_ctrl::read_proc_h(h as usize as u32, (base + off) as u32, buf[off..].as_mut_ptr(), n);
        off += 0x1000;
    }
    let name = format!("eipcode_{:08x}.bin", base);
    let _ = std::fs::write(&name, &buf);
    crate::log::msg(&format!("  dumped EIP region base={:#x} size={:#x} -> {}", base, rsz, name));
}

// Find the ~df cipher module by walking the (suspended) process's committed regions and
// matching PE-header fields that are plaintext from load time (so we catch it BEFORE its
// code self-decrypts and the byte-counter moves): MZ + ImageBase 0x10000000 + the unique
// SizeOfImage and TimeDateStamp. (Several SafeDisc modules share ImageBase 0x10000000.)
// If any thread of `pid` is at EIP == `va` (spinning on a jmp-self BP), return its ESP.
#[cfg(windows)]
unsafe fn thread_esp_at(pid: u32, va: u32) -> Option<u32> {
    use windows_sys::Win32::System::Diagnostics::ToolHelp::{
        CreateToolhelp32Snapshot, Thread32First, Thread32Next, THREADENTRY32, TH32CS_SNAPTHREAD,
    };
    use windows_sys::Win32::System::Threading::{OpenThread, THREAD_GET_CONTEXT};
    use windows_sys::Win32::System::Diagnostics::Debug::{GetThreadContext, CONTEXT};
    let snap = CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0);
    if snap as isize == -1 { return None; }
    let mut te: THREADENTRY32 = std::mem::zeroed();
    te.dwSize = std::mem::size_of::<THREADENTRY32>() as u32;
    let mut res = None;
    if Thread32First(snap, &mut te) != 0 {
        loop {
            if te.th32OwnerProcessID == pid {
                let th = OpenThread(THREAD_GET_CONTEXT, 0, te.th32ThreadID);
                if th != 0 {
                    let mut ctx: CONTEXT = std::mem::zeroed();
                    ctx.ContextFlags = 0x0001_0007;
                    if GetThreadContext(th, &mut ctx) != 0 && ctx.Eip == va { res = Some(ctx.Esp); }
                    CloseHandle(th);
                }
            }
            if res.is_some() || Thread32Next(snap, &mut te) == 0 { break; }
        }
    }
    CloseHandle(snap);
    res
}

// True if any thread of `pid` is currently at EIP == `va` (spinning on a jmp-self BP).
#[cfg(windows)]
unsafe fn thread_eip_at(pid: u32, va: u32) -> bool {
    use windows_sys::Win32::System::Diagnostics::ToolHelp::{
        CreateToolhelp32Snapshot, Thread32First, Thread32Next, THREADENTRY32, TH32CS_SNAPTHREAD,
    };
    use windows_sys::Win32::System::Threading::{OpenThread, THREAD_GET_CONTEXT};
    use windows_sys::Win32::System::Diagnostics::Debug::{GetThreadContext, CONTEXT};
    let snap = CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0);
    if snap as isize == -1 { return false; }
    let mut te: THREADENTRY32 = std::mem::zeroed();
    te.dwSize = std::mem::size_of::<THREADENTRY32>() as u32;
    let mut hit = false;
    if Thread32First(snap, &mut te) != 0 {
        loop {
            if te.th32OwnerProcessID == pid {
                let th = OpenThread(THREAD_GET_CONTEXT, 0, te.th32ThreadID);
                if th != 0 {
                    let mut ctx: CONTEXT = std::mem::zeroed();
                    ctx.ContextFlags = 0x0001_0007;
                    if GetThreadContext(th, &mut ctx) != 0 && ctx.Eip == va { hit = true; }
                    CloseHandle(th);
                }
            }
            if hit || Thread32Next(snap, &mut te) == 0 { break; }
        }
    }
    CloseHandle(snap);
    hit
}

#[cfg(windows)]
unsafe fn find_df_base(h: HANDLE, want_size: u32, want_tds: u32) -> Option<u32> {
    use windows_sys::Win32::System::Memory::{VirtualQueryEx, MEMORY_BASIC_INFORMATION, MEM_COMMIT};
    let hu = h as usize as u32;
    let mut addr: usize = 0x1_0000;
    while addr < 0x7f00_0000 {
        let mut mbi: MEMORY_BASIC_INFORMATION = std::mem::zeroed();
        if VirtualQueryEx(h, addr as *const _, &mut mbi, std::mem::size_of::<MEMORY_BASIC_INFORMATION>()) == 0 { break; }
        let rsz = if mbi.RegionSize == 0 { 0x1000 } else { mbi.RegionSize };
        if mbi.State == MEM_COMMIT && mbi.BaseAddress as usize == mbi.AllocationBase as usize {
            let base = mbi.AllocationBase as u32;
            let mut mz = [0u8; 2]; let mut lf = [0u8; 4];
            if base != 0
                && crate::proc_ctrl::read_proc_h(hu, base, mz.as_mut_ptr(), 2) && mz == [0x4D, 0x5A]
                && crate::proc_ctrl::read_proc_h(hu, base + 0x3c, lf.as_mut_ptr(), 4) {
                let pe_off = u32::from_le_bytes(lf);
                let mut ib = [0u8; 4]; let mut si = [0u8; 4]; let mut td = [0u8; 4];
                if crate::proc_ctrl::read_proc_h(hu, base.wrapping_add(pe_off).wrapping_add(0x34), ib.as_mut_ptr(), 4)
                    && u32::from_le_bytes(ib) == 0x1000_0000
                    && crate::proc_ctrl::read_proc_h(hu, base.wrapping_add(pe_off).wrapping_add(0x50), si.as_mut_ptr(), 4)
                    && u32::from_le_bytes(si) == want_size
                    && crate::proc_ctrl::read_proc_h(hu, base.wrapping_add(pe_off).wrapping_add(0x08), td.as_mut_ptr(), 4)
                    && u32::from_le_bytes(td) == want_tds {
                    return Some(base);
                }
            }
        }
        let next = (mbi.BaseAddress as usize).wrapping_add(rsz);
        if next <= addr { break; }
        addr = next;
    }
    None
}

#[cfg(windows)]
unsafe fn dump_loader_mem(h: HANDLE, name: &str) {
    use windows_sys::Win32::System::Memory::{
        VirtualQueryEx, MEMORY_BASIC_INFORMATION, MEM_COMMIT, MEM_PRIVATE,
        PAGE_GUARD, PAGE_NOACCESS,
    };
    let mut out: Vec<u8> = Vec::new();
    let mut idx: Vec<u8> = Vec::new();
    let mut addr: usize = 0x10000;
    let mut mbi: MEMORY_BASIC_INFORMATION = std::mem::zeroed();
    let szmbi = std::mem::size_of::<MEMORY_BASIC_INFORMATION>();
    while addr < 0x7FFF_0000 {
        if VirtualQueryEx(h, addr as *const _, &mut mbi, szmbi) == 0 { break; }
        let base = mbi.BaseAddress as usize;
        let rsz = mbi.RegionSize as usize;
        if rsz == 0 { break; }
        let readable = mbi.State == MEM_COMMIT && mbi.Protect != 0
            && (mbi.Protect & PAGE_GUARD) == 0 && mbi.Protect != PAGE_NOACCESS;
        let exec = readable && (mbi.Protect & 0xF0) != 0;   // PAGE_EXECUTE* family
        if exec {
            crate::log::msg(&format!("  exec region: {:#011x} size={:#x} type={:#x} prot={:#x}",
                base, rsz, mbi.Type, mbi.Protect));
        }
        // Capture ALL readable memory in the low 256 MB (the whole loader: image, arena,
        // AES code region, heaps) plus any private memory -- skip the high system DLLs.
        // EXCEPT for the byte-0 seed: capture EVERYTHING committed (incl. system DLLs) so the
        // emulator can run the cipher's one-time init, which reads system-DLL data.
        let full = name == "keymem_seed";
        let want = readable && rsz < 0x4000000
            && (full || mbi.Type == MEM_PRIVATE || (base >= 0x10000 && base < 0x1000_0000));
        if want {
            // Page-by-page so a partially-committed region still yields its committed pages.
            let mut buf = vec![0u8; rsz];
            let mut got = false;
            let mut off = 0usize;
            while off < rsz {
                let n = 0x1000.min(rsz - off);
                if crate::proc_ctrl::read_proc_h(h as usize as u32, (base + off) as u32, buf[off..].as_mut_ptr(), n) { got = true; }
                off += 0x1000;
            }
            if got {
                idx.extend_from_slice(&(base as u32).to_le_bytes());
                idx.extend_from_slice(&(rsz as u32).to_le_bytes());
                out.extend_from_slice(&buf);
            }
        }
        addr = base.wrapping_add(rsz);
        if addr <= base { break; }
    }
    let _ = std::fs::write(format!("{}.bin", name), &out);
    let _ = std::fs::write(format!("{}.idx", name), &idx);
    crate::log::msg(&format!("oep_dump: dumped loader memory -> {}.bin ({} bytes, {} regions)", name, out.len(), idx.len()/8));
}

// OEP-trap unpack helper: patch EB FE at the OEP, resume the (already-.text-decrypted)
// process so the SafeDisc loader resolves the IAT and jumps to the OEP, trap it there,
// then dump the fully-loaded image + module list for offline import reconstruction.
#[cfg(windows)]
unsafe fn unpack_at_oep(h: HANDLE, oep: u32, image_base: u32) {
    use windows_sys::Win32::System::Threading::{Sleep, OpenThread, GetProcessId, THREAD_GET_CONTEXT};
    use windows_sys::Win32::System::Diagnostics::Debug::{GetThreadContext, CONTEXT, WriteProcessMemory};
    use windows_sys::Win32::System::Memory::{VirtualProtectEx, PAGE_EXECUTE_READWRITE};
    use windows_sys::Win32::System::Diagnostics::ToolHelp::{
        CreateToolhelp32Snapshot, Thread32First, Thread32Next, THREADENTRY32, TH32CS_SNAPTHREAD,
        Module32First, Module32Next, MODULEENTRY32, TH32CS_SNAPMODULE, TH32CS_SNAPMODULE32,
    };
    use windows_sys::Win32::System::LibraryLoader::{GetModuleHandleA, GetProcAddress};
    let pid = GetProcessId(h);
    let ntdll = GetModuleHandleA(c"ntdll.dll".as_ptr() as *const u8);
    type NtP = unsafe extern "system" fn(HANDLE) -> i32;
    let nt_resume: NtP = std::mem::transmute(GetProcAddress(ntdll, c"NtResumeProcess".as_ptr() as *const u8).unwrap());
    let nt_suspend: NtP = std::mem::transmute(GetProcAddress(ntdll, c"NtSuspendProcess".as_ptr() as *const u8).unwrap());

    // save + patch OEP with EB FE (jmp $)
    let mut orig = [0u8; 2];
    crate::proc_ctrl::read_proc_h(h as usize as u32, oep, orig.as_mut_ptr(), 2);
    let mut oldp: u32 = 0;
    VirtualProtectEx(h, oep as *const _, 2, PAGE_EXECUTE_READWRITE, &mut oldp);
    let patch = [0xEBu8, 0xFEu8];
    let mut nw: usize = 0;
    WriteProcessMemory(h, oep as *const _, patch.as_ptr() as *const _, 2, &mut nw);
    crate::log::msg(&format!("unpack: patched OEP {:#x} (orig {:02x?}); resuming to trap", oep, orig));
    nt_resume(h);

    // poll any thread's EIP == OEP
    let mut hit = false;
    for _ in 0..30000 {
        let snap = CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0);
        if snap as isize != -1 {
            let mut te: THREADENTRY32 = std::mem::zeroed();
            te.dwSize = std::mem::size_of::<THREADENTRY32>() as u32;
            if Thread32First(snap, &mut te) != 0 {
                loop {
                    if te.th32OwnerProcessID == pid {
                        let th = OpenThread(THREAD_GET_CONTEXT, 0, te.th32ThreadID);
                        if th != 0 {
                            let mut ctx: CONTEXT = std::mem::zeroed();
                            ctx.ContextFlags = 0x0001_0001;
                            if GetThreadContext(th, &mut ctx) != 0 && ctx.Eip == oep { hit = true; }
                            CloseHandle(th);
                        }
                    }
                    if Thread32Next(snap, &mut te) == 0 { break; }
                }
            }
            CloseHandle(snap);
        }
        if hit { break; }
        Sleep(1);
    }
    nt_suspend(h);
    crate::log::msg(&format!("unpack: OEP trap hit={}", hit));
    // restore original OEP bytes so the dump has real code there
    WriteProcessMemory(h, oep as *const _, orig.as_ptr() as *const _, 2, &mut nw);

    // dump all committed readable memory in [0x400000, 0x10000000] (the image + the
    // SafeDisc import-stub arena) with an index, for offline import reconstruction.
    use windows_sys::Win32::System::Memory::{
        VirtualQueryEx, MEMORY_BASIC_INFORMATION, MEM_COMMIT, PAGE_GUARD, PAGE_NOACCESS,
    };
    let _ = image_base;
    let mut out: Vec<u8> = Vec::new();
    let mut idx: Vec<u8> = Vec::new();
    let mut addr: usize = 0x40_0000;
    let mut mbi: MEMORY_BASIC_INFORMATION = std::mem::zeroed();
    let szmbi = std::mem::size_of::<MEMORY_BASIC_INFORMATION>();
    while addr < 0x1000_0000 {
        if VirtualQueryEx(h, addr as *const _, &mut mbi, szmbi) == 0 { break; }
        let base = mbi.BaseAddress as usize;
        let rsz = mbi.RegionSize as usize;
        if rsz == 0 { break; }
        let readable = mbi.State == MEM_COMMIT && mbi.Protect != 0
            && (mbi.Protect & PAGE_GUARD) == 0 && mbi.Protect != PAGE_NOACCESS;
        if readable && rsz < 0x200_0000 {
            let mut buf = vec![0u8; rsz];
            let mut got = false;
            let mut o2 = 0usize;
            while o2 < rsz {
                let n = 0x1000.min(rsz - o2);
                if crate::proc_ctrl::read_proc_h(h as usize as u32, (base + o2) as u32, buf[o2..].as_mut_ptr(), n) { got = true; }
                o2 += 0x1000;
            }
            if got {
                idx.extend_from_slice(&(base as u32).to_le_bytes());
                idx.extend_from_slice(&(rsz as u32).to_le_bytes());
                out.extend_from_slice(&buf);
            }
        }
        addr = base.wrapping_add(rsz);
        if addr <= base { break; }
    }
    let _ = std::fs::write("dumpimg.bin", &out);
    let _ = std::fs::write("dumpimg.idx", &idx);

    // dump module list (base, size, name) for IAT resolution
    let mut mods = String::new();
    let snap = CreateToolhelp32Snapshot(TH32CS_SNAPMODULE | TH32CS_SNAPMODULE32, pid);
    if snap as isize != -1 {
        let mut me: MODULEENTRY32 = std::mem::zeroed();
        me.dwSize = std::mem::size_of::<MODULEENTRY32>() as u32;
        if Module32First(snap, &mut me) != 0 {
            loop {
                let nm: Vec<u8> = me.szModule.iter().take_while(|&&c| c != 0).map(|&c| c as u8).collect();
                mods.push_str(&format!("{:#x},{:#x},{}\n", me.modBaseAddr as usize, me.modBaseSize, String::from_utf8_lossy(&nm)));
                if Module32Next(snap, &mut me) == 0 { break; }
            }
        }
        CloseHandle(snap);
    }
    let _ = std::fs::write("modules.txt", &mods);
    crate::log::msg(&format!("unpack: wrote dumpimg.bin ({} bytes, {} regions) + modules.txt", out.len(), idx.len()/8));
    println!("ok: unpack dump complete (dumpimg.bin + modules.txt)");
}

fn scan_version(state: &Arc<Mutex<State>>) -> Result<Action, &'static CStr> {
    let mut st = state.lock();
    let d = &st.lp_file_data[..st.file_size as usize];

    // Scan dword-aligned for 'BoG_' marker (MASM '_GoB' = 0x5F476F42; in memory LE = 42 6F 47 5F = "BoG_")
    let limit = d.len().saturating_sub(0x100);
    let mut found = false;
    let mut major_out = 0u32;
    let mut minor_out = 0u32;
    let mut build_out = 0u32;
    let mut i = 4usize;
    while i + 0x30 <= limit {
        if &d[i..i + 4] == b"BoG_"
            && u32::from_le_bytes(d[i + 0x10..i + 0x14].try_into().unwrap()) == 0x3E79
        {
            let major = u32::from_le_bytes(d[i + 0x20..i + 0x24].try_into().unwrap());
            if major != 0 {
                major_out = major;
                minor_out = u32::from_le_bytes(d[i + 0x24..i + 0x28].try_into().unwrap());
                build_out = u32::from_le_bytes(d[i + 0x28..i + 0x2C].try_into().unwrap());
                found = true;
                break;
            }
        }
        i += 4;
    }
    if !found {
        return Err(c"This file is not protected with Safedisc 2.");
    }
    st.sd_ver_major = major_out;
    st.sd_ver_minor = minor_out;
    st.sd_ver_build = build_out;

    // Extract section fields.
    // SafeDisc appends 2 sections: .stxt (second-to-last) and .sdat (last).
    // Assembly reads sd_text_rva/size/data_rva/data_size from section[n-2] (.stxt),
    // and sd_section_base from section[n-1] (.sdat).
    // Assembly offsets 0xDC/0xD8/0xE4/0xE0 from pPEHdr+(n-1)*0x28 resolve to
    // pSectionHdrs+(n-2)*0x28 + 0x0C/0x08/0x14/0x10 respectively.
    let n = st.num_sections as usize;
    let sec_base = st.section_hdrs_off as usize;
    let stxt = sec_base + (n - 2) * 0x28; // second-to-last = .stxt
    let sdat = sec_base + (n - 1) * 0x28; // last = .sdat
    let d = &st.lp_file_data[..st.file_size as usize];
    let sd_text_rva  = u32::from_le_bytes(d[stxt + 0x0C..stxt + 0x10].try_into().unwrap()); // VirtualAddress
    let sd_text_size = u32::from_le_bytes(d[stxt + 0x08..stxt + 0x0C].try_into().unwrap()); // VirtualSize
    let sd_data_rva  = u32::from_le_bytes(d[stxt + 0x14..stxt + 0x18].try_into().unwrap()); // PointerToRawData
    let sd_data_size = u32::from_le_bytes(d[stxt + 0x10..stxt + 0x14].try_into().unwrap()); // SizeOfRawData
    let ptr_raw = u32::from_le_bytes(d[sdat + 0x14..sdat + 0x18].try_into().unwrap()); // .sdat PointerToRawData
    let raw_sz  = u32::from_le_bytes(d[sdat + 0x10..sdat + 0x14].try_into().unwrap()); // .sdat SizeOfRawData
    st.sd_text_rva = sd_text_rva;
    st.sd_text_size = sd_text_size;
    st.sd_data_rva = sd_data_rva;
    st.sd_data_size = sd_data_size;
    st.sd_section_off = ptr_raw + raw_sz;

    let major = st.sd_ver_major;
    let minor = st.sd_ver_minor;
    let build = st.sd_ver_build;
    let ep_low = (st.ep_byte & 0xFF) as u8;
    let is_dll = st.is_dll != 0;
    let nocd = st.ui_nocd != 0;
    drop(st);

    unsafe { dispatch(major, minor, build, ep_low, is_dll, nocd, state) }
}

// Format version like assembly "v%.1u.%.2u.%.3u" padded to 12 chars with spaces.
fn ver_str(major: u32, minor: u32, build: u32) -> String {
    let s = format!("v{}.{:02}.{:03}", major, minor, build);
    format!("{:<12}", s)
}

// Build a null-terminated C string from an owned Rust string for FFI use.
fn msg_bytes(s: String) -> std::ffi::CString {
    std::ffi::CString::new(s).expect("msg contains interior NUL")
}

fn show_msg(msg: &CStr) {
    if let Ok(s) = msg.to_str() {
        crate::log::msg(&format!("[msg] {}", s.replace('\n', " | ")));
    }
}

unsafe fn dispatch(
    major: u32,
    minor: u32,
    build: u32,
    ep_low: u8,
    is_dll: bool,
    nocd: bool,
    state: &Arc<Mutex<State>>,
) -> Result<Action, &'static CStr> {
    let ver = ver_str(major, minor, build);

    // major == 1: SafeDisc 1, show "Safedisc v1.xx.xxx detected\n\nPlease use unSafedisc..."
    if major == 1 {
        let msg = msg_bytes(format!(
            "Safedisc {} detected.\n\nPlease use unSafedisc by r!sc\nor Safedisc Annihilator by ArthaXerXes\nto remove the protection.",
            ver
        ));
        show_msg(&msg);
        return Ok(Action::Reset);
    }
    // major >= 3: SafeDisc 3+
    if major >= 3 {
        let msg = msg_bytes(format!(
            "Safedisc {} protected files are not supported yet!",
            ver
        ));
        show_msg(&msg);
        return Ok(Action::Reset);
    }

    match minor {
        2 => {
            match (build, ep_low) {
                (0x28, 0xFD) => {
                    if is_dll {
                        // SD 2.02 DLL: SafeCast DLL unsupported
                        let msg = msg_bytes(format!(
                            "Safecast {} DLL's are not supported yet!",
                            ver
                        ));
                        show_msg(&msg);
                        return Ok(Action::Reset);
                    }
                    // SD 2.02.040 exe: SafeCast
                    let msg = msg_bytes(format!(
                        "This file is infected with Safecast {}\n\nPress OK to clean the file :-)",
                        ver
                    ));
                    show_msg(&msg);
                    Ok(Action::Sd202Exe)
                }
                (0x28, 0x4A) => Ok(Action::Sd211),
                (0x28, _) => {
                    show_msg(c"Although the Safedisc tag has been found,\nthe entry point doesn't refer to Safedisc code.\nProbably this file has already been cleaned.");
                    Ok(Action::Reset)
                }
                _ => {
                    if is_dll {
                        let msg = msg_bytes(format!(
                            "Safecast {} DLL's are not supported yet!",
                            ver
                        ));
                        show_msg(&msg);
                        return Ok(Action::Reset);
                    }
                    // Unknown SD 2.02 build: unknown revision, try anyway (SafeCast variant)
                    let msg = msg_bytes(format!(
                        "Safecast {} detected.\nThis is an unknown revision number.\nPlease report this.\n\nI will try to clean this file,\nbut it may end in unpredictable results...",
                        ver
                    ));
                    show_msg(&msg);
                    Ok(Action::Sd202Exe)
                }
            }
        }
        5 => match (build, ep_low) {
            (0x1E, 0xFD) => {
                let msg = msg_bytes(format!(
                    "This file is infected with Safedisc {}\n\nPress OK to clean the file :-)",
                    ver
                ));
                show_msg(&msg);
                if is_dll {
                    Ok(Action::Sd202Dll)
                } else {
                    Ok(Action::Sd205Exe)
                }
            }
            (0x1E, _) => {
                show_msg(c"Although the Safedisc tag has been found,\nthe entry point doesn't refer to Safedisc code.\nProbably this file has already been cleaned.");
                Ok(Action::Reset)
            }
            _ => {
                let msg = msg_bytes(format!(
                    "Safedisc {} detected.\nThis is an unknown revision number.\nPlease report this.\n\nI will try to clean this file,\nbut it may end in unpredictable results...",
                    ver
                ));
                show_msg(&msg);
                if is_dll {
                    Ok(Action::Sd202Dll)
                } else {
                    Ok(Action::Sd205Exe)
                }
            }
        },
        0xA => {
            if build == 0x1E && ep_low == 0xFD {
                if is_dll {
                    let msg = msg_bytes(format!(
                        "DLL files protected with Safedisc {} are not supported yet.\nPlease report this.",
                        ver
                    ));
                    show_msg(&msg);
                    return Ok(Action::Reset);
                }
                let msg = msg_bytes(format!(
                    "This file is infected with Safedisc {}\n\nPress OK to clean the file :-)",
                    ver
                ));
                show_msg(&msg);
                Ok(Action::Sd205Dll)
            } else if build == 0x1E {
                show_msg(c"Although the Safedisc tag has been found,\nthe entry point doesn't refer to Safedisc code.\nProbably this file has already been cleaned.");
                Ok(Action::Reset)
            } else {
                if is_dll {
                    let msg = msg_bytes(format!(
                        "DLL files protected with Safedisc {} are not supported yet.\nPlease report this.",
                        ver
                    ));
                    show_msg(&msg);
                    return Ok(Action::Reset);
                }
                let msg = msg_bytes(format!(
                    "Safedisc {} detected.\nThis is an unknown revision number.\nPlease report this.\n\nI will try to clean this file,\nbut it may end in unpredictable results...",
                    ver
                ));
                show_msg(&msg);
                Ok(Action::Sd205Dll)
            }
        }
        0xB => match build {
            0x0A | 0x14 | 0x28 | 0x3C if ep_low == 0x4A => {
                if is_dll {
                    if build == 0x0A {
                        // SD 2.11.010 DLL: SafeCast DLL v2
                        let msg = msg_bytes(format!(
                            "This file is infected with Safecast {}\n\nPress OK to clean the file :-)",
                            ver
                        ));
                        show_msg(&msg);
                        Ok(Action::Sd211DllV2)
                    } else {
                        let msg = msg_bytes(format!(
                            "Safecast {} DLL's are not supported yet!",
                            ver
                        ));
                        show_msg(&msg);
                        Ok(Action::Reset)
                    }
                } else {
                    // SD 2.11 exe: SafeCast variant
                    let msg = msg_bytes(format!(
                        "This file is infected with Safecast {}\n\nPress OK to clean the file :-)",
                        ver
                    ));
                    show_msg(&msg);
                    if build <= 0x14 {
                        Ok(Action::Sd211Dll)
                    } else {
                        Ok(Action::Sd211)
                    }
                }
            }
            0x0A | 0x14 | 0x28 | 0x3C => {
                show_msg(c"Although the Safedisc tag has been found,\nthe entry point doesn't refer to Safedisc code.\nProbably this file has already been cleaned.");
                Ok(Action::Reset)
            }
            _ => {
                if is_dll {
                    let msg = msg_bytes(format!(
                        "Safecast {} DLL's are not supported yet!",
                        ver
                    ));
                    show_msg(&msg);
                    return Ok(Action::Reset);
                }
                // Unknown SD 2.11 build: SafeCast unknown rev
                let msg = msg_bytes(format!(
                    "Safecast {} detected.\nThis is an unknown revision number.\nPlease report this.\n\nI will try to clean this file,\nbut it may end in unpredictable results...",
                    ver
                ));
                show_msg(&msg);
                if build < 0x1E {
                    Ok(Action::Sd211Dll)
                } else {
                    Ok(Action::Sd211)
                }
            }
        },
        0x1E => {
            match build {
                0x1E | 0x1F | 0x21 if ep_low == 0x4A => {
                    if is_dll {
                        let msg = msg_bytes(format!(
                            "DLL files protected with Safedisc {} are not supported yet.\nPlease report this.",
                            ver
                        ));
                        show_msg(&msg);
                        return Ok(Action::Reset);
                    }
                    let msg = msg_bytes(format!(
                        "This file is infected with Safedisc {}\n\nPress OK to clean the file :-)",
                        ver
                    ));
                    show_msg(&msg);
                    Ok(Action::Sd230)
                }
                0x1E | 0x1F | 0x21 => {
                    show_msg(c"Although the Safedisc tag has been found,\nthe entry point doesn't refer to Safedisc code.\nProbably this file has already been cleaned.");
                    Ok(Action::Reset)
                }
                _ => {
                    if is_dll {
                        let msg = msg_bytes(format!(
                            "DLL files protected with Safedisc {} are not supported yet.\nPlease report this.",
                            ver
                        ));
                        show_msg(&msg);
                        return Ok(Action::Reset);
                    }
                    let msg = msg_bytes(format!(
                        "Safedisc {} detected.\nThis is an unknown revision number.\nPlease report this.\n\nI will try to clean this file,\nbut it may end in unpredictable results...",
                        ver
                    ));
                    show_msg(&msg);
                    Ok(Action::Sd230)
                }
            }
        }
        0x28 => {
            match build {
                0x0A | 0x0B if ep_low == 0x52 => {
                    if is_dll {
                        let msg = msg_bytes(format!(
                            "DLL files protected with Safedisc {} are not supported yet.\nPlease report this.",
                            ver
                        ));
                        show_msg(&msg);
                        return Ok(Action::Reset);
                    }
                    let msg = msg_bytes(format!(
                        "This file is infected with Safedisc {}\n\nPress OK to clean the file :-)",
                        ver
                    ));
                    show_msg(&msg);
                    Ok(Action::Sd240)
                }
                0x0A | 0x0B => {
                    show_msg(c"Although the Safedisc tag has been found,\nthe entry point doesn't refer to Safedisc code.\nProbably this file has already been cleaned.");
                    Ok(Action::Reset)
                }
                _ => {
                    if is_dll {
                        let msg = msg_bytes(format!(
                            "DLL files protected with Safedisc {} are not supported yet.\nPlease report this.",
                            ver
                        ));
                        show_msg(&msg);
                        return Ok(Action::Reset);
                    }
                    let msg = msg_bytes(format!(
                        "Safedisc {} detected.\nThis is an unknown revision number.\nPlease report this.\n\nI will try to clean this file,\nbut it may end in unpredictable results...",
                        ver
                    ));
                    show_msg(&msg);
                    Ok(Action::Sd240)
                }
            }
        }
        0x33 => {
            match build {
                0x14 | 0x15 if ep_low == 0x56 => {
                    if is_dll {
                        let msg = msg_bytes(format!(
                            "DLL files protected with Safedisc {} are not supported yet.\nPlease report this.",
                            ver
                        ));
                        show_msg(&msg);
                        return Ok(Action::Reset);
                    }
                    let msg = msg_bytes(format!(
                        "This file is infected with Safedisc {}\n\nPress OK to clean the file :-)",
                        ver
                    ));
                    show_msg(&msg);
                    Ok(Action::Sd251)
                }
                0x14 | 0x15 => {
                    show_msg(c"Although the Safedisc tag has been found,\nthe entry point doesn't refer to Safedisc code.\nProbably this file has already been cleaned.");
                    Ok(Action::Reset)
                }
                _ => {
                    if is_dll {
                        let msg = msg_bytes(format!(
                            "DLL files protected with Safedisc {} are not supported yet.\nPlease report this.",
                            ver
                        ));
                        show_msg(&msg);
                        return Ok(Action::Reset);
                    }
                    let msg = msg_bytes(format!(
                        "Safedisc {} detected.\nThis is an unknown revision number.\nPlease report this.\n\nI will try to clean this file,\nbut it may end in unpredictable results...",
                        ver
                    ));
                    show_msg(&msg);
                    Ok(Action::Sd251)
                }
            }
        }
        0x3C => {
            if build != 0x34 {
                if is_dll {
                    let msg = msg_bytes(format!(
                        "DLL files protected with Safedisc {} are not supported yet.\nPlease report this.",
                        ver
                    ));
                    show_msg(&msg);
                    return Ok(Action::Reset);
                }
                let msg = msg_bytes(format!(
                    "Safedisc {} detected.\nThis version is not supported yet!\nPlease report this.",
                    ver
                ));
                show_msg(&msg);
                return Ok(Action::Reset);
            }
            if ep_low != 0x56 {
                show_msg(c"Although the Safedisc tag has been found,\nthe entry point doesn't refer to Safedisc code.\nProbably this file has already been cleaned.");
                return Ok(Action::Reset);
            }
            if is_dll {
                let msg = msg_bytes(format!(
                    "DLL files protected with Safedisc {} are not supported yet.\nPlease report this.",
                    ver
                ));
                show_msg(&msg);
                return Ok(Action::Reset);
            }
            if nocd {
                state.lock().dw_bac = 1;
                let msg = msg_bytes(format!(
                    "This file is infected with Safedisc {}\n\nPlease remove/unmount any CD-ROM from your drives.\nThen press OK to attempt to create a No-CD Loader.",
                    ver
                ));
                show_msg(&msg);
            } else {
                let msg = msg_bytes(format!(
                    "This file is infected with Safedisc {}\n\nPlease remove/unmount any CD-ROM from your drives.\nThen press OK to try to unwrap the file.",
                    ver
                ));
                show_msg(&msg);
            }
            Ok(Action::Sd260Nocd)
        }
        _ => {
            // Unknown minor version
            if is_dll {
                let msg = msg_bytes(format!(
                    "DLL files protected with Safedisc {} are not supported yet.\nPlease report this.",
                    ver
                ));
                show_msg(&msg);
                return Ok(Action::Reset);
            }
            let msg = msg_bytes(format!(
                "Safedisc {} detected.\nThis version is not supported yet!\nPlease report this.",
                ver
            ));
            show_msg(&msg);
            Ok(Action::Reset)
        }
    }
}

pub fn err_heap_create(state: &Arc<Mutex<State>>) {
    err(state, c"Cannot create heap!");
}
pub fn err_heap_alloc(state: &Arc<Mutex<State>>) {
    err(state, c"Cannot allocate heap!");
}
pub fn err_not_done(state: &Arc<Mutex<State>>) {
    err(state, c"Process not finished successfully.\n\nLicense must be still valid\nor you must have a valid response code\nin order to create a cleaned file.");
}

fn err(state: &Arc<Mutex<State>>, msg: &CStr) {
    if let Ok(s) = msg.to_str() {
        eprintln!("error: {}", s.replace('\n', " | "));
    }
    cleanup_and_reset(state);
}

pub fn cleanup_and_reset(state: &Arc<Mutex<State>>) {
    // Kill the whole target tree (target + any SafeDisc cleanup child / relaunch)
    // so nothing outlives the cleaner to crash and pop Wine's debugger.
    crate::proc_ctrl::kill_job();
    unsafe {
        let mut st = state.lock();
        // In dump mode the target was aborted mid-decryption -- kill it so it
        // doesn't keep spinning in our stub or in SafeDisc's loader code.
        if crate::dump::any_enabled() && st.process_info != 0 {
            use windows_sys::Win32::System::Threading::TerminateProcess;
            TerminateProcess(st.process_info as usize as HANDLE, 1);
        }
        // Restore EP bytes in target process if needed
        if st.is_exe_flag != 0 && st.process_info != 0 {
            use windows_sys::Win32::System::Diagnostics::Debug::WriteProcessMemory;
            WriteProcessMemory(
                st.process_info as usize as HANDLE,
                st.proc_ep_va as *const _,
                st.patches[crate::data::L_0040F3D1_OFF..].as_ptr() as *const _,
                7,
                std::ptr::null_mut(),
            );
        }
        // lp_file_data is a Vec<u8>; State::new() below drops it.
        if st.h_file_in != 0 {
            CloseHandle(st.h_file_in);
        }
        if st.process_info != 0 {
            CloseHandle(st.process_info as usize as HANDLE);
        }
        if st.h_thread != 0 {
            CloseHandle(st.h_thread as usize as HANDLE);
        }
        *st = State::new();
    }
}

use std::sync::atomic::{AtomicBool, Ordering};
static SUCCESS: AtomicBool = AtomicBool::new(false);

/// True once a cleaned file was written. Read by main() for the process exit code.
pub fn succeeded() -> bool {
    SUCCESS.load(Ordering::SeqCst)
}

/// Mark that a cleaned file was successfully written (from any output path).
pub fn mark_success() {
    SUCCESS.store(true, Ordering::SeqCst);
}

pub fn write_output(state: &Arc<Mutex<State>>) {
    unsafe {
        let mut st = state.lock();
        let name = if st.is_dll != 0 {
            c"SD2cleaned.dll".as_ptr() as *const u8
        } else {
            c"SD2cleaned.exe".as_ptr() as *const u8
        };
        let h = CreateFileA(
            name,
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
            st.lp_file_data.as_ptr() as *const _,
            st.file_size,
            &mut w,
            std::ptr::null_mut(),
        );
        SetFileTime(
            h,
            &st.ft_creation[0] as *const u64 as *const _,
            &st.ft_access[0] as *const u64 as *const _,
            &st.ft_write[0] as *const u64 as *const _,
        );
        CloseHandle(h);
        set_status_text(c"Done!");
        let is_dll = st.is_dll != 0;
        drop(st);
        SUCCESS.store(true, Ordering::SeqCst);
        println!("ok: wrote {}", if is_dll { "SD2cleaned.dll" } else { "SD2cleaned.exe" });
    }
}

// ---- Rebuild variants (called by big_decrypt / inject_phase1 / file_write) ----

pub fn rebuild_exe_a(state: &Arc<Mutex<State>>) {
    crate::patches_fn::rebuild_a(state);
}
pub fn rebuild_exe_b(state: &Arc<Mutex<State>>) {
    crate::patches_fn::rebuild_b(state);
}
pub fn rebuild_exe_c(state: &Arc<Mutex<State>>) {
    crate::patches_fn::rebuild_c(state);
}
pub fn rebuild_exe_d(state: &Arc<Mutex<State>>) {
    crate::patches_fn::rebuild_d(state);
}
pub fn rebuild_exe_e(state: &Arc<Mutex<State>>) {
    crate::patches_fn::rebuild_e(state);
}
pub fn rebuild_exe_f(state: &Arc<Mutex<State>>) {
    crate::patches_fn::rebuild_f(state);
}
pub fn rebuild_exe_g(state: &Arc<Mutex<State>>) {
    crate::patches_fn::rebuild_g(state);
}
