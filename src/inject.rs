#![cfg(windows)]

use std::sync::Arc;
use parking_lot::Mutex;

use windows_sys::Win32::{
    Foundation::{CloseHandle, HANDLE, INVALID_HANDLE_VALUE},
    Storage::FileSystem::{
        CreateFileA, GetFileSize, GetFileTime, ReadFile, SetFileAttributesA, SetFileTime,
        WriteFile, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, OPEN_EXISTING,
    },
    System::Memory::{VirtualAlloc, VirtualFree, MEM_COMMIT, MEM_RELEASE, PAGE_READWRITE},
    UI::{
        Controls::IsDlgButtonChecked,
        Controls::Dialogs::{GetOpenFileNameA, OPENFILENAMEA},
        WindowsAndMessaging::{CharLowerA, MessageBoxA, MB_OK},
    },
};

use crate::{
    gui::{get_h_wnd_main, set_b_closing, set_status_text},
    state::State,
};

// Control IDs from the .rc dialog resource
pub const IDC_RADIO_VER_A: i32 = 0x401;
pub const IDC_RADIO_OPT_A: i32 = 0x3FC;
pub const IDC_CHK_OPT: i32 = 0x406;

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
        let hwnd = get_h_wnd_main();
        set_b_closing(1);

        // Read UI state before the file dialog takes focus
        {
            let mut st = state.lock();
            st.ui_ver_a = IsDlgButtonChecked(hwnd, IDC_RADIO_VER_A);
            st.ui_opt_a = IsDlgButtonChecked(hwnd, IDC_RADIO_OPT_A);
            st.ui_nocd = IsDlgButtonChecked(hwnd, IDC_CHK_OPT);
        }

        // Open file dialog
        if !open_file_dialog(&state) {
            cleanup_and_reset(&state);
            return;
        }
        set_status_text(b"Reading file...\0".as_ptr());

        // Lowercase path and open file
        {
            let mut st = state.lock();
            CharLowerA(st.sz_target_path.as_mut_ptr());
            SetFileAttributesA(st.sz_target_path.as_ptr(), FILE_ATTRIBUTE_NORMAL);

            let h = CreateFileA(
                st.sz_target_path.as_ptr(),
                0x8000_0000,
                0,
                std::ptr::null(),
                OPEN_EXISTING,
                FILE_ATTRIBUTE_NORMAL,
                0,
            );
            if h == INVALID_HANDLE_VALUE {
                drop(st);
                err(&state, b"Can't open file!\0".as_ptr());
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
            let buf = VirtualAlloc(std::ptr::null(), alloc, MEM_COMMIT, PAGE_READWRITE) as *mut u8;
            if buf.is_null() {
                CloseHandle(h);
                drop(st);
                err(&state, b"Cannot allocate memory!\0".as_ptr());
                return;
            }
            st.lp_file_data = buf;
            let mut nr: u32 = 0;
            ReadFile(h, buf as *mut _, sz, &mut nr, std::ptr::null_mut());
            CloseHandle(h);
            if nr != sz {
                drop(st);
                err(&state, b"Cannot read from encrypted file.\0".as_ptr());
                return;
            }

            // Validate MZ/PE headers
            let d = std::slice::from_raw_parts(buf, sz as usize);
            if d.len() < 0x40 || u16::from_le_bytes([d[0], d[1]]) != 0x5A4D {
                drop(st);
                err(&state, b"This is not a valid PE file.\0".as_ptr());
                return;
            }
            let pe_off = u32::from_le_bytes(d[0x3C..0x40].try_into().unwrap()) as usize;
            if pe_off + 4 > d.len()
                || u32::from_le_bytes(d[pe_off..pe_off + 4].try_into().unwrap()) != 0x4550
            {
                drop(st);
                err(&state, b"This is not a valid PE file.\0".as_ptr());
                return;
            }
            let pe = buf.add(pe_off);
            st.p_pe_hdr = pe;
            st.num_sections = u16::from_le_bytes([d[pe_off + 6], d[pe_off + 7]]) as u32;
            st.image_base = u32::from_le_bytes(d[pe_off + 0x34..pe_off + 0x38].try_into().unwrap());
            let ep_rva = u32::from_le_bytes(d[pe_off + 0x28..pe_off + 0x2C].try_into().unwrap());
            st.ep_byte = st.image_base.wrapping_add(ep_rva);
            let opt_sz = u16::from_le_bytes([d[pe_off + 20], d[pe_off + 21]]) as usize;
            st.p_section_hdrs = pe.add(0x18 + opt_sz);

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
                err(&state, b"Filename doesn't end with EXE or DLL.\nPlease rename the file and try again.\0".as_ptr());
                return;
            }
        }

        set_status_text(b"Scanning for version...\0".as_ptr());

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

unsafe fn scan_version(state: &Arc<Mutex<State>>) -> Result<Action, *const u8> {
    let mut st = state.lock();
    let d = std::slice::from_raw_parts(st.lp_file_data, st.file_size as usize);

    // Scan dword-aligned for 'BoG_' marker (MASM '_GoB' = 0x5F476F42; in memory LE = 42 6F 47 5F = "BoG_")
    let limit = d.len().saturating_sub(0x100);
    let mut found = false;
    let mut i = 4usize;
    while i + 0x30 <= limit {
        if &d[i..i + 4] == b"BoG_"
            && u32::from_le_bytes(d[i + 0x10..i + 0x14].try_into().unwrap()) == 0x3E79
        {
            let major = u32::from_le_bytes(d[i + 0x20..i + 0x24].try_into().unwrap());
            if major != 0 {
                st.sd_ver_major = major;
                st.sd_ver_minor = u32::from_le_bytes(d[i + 0x24..i + 0x28].try_into().unwrap());
                st.sd_ver_build = u32::from_le_bytes(d[i + 0x28..i + 0x2C].try_into().unwrap());
                found = true;
                break;
            }
        }
        i += 4;
    }
    if !found {
        return Err(b"This file is not protected with Safedisc 2.\0".as_ptr());
    }

    // Extract section fields.
    // SafeDisc appends 2 sections: .stxt (second-to-last) and .sdat (last).
    // Assembly reads sd_text_rva/size/data_rva/data_size from section[n-2] (.stxt),
    // and sd_section_base from section[n-1] (.sdat).
    // Assembly offsets 0xDC/0xD8/0xE4/0xE0 from pPEHdr+(n-1)*0x28 resolve to
    // pSectionHdrs+(n-2)*0x28 + 0x0C/0x08/0x14/0x10 respectively.
    let n = st.num_sections as usize;
    let sec_base = st.p_section_hdrs as usize - st.lp_file_data as usize;
    let stxt = sec_base + (n - 2) * 0x28; // second-to-last = .stxt
    let sdat = sec_base + (n - 1) * 0x28; // last = .sdat
    st.sd_text_rva  = u32::from_le_bytes(d[stxt + 0x0C..stxt + 0x10].try_into().unwrap()); // VirtualAddress
    st.sd_text_size = u32::from_le_bytes(d[stxt + 0x08..stxt + 0x0C].try_into().unwrap()); // VirtualSize
    st.sd_data_rva  = u32::from_le_bytes(d[stxt + 0x14..stxt + 0x18].try_into().unwrap()); // PointerToRawData
    st.sd_data_size = u32::from_le_bytes(d[stxt + 0x10..stxt + 0x14].try_into().unwrap()); // SizeOfRawData
    let ptr_raw = u32::from_le_bytes(d[sdat + 0x14..sdat + 0x18].try_into().unwrap()); // .sdat PointerToRawData
    let raw_sz  = u32::from_le_bytes(d[sdat + 0x10..sdat + 0x14].try_into().unwrap()); // .sdat SizeOfRawData
    st.sd_section_base = st.lp_file_data.add((ptr_raw + raw_sz) as usize);

    let major = st.sd_ver_major;
    let minor = st.sd_ver_minor;
    let build = st.sd_ver_build;
    let ep_low = (st.ep_byte & 0xFF) as u8;
    let is_dll = st.is_dll != 0;
    let nocd = st.ui_nocd != 0;
    drop(st);

    dispatch(major, minor, build, ep_low, is_dll, nocd, state)
}

// Format version like assembly "v%.1u.%.2u.%.3u" padded to 12 chars with spaces.
fn ver_str(major: u32, minor: u32, build: u32) -> String {
    let s = format!("v{}.{:02}.{:03}", major, minor, build);
    format!("{:<12}", s)
}

// Build null-terminated message bytes from a Rust string.
fn msg_bytes(s: String) -> Vec<u8> {
    let mut b = s.into_bytes();
    b.push(0);
    b
}

unsafe fn show_msg(msg: &[u8]) {
    MessageBoxA(
        get_h_wnd_main(),
        msg.as_ptr(),
        b"Safedisc 2 Cleaner\0".as_ptr(),
        MB_OK,
    );
}

unsafe fn dispatch(
    major: u32,
    minor: u32,
    build: u32,
    ep_low: u8,
    is_dll: bool,
    nocd: bool,
    state: &Arc<Mutex<State>>,
) -> Result<Action, *const u8> {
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
                    show_msg(b"Although the Safedisc tag has been found,\nthe entry point doesn't refer to Safedisc code.\nProbably this file has already been cleaned.\0");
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
                show_msg(b"Although the Safedisc tag has been found,\nthe entry point doesn't refer to Safedisc code.\nProbably this file has already been cleaned.\0");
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
                show_msg(b"Although the Safedisc tag has been found,\nthe entry point doesn't refer to Safedisc code.\nProbably this file has already been cleaned.\0");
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
                show_msg(b"Although the Safedisc tag has been found,\nthe entry point doesn't refer to Safedisc code.\nProbably this file has already been cleaned.\0");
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
                    show_msg(b"Although the Safedisc tag has been found,\nthe entry point doesn't refer to Safedisc code.\nProbably this file has already been cleaned.\0");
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
                    show_msg(b"Although the Safedisc tag has been found,\nthe entry point doesn't refer to Safedisc code.\nProbably this file has already been cleaned.\0");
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
                    show_msg(b"Although the Safedisc tag has been found,\nthe entry point doesn't refer to Safedisc code.\nProbably this file has already been cleaned.\0");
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
                show_msg(b"Although the Safedisc tag has been found,\nthe entry point doesn't refer to Safedisc code.\nProbably this file has already been cleaned.\0");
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

unsafe fn open_file_dialog(state: &Arc<Mutex<State>>) -> bool {
    let mut st = state.lock();
    let mut ofn: OPENFILENAMEA = std::mem::zeroed();
    ofn.lStructSize = std::mem::size_of_val(&ofn) as u32;
    ofn.hwndOwner = get_h_wnd_main();
    ofn.lpstrFilter = b"Safedisc 2 protected exe/dll\0*.exe;*.dll\0\0".as_ptr();
    ofn.lpstrFile = st.sz_target_path.as_mut_ptr();
    ofn.nMaxFile = 256;
    ofn.Flags = 0x1000 | 0x0800; // OFN_FILEMUSTEXIST | OFN_PATHMUSTEXIST
    drop(st);
    GetOpenFileNameA(&mut ofn) != 0
}

pub fn err_heap_create(state: &Arc<Mutex<State>>) {
    err(state, b"Cannot create heap!\0".as_ptr());
}
pub fn err_heap_alloc(state: &Arc<Mutex<State>>) {
    err(state, b"Cannot allocate heap!\0".as_ptr());
}
pub fn err_not_done(state: &Arc<Mutex<State>>) {
    err(state, b"Process not finished successfully.\n\nLicense must be still valid\nor you must have a valid response code\nin order to create a cleaned file.\0".as_ptr());
}

fn err(state: &Arc<Mutex<State>>, msg: *const u8) {
    unsafe {
        MessageBoxA(
            get_h_wnd_main(),
            msg,
            b"Safedisc 2 Cleaner\0".as_ptr(),
            MB_OK,
        );
    }
    cleanup_and_reset(state);
}

pub fn cleanup_and_reset(state: &Arc<Mutex<State>>) {
    unsafe {
        let mut st = state.lock();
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
        if !st.lp_file_data.is_null() {
            VirtualFree(
                st.lp_file_data as *mut _,
                st.alloc_size as usize,
                MEM_RELEASE,
            );
        }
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
        set_status_text(b"Press Unwrap to open protected file.\0".as_ptr());
        set_b_closing(0);
    }
}

pub fn write_output(state: &Arc<Mutex<State>>) {
    unsafe {
        let mut st = state.lock();
        let name = if st.is_dll != 0 {
            b"SD2cleaned.dll\0".as_ptr()
        } else {
            b"SD2cleaned.exe\0".as_ptr()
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
            st.lp_file_data as *const _,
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
        set_status_text(b"Done!\0".as_ptr());
        let msg = if st.is_dll != 0 {
            b"SD2Cleaned.dll created. Please rename it & test it !\n\nIf you want to unwrap another file, please restart the program.\0" as &[u8]
        } else {
            b"SD2Cleaned.exe created. Please test it !\0" as &[u8]
        };
        drop(st);
        MessageBoxA(get_h_wnd_main(), msg.as_ptr(), b"Woohoo\0".as_ptr(), MB_OK);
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
