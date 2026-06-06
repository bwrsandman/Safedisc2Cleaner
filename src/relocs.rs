// Pure-function port of import_resolve.asm, relocations.asm:
// decrypt_imports_v1..v4, demangle_api, demangle_imports,
// fix_opcodes, fix_calls_v1..v5.
// All functions are cross-platform.

// Section header (IMAGE_SECTION_HEADER, 0x28 bytes) field offsets:
const SEC_VA:     usize = 0x0C; // VirtualAddress
const SEC_SZ:     usize = 0x10; // SizeOfRawData
const SEC_RAW:    usize = 0x14; // PointerToRawData
const SEC_CUSTOM: usize = 0x34; // SafeDisc bound-marker (outside standard 0x28)
const SEC_STRIDE: usize = 0x28;

fn r32(buf: &[u8], off: usize) -> u32 {
    u32::from_le_bytes(buf[off..off + 4].try_into().unwrap())
}

fn w32(buf: &mut [u8], off: usize, val: u32) {
    buf[off..off + 4].copy_from_slice(&val.to_le_bytes());
}

fn r16(buf: &[u8], off: usize) -> u16 {
    u16::from_le_bytes(buf[off..off + 2].try_into().unwrap())
}

/// Find the byte offset of the first section header containing `rva`.
/// Skips entries where section_hdrs[off + 0x34] == rva (SafeDisc bound-marker).
fn find_section(section_hdrs: &[u8], rva: u32) -> usize {
    let mut off = 0;
    loop {
        let va     = r32(section_hdrs, off + SEC_VA);
        let sz     = r32(section_hdrs, off + SEC_SZ);
        let sec_end = va.wrapping_add(sz);
        let custom = if off + SEC_CUSTOM + 4 <= section_hdrs.len() {
            r32(section_hdrs, off + SEC_CUSTOM)
        } else {
            0
        };
        if rva <= sec_end && rva >= va && custom != rva {
            return off;
        }
        off += SEC_STRIDE;
    }
}

/// Shared section-finding phase for all decrypt_imports variants.
/// Returns (import_base_adj, new_pe_dir_size, sec_off, sec_size, sec_va).
fn find_import_section(
    section_hdrs: &[u8],
    pe_dir_size_rva: u32,
) -> (u32, u32, u32, u32, u32) {
    let soff   = find_section(section_hdrs, pe_dir_size_rva);
    let va     = r32(section_hdrs, soff + SEC_VA);
    let sz     = r32(section_hdrs, soff + SEC_SZ);
    let raw    = r32(section_hdrs, soff + SEC_RAW);

    let adj      = va.wrapping_sub(raw);
    let fofs_dir = pe_dir_size_rva.wrapping_sub(adj);
    (adj, fofs_dir, va, sz, raw)
}

/// Derive the L_00410567 byte from the first dword of buf_proc_mem.
/// Assembly: rol eax, 8; xor al, 0xAB.
fn derive_key_byte(buf_proc_mem_dw0: u32) -> u8 {
    let rotated = buf_proc_mem_dw0.rotate_left(8);
    (rotated as u8) ^ 0xAB
}

/// Walk IMAGE_IMPORT_DESCRIPTORs (terminator = both [+0] and [+0xC] are 0).
/// Calls `on_dll` for each non-terminator descriptor.
/// `base` = lpFileData - import_base_adj (for RVA -> slice-index conversion).
fn walk_import_descs(
    file_data: &mut [u8],
    import_fofs: u32,
    base_adj: u32,
    mut on_dll: impl FnMut(&mut [u8], usize, u32),
) {
    let mut desc_off = import_fofs as usize;
    loop {
        if desc_off + 0x14 > file_data.len() {
            break;
        }
        let orig_first_thunk = r32(file_data, desc_off);
        let name_rva         = r32(file_data, desc_off + 0x0C);
        if orig_first_thunk == 0 && name_rva == 0 {
            break; // terminator
        }
        on_dll(file_data, desc_off, base_adj);
        desc_off += 0x14;
    }
}

/// True if the 4-byte prefix at `off` matches KERN/kern/USER/user.
fn is_kern_user(file_data: &[u8], off: usize) -> bool {
    if off + 4 > file_data.len() {
        return false;
    }
    let dw = r32(file_data, off);
    matches!(
        dw,
        0x4E52454B | 0x6E72656B |  // KERN / kern
        0x52455355 | 0x72657375    // USER / user
    )
}

/// decrypt_imports_v1: find section, set globals, derive key byte, walk IAT.
/// IAT entries are XOR-decrypted by simple byte key = L_00410567.
/// Returns (import_base_adj, pe_dir_size_fofs, sec_off, sec_size, sec_va, l_00410567).
pub fn decrypt_imports_v1(
    section_hdrs: &[u8],
    pe_dir_size_rva: u32,
    buf_proc_mem_dw0: u32,
    file_data: &mut [u8],
    buf_api_export: &[u32],
) -> (u32, u32, u32, u32, u32, u8) {
    let (adj, fofs_dir, sec_off, sec_sz, sec_raw) =
        find_import_section(section_hdrs, pe_dir_size_rva);
    let key_byte = derive_key_byte(buf_proc_mem_dw0);

    let mut export_idx = 0usize;
    let buf_proc_mem_dw0_val = buf_proc_mem_dw0;
    walk_import_descs(file_data, fofs_dir, adj, |fd, desc, base_adj| {
        let name_rva = r32(fd, desc + 0x0C);
        let name_idx = name_rva.wrapping_sub(base_adj) as usize;
        if !is_kern_user(fd, name_idx) {
            return;
        }
        // asm di1_patch_iat: one export entry is consumed per KERN/USER DLL
        // unconditionally (ebp advances before the first-thunk test).
        let export_val = buf_api_export.get(export_idx).copied().unwrap_or(0);
        export_idx += 1;
        let iat_rva = r32(fd, desc);
        let iat_idx = iat_rva.wrapping_sub(base_adj) as usize;
        if iat_idx + 4 > fd.len() {
            return;
        }
        // asm: if first thunk already nonzero, jump to di1_dll_next -- the whole
        // DLL's thunks are left undecrypted.
        if r32(fd, iat_idx) != 0 {
            return;
        }
        w32(fd, iat_idx, export_val);
        // XOR-decrypt the thunk names in the IAT
        let mut p = iat_idx;
        loop {
            if p + 4 > fd.len() {
                break;
            }
            let thunk = r32(fd, p);
            if thunk == 0 {
                break;
            }
            let decrypted = thunk ^ buf_proc_mem_dw0_val;
            w32(fd, p, decrypted);
            p += 4;
            let name_p = decrypted.wrapping_sub(base_adj) as usize;
            if name_p + 2 > fd.len() {
                break;
            }
            // zero the hint word
            fd[name_p] = 0;
            fd[name_p + 1] = 0;
            // decrypt the name bytes using key_byte chain
            let mut q = name_p + 2;
            let mut k = key_byte;
            loop {
                if q >= fd.len() {
                    break;
                }
                let b = fd[q];
                let c = b ^ k;
                fd[q] = c;
                if c == 0 {
                    break;
                }
                k = b; // next key = original ciphertext byte
                q += 1;
            }
        }
    });

    (adj, fofs_dir, sec_off, sec_sz, sec_raw, key_byte)
}

/// decrypt_imports_v2: same section-finding + key-byte, but different IAT XOR
/// (rotating count-based XOR instead of fixed key).
pub fn decrypt_imports_v2(
    section_hdrs: &[u8],
    pe_dir_size_rva: u32,
    buf_proc_mem_dw0: u32,
    file_data: &mut [u8],
    buf_api_export: &[u32],
    import_dll_ptrs: &mut [u32],
) -> (u32, u32, u32, u32, u32, u8) {
    let (adj, fofs_dir, sec_off, sec_sz, sec_raw) =
        find_import_section(section_hdrs, pe_dir_size_rva);
    let key_byte = derive_key_byte(buf_proc_mem_dw0);

    let mut export_idx = 0usize;
    let mut dll_ptr_idx = 0usize;
    let mut iat_entry_count = 0u32;
    let mut iat_entry_idx   = 0u32;

    walk_import_descs(file_data, fofs_dir, adj, |fd, desc, base_adj| {
        let iat_rva = r32(fd, desc);
        let iat_idx = iat_rva.wrapping_sub(base_adj) as usize;
        if iat_idx < fd.len() && r32(fd, iat_idx) == 0 {
            // Store descriptor pointer
            if dll_ptr_idx < import_dll_ptrs.len() {
                import_dll_ptrs[dll_ptr_idx] = desc as u32;
                dll_ptr_idx += 1;
            }
            // Patch first thunk
            if export_idx < buf_api_export.len() {
                w32(fd, iat_idx, buf_api_export[export_idx]);
                export_idx += 1;
            }
            // Count IAT entries
            let mut count = 0u32;
            while iat_idx + (count as usize + 1) * 4 <= fd.len()
                && r32(fd, iat_idx + count as usize * 4) != 0
            {
                count += 1;
            }
            iat_entry_count = count;
            iat_entry_idx   = 0;

            // Decrypt each IAT entry with rotating rol-XOR
            let mut p = iat_idx;
            loop {
                if p + 4 > fd.len() {
                    break;
                }
                let thunk = r32(fd, p);
                if thunk == 0 {
                    break;
                }
                let rol_count = (iat_entry_count + iat_entry_idx) as u32;
                let xor_key   = buf_proc_mem_dw0.rotate_left(rol_count & 31);
                iat_entry_idx += 1;
                let decrypted = thunk ^ xor_key;
                w32(fd, p, decrypted);
                p += 4;
                let name_p = decrypted.wrapping_sub(base_adj) as usize;
                if name_p + 2 > fd.len() {
                    break;
                }
                fd[name_p] = 0;
                fd[name_p + 1] = 0;
                let mut q = name_p + 2;
                let mut k = key_byte;
                loop {
                    if q >= fd.len() {
                        break;
                    }
                    let b = fd[q];
                    let c = b ^ k;
                    fd[q] = c;
                    if c == 0 {
                        break;
                    }
                    k = b;
                    q += 1;
                }
            }
        }
    });

    (adj, fofs_dir, sec_off, sec_sz, sec_raw, key_byte)
}

/// decrypt_imports_v3: no L_00410567; IAT encrypted with xor_crypt_v1; names with xor_crypt_v3.
pub fn decrypt_imports_v3(
    section_hdrs: &[u8],
    pe_dir_size_rva: u32,
    buf_proc_mem: &[u8],
    file_data: &mut [u8],
    buf_api_export: &[u32],
    import_dll_ptrs: &mut [u32],
) -> (u32, u32, u32, u32, u32) {
    use crate::crypto::{xor_crypt_v1, xor_crypt_v3};

    let (adj, fofs_dir, sec_off, sec_sz, sec_raw) =
        find_import_section(section_hdrs, pe_dir_size_rva);

    let tea_key = [
        r32(buf_proc_mem, 0),
        r32(buf_proc_mem, 4),
        r32(buf_proc_mem, 8),
        r32(buf_proc_mem, 12),
    ];

    let mut export_idx = 0usize;
    let mut dll_ptr_idx = 0usize;

    walk_import_descs(file_data, fofs_dir, adj, |fd, desc, base_adj| {
        let iat_rva = r32(fd, desc);
        let iat_idx = iat_rva.wrapping_sub(base_adj) as usize;
        if iat_idx < fd.len() && r32(fd, iat_idx) == 0 {
            if dll_ptr_idx < import_dll_ptrs.len() {
                import_dll_ptrs[dll_ptr_idx] = desc as u32;
                dll_ptr_idx += 1;
            }
            if export_idx < buf_api_export.len() {
                w32(fd, iat_idx, buf_api_export[export_idx]);
                export_idx += 1;
            }
            // Count IAT entries
            let mut count = 0u32;
            while iat_idx + (count as usize + 1) * 4 <= fd.len()
                && r32(fd, iat_idx + count as usize * 4) != 0
            {
                count += 1;
            }

            // XOR-decrypt the IAT with xor_crypt_v1
            let iat_end = iat_idx + count as usize * 4;
            if iat_end <= fd.len() {
                xor_crypt_v1(&mut fd[iat_idx..iat_end], count as usize * 4, &tea_key);
            }

            // Decrypt each name with xor_crypt_v3
            let mut p = iat_idx;
            loop {
                if p + 4 > fd.len() {
                    break;
                }
                let thunk = r32(fd, p);
                if thunk == 0 {
                    break;
                }
                p += 4;
                let name_p = thunk.wrapping_sub(base_adj) as usize;
                if name_p + 2 > fd.len() {
                    break;
                }
                let len = fd[name_p] as usize;
                fd[name_p] = 0;
                fd[name_p + 1] = 0;
                let name_str = name_p + 2;
                if name_str + len <= fd.len() {
                    xor_crypt_v3(&mut fd[name_str..name_str + len], len, &tea_key);
                }
            }
        }
    });

    (adj, fofs_dir, sec_off, sec_sz, sec_raw)
}

/// decrypt_imports_v4: no L_00410567; IAT with xor_crypt_v2; names with xor_crypt_v4.
pub fn decrypt_imports_v4(
    section_hdrs: &[u8],
    pe_dir_size_rva: u32,
    buf_proc_mem: &[u8],
    file_data: &mut [u8],
    buf_api_export: &[u32],
    import_dll_ptrs: &mut [u32],
) -> (u32, u32, u32, u32, u32) {
    use crate::crypto::{xor_crypt_v2, xor_crypt_v4};

    let (adj, fofs_dir, sec_off, sec_sz, sec_raw) =
        find_import_section(section_hdrs, pe_dir_size_rva);

    let tea_key = [
        r32(buf_proc_mem, 0),
        r32(buf_proc_mem, 4),
        r32(buf_proc_mem, 8),
        r32(buf_proc_mem, 12),
    ];

    let mut export_idx = 0usize;
    let mut dll_ptr_idx = 0usize;

    walk_import_descs(file_data, fofs_dir, adj, |fd, desc, base_adj| {
        let iat_rva = r32(fd, desc);
        let iat_idx = iat_rva.wrapping_sub(base_adj) as usize;
        if iat_idx < fd.len() && r32(fd, iat_idx) == 0 {
            if dll_ptr_idx < import_dll_ptrs.len() {
                import_dll_ptrs[dll_ptr_idx] = desc as u32;
                dll_ptr_idx += 1;
            }
            if export_idx < buf_api_export.len() {
                w32(fd, iat_idx, buf_api_export[export_idx]);
                export_idx += 1;
            }
            let mut count = 0u32;
            while iat_idx + (count as usize + 1) * 4 <= fd.len()
                && r32(fd, iat_idx + count as usize * 4) != 0
            {
                count += 1;
            }

            let iat_end = iat_idx + count as usize * 4;
            if iat_end <= fd.len() {
                xor_crypt_v2(&mut fd[iat_idx..iat_end], count as usize * 4, &tea_key);
            }

            let mut p = iat_idx;
            loop {
                if p + 4 > fd.len() {
                    break;
                }
                let thunk = r32(fd, p);
                if thunk == 0 {
                    break;
                }
                p += 4;
                let name_p = thunk.wrapping_sub(base_adj) as usize;
                if name_p + 2 > fd.len() {
                    break;
                }
                let len = fd[name_p] as usize;
                fd[name_p] = 0;
                fd[name_p + 1] = 0;
                let name_str = name_p + 2;
                if name_str + len <= fd.len() {
                    xor_crypt_v4(&mut fd[name_str..name_str + len], len, &tea_key);
                }
            }
        }
    });

    (adj, fofs_dir, sec_off, sec_sz, sec_raw)
}

/// demangle_api: walk import descriptors for kern/user, sort each IAT.
/// Returns (sort_iat_base, sort_iat_count) from last processed descriptor.
/// With a zero-content (terminator) fixture, returns (0, 0).
pub fn demangle_api(
    file_data: &mut [u8],
    pe_dir_size_fofs: u32,
    import_base_adj: u32,
    buf_proc_mem_dw0: u32,
    sort_index_tbl: &mut [u32],
    buf_256b4: &mut [u32],
    buf_256b8: &mut [u32],
    buf_256d4: &mut [u32],
    buf_256f0: &mut [u32],
) -> (u32, u32) {
    let mut sort_iat_base  = 0u32;
    let mut sort_iat_count = 0u32;

    let mut desc_off = pe_dir_size_fofs as usize;
    loop {
        if desc_off + 0x14 > file_data.len() {
            break;
        }
        let orig = r32(file_data, desc_off);
        let name = r32(file_data, desc_off + 0x0C);
        if orig == 0 && name == 0 {
            break;
        }
        let name_idx = name.wrapping_sub(import_base_adj) as usize;
        if is_kern_user(file_data, name_idx) {
            let oft_rva = r32(file_data, desc_off);
            let oft_fp  = oft_rva.wrapping_sub(import_base_adj) as usize;
            sort_iat_base = oft_fp as u32;

            let mut count = 0u32;
            loop {
                count += 1;
                let p = oft_fp + (count as usize) * 4;
                if p + 4 > file_data.len() {
                    break;
                }
                if r32(file_data, p) == 0 {
                    break;
                }
            }
            sort_iat_count = count;

            if (count as usize) <= sort_index_tbl.len() && count > 0 {
                crate::sort::sort_by_rol(count as usize, buf_proc_mem_dw0,
                                         sort_index_tbl);
                // sort_import_tbl: permute OFT thunks.
                let mut sorted: Vec<u32> = vec![0u32; count as usize];
                for i in 0..count as usize {
                    let mut ebp = 0usize;
                    while ebp < count as usize && sort_index_tbl[ebp] != i as u32 {
                        ebp += 1;
                    }
                    if ebp >= count as usize {
                        continue;
                    }
                    let p = oft_fp + ebp * 4;
                    if p + 4 > file_data.len() {
                        continue;
                    }
                    sorted[i] = r32(file_data, p);
                }
                for (i, &v) in sorted.iter().enumerate() {
                    let p = oft_fp + i * 4;
                    if p + 4 > file_data.len() {
                        break;
                    }
                    w32(file_data, p, v);
                }
            }
        }
        desc_off += 0x14;
    }

    patch_import_tbl(file_data, pe_dir_size_fofs, import_base_adj,
                     buf_256b4, buf_256b8, buf_256d4, buf_256f0);

    (sort_iat_base, sort_iat_count)
}

/// patch_import_tbl: walk descriptors, copy OFT->FT for kernel32/user32 entries,
/// record FT RVA bounds in buf_256b4/b8 (kernel32) and buf_256d4/f0 (user32).
/// Mirrors relocations.asm patch_import_tbl.
pub fn patch_import_tbl(
    file_data: &mut [u8],
    pe_dir_size_fofs: u32,
    import_base_adj: u32,
    buf_256b4: &mut [u32],
    buf_256b8: &mut [u32],
    buf_256d4: &mut [u32],
    buf_256f0: &mut [u32],
) {
    let mut k_idx = 0usize;
    let mut u_idx = 0usize;
    let mut desc_off = pe_dir_size_fofs as usize;
    loop {
        if desc_off + 0x14 > file_data.len() {
            break;
        }
        let orig = r32(file_data, desc_off);
        let name = r32(file_data, desc_off + 0x0C);
        if orig == 0 && name == 0 {
            break;
        }
        let name_idx = name.wrapping_sub(import_base_adj) as usize;
        if name_idx + 4 <= file_data.len() {
            let dw = r32(file_data, name_idx);
            let is_kernel = matches!(dw, 0x4E52454B | 0x6E72656B);
            let is_user   = matches!(dw, 0x52455355 | 0x72657375);
            if is_kernel || is_user {
                let oft_rva = r32(file_data, desc_off);
                let ft_rva  = r32(file_data, desc_off + 0x10);
                let oft_fp_start = oft_rva.wrapping_sub(import_base_adj) as usize;
                let ft_fp_start  = ft_rva.wrapping_sub(import_base_adj) as usize;

                let mut ofp = oft_fp_start;
                let mut ffp = ft_fp_start;
                loop {
                    if ofp + 4 > file_data.len() || ffp + 4 > file_data.len() {
                        break;
                    }
                    let v = r32(file_data, ofp);
                    w32(file_data, ffp, v);
                    ofp += 4;
                    ffp += 4;
                    if v == 0 {
                        break;
                    }
                }
                let hi_fp = ffp.wrapping_sub(4);
                let hi_rva = (hi_fp as u32).wrapping_add(import_base_adj);
                if is_kernel {
                    if k_idx < buf_256b4.len() {
                        buf_256b4[k_idx] = ft_rva;
                        buf_256b8[k_idx] = hi_rva;
                        k_idx += 1;
                    }
                } else if u_idx < buf_256d4.len() {
                    buf_256d4[u_idx] = ft_rva;
                    buf_256f0[u_idx] = hi_rva;
                    u_idx += 1;
                }
            }
        }
        desc_off += 0x14;
    }
}

/// demangle_imports: for each DLL ptr, shuffle the OFT entries using sort_by_rol,
/// then collect_import_ptrs to populate import_lo_rvas / import_hi_rvas.
/// Mirrors relocations.asm demangle_imports + sort_by_rol + build_import_map +
/// collect_import_ptrs.
pub fn demangle_imports(
    file_data: &mut [u8],
    import_base_adj: u32,
    import_dll_ptrs: &[u32],
    buf_proc_mem_dw0: u32,
    sort_index_tbl: &mut [u32],
    import_lo_rvas: &mut [u32],
    import_hi_rvas: &mut [u32],
) -> (u32, u32) {
    let mut sort_iat_base  = 0u32;
    let mut sort_iat_count = 0u32;

    for &desc_fp in import_dll_ptrs.iter() {
        if desc_fp == 0 {
            break;
        }
        let dfp = desc_fp as usize;
        if dfp + 4 > file_data.len() {
            break;
        }
        let oft_rva = r32(file_data, dfp);
        let oft_fp  = oft_rva.wrapping_sub(import_base_adj) as usize;
        sort_iat_base = oft_fp as u32;

        // Count entries until first zero (starting at index 1).
        let mut count = 0u32;
        loop {
            count += 1;
            let p = oft_fp + (count as usize) * 4;
            if p + 4 > file_data.len() {
                break;
            }
            let v = r32(file_data, p);
            if v == 0 {
                break;
            }
        }
        sort_iat_count = count;

        if (count as usize) > sort_index_tbl.len() || count == 0 {
            continue;
        }
        // Shuffle indices [0..count] using LCG seeded by buf_proc_mem.
        crate::sort::sort_by_rol(count as usize, buf_proc_mem_dw0, sort_index_tbl);

        // build_import_map: for each output index i, find ebp such that
        // sort_index_tbl[ebp] == i, then output[i] = original OFT[ebp].
        let mut sorted: Vec<u32> = vec![0u32; count as usize];
        for i in 0..count as usize {
            let mut ebp = 0usize;
            while ebp < count as usize && sort_index_tbl[ebp] != i as u32 {
                ebp += 1;
            }
            if ebp >= count as usize {
                continue;
            }
            let p = oft_fp + ebp * 4;
            if p + 4 > file_data.len() {
                continue;
            }
            sorted[i] = r32(file_data, p);
        }
        for (i, &v) in sorted.iter().enumerate() {
            let p = oft_fp + i * 4;
            if p + 4 > file_data.len() {
                break;
            }
            w32(file_data, p, v);
        }
    }

    // Populate import_lo_rvas / import_hi_rvas from import_dll_ptrs.
    collect_import_ptrs(file_data, import_dll_ptrs, import_base_adj,
                        import_lo_rvas, import_hi_rvas);

    (sort_iat_base, sort_iat_count)
}

/// For each non-null descriptor file-offset in import_dll_ptrs:
///   1. Copy OriginalFirstThunk[0..N] -> FirstThunk[0..N] until zero seen
///   2. Record FirstThunk RVA range as [lo_rva, hi_rva] where
///      hi_rva = lo_rva + (entries_including_terminator - 1) * 4 - 4
/// Mirrors relocations.asm collect_import_ptrs.
pub fn collect_import_ptrs(
    file_data: &mut [u8],
    import_dll_ptrs: &[u32],
    import_base_adj: u32,
    import_lo_rvas: &mut [u32],
    import_hi_rvas: &mut [u32],
) {
    for (slot, &desc_fp) in import_dll_ptrs.iter().enumerate() {
        if desc_fp == 0 {
            return;
        }
        if slot >= import_lo_rvas.len() || slot >= import_hi_rvas.len() {
            return;
        }
        let dfp = desc_fp as usize;
        if dfp + 0x14 > file_data.len() {
            return;
        }
        let oft_rva = r32(file_data, dfp);
        let ft_rva  = r32(file_data, dfp + 0x10);

        import_lo_rvas[slot] = ft_rva;

        let oft_fp_start = oft_rva.wrapping_sub(import_base_adj) as usize;
        let ft_fp_start  = ft_rva.wrapping_sub(import_base_adj) as usize;

        let mut oft_fp = oft_fp_start;
        let mut ft_fp  = ft_fp_start;
        loop {
            if oft_fp + 4 > file_data.len() || ft_fp + 4 > file_data.len() {
                return;
            }
            let thunk = r32(file_data, oft_fp);
            w32(file_data, ft_fp, thunk);
            oft_fp += 4;
            ft_fp  += 4;
            if thunk == 0 {
                break;
            }
        }
        // Asm: edi -= ebx (back to RVA), then edi -= 4.
        // ft_fp points one past the zero terminator; -4 brings us to the terminator;
        // converting to RVA: hi_rva = ft_fp_terminator + import_base_adj.
        let hi_fp = ft_fp.wrapping_sub(4);
        import_hi_rvas[slot] = (hi_fp as u32).wrapping_add(import_base_adj);
    }
}

/// fix_opcodes: scan code section for E8/CC/CD/0F bytes and apply MD5-keyed patches.
/// pe_hdr: bytes of the PE optional header area (reads +0x104, +0x108, +0x10C).
/// buf_section1: 0x1100-byte table of (4-byte tag, 16-byte MD5, 13 bytes ext) entries (stride 0x21)
///   read at runtime from sd_base+0xB5820.
/// buf_section2: 0x1F00-byte table of (16-byte MD5, 1-byte len, ext) entries (stride 0x1A)
///   read at runtime from sd_base+0xB3968.
/// buf_tiny1: 4 bytes read from sd_base+0x1C79.
/// Mirrors relocations.asm fix_opcodes (fo_scan/fo_call_e8/fo_skip/etc).
pub fn fix_opcodes(
    pe_hdr: &[u8],
    file_data: &mut [u8],
    buf_section1: &[u8],
    buf_section2: &[u8],
    buf_tiny1: u32,
) {
    if pe_hdr.len() < 0x110 {
        return;
    }
    let mut ebx   = r32(pe_hdr, 0x104);
    let mut ecx   = r32(pe_hdr, 0x108);
    let scan_off  = r32(pe_hdr, 0x10C) as usize;

    let mut edi = scan_off;

    while ecx > 0 {
        if edi >= file_data.len() {
            break;
        }
        let b = file_data[edi];
        match b {
            0xE8 => {
                let key = ebx.wrapping_add(5);
                let state = md5_section1(key);
                // Scan buf_section1: entries 0x21 bytes, tag at [0], 16-byte MD5 at [4..20]
                let mut esi = 0usize;
                while esi + 0x21 <= buf_section1.len() {
                    if r32(buf_section1, esi) == 0 {
                        break;
                    }
                    if state[0] == r32(buf_section1, esi + 4)
                        && state[1] == r32(buf_section1, esi + 8)
                        && state[2] == r32(buf_section1, esi + 12)
                        && state[3] == r32(buf_section1, esi + 16)
                    {
                        // Match: patch 4 bytes after E8.
                        let xor_a = r32(buf_section1, esi + 4);
                        let xor_b = r32(buf_section1, esi + 0x15);
                        let mut eax = xor_a ^ xor_b ^ 0xC40C5u32;
                        eax = eax.wrapping_sub(0xF73);
                        if edi + 1 + 4 <= file_data.len() {
                            w32(file_data, edi + 1, eax);
                        }
                        break;
                    }
                    esi += 0x21;
                }
            }
            0xCC | 0xCD | 0x0F => {
                let mut key = ebx;
                if b == 0xCD {
                    key = key.wrapping_add(1);
                }
                let state = md5_section2(key, buf_tiny1);
                let mut esi = 0usize;
                while esi + 0x1A <= buf_section2.len() {
                    if r32(buf_section2, esi) == 0 {
                        break;
                    }
                    if state[0] == r32(buf_section2, esi)
                        && state[1] == r32(buf_section2, esi + 4)
                        && state[2] == r32(buf_section2, esi + 8)
                        && state[3] == r32(buf_section2, esi + 12)
                    {
                        // Match: XOR `cnt` bytes after edi with (cnt as u8).
                        // Asm: ebx = cnt; esi += 0x13; loop: lodsb; eax ^= ebx; stosb.
                        // stosb writes only AL, so effective op is byte ^ (cnt & 0xFF).
                        let cnt = buf_section2[esi + 0x10] as usize;
                        let src_off = esi + 0x13;
                        for k in 0..cnt {
                            if src_off + k >= buf_section2.len() {
                                break;
                            }
                            if edi + k >= file_data.len() {
                                break;
                            }
                            let sb = buf_section2[src_off + k];
                            file_data[edi + k] = sb ^ (cnt as u8);
                        }
                        break;
                    }
                    esi += 0x1A;
                }
            }
            _ => {}
        }
        edi += 1;
        ebx = ebx.wrapping_add(1);
        ecx -= 1;
    }
}

/// MD5 single-block hash of `key` (4-byte LE message) per md5_init_state1 layout.
fn md5_section1(key: u32) -> [u32; 4] {
    let mut state = [0x67452301u32, 0xEFCDAB89, 0x98BADCFE, 0x10325476];
    let mut msg = [0u8; 64];
    msg[0..4].copy_from_slice(&key.to_le_bytes());
    msg[4] = 0x80;
    msg[56] = 0x20; // 32-bit message length in bits
    crate::md5::load_and_decrypt(&mut state, &msg);
    state
}

/// MD5 single-block hash per md5_init_state2 layout (12-byte msg).
fn md5_section2(key: u32, buf_tiny1: u32) -> [u32; 4] {
    let mut state = [0x67452301u32, 0xEFCDAB89, 0x98BADCFE, 0x10325476];
    let mut msg = [0u8; 64];
    // msg[0..4] = buf_tiny1
    // msg[4..8] = key ^ (buf_tiny1 ^ 0x72B94563 ^ 0x2845A680) ^ 0x334650F
    // msg[8..12] = key
    // msg[12] = 0x80 (padding marker)
    // msg[56..60] = 0x60 (96-bit msg length)
    let ext_xor = buf_tiny1 ^ 0x72B94563 ^ 0x2845A680;
    let mid = key ^ ext_xor ^ 0x334650F;
    msg[0..4].copy_from_slice(&buf_tiny1.to_le_bytes());
    msg[4..8].copy_from_slice(&mid.to_le_bytes());
    msg[8..12].copy_from_slice(&key.to_le_bytes());
    msg[12] = 0x80;
    msg[56] = 0x60;
    crate::md5::load_and_decrypt(&mut state, &msg);
    state
}

/// fix_calls_v1: scan (num_sections-2) code sections for FF 15 (CALL [mem32]),
/// resolve target through kernel32/user32 IAT bounds (buf_256b4/b8/d4/f0),
/// remap entry index via (offset + buf_proc_mem) mod count, patch operand.
/// Mirrors relocations.asm fix_calls_v1 (fc1_a..fc1_f).
pub fn fix_calls_v1(
    section_hdrs: &[u8],
    num_sections: u32,
    file_data: &mut [u8],
    image_base: u32,
    buf_proc_mem_dw0: u32,
    buf_256b4: &[u32],
    buf_256b8: &[u32],
    buf_256d4: &[u32],
    buf_256f0: &[u32],
) {
    // fc1 gate: accept when (offset + buf_proc_mem) % 4 < 3.
    fix_calls_fixedrange_inner(
        section_hdrs, num_sections, file_data, image_base, buf_proc_mem_dw0,
        buf_256b4, buf_256b8, buf_256d4, buf_256f0,
        |off| off.wrapping_add(buf_proc_mem_dw0) % 4 < 3,
    );
}

/// Shared body for the fixed-range remap family (fc1 + fc2).  Scans for FF15
/// sites and remaps the operand into the kernel32/user32 IAT bounds recorded in
/// buf_256b4/b8 and buf_256d4/f0.  `accept` gates each FF15 (fc1: arithmetic
/// remainder test; fc2: SafeDisc shellcode -- offline approximated as accept-all).
fn fix_calls_fixedrange_inner(
    section_hdrs: &[u8],
    num_sections: u32,
    file_data: &mut [u8],
    image_base: u32,
    buf_proc_mem_dw0: u32,
    buf_256b4: &[u32],
    buf_256b8: &[u32],
    buf_256d4: &[u32],
    buf_256f0: &[u32],
    mut accept: impl FnMut(u32) -> bool,
) {
    let scan_count = (num_sections as usize).saturating_sub(2);

    for sec_i in 0..scan_count {
        let soff  = sec_i * SEC_STRIDE;
        let raw   = r32(section_hdrs, soff + SEC_RAW);
        let sz    = r32(section_hdrs, soff + SEC_SZ);
        if raw == 0 || sz == 0 {
            continue;
        }
        let sec_start = raw as usize;
        let sec_end   = sec_start + sz as usize;
        if sec_end > file_data.len() {
            continue;
        }

        let sd_imports_ptr = raw.wrapping_add(2);

        // ASM iter K=2 (first useful FF15 check) maps to pos = sec_start + 2.
        // Loop continues while ASM's eax < raw_end - 4 (i.e., pos < sec_end - 4).
        let mut pos = sec_start + 2;
        let scan_end = sec_end.saturating_sub(4);
        while pos < scan_end {
            if r16(file_data, pos - 2) != 0x15FF {
                pos += 1;
                continue;
            }

            let offset = (pos as u32).wrapping_sub(sd_imports_ptr);
            if !accept(offset) {
                pos += 1;
                continue;
            }

            let target_va  = r32(file_data, pos);
            let target_rva = target_va.wrapping_sub(image_base);

            // Try kernel32 ranges (asm fc1_d, edi=8 -> two slots), then user32 (fc1_f).
            let mut patched = false;
            for (lo_arr, hi_arr) in
                &[(buf_256b4, buf_256b8), (buf_256d4, buf_256f0)]
            {
                let mut matched_slot: Option<usize> = None;
                for s in (0..lo_arr.len().min(2)).rev() {
                    if lo_arr[s] == 0 {
                        continue;
                    }
                    if target_rva < lo_arr[s] || target_rva > hi_arr[s] {
                        continue;
                    }
                    matched_slot = Some(s);
                    break;
                }
                if let Some(s) = matched_slot {
                    let count = hi_arr[s].wrapping_sub(lo_arr[s]) / 4;
                    if count == 0 {
                        break;
                    }
                    let entry_idx = target_rva.wrapping_sub(lo_arr[s]) / 4;
                    let rem = offset.wrapping_add(buf_proc_mem_dw0) % count;
                    let adj = entry_idx
                        .wrapping_sub(rem)
                        .wrapping_add(count)
                        % count;
                    let new_target = adj
                        .wrapping_mul(4)
                        .wrapping_add(lo_arr[s])
                        .wrapping_add(image_base);
                    w32(file_data, pos, new_target);
                    patched = true;
                    break;
                }
            }
            let _ = patched;
            pos += 1;
        }
    }
}

/// Retry-loop accept condition for the bitmap remap family (fc3/fc4/fc5).
/// fc3: accept when bitmap byte==0, the bit is set, or adj_idx==0.
/// fc4: accept when bitmap byte==0 or the bit is set (no adj_idx==0 shortcut).
/// fc5: accept ONLY when the bit is set (no byte==0, no adj_idx==0).
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum AcceptMode {
    Fc3ByteZeroOrBitOrAdjZero,
    Fc4ByteZeroOrBit,
    Fc5BitOnly,
}

/// Pure-function fix_calls_redirect WITHOUT shellcode validation.  Patches every
/// FF15 whose operand falls inside an `import_lo_rvas..import_hi_rvas` range.
/// Used by tests + non-Windows builds.  Windows builds use the variant with
/// shellcode dispatch (see win::fix_calls_redirect_with_validator).
fn fix_calls_redirect(
    section_hdrs: &[u8],
    num_sections: u32,
    file_data: &mut [u8],
    image_base: u32,
    dw_import_misc: u32,
    sd_data_rva: u32,
    buf_proc_mem_dw0: u32,
    buf_import_rvas: &[u32],
    import_lo_rvas: &[u32],
    import_hi_rvas: &[u32],
    selector_const: usize,
    gate: bool,
    accept_mode: AcceptMode,
) {
    fix_calls_redirect_inner(
        section_hdrs, num_sections, file_data, image_base,
        dw_import_misc, sd_data_rva, buf_proc_mem_dw0,
        buf_import_rvas, import_lo_rvas, import_hi_rvas,
        selector_const, gate, accept_mode,
        |_offset| true,   // no validation: accept every FF15
    );
}

pub(crate) fn fix_calls_redirect_inner(
    section_hdrs: &[u8],
    num_sections: u32,
    file_data: &mut [u8],
    image_base: u32,
    dw_import_misc: u32,
    sd_data_rva: u32,
    buf_proc_mem_dw0: u32,
    buf_import_rvas: &[u32],
    import_lo_rvas: &[u32],
    import_hi_rvas: &[u32],
    selector_const: usize,
    gate: bool,
    accept_mode: AcceptMode,
    mut validate: impl FnMut(u32) -> bool,
) {
    // Build section_map[0..64]: index `i` recorded iff bit-0 of byte at
    // (dw_import_misc + sd_data_rva)[i*6 + selector_const] is set.
    // selector_const = 2 for fc3/fc5 (byte 6i+2), 6 for fc4 (byte 6i+6).
    let mut section_map = [0u32; 64];
    let mut map_idx = 0usize;
    let sel_fofs = (dw_import_misc as usize).wrapping_add(sd_data_rva as usize);
    for i in 0..0x40u32 {
        let off = sel_fofs + (i as usize) * 6 + selector_const;
        if off >= file_data.len() {
            break;
        }
        if file_data[off] & 1 != 0 && map_idx < section_map.len() {
            section_map[map_idx] = i;
            map_idx += 1;
        }
    }

    let scan_count = (num_sections as usize).saturating_sub(2);
    for sec_i in 0..scan_count {
        let soff = sec_i * SEC_STRIDE;
        let raw  = r32(section_hdrs, soff + SEC_RAW);
        let sz   = r32(section_hdrs, soff + SEC_SZ);
        if raw == 0 || sz == 0 {
            continue;
        }
        let sec_start = raw as usize;
        let sec_end   = sec_start + sz as usize;
        if sec_end > file_data.len() {
            continue;
        }
        let sd_imports_ptr = raw.wrapping_add(2);

        // Asm fc3_b: edx = raw_end - 4; loop continues while eax (= esi - lpFileData)
        // < edx.  After `inc esi` and `sub eax, ebx`, the FF15 check reads
        // [ecx-2..ecx] which corresponds to file_data[pos-2..pos] in our slice.
        // Starting eax (after first inc) = raw + 1 -- ASM intentionally checks one
        // byte before section[0], pulling in trailing bytes from prior section.
        // We skip that pathological first iter and start at pos = sec_start + 2
        // (which corresponds to ASM iter K=2: ecx-2 = lpFileData + raw, the FF15
        // pair starting at section[0]).
        let mut pos = sec_start + 2;
        let scan_end = sec_end.saturating_sub(4);   // ASM: eax < raw_end - 4
        while pos < scan_end {
            if r16(file_data, pos - 2) != 0x15FF {
                pos += 1;
                continue;
            }

            let offset = (pos as u32).wrapping_sub(sd_imports_ptr);

            // ASM validation: call buf_key_data shellcode twice; skip if remainder >= 2.
            if !validate(offset) {
                pos += 1;
                continue;
            }

            let target_va  = r32(file_data, pos);
            let target_rva = target_va.wrapping_sub(image_base);

            // Iterate slots high-to-low (asm starts edi=0x40, decrements by 4).
            let mut slot: Option<usize> = None;
            for s in (0..import_lo_rvas.len()).rev() {
                let lo = import_lo_rvas[s];
                let hi = import_hi_rvas[s];
                if lo == 0 {
                    continue;
                }
                if target_rva < lo || target_rva > hi {
                    continue;
                }
                slot = Some(s);
                break;
            }
            let s = match slot {
                Some(v) => v,
                None => { pos += 1; continue; }
            };

            let count = import_hi_rvas[s].wrapping_sub(import_lo_rvas[s]) / 4;
            if count == 0 {
                pos += 1;
                continue;
            }

            let initial_idx = (target_rva.wrapping_sub(import_lo_rvas[s])) / 4;

            let slot_in_map = section_map.get(s).copied().unwrap_or(0) as usize;
            let bitmap_rva  = buf_import_rvas.get(slot_in_map).copied().unwrap_or(0);
            let bitmap_fofs = (bitmap_rva as usize).wrapping_add(sd_data_rva as usize);

            // fc4/fc5 gate: skip the FF15 entirely unless check_bit_table says the
            // initial slot's bit is set (asm `call check_bit_table; jz skip`).
            if gate {
                let bb = (initial_idx / 8) as usize;
                let bmask = 1u8 << (initial_idx & 7);
                let bv = file_data.get(bitmap_fofs + bb).copied().unwrap_or(0);
                if bv & bmask == 0 {
                    pos += 1;
                    continue;
                }
            }

            // rem is computed once per FF15 (offset + buf_proc_mem invariant in
            // the inner retry loop).
            let mix = offset.wrapping_add(buf_proc_mem_dw0);
            let rem = mix % count;

            // ASM retry loop (fc3_g): adj_idx = (candidate - rem + count) % count.
            // Accept when bitmap byte == 0, bitmap bit at adj_idx is SET, or
            // adj_idx == 0.  Otherwise candidate <- adj_idx and retry.  Bound at
            // `count` iterations: rem != 0 + count permutation visits every index
            // within count steps; rem == 0 means adj_idx is constant so we accept
            // on the first pass.
            let mut candidate = initial_idx;
            let mut adj_idx = candidate;
            let bound = count.max(1) as usize;
            for _ in 0..bound {
                adj_idx = candidate
                    .wrapping_sub(rem)
                    .wrapping_add(count) % count;
                let bit_byte = (adj_idx / 8) as usize;
                let bit_mask = 1u8 << (adj_idx & 7);
                let bp = bitmap_fofs + bit_byte;
                let byte_val = file_data.get(bp).copied().unwrap_or(0);
                let primary = match accept_mode {
                    AcceptMode::Fc5BitOnly => (byte_val & bit_mask) != 0,
                    _ => byte_val == 0 || (byte_val & bit_mask) != 0,
                };
                if primary {
                    break;
                }
                // Only fc3 has the extra adj_idx==0 early-out.
                if accept_mode == AcceptMode::Fc3ByteZeroOrBitOrAdjZero && adj_idx == 0 {
                    break;
                }
                candidate = adj_idx;
            }

            let new_target = adj_idx
                .wrapping_mul(4)
                .wrapping_add(import_lo_rvas[s])
                .wrapping_add(image_base);
            w32(file_data, pos, new_target);
            pos += 1;
        }
    }
}

/// fc2: same fixed-range remap as fc1, but the per-FF15 gate is a SafeDisc
/// validation shellcode (buf_key_data+0x115) instead of fc1's arithmetic test.
/// The shellcode cannot run offline, so the pure-function path accepts every
/// FF15 (matching how the bitmap family stubs its shellcode validate).
pub fn fix_calls_v2(
    section_hdrs: &[u8],
    num_sections: u32,
    file_data: &mut [u8],
    image_base: u32,
    buf_proc_mem_dw0: u32,
    buf_256b4: &[u32],
    buf_256b8: &[u32],
    buf_256d4: &[u32],
    buf_256f0: &[u32],
) {
    fix_calls_fixedrange_inner(
        section_hdrs, num_sections, file_data, image_base, buf_proc_mem_dw0,
        buf_256b4, buf_256b8, buf_256d4, buf_256f0,
        |_off| true,
    );
}

pub fn fix_calls_v3(
    section_hdrs: &[u8],
    num_sections: u32,
    file_data: &mut [u8],
    image_base: u32,
    dw_import_misc: u32,
    sd_data_rva: u32,
    buf_proc_mem_dw0: u32,
    buf_import_rvas: &[u32],
    import_lo_rvas: &[u32],
    import_hi_rvas: &[u32],
) {
    fix_calls_redirect(section_hdrs, num_sections, file_data, image_base,
                       dw_import_misc, sd_data_rva, buf_proc_mem_dw0,
                       buf_import_rvas, import_lo_rvas, import_hi_rvas,
                       2, false, AcceptMode::Fc3ByteZeroOrBitOrAdjZero);
}

pub fn fix_calls_v4(
    section_hdrs: &[u8],
    num_sections: u32,
    file_data: &mut [u8],
    image_base: u32,
    dw_import_misc: u32,
    sd_data_rva: u32,
    buf_proc_mem_dw0: u32,
    buf_import_rvas: &[u32],
    import_lo_rvas: &[u32],
    import_hi_rvas: &[u32],
) {
    fix_calls_redirect(section_hdrs, num_sections, file_data, image_base,
                       dw_import_misc, sd_data_rva, buf_proc_mem_dw0,
                       buf_import_rvas, import_lo_rvas, import_hi_rvas,
                       6, true, AcceptMode::Fc4ByteZeroOrBit);
}

pub fn fix_calls_v5(
    section_hdrs: &[u8],
    num_sections: u32,
    file_data: &mut [u8],
    image_base: u32,
    dw_import_misc: u32,
    sd_data_rva: u32,
    buf_proc_mem_dw0: u32,
    buf_import_rvas: &[u32],
    import_lo_rvas: &[u32],
    import_hi_rvas: &[u32],
) {
    fix_calls_redirect(section_hdrs, num_sections, file_data, image_base,
                       dw_import_misc, sd_data_rva, buf_proc_mem_dw0,
                       buf_import_rvas, import_lo_rvas, import_hi_rvas,
                       2, true, AcceptMode::Fc5BitOnly);
}

// ---- Windows stateful wrappers ----------------------------------------------

#[cfg(windows)]
pub mod win {
    use std::sync::Arc;
use parking_lot::Mutex;
    use crate::state::State;

    // Helper: get scalars + cloned section header slice + api export table.
    macro_rules! extract_v1 {
        ($st:expr) => {{
            let n = $st.num_sections as usize;
            let so = $st.section_hdrs_off as usize;
            let sec_slice: Vec<u8> = $st.lp_file_data[so..so + n * 0x28].to_vec();
            let pe_dir = $st.pe_dir_size;
            let dw0 = u32::from_le_bytes($st.buf_proc_mem[0..4].try_into().unwrap());
            let api_exp: Vec<u32> = $st.buf_api_export.chunks_exact(4)
                .map(|c| u32::from_le_bytes(c.try_into().unwrap()))
                .collect();
            (sec_slice, pe_dir, dw0, api_exp)
        }};
    }

    pub fn decrypt_imports_v1(state: &Arc<Mutex<State>>) {
        let (sec, pe_dir, dw0, api_exp) = {
            let st = state.lock();
            extract_v1!(st)
        };
        let mut st = state.lock();
        let fsz = st.file_size as usize;
        let fd = &mut st.lp_file_data[..fsz];
        let (adj, fofs, sec_off, sec_sz, sec_raw, _key) =
            super::decrypt_imports_v1(&sec, pe_dir, dw0, fd, &api_exp);
        st.import_base_adj  = adj;
        st.pe_dir_size      = fofs;
        st.import_sec_off   = sec_off;
        st.import_sec_size  = sec_sz;
        st.import_sec_va    = sec_raw;
    }

    pub fn decrypt_imports_v2(state: &Arc<Mutex<State>>) {
        let (sec, pe_dir, dw0, api_exp) = {
            let st = state.lock();
            extract_v1!(st)
        };
        let mut dll_ptrs = [0u32; 16];
        let mut st = state.lock();
        let fsz = st.file_size as usize;
        let fd = &mut st.lp_file_data[..fsz];
        let (adj, fofs, sec_off, sec_sz, sec_raw, _key) =
            super::decrypt_imports_v2(&sec, pe_dir, dw0, fd, &api_exp, &mut dll_ptrs);
        st.import_base_adj  = adj;
        st.pe_dir_size      = fofs;
        st.import_sec_off   = sec_off;
        st.import_sec_size  = sec_sz;
        st.import_sec_va    = sec_raw;
        st.import_dll_ptrs[..16].copy_from_slice(&dll_ptrs);
    }

    pub fn decrypt_imports_v3(state: &Arc<Mutex<State>>) {
        let (sec, pe_dir, api_exp, proc_mem16) = {
            let st = state.lock();
            let n = st.num_sections as usize;
            let so = st.section_hdrs_off as usize;
            let sec_slice: Vec<u8> = st.lp_file_data[so..so + n * 0x28].to_vec();
            let api: Vec<u32> = st.buf_api_export.chunks_exact(4)
                .map(|c| u32::from_le_bytes(c.try_into().unwrap()))
                .collect();
            let pm: [u8; 16] = st.buf_proc_mem[..16].try_into().unwrap();
            (sec_slice, st.pe_dir_size, api, pm)
        };
        let mut dll_ptrs = [0u32; 16];
        let mut st = state.lock();
        let fsz = st.file_size as usize;
        let fd = &mut st.lp_file_data[..fsz];
        let (adj, fofs, sec_off, sec_sz, sec_raw) =
            super::decrypt_imports_v3(&sec, pe_dir, &proc_mem16, fd, &api_exp, &mut dll_ptrs);
        st.import_base_adj  = adj;
        st.pe_dir_size      = fofs;
        st.import_sec_off   = sec_off;
        st.import_sec_size  = sec_sz;
        st.import_sec_va    = sec_raw;
        st.import_dll_ptrs[..16].copy_from_slice(&dll_ptrs);
    }

    pub fn decrypt_imports_v4(state: &Arc<Mutex<State>>) {
        let (sec, pe_dir, api_exp, proc_mem16) = {
            let st = state.lock();
            let n = st.num_sections as usize;
            let so = st.section_hdrs_off as usize;
            let sec_slice: Vec<u8> = st.lp_file_data[so..so + n * 0x28].to_vec();
            let api: Vec<u32> = st.buf_api_export.chunks_exact(4)
                .map(|c| u32::from_le_bytes(c.try_into().unwrap()))
                .collect();
            let pm: [u8; 16] = st.buf_proc_mem[..16].try_into().unwrap();
            (sec_slice, st.pe_dir_size, api, pm)
        };
        let mut dll_ptrs = [0u32; 16];
        let mut st = state.lock();
        let fsz = st.file_size as usize;
        let fd = &mut st.lp_file_data[..fsz];
        let (adj, fofs, sec_off, sec_sz, sec_raw) =
            super::decrypt_imports_v4(&sec, pe_dir, &proc_mem16, fd, &api_exp, &mut dll_ptrs);
        st.import_base_adj  = adj;
        st.pe_dir_size      = fofs;
        st.import_sec_off   = sec_off;
        st.import_sec_size  = sec_sz;
        st.import_sec_va    = sec_raw;
        st.import_dll_ptrs[..16].copy_from_slice(&dll_ptrs);
    }

    pub fn demangle_api(state: &Arc<Mutex<State>>) {
        let (pe_dir_fofs, adj, dw0, mut sort_tbl, mut b4, mut b8, mut d4, mut f0) = {
            let st = state.lock();
            let dw0 = u32::from_le_bytes(
                st.buf_proc_mem[0..4].try_into().unwrap());
            (st.pe_dir_size, st.import_base_adj, dw0,
             st.sort_index_tbl.clone(),
             st.buf_256b4, st.buf_256b8, st.buf_256d4, st.buf_256f0)
        };
        let (base, count) = {
            let mut st = state.lock();
            let fsz = st.file_size as usize;
            let fd = &mut st.lp_file_data[..fsz];
            super::demangle_api(
                fd, pe_dir_fofs, adj, dw0, &mut sort_tbl,
                &mut b4, &mut b8, &mut d4, &mut f0)
        };
        let mut st = state.lock();
        st.sort_iat_base  = base;
        st.sort_iat_count = count;
        st.sort_index_tbl = sort_tbl;
        st.buf_256b4 = b4;
        st.buf_256b8 = b8;
        st.buf_256d4 = d4;
        st.buf_256f0 = f0;
    }

    pub fn demangle_imports(state: &Arc<Mutex<State>>) {
        let (adj, dll_ptrs, dw0, mut sort_tbl, mut lo, mut hi) = {
            let st = state.lock();
            (st.import_base_adj, st.import_dll_ptrs,
             u32::from_le_bytes(st.buf_proc_mem[0..4].try_into().unwrap()),
             st.sort_index_tbl.clone(),
             st.import_lo_rvas, st.import_hi_rvas)
        };
        let (base, count) = {
            let mut st = state.lock();
            let fsz = st.file_size as usize;
            let fd = &mut st.lp_file_data[..fsz];
            super::demangle_imports(
                fd, adj, &dll_ptrs, dw0, &mut sort_tbl, &mut lo, &mut hi)
        };
        let mut st = state.lock();
        st.sort_iat_base  = base;
        st.sort_iat_count = count;
        st.sort_index_tbl = sort_tbl;
        st.import_lo_rvas = lo;
        st.import_hi_rvas = hi;
    }

    pub fn fix_opcodes(state: &Arc<Mutex<State>>) {
        let (pe_hdr_bytes, bs1, bs2, tiny1) = {
            let st = state.lock();
            let pe_off = st.pe_hdr_off as usize;
            let pe_slice: Vec<u8> = st.lp_file_data[pe_off..pe_off + 0x200].to_vec();
            let bs1 = st.buf_section1.clone();
            let bs2 = st.buf_section2.clone();
            let tiny1 = u32::from_le_bytes(
                st.buf_tiny1[0..4].try_into().unwrap());
            (pe_slice, bs1, bs2, tiny1)
        };
        let mut st = state.lock();
        let fsz = st.file_size as usize;
        let fd = &mut st.lp_file_data[..fsz];
        super::fix_opcodes(&pe_hdr_bytes, fd, &bs1, &bs2, tiny1);
    }

    pub fn fix_calls_v1(state: &Arc<Mutex<State>>) {
        let (sec, n, image_base, dw0, b4, b8, d4, f0) = {
            let st = state.lock();
            let ns = st.num_sections as usize;
            let so = st.section_hdrs_off as usize;
            let sec: Vec<u8> = st.lp_file_data[so..so + ns * 0x28].to_vec();
            (sec, st.num_sections, st.image_base,
             u32::from_le_bytes(st.buf_proc_mem[0..4].try_into().unwrap()),
             st.buf_256b4, st.buf_256b8, st.buf_256d4, st.buf_256f0)
        };
        let mut st = state.lock();
        let fsz = st.file_size as usize;
        let fd = &mut st.lp_file_data[..fsz];
        super::fix_calls_v1(&sec, n, fd, image_base, dw0,
                            &b4, &b8, &d4, &f0);
    }

    /// Allocate executable copy of buf_key_data on first call; reuse on subsequent calls.
    /// Used by fix_calls_v2..v5 to dispatch SafeDisc-supplied validation shellcode at
    /// offsets 0 and 0x115 of the captured buf_key_data blob.
    use std::sync::Mutex as StdMutex;
    use std::sync::OnceLock;

    struct ValidatorBuf {
        ptr: *mut u8,
        len: usize,
    }
    // SAFETY: ValidatorBuf holds a VirtualAlloc'd RWX page; accessed only
    // through the Mutex, no aliasing concerns.
    unsafe impl Send for ValidatorBuf {}

    static SD_VALIDATOR: OnceLock<StdMutex<ValidatorBuf>> = OnceLock::new();

    fn ensure_validator(buf_key_data: &[u8]) -> *mut u8 {
        use windows_sys::Win32::System::Memory::{
            VirtualAlloc, MEM_COMMIT, MEM_RESERVE, PAGE_EXECUTE_READWRITE,
        };
        let cell = SD_VALIDATOR.get_or_init(|| {
            StdMutex::new(ValidatorBuf { ptr: std::ptr::null_mut(), len: 0 })
        });
        let mut guard = cell.lock().unwrap();
        if guard.ptr.is_null() || guard.len != buf_key_data.len() {
            let p = unsafe {
                VirtualAlloc(
                    std::ptr::null(),
                    buf_key_data.len(),
                    MEM_COMMIT | MEM_RESERVE,
                    PAGE_EXECUTE_READWRITE,
                )
            } as *mut u8;
            if p.is_null() {
                return std::ptr::null_mut();
            }
            unsafe {
                std::ptr::copy_nonoverlapping(buf_key_data.as_ptr(), p, buf_key_data.len());
            }
            guard.ptr = p;
            guard.len = buf_key_data.len();
        } else {
            // Refresh contents in case buf_key_data changed between unwrap runs.
            unsafe {
                std::ptr::copy_nonoverlapping(buf_key_data.as_ptr(), guard.ptr, buf_key_data.len());
            }
        }
        guard.ptr
    }

    /// Inline-asm call into the SafeDisc validator shellcode.  Sets EAX=val and
    /// ECX=val before `call edx`; returns whatever EAX holds afterward.
    #[cfg(target_arch = "x86")]
    unsafe fn call_sd(fn_ptr: *const u8, val: u32) -> u32 {
        use std::arch::asm;
        let mut out: u32;
        asm!(
            "call edx",
            in("edx") fn_ptr,
            inout("eax") val => out,
            inout("ecx") val => _,
            clobber_abi("C"),
        );
        out
    }

    #[cfg(not(target_arch = "x86"))]
    unsafe fn call_sd(_fn_ptr: *const u8, _val: u32) -> u32 {
        0
    }

    /// Validate an FF15 site using buf_key_data shellcode (two calls + math).
    /// Mirrors asm fc3_e validation: rem = (val ^ original) % 4; accept if rem < 2.
    unsafe fn sd_validate_ff15(exec_buf: *const u8, offset: u32) -> bool {
        if exec_buf.is_null() {
            return true; // can't validate, treat as accepted (over-patches)
        }
        let r1 = call_sd(exec_buf.add(0x115), offset);
        let v1 = r1 ^ offset;
        let r2 = call_sd(exec_buf, v1);
        let v2 = r2 ^ v1;
        v2 % 4 < 2
    }

    /// fc2 Windows wrapper: fixed-range remap (like fc1) gated by the SafeDisc
    /// validation shellcode at buf_key_data+0x115.
    pub fn fix_calls_v2(state: &Arc<Mutex<State>>) {
        let (sec, n, image_base, dw0, b4, b8, d4, f0, buf_key_data) = {
            let st = state.lock();
            let ns = st.num_sections as usize;
            let so = st.section_hdrs_off as usize;
            let sec: Vec<u8> = st.lp_file_data[so..so + ns * 0x28].to_vec();
            let bkd: Vec<u8> = st.buf_key_data.to_vec();
            (sec, st.num_sections, st.image_base,
             u32::from_le_bytes(st.buf_proc_mem[0..4].try_into().unwrap()),
             st.buf_256b4, st.buf_256b8, st.buf_256d4, st.buf_256f0, bkd)
        };
        let exec_buf = ensure_validator(&buf_key_data) as *const u8;
        let mut st = state.lock();
        let fsz = st.file_size as usize;
        let fd = &mut st.lp_file_data[..fsz];
        super::fix_calls_fixedrange_inner(
            &sec, n, fd, image_base, dw0, &b4, &b8, &d4, &f0,
            |offset| unsafe { sd_validate_ff15(exec_buf, offset) },
        );
    }

    macro_rules! fix_calls_win {
        ($name:ident, $sel:expr, $gate:expr, $accept:expr) => {
            pub fn $name(state: &Arc<Mutex<State>>) {
                let (sec, n, image_base, dw_imp_misc, sd_data_rva,
                     dw0, buf_imp_rvas, lo, hi, buf_key_data) = {
                    let st = state.lock();
                    let ns = st.num_sections as usize;
                    let so = st.section_hdrs_off as usize;
                    let sec: Vec<u8> = st.lp_file_data[so..so + ns * 0x28].to_vec();
                    let dw0 = u32::from_le_bytes(
                        st.buf_proc_mem[0..4].try_into().unwrap());
                    let bkd: Vec<u8> = st.buf_key_data.to_vec();
                    (sec, st.num_sections, st.image_base,
                     st.dw_import_misc, st.sd_data_rva, dw0,
                     st.buf_import_rvas, st.import_lo_rvas,
                     st.import_hi_rvas, bkd)
                };
                let exec_buf = ensure_validator(&buf_key_data) as *const u8;
                crate::log::hex("fix_calls: exec_buf", exec_buf as u32);
                crate::log::bytes("fix_calls: buf_key_data first 16",
                    &buf_key_data[..16.min(buf_key_data.len())]);
                unsafe {
                    crate::log::bytes("fix_calls: shellcode at +0",
                        std::slice::from_raw_parts(exec_buf, 32.min(buf_key_data.len())));
                    crate::log::bytes("fix_calls: shellcode at +0x115",
                        std::slice::from_raw_parts(exec_buf.add(0x115),
                            32.min(buf_key_data.len().saturating_sub(0x115))));
                }

                // Probe shellcode with a few offsets, log results.
                let r0 = unsafe { sd_validate_ff15(exec_buf, 0) };
                let r1 = unsafe { sd_validate_ff15(exec_buf, 1) };
                let r2 = unsafe { sd_validate_ff15(exec_buf, 0x100) };
                crate::log::msg(&format!(
                    "fix_calls: validator probe offset=0,1,0x100 -> {},{},{}",
                    r0 as u32, r1 as u32, r2 as u32));

                let mut seen_ff15 = 0u32;
                let mut accepted = 0u32;
                {
                    let mut st = state.lock();
                    let fsz = st.file_size as usize;
                    let fd = &mut st.lp_file_data[..fsz];
                    super::fix_calls_redirect_inner(
                        &sec, n, fd, image_base,
                        dw_imp_misc, sd_data_rva, dw0,
                        &buf_imp_rvas, &lo, &hi,
                        $sel, $gate, $accept,
                        |offset| {
                            seen_ff15 += 1;
                            let ok = unsafe { sd_validate_ff15(exec_buf, offset) };
                            if ok { accepted += 1; }
                            ok
                        },
                    );
                }
                crate::log::msg(&format!(
                    "fix_calls: seen={} accepted={}", seen_ff15, accepted));
            }
        };
    }

    fix_calls_win!(fix_calls_v3, 2, false, super::AcceptMode::Fc3ByteZeroOrBitOrAdjZero);
    fix_calls_win!(fix_calls_v4, 6, true,  super::AcceptMode::Fc4ByteZeroOrBit);
    fix_calls_win!(fix_calls_v5, 2, true,  super::AcceptMode::Fc5BitOnly);
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(bytes: &[u8]) -> String {
        bytes.iter().map(|b| format!("{:02x}", b)).collect::<Vec<_>>().join(" ")
    }

    fn write_u32(buf: &mut [u8], off: usize, val: u32) {
        buf[off..off + 4].copy_from_slice(&val.to_le_bytes());
    }

    /// Build the standard test fixture (matches reset_fixture in heavy_runner.asm).
    fn make_fixture() -> Vec<u8> {
        let mut f = vec![0u8; 0x1000];
        write_u32(&mut f, 0x0C, 0x1000); // section[0].VirtualAddress
        write_u32(&mut f, 0x10, 0x1000); // section[0].SizeOfRawData
        write_u32(&mut f, 0x14, 0x0400); // section[0].PointerToRawData
        f
    }

    const BUF_PROC_MEM_DW0: u32 = 0x12345678;
    const PE_DIR_RVA: u32 = 0x1500;

    #[test]
    fn test_decrypt_imports_v1_t1() {
        let f = make_fixture();
        let section_hdrs = &f[..];
        let mut file_data = f.clone();
        let (adj, fofs, sec_off, sec_sz, sec_raw, key) = decrypt_imports_v1(
            section_hdrs,
            PE_DIR_RVA,
            BUF_PROC_MEM_DW0,
            &mut file_data,
            &[],
        );
        assert_eq!(adj.to_le_bytes(),     [0x00, 0x0C, 0x00, 0x00], "import_base_adj");
        assert_eq!(fofs.to_le_bytes(),    [0x00, 0x09, 0x00, 0x00], "pe_dir_size (fofs)");
        assert_eq!(sec_off.to_le_bytes(), [0x00, 0x10, 0x00, 0x00], "import_sec_off");
        assert_eq!(sec_sz.to_le_bytes(),  [0x00, 0x10, 0x00, 0x00], "import_sec_size");
        assert_eq!(sec_raw.to_le_bytes(), [0x00, 0x04, 0x00, 0x00], "import_sec_va");
        assert_eq!(key, 0xB9, "L_00410567");
    }

    #[test]
    fn test_decrypt_imports_v2_t1() {
        let f = make_fixture();
        let section_hdrs = &f[..];
        let mut file_data = f.clone();
        let mut dll_ptrs = [0u32; 16];
        let (adj, fofs, sec_off, sec_sz, sec_raw, key) = decrypt_imports_v2(
            section_hdrs,
            PE_DIR_RVA,
            BUF_PROC_MEM_DW0,
            &mut file_data,
            &[],
            &mut dll_ptrs,
        );
        assert_eq!(adj.to_le_bytes(),     [0x00, 0x0C, 0x00, 0x00], "import_base_adj");
        assert_eq!(fofs.to_le_bytes(),    [0x00, 0x09, 0x00, 0x00], "pe_dir_size (fofs)");
        assert_eq!(sec_off.to_le_bytes(), [0x00, 0x10, 0x00, 0x00], "import_sec_off");
        assert_eq!(sec_sz.to_le_bytes(),  [0x00, 0x10, 0x00, 0x00], "import_sec_size");
        assert_eq!(sec_raw.to_le_bytes(), [0x00, 0x04, 0x00, 0x00], "import_sec_va");
        assert_eq!(key, 0xB9, "L_00410567");
    }

    #[test]
    fn test_decrypt_imports_v3_t1() {
        let f = make_fixture();
        let section_hdrs = &f[..];
        let mut file_data = f.clone();
        let mut dll_ptrs = [0u32; 16];
        let mut buf_proc_mem = [0u8; 16];
        // buf_proc_mem[0] = 0x12345678
        write_u32(&mut buf_proc_mem, 0, 0x12345678);
        let (adj, fofs, sec_off, sec_sz, sec_raw) = decrypt_imports_v3(
            section_hdrs,
            PE_DIR_RVA,
            &buf_proc_mem,
            &mut file_data,
            &[],
            &mut dll_ptrs,
        );
        assert_eq!(adj.to_le_bytes(),     [0x00, 0x0C, 0x00, 0x00], "import_base_adj");
        assert_eq!(fofs.to_le_bytes(),    [0x00, 0x09, 0x00, 0x00], "pe_dir_size (fofs)");
        assert_eq!(sec_off.to_le_bytes(), [0x00, 0x10, 0x00, 0x00], "import_sec_off");
        assert_eq!(sec_sz.to_le_bytes(),  [0x00, 0x10, 0x00, 0x00], "import_sec_size");
        assert_eq!(sec_raw.to_le_bytes(), [0x00, 0x04, 0x00, 0x00], "import_sec_va");
        // v3 does NOT set L_00410567
    }

    #[test]
    fn test_decrypt_imports_v4_t1() {
        let f = make_fixture();
        let section_hdrs = &f[..];
        let mut file_data = f.clone();
        let mut dll_ptrs = [0u32; 16];
        let mut buf_proc_mem = [0u8; 16];
        write_u32(&mut buf_proc_mem, 0, 0x12345678);
        let (adj, fofs, sec_off, sec_sz, sec_raw) = decrypt_imports_v4(
            section_hdrs,
            PE_DIR_RVA,
            &buf_proc_mem,
            &mut file_data,
            &[],
            &mut dll_ptrs,
        );
        assert_eq!(adj.to_le_bytes(),     [0x00, 0x0C, 0x00, 0x00], "import_base_adj");
        assert_eq!(fofs.to_le_bytes(),    [0x00, 0x09, 0x00, 0x00], "pe_dir_size (fofs)");
        assert_eq!(sec_off.to_le_bytes(), [0x00, 0x10, 0x00, 0x00], "import_sec_off");
        assert_eq!(sec_sz.to_le_bytes(),  [0x00, 0x10, 0x00, 0x00], "import_sec_size");
        assert_eq!(sec_raw.to_le_bytes(), [0x00, 0x04, 0x00, 0x00], "import_sec_va");
    }

    #[test]
    fn test_demangle_api_t1() {
        let mut f = make_fixture();
        let mut sort_tbl = vec![0u32; 16];
        let mut b4 = [0u32; 7];
        let mut b8 = [0u32; 7];
        let mut d4 = [0u32; 7];
        let mut f0 = [0u32; 7];
        let (sib, sic) = demangle_api(
            &mut f, 0x800, 0, 0,
            &mut sort_tbl, &mut b4, &mut b8, &mut d4, &mut f0);
        assert_eq!(sib.to_le_bytes(), [0, 0, 0, 0], "sort_iat_base");
        assert_eq!(sic.to_le_bytes(), [0, 0, 0, 0], "sort_iat_count");
    }

    #[test]
    fn test_demangle_imports_t1() {
        let mut f = make_fixture();
        let dll_ptrs = [0u32; 16];
        let mut sort_tbl = vec![0u32; 16];
        let mut lo = [0u32; 16];
        let mut hi = [0u32; 16];
        let (sib, sic) = demangle_imports(
            &mut f, 0, &dll_ptrs, 0, &mut sort_tbl, &mut lo, &mut hi);
        assert_eq!(sib.to_le_bytes(), [0, 0, 0, 0], "sort_iat_base");
        assert_eq!(sic.to_le_bytes(), [0, 0, 0, 0], "sort_iat_count");
    }

    #[test]
    fn test_fix_opcodes_t1() {
        let mut f = make_fixture();
        // pe_hdr stub at fixture offset 0:
        //   +0x104 = 0 (ebx start), +0x108 = 1 (loop count), +0x10C = 0x200 (scan offset)
        write_u32(&mut f, 0x104, 0);
        write_u32(&mut f, 0x108, 1);
        write_u32(&mut f, 0x10C, 0x200);
        let expected_prefix = hex(&f[..0x40]);
        let fc = f.clone();
        fix_opcodes(&fc, &mut f, &[], &[], 0);
        assert_eq!(hex(&f[..0x40]), expected_prefix, "fixture should be unchanged");
    }

    #[test]
    fn test_fix_calls_v1_t1() {
        let mut f = make_fixture();
        // Three sections
        write_u32(&mut f, 0x28 + 0x0C, 0x2000);
        write_u32(&mut f, 0x28 + 0x10, 0x100);
        write_u32(&mut f, 0x28 + 0x14, 0x500);
        write_u32(&mut f, 0x50 + 0x0C, 0x3000);
        write_u32(&mut f, 0x50 + 0x10, 0x100);
        write_u32(&mut f, 0x50 + 0x14, 0x600);
        let expected_prefix = hex(&f[..0x40]);
        let mut fc = f.clone();
        fix_calls_v1(&f, 3, &mut fc, 0, 0x12345678,
                     &[0u32; 7], &[0u32; 7], &[0u32; 7], &[0u32; 7]);
        assert_eq!(hex(&fc[..0x40]), expected_prefix, "fixture should be unchanged");
    }

    #[test]
    fn test_fix_calls_v2_t1() {
        let mut f = make_fixture();
        write_u32(&mut f, 0x28 + 0x0C, 0x2000);
        write_u32(&mut f, 0x28 + 0x10, 0x100);
        write_u32(&mut f, 0x28 + 0x14, 0x500);
        write_u32(&mut f, 0x50 + 0x0C, 0x3000);
        write_u32(&mut f, 0x50 + 0x10, 0x100);
        write_u32(&mut f, 0x50 + 0x14, 0x600);
        let expected = hex(&f[..0x40]);
        let mut fc = f.clone();
        fix_calls_v2(&f, 3, &mut fc, 0, 0x12345678,
                     &[0u32; 7], &[0u32; 7], &[0u32; 7], &[0u32; 7]);
        assert_eq!(hex(&fc[..0x40]), expected);
    }

    #[test]
    fn test_fix_calls_v3_t1() {
        let mut f = make_fixture();
        write_u32(&mut f, 0x28 + 0x0C, 0x2000);
        write_u32(&mut f, 0x28 + 0x10, 0x100);
        write_u32(&mut f, 0x28 + 0x14, 0x500);
        write_u32(&mut f, 0x50 + 0x0C, 0x3000);
        write_u32(&mut f, 0x50 + 0x10, 0x100);
        write_u32(&mut f, 0x50 + 0x14, 0x600);
        let expected = hex(&f[..0x40]);
        let mut fc = f.clone();
        fix_calls_v3(&f, 3, &mut fc, 0, 0, 0, 0,
                     &[0u32; 256], &[0u32; 16], &[0u32; 16]);
        assert_eq!(hex(&fc[..0x40]), expected);
    }

    #[test]
    fn test_fix_calls_v4_t1() {
        let mut f = make_fixture();
        write_u32(&mut f, 0x28 + 0x0C, 0x2000);
        write_u32(&mut f, 0x28 + 0x10, 0x100);
        write_u32(&mut f, 0x28 + 0x14, 0x500);
        write_u32(&mut f, 0x50 + 0x0C, 0x3000);
        write_u32(&mut f, 0x50 + 0x10, 0x100);
        write_u32(&mut f, 0x50 + 0x14, 0x600);
        let expected = hex(&f[..0x40]);
        let mut fc = f.clone();
        fix_calls_v4(&f, 3, &mut fc, 0, 0, 0, 0,
                     &[0u32; 256], &[0u32; 16], &[0u32; 16]);
        assert_eq!(hex(&fc[..0x40]), expected);
    }

    #[test]
    fn test_fix_calls_v5_t1() {
        let mut f = make_fixture();
        write_u32(&mut f, 0x28 + 0x0C, 0x2000);
        write_u32(&mut f, 0x28 + 0x10, 0x100);
        write_u32(&mut f, 0x28 + 0x14, 0x500);
        write_u32(&mut f, 0x50 + 0x0C, 0x3000);
        write_u32(&mut f, 0x50 + 0x10, 0x100);
        write_u32(&mut f, 0x50 + 0x14, 0x600);
        let expected = hex(&f[..0x40]);
        let mut fc = f.clone();
        fix_calls_v5(&f, 3, &mut fc, 0, 0, 0, 0,
                     &[0u32; 256], &[0u32; 16], &[0u32; 16]);
        assert_eq!(hex(&fc[..0x40]), expected);
    }
}
