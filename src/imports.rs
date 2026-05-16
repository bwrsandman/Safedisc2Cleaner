#![allow(dead_code)]
// check_bit_table: test whether bit_idx is set in the section import bitmap.
// image_data is the slice of bytes starting at lpFileData (address 0 of that buffer).
// bitmap_base = buf_import_rvas[section_map[section_idx]] + sd_data_rva
// Returns true if the bit is set.
pub fn check_bit_table(
    bit_idx: u32,
    section_map: &[u32],
    buf_import_rvas: &[u32],
    sd_data_rva: u32,
    image_data: &[u8],
    section_idx: u32,
) -> bool {
    let slot = section_map[section_idx as usize] as usize;
    let rva = buf_import_rvas[slot] as usize;
    let byte_off = rva + sd_data_rva as usize + (bit_idx >> 3) as usize;
    let byte_val = image_data.get(byte_off).copied().unwrap_or(0);
    let bit_mask = 1u8 << (bit_idx & 7) as u8;
    byte_val & bit_mask != 0
}

// Scan forward in buf for the '.bss' dword marker, then back-scan 256 bytes
// for a validated API table record.  Validated format (from esi pointing to
// the count dword):
//   [esi-4] == 0
//   1 <= [esi] <= max_count
//   for each i: [esi+i*8+4] == [esi+i*8+8] != 0 && != [esi+i*8]
// Writes field+4 of each valid entry into output[], null-terminated.
// Returns true if a table was found; false on scan exhaustion.
pub fn find_api_table_v1(scan_buf: &[u8], output: &mut [u32]) -> bool {
    find_api_table(scan_buf, output, 6)
}

pub fn find_api_table_v2(scan_buf: &[u8], output: &mut [u32]) -> bool {
    // v2 zeros output first, then same scan with max_count=16
    for o in output.iter_mut() {
        *o = 0;
    }
    find_api_table(scan_buf, output, 16)
}

fn find_api_table(scan_buf: &[u8], output: &mut [u32], max_count: u32) -> bool {
    let buf_len = scan_buf.len();
    let mut pos = 0usize;

    // Scan forward for '.bss' dword (in memory byte order: b'.', b'b', b's', b's')
    // Assembly: cmp dword ptr [esi], 'ssb.' which in x86 memory is bytes '.','b','s','s'
    let bss_pattern = u32::from_le_bytes(*b".bss");
    loop {
        pos += 1;
        if pos + 4 > buf_len {
            return false;
        }
        let dw = u32::from_le_bytes(scan_buf[pos..pos + 4].try_into().unwrap());
        if dw == bss_pattern {
            break;
        }
    }

    // Back up 256 bytes from the '.bss' position
    let search_end = pos; // the scan limit (from assembly: edx = fixture_buf + 0x400 but
                          // we reuse buf_len as an upper bound for the forward scan;
                          // the bss marker is the BACKWARD scan target)
    let scan_start = pos.saturating_sub(0x100);

    // Forward scan from scan_start looking for the record header
    let mut p = scan_start;
    'outer: loop {
        p += 1;
        if p + 4 > search_end {
            return false;
        }
        // [p-4] must be 0 (prev dword)
        if p < 4 {
            continue;
        }
        let prev = u32::from_le_bytes(scan_buf[p - 4..p].try_into().unwrap());
        if prev != 0 {
            continue;
        }
        let count_dw = u32::from_le_bytes(scan_buf[p..p + 4].try_into().unwrap());
        if count_dw < 1 || count_dw > max_count {
            continue;
        }
        let count = count_dw as usize;
        // Validate each entry
        for i in 0..count {
            let base = p + i * 8;
            if base + 12 > buf_len {
                continue 'outer;
            }
            let field4 = u32::from_le_bytes(scan_buf[base + 4..base + 8].try_into().unwrap());
            let field8 = u32::from_le_bytes(scan_buf[base + 8..base + 12].try_into().unwrap());
            let field0 = u32::from_le_bytes(scan_buf[base..base + 4].try_into().unwrap());
            if field4 != field8 || field4 == 0 || field4 == field0 {
                continue 'outer;
            }
        }
        // Extract field+4 of each entry
        for i in 0..count {
            let base = p + i * 8;
            output[i] = u32::from_le_bytes(scan_buf[base + 4..base + 8].try_into().unwrap());
        }
        output[count] = 0;
        return true;
    }
}

fn hex(bytes: &[u8]) -> String {
    bytes
        .iter()
        .map(|b| format!("{:02x}", b))
        .collect::<Vec<_>>()
        .join(" ")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_check_bit_table_t1() {
        let section_map = [0u32];
        let buf_import_rvas = [0x10u32];
        let sd_data_rva = 0x20u32;
        let mut image_data = vec![0u8; 0x80];
        image_data[0x30] = 0xA5; // bits 0,2,5,7 set
        image_data[0x31] = 0xFF; // all bits set

        let mut results = [0u8; 16];
        for bit in 0u32..16 {
            results[bit as usize] = if check_bit_table(
                bit,
                &section_map,
                &buf_import_rvas,
                sd_data_rva,
                &image_data,
                0,
            ) {
                1
            } else {
                0
            };
        }
        assert_eq!(
            hex(&results),
            "01 00 01 00 00 01 00 01 01 01 01 01 01 01 01 01"
        );
    }

    #[test]
    fn test_find_api_table_v1_t1() {
        let mut buf = vec![0u8; 0x400];
        // [0x10C] = 0, [0x110] = 2 (count), entries at [0x110..]
        write_u32(&mut buf, 0x110, 2);
        write_u32(&mut buf, 0x114, 0x12345678);
        write_u32(&mut buf, 0x118, 0x12345678);
        write_u32(&mut buf, 0x11C, 0xDEADBEEF);
        write_u32(&mut buf, 0x120, 0xDEADBEEF);
        write_u32(&mut buf, 0x200, u32::from_le_bytes(*b".bss"));

        let mut output = [0u32; 32];
        assert!(find_api_table_v1(&buf, &mut output));
        let bytes: Vec<u8> = output[..3].iter().flat_map(|d| d.to_le_bytes()).collect();
        assert_eq!(hex(&bytes), "78 56 34 12 ef be ad de 00 00 00 00");
    }

    #[test]
    fn test_find_api_table_v2_t1() {
        let mut buf = vec![0u8; 0x400];
        write_u32(&mut buf, 0x110, 4);
        write_u32(&mut buf, 0x114, 0xAAAAAAAA1u64 as u32);
        write_u32(&mut buf, 0x118, 0xAAAAAAAA1u64 as u32);
        write_u32(&mut buf, 0x11C, 0xBBBBBBB2u64 as u32);
        write_u32(&mut buf, 0x120, 0xBBBBBBB2u64 as u32);
        write_u32(&mut buf, 0x124, 0xCCCCCCC3u64 as u32);
        write_u32(&mut buf, 0x128, 0xCCCCCCC3u64 as u32);
        write_u32(&mut buf, 0x12C, 0xDDDDDDD4u64 as u32);
        write_u32(&mut buf, 0x130, 0xDDDDDDD4u64 as u32);
        write_u32(&mut buf, 0x200, u32::from_le_bytes(*b".bss"));

        let mut output = [0u32; 32];
        assert!(find_api_table_v2(&buf, &mut output));
        let bytes: Vec<u8> = output[..5].iter().flat_map(|d| d.to_le_bytes()).collect();
        assert_eq!(
            hex(&bytes),
            "a1 aa aa aa b2 bb bb bb c3 cc cc cc d4 dd dd dd 00 00 00 00"
        );
    }

    fn write_u32(buf: &mut [u8], off: usize, val: u32) {
        buf[off..off + 4].copy_from_slice(&val.to_le_bytes());
    }
}
