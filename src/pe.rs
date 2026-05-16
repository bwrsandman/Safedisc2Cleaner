#![allow(dead_code)]
// Reads groups of 4 bytes from src as little-endian u32 into dst.
// count = number of bytes to consume.
pub fn read_be_dwords(dst: &mut [u32], src: &[u8], count: usize) {
    let n = count / 4;
    for i in 0..n {
        let off = i * 4;
        dst[i] = u32::from_le_bytes(src[off..off + 4].try_into().unwrap());
    }
}

// Walk 40-byte IMAGE_SECTION_HEADER entries to convert VA to file offset.
// Skips any section where section[0x34] == RVA (custom bound marker in the
// original SafeDisc2 section table format).
pub fn rva_to_fileofs(
    api_entry_va: u32,
    image_base: u32,
    section_hdrs: &[u8],
    lp_file_data: u32,
) -> u32 {
    let rva = api_entry_va.wrapping_sub(image_base);
    let mut off = 0usize;
    loop {
        let hdr = &section_hdrs[off..];
        let virt_addr = u32::from_le_bytes(hdr[0x0C..0x10].try_into().unwrap());
        let raw_size = u32::from_le_bytes(hdr[0x10..0x14].try_into().unwrap());
        let ptr_raw = u32::from_le_bytes(hdr[0x14..0x18].try_into().unwrap());
        let custom = u32::from_le_bytes(hdr[0x34..0x38].try_into().unwrap());
        let sec_end = virt_addr.wrapping_add(raw_size);

        if rva > sec_end || rva < virt_addr || custom == rva {
            off += 0x28;
            continue;
        }
        return lp_file_data
            .wrapping_add(rva.wrapping_sub(virt_addr))
            .wrapping_add(ptr_raw);
    }
}

// XOR decrypt 16-byte key block in place.
// tgt: 4 dwords; src_buf: at least 12 dwords read sequentially (12 lodsd loads).
// First XOR all 4 tgt dwords with 0x56AC42FE, then apply the 12-step XOR chain.
pub fn decrypt_key_block(tgt: &mut [u32; 4], src_buf: &[u32]) {
    const MASK: u32 = 0x56AC42FE;
    for t in tgt.iter_mut() {
        *t ^= MASK;
    }
    // The assembly reads 12 lodsd dwords from L_004105E0 and applies them in
    // the fixed pattern derived from the original source listing.
    tgt[0] ^= src_buf[0];
    tgt[2] ^= src_buf[0];
    tgt[1] ^= src_buf[1];
    tgt[3] ^= src_buf[1];
    tgt[0] ^= src_buf[2];
    tgt[2] ^= src_buf[2];
    tgt[1] ^= src_buf[3];
    tgt[3] ^= src_buf[3];
    tgt[0] ^= src_buf[4];
    tgt[1] ^= src_buf[5];
    tgt[2] ^= src_buf[6];
    tgt[3] ^= src_buf[7];
    tgt[0] ^= src_buf[8];
    tgt[1] ^= src_buf[9];
    tgt[2] ^= src_buf[10];
    tgt[3] ^= src_buf[11];
}

// XOR decrypt struct in place.
// For i in 1..=0x1A: data[i] ^= data[0] * i  (all wrapping u32).
pub fn xor_decrypt_struct(data: &mut [u32]) {
    assert!(data.len() >= 0x1B);
    let key = data[0];
    for i in 1..=0x1Au32 {
        data[i as usize] ^= key.wrapping_mul(i);
    }
}

/// XOR decrypt 0x21-dword chain in place.
/// key starts at data[0]; each step: key -= 0x2C9AD659; data[i] ^= key.
/// Mirrors pe_scan.asm xor_decrypt_chain.
pub fn xor_decrypt_chain(data: &mut [u8]) {
    if data.len() < 0x21 * 4 { return; }
    let mut key = u32::from_le_bytes(data[0..4].try_into().unwrap());
    for i in 1..=0x20usize {
        key = key.wrapping_sub(0x2C9AD659);
        let off = i * 4;
        let v = u32::from_le_bytes(data[off..off + 4].try_into().unwrap());
        data[off..off + 4].copy_from_slice(&(v ^ key).to_le_bytes());
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(bytes: &[u8]) -> String {
        bytes.iter().map(|b| format!("{:02x}", b)).collect::<Vec<_>>().join(" ")
    }

    #[test]
    fn test_read_be_dwords_t1() {
        let src = [
            0xDEu8, 0xAD, 0xBE, 0xEF, 0xCA, 0xFE, 0xBA, 0xBE, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66,
            0x77, 0x88,
        ];
        let mut dst = [0u32; 4];
        read_be_dwords(&mut dst, &src, 16);
        let bytes: Vec<u8> = dst.iter().flat_map(|d| d.to_le_bytes()).collect();
        assert_eq!(
            hex(&bytes),
            "de ad be ef ca fe ba be 11 22 33 44 55 66 77 88"
        );
    }

    #[test]
    fn test_rva_to_fileofs_t1() {
        let mut hdrs = [0u8; 0x60];
        write_u32(&mut hdrs, 0x0C, 0x1000);
        write_u32(&mut hdrs, 0x10, 0x1800);
        write_u32(&mut hdrs, 0x14, 0x0400);
        write_u32(&mut hdrs, 0x34, 0x1500);
        write_u32(&mut hdrs, 0x28 + 0x0C, 0x3000);
        write_u32(&mut hdrs, 0x28 + 0x10, 0x1000);
        write_u32(&mut hdrs, 0x28 + 0x14, 0x2000);
        write_u32(&mut hdrs, 0x28 + 0x34, 0x3000);

        let r1 = rva_to_fileofs(0x401234, 0x400000, &hdrs, 0x100000);
        assert_eq!(r1.to_le_bytes(), [0x34, 0x06, 0x10, 0x00]);

        let r2 = rva_to_fileofs(0x403500, 0x400000, &hdrs, 0x100000);
        assert_eq!(r2.to_le_bytes(), [0x00, 0x25, 0x10, 0x00]);
    }

    fn write_u32(buf: &mut [u8], off: usize, val: u32) {
        buf[off..off + 4].copy_from_slice(&val.to_le_bytes());
    }

    #[test]
    fn test_decrypt_key_block_t1() {
        // tgt = [0xDDCCBBAA, 0x0011FFEE, 0x55443322, 0x99887766]
        // L_004105E0 = [1..8] then zeros (test fixture is 32 bytes = 8 dwords)
        let mut tgt = [0xDDCCBBAAu32, 0x0011FFEE, 0x55443322, 0x99887766];
        let mut src = [0u32; 12];
        for (i, v) in src.iter_mut().enumerate() {
            *v = (i + 1) as u32;
        }
        // test fixture only has 8 dwords; rest zero
        src[8] = 0;
        src[9] = 0;
        src[10] = 0;
        src[11] = 0;
        decrypt_key_block(&mut tgt, &src);
        let bytes: Vec<u8> = tgt.iter().flat_map(|d| d.to_le_bytes()).collect();
        assert_eq!(
            hex(&bytes),
            "53 f9 60 8b 10 bd bd 56 d9 71 e8 03 96 35 24 cf"
        );
    }

    #[test]
    fn test_xor_decrypt_struct_t1() {
        let mut data = vec![0u32; 0x1B];
        data[0] = 0xCAFEBABE;
        for i in 1..=0x1Au32 {
            data[i as usize] = i;
        }
        xor_decrypt_struct(&mut data);
        let bytes: Vec<u8> = data.iter().flat_map(|d| d.to_le_bytes()).collect();
        let expected = concat!(
            "be ba fe ca bf ba fe ca 7e 75 fd 95 39 30 fc 60 ",
            "fc ea fa 2b b3 a5 f9 f6 72 60 f8 c1 35 1b f7 8c ",
            "f8 d5 f5 57 a7 90 f4 22 66 4b f3 ed 21 06 f2 b8 ",
            "e4 c0 f0 83 ab 7b ef 4e 6a 36 ee 19 2d f1 ec e4 ",
            "f0 ab eb af 8f 66 ea 7a 4e 21 e9 45 09 dc e7 10 ",
            "cc 96 e6 db 83 51 e5 a6 42 0c e4 71 05 c7 e2 3c ",
            "c8 81 e1 07 97 3c e0 d2 56 f7 de 9d"
        )
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ");
        assert_eq!(hex(&bytes), expected);
    }
}
