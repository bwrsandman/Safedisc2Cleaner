#![allow(dead_code)]
pub fn memset_fill(dst: &mut [u8], val: u8, len: usize) {
    dst[..len].fill(val);
}

// Byte-XOR in place, key0=0x34, next = (key * 0x56 + 0x32) & 0xFF.
// Returns false (invalid) if buf is null-equivalent (empty) or len >= 8.
pub fn xor_crypt_str_v2(buf: &mut [u8]) -> bool {
    if buf.is_empty() || buf.len() >= 8 {
        return false;
    }
    let mut key: u8 = 0x34;
    for b in buf.iter_mut() {
        *b ^= key;
        key = (key as u32).wrapping_mul(0x56).wrapping_add(0x32) as u8;
    }
    true
}

// Complement of xor_crypt_str_v2: key0=0x56, next = (key * 0x32 + 0x34) & 0xFF.
pub fn xor_decrypt_str(buf: &mut [u8]) -> bool {
    if buf.is_empty() || buf.len() >= 8 {
        return false;
    }
    let mut key: u8 = 0x56;
    for b in buf.iter_mut() {
        *b ^= key;
        key = (key as u32).wrapping_mul(0x32).wrapping_add(0x34) as u8;
    }
    true
}

// TEA block cipher decrypt: 32 rounds, delta=0x9E3779B9.
// block[0]=v0, block[1]=v1; key is 4 dwords.
pub fn tea_decrypt(block: &mut [u32; 2], key: &[u32; 4]) {
    const DELTA: u32 = 0x9E3779B9;
    let mut sum = DELTA.wrapping_shl(5);
    let (mut v0, mut v1) = (block[0], block[1]);
    for _ in 0..32 {
        v1 = v1.wrapping_sub(
            ((v0 << 4).wrapping_add(key[2]))
                ^ v0.wrapping_add(sum)
                ^ ((v0 >> 5).wrapping_add(key[3])),
        );
        v0 = v0.wrapping_sub(
            ((v1 << 4).wrapping_add(key[0]))
                ^ v1.wrapping_add(sum)
                ^ ((v1 >> 5).wrapping_add(key[1])),
        );
        sum = sum.wrapping_sub(DELTA);
    }
    block[0] = v0;
    block[1] = v1;
}

// XOR+TEA decrypt buffer in 8-byte blocks.
// n_blocks = size / 2.  LCG seed=0x7A0D9153, mul=0xFA7129CB, adds alternating.
// Returns false if buf or key is logically null (empty), or size is 0.
pub fn xor_crypt_v1(buf: &mut [u8], size: usize, key: &[u32; 4]) -> bool {
    if buf.is_empty() || size == 0 {
        return false;
    }
    let n = size / 2;
    let mut lcg: u32 = 0x7A0D9153;
    for i in 0..n {
        let off = i * 8;
        if off + 8 > buf.len() {
            break;
        }
        xor_lcg_block(buf, off, &mut lcg, 0xFA7129CB, 0x4A0DFA37, 0x72891EE2);
        tea_decrypt_bytes(buf, off, key);
    }
    true
}

// Same shape as v1; different LCG: seed=0x0A0D91537, mul=0x29CBFA71, sub variant.
pub fn xor_crypt_v2(buf: &mut [u8], size: usize, key: &[u32; 4]) -> bool {
    if buf.is_empty() || size == 0 {
        return false;
    }
    let n = size / 2;
    let mut lcg: u32 = 0x0A0D91537u64 as u32;
    for i in 0..n {
        let off = i * 8;
        if off + 8 > buf.len() {
            break;
        }
        // add1=0x0DFA374A, then sub1=0x6E11D8D8
        let dw0 = u32::from_le_bytes(buf[off..off + 4].try_into().unwrap()) ^ lcg;
        buf[off..off + 4].copy_from_slice(&dw0.to_le_bytes());
        lcg = lcg.wrapping_mul(0x29CBFA71).wrapping_add(0x0DFA374A);

        let dw1 = u32::from_le_bytes(buf[off + 4..off + 8].try_into().unwrap()) ^ lcg;
        buf[off + 4..off + 8].copy_from_slice(&dw1.to_le_bytes());
        lcg = lcg.wrapping_mul(0x29CBFA71).wrapping_sub(0x6E11D8D8);

        tea_decrypt_bytes(buf, off, key);
    }
    true
}

// Like v1 with different LCG, plus str fallback when size < 8.
// n_blocks = size / 8.  LCG seed=0x7A1E9143, mul=0xEA7329DC.
pub fn xor_crypt_v3(buf: &mut [u8], size: usize, key: &[u32; 4]) -> bool {
    if buf.is_empty() {
        return false;
    }
    let n = size / 8;
    if n == 0 {
        // small-buffer fallback: xor_crypt_str_v2
        return xor_crypt_str_v2(&mut buf[..size]);
    }
    // If size is not a multiple of 8, TEA-decrypt the last 8 bytes first.
    if size % 8 != 0 {
        let tail = size - 8;
        if tail + 8 <= buf.len() {
            tea_decrypt_bytes(buf, tail, key);
        }
    }
    let mut lcg: u32 = 0x7A1E9143;
    for i in 0..n {
        let off = i * 8;
        if off + 8 > buf.len() {
            break;
        }
        // add1=0x4B0EFA27, sub1=0x6D77E12E
        let dw0 = u32::from_le_bytes(buf[off..off + 4].try_into().unwrap()) ^ lcg;
        buf[off..off + 4].copy_from_slice(&dw0.to_le_bytes());
        lcg = lcg.wrapping_mul(0xEA7329DC).wrapping_add(0x4B0EFA27);

        let dw1 = u32::from_le_bytes(buf[off + 4..off + 8].try_into().unwrap()) ^ lcg;
        buf[off + 4..off + 8].copy_from_slice(&dw1.to_le_bytes());
        lcg = lcg.wrapping_mul(0xEA7329DC).wrapping_sub(0x6D77E12E);

        tea_decrypt_bytes(buf, off, key);
    }
    true
}

// Like v2 with different LCG, plus xor_decrypt_str fallback when size < 8.
// n_blocks = size / 8.  LCG seed=0x1437A1E9, mul=0xE32A79DC.
pub fn xor_crypt_v4(buf: &mut [u8], size: usize, key: &[u32; 4]) -> bool {
    if buf.is_empty() {
        return false;
    }
    let n = size / 8;
    if n == 0 {
        return xor_decrypt_str(&mut buf[..size]);
    }
    if size % 8 != 0 {
        let tail = size - 8;
        if tail + 8 <= buf.len() {
            tea_decrypt_bytes(buf, tail, key);
        }
    }
    let mut lcg: u32 = 0x1437A1E9;
    for i in 0..n {
        let off = i * 8;
        if off + 8 > buf.len() {
            break;
        }
        // add1=0x274B0EFA, add2=0x292881ED
        let dw0 = u32::from_le_bytes(buf[off..off + 4].try_into().unwrap()) ^ lcg;
        buf[off..off + 4].copy_from_slice(&dw0.to_le_bytes());
        lcg = lcg.wrapping_mul(0xE32A79DC).wrapping_add(0x274B0EFA);

        let dw1 = u32::from_le_bytes(buf[off + 4..off + 8].try_into().unwrap()) ^ lcg;
        buf[off + 4..off + 8].copy_from_slice(&dw1.to_le_bytes());
        lcg = lcg.wrapping_mul(0xE32A79DC).wrapping_add(0x292881ED);

        tea_decrypt_bytes(buf, off, key);
    }
    true
}

// Chain XOR decrypt: data[0] is key, data[1..] is ciphertext.
// For i in 1..=0x20: key -= 0x2C9AD659; data[i] ^= key.
pub fn xor_decrypt_chain(data: &mut [u32]) {
    assert!(data.len() >= 0x21);
    let mut key = data[0];
    for i in 1..=0x20usize {
        key = key.wrapping_sub(0x2C9AD659);
        data[i] ^= key;
    }
}

// Helpers

fn xor_lcg_block(buf: &mut [u8], off: usize, lcg: &mut u32, mul: u32, add1: u32, add2: u32) {
    let dw0 = u32::from_le_bytes(buf[off..off + 4].try_into().unwrap()) ^ *lcg;
    buf[off..off + 4].copy_from_slice(&dw0.to_le_bytes());
    *lcg = lcg.wrapping_mul(mul).wrapping_add(add1);

    let dw1 = u32::from_le_bytes(buf[off + 4..off + 8].try_into().unwrap()) ^ *lcg;
    buf[off + 4..off + 8].copy_from_slice(&dw1.to_le_bytes());
    *lcg = lcg.wrapping_mul(mul).wrapping_add(add2);
}

fn tea_decrypt_bytes(buf: &mut [u8], off: usize, key: &[u32; 4]) {
    let mut block = [
        u32::from_le_bytes(buf[off..off + 4].try_into().unwrap()),
        u32::from_le_bytes(buf[off + 4..off + 8].try_into().unwrap()),
    ];
    tea_decrypt(&mut block, key);
    buf[off..off + 4].copy_from_slice(&block[0].to_le_bytes());
    buf[off + 4..off + 8].copy_from_slice(&block[1].to_le_bytes());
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
    fn test_memset_fill_t1() {
        let mut buf = [0u8; 16];
        memset_fill(&mut buf, 0xAB, 8);
        assert_eq!(hex(&buf[..8]), "ab ab ab ab ab ab ab ab");
    }

    #[test]
    fn test_memset_fill_t2() {
        let mut buf = [0u8; 16];
        memset_fill(&mut buf, 0x55, 13);
        assert_eq!(hex(&buf[..13]), "55 55 55 55 55 55 55 55 55 55 55 55 55");
    }

    #[test]
    fn test_xor_crypt_str_v2_t1() {
        let mut buf = [0u8; 7];
        assert!(xor_crypt_str_v2(&mut buf));
        assert_eq!(hex(&buf), "34 aa 4e 66 76 d6 16");
    }

    #[test]
    fn test_xor_decrypt_str_t1() {
        let mut buf = [0u8; 7];
        assert!(xor_decrypt_str(&mut buf));
        assert_eq!(hex(&buf), "56 00 34 5c 2c cc 0c");
    }

    #[test]
    fn test_tea_decrypt_t1() {
        let mut block = [0x12345678u32, 0x9ABCDEF0u32];
        let key = [0u32; 4];
        tea_decrypt(&mut block, &key);
        let bytes: Vec<u8> = block.iter().flat_map(|d| d.to_le_bytes()).collect();
        assert_eq!(hex(&bytes), "ee c2 75 f7 28 98 66 7a");
    }

    #[test]
    fn test_tea_decrypt_t2() {
        let mut block = [0xAAAAAAAAu32, 0x55555555u32];
        let key = [1u32, 2, 3, 4];
        tea_decrypt(&mut block, &key);
        let bytes: Vec<u8> = block.iter().flat_map(|d| d.to_le_bytes()).collect();
        assert_eq!(hex(&bytes), "47 0f 7e 76 96 8b 99 57");
    }

    #[test]
    fn test_xor_crypt_v1_t1() {
        let mut buf = vec![0u8; 256];
        let key = [0u32; 4];
        assert!(xor_crypt_v1(&mut buf, 16, &key));
        assert_eq!(
            hex(&buf[..16]),
            "24 15 2b 74 0d 6d f4 77 02 99 d3 a3 51 08 3a 08"
        );
    }

    #[test]
    fn test_xor_crypt_v2_t1() {
        let mut buf = vec![0u8; 256];
        let key = [0u32; 4];
        assert!(xor_crypt_v2(&mut buf, 16, &key));
        assert_eq!(
            hex(&buf[..16]),
            "16 7f e4 34 cc fc 0d c1 51 e2 2f c6 08 7b f3 88"
        );
    }

    #[test]
    fn test_xor_crypt_v3_t1() {
        let mut buf = vec![0u8; 256];
        let key = [0u32; 4];
        assert!(xor_crypt_v3(&mut buf, 16, &key));
        assert_eq!(
            hex(&buf[..16]),
            "97 44 8f 49 5e 4a 6d 76 da 3e ea b2 62 84 43 40"
        );
    }

    #[test]
    fn test_xor_crypt_v3_t2_str_fallback() {
        let mut buf = vec![0u8; 16];
        let key = [0u32; 4];
        assert!(xor_crypt_v3(&mut buf, 5, &key));
        assert_eq!(hex(&buf[..5]), "34 aa 4e 66 76");
    }

    #[test]
    fn test_xor_crypt_v4_t1() {
        let mut buf = vec![0u8; 256];
        let key = [0u32; 4];
        assert!(xor_crypt_v4(&mut buf, 16, &key));
        assert_eq!(
            hex(&buf[..16]),
            "74 63 7a 90 8f 87 86 f3 b0 d4 20 d3 f8 bd 3d a1"
        );
    }

    #[test]
    fn test_xor_crypt_v4_t2_str_fallback() {
        let mut buf = vec![0u8; 16];
        let key = [0u32; 4];
        assert!(xor_crypt_v4(&mut buf, 5, &key));
        assert_eq!(hex(&buf[..5]), "56 00 34 5c 2c");
    }

    #[test]
    fn test_xor_decrypt_chain_t1() {
        let mut data = vec![0u32; 0x21];
        data[0] = 0xDEADBEEF;
        for i in 1..=0x20usize {
            data[i] = i as u32;
        }
        xor_decrypt_chain(&mut data);
        let bytes: Vec<u8> = data.iter().flat_map(|d| d.to_le_bytes()).collect();
        let expected = "ef be ad de 97 e8 12 b2 3f 12 78 85 e7 3b dd 58 \
                        8f 65 42 2c 37 8f a7 ff df b8 0c d3 87 e2 71 a6 \
                        2f 0c d7 79 c7 35 3c 4d 7f 5f a1 20 17 89 06 f4 \
                        cf b2 6b c7 67 dc d0 9a 1f 06 36 6e b7 2f 9b 41 \
                        4f 59 00 15 17 83 65 e8 bf ac ca bb 47 d6 2f 8f \
                        ef ff 94 62 b7 29 fa 35 5f 53 5f 09 e7 7c c4 dc \
                        8f a6 29 b0 27 d0 8e 83 ff f9 f3 56 97 23 59 2a \
                        2f 4d be fd c7 76 23 d1 9f a0 88 a4 37 ca ed 77 \
                        ef f3 52 4b"
            .split_whitespace()
            .collect::<Vec<_>>()
            .join(" ");
        assert_eq!(hex(&bytes), expected);
    }
}
