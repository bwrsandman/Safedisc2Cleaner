#![allow(dead_code)]
// decrypt_key_table -- complex multi-pass XOR derivation.
// Operates on buf_xor_key2 (512 dwords), buf_xor_key3 (512 dwords),
// buf_key_table (source, at least 128 dwords), buf_b39c (source, at least 256 dwords).
pub fn decrypt_key_table(
    buf_xor_key2: &mut [u32],
    buf_xor_key3: &mut [u32],
    buf_key_table: &[u32],
    buf_b39c: &[u32],
    dw_b380: u32,
    dw_b384: u32,
    dw_b388: u32,
    dw_b38c: u32,
) {
    // Pass 1: XOR all 512 dwords of key2 with constant derived from hardcoded values
    let c1 = 0x9CFE94E0u32 ^ 0xD78A3FE9 ^ 0xA167D52E ^ 0xAB3E1BFC ^ 0x3D42A236;
    for x in buf_xor_key2[..0x200].iter_mut() {
        *x ^= c1;
    }

    // Pass 2: XOR all 512 dwords of key2 with XOR of four data dwords
    let c2 = dw_b380 ^ dw_b384 ^ dw_b388 ^ dw_b38c;
    for x in buf_xor_key2[..0x200].iter_mut() {
        *x ^= c2;
    }

    // Passes 3 + 4: XOR key3 pairs with consecutive lodsd values from buf_key_table.
    // Each pair position (p = 0x3F8/4 down to 0, step 2 dwords) gets XOR'd with
    // (k[i], k[i+1]) twice (two separate passes with k[0..1] and k[2..3]).
    // Assembly: ecx=0x3F8 (bytes), step -8, XOR [edi+ecx] and [edi+ecx+4]
    xor_key3_pass(buf_xor_key3, buf_key_table[0], buf_key_table[1], 0x3F8);
    xor_key3_pass(buf_xor_key3, buf_key_table[2], buf_key_table[3], 0x3F8);

    // Passes 5 + 6: XOR key2 with 4-dword groups from buf_key_table[4..11]
    // Each group of 16 bytes at byte-offset O: XOR with (k[4],k[5],k[6],k[7])
    xor_key2_pass16(buf_xor_key2, &buf_key_table[4..8], 0x7F0);
    xor_key2_pass16(buf_xor_key2, &buf_key_table[8..12], 0x7F0);

    // Pass 7 + 8: More key3 pairs from buf_key_table[12..15]
    xor_key3_pass(buf_xor_key3, buf_key_table[12], buf_key_table[13], 0x3F8);
    xor_key3_pass(buf_xor_key3, buf_key_table[14], buf_key_table[15], 0x3F8);

    // Passes 9 + 10: key2 with buf_key_table[16..23]
    xor_key2_pass16(buf_xor_key2, &buf_key_table[16..20], 0x7F0);
    xor_key2_pass16(buf_xor_key2, &buf_key_table[20..24], 0x7F0);

    // Passes 11 + 12: key2 with buf_b39c[0..7]
    // Assembly: mov esi, offset buf_b39c; ecx=0x7F8 (bytes), step -8
    xor_key2_pass8(buf_xor_key2, buf_b39c[0], buf_b39c[1], 0x7F8);
    xor_key2_pass8(buf_xor_key2, buf_b39c[2], buf_b39c[3], 0x7F8);

    // Passes 13 + 14: key2 with buf_b39c[4..7] in 16-byte groups
    xor_key2_pass16(buf_xor_key2, &buf_b39c[4..8], 0x7F0);
    xor_key2_pass16(buf_xor_key2, &buf_b39c[8..12], 0x7F0);
}

// XOR key3 dword pairs at positions ecx (byte offset) down to 0 with (v0, v1).
fn xor_key3_pass(key3: &mut [u32], v0: u32, v1: u32, top_byte_off: usize) {
    let mut off = top_byte_off;
    loop {
        let i = off / 4;
        key3[i] ^= v0;
        key3[i + 1] ^= v1;
        if off < 8 {
            break;
        }
        off -= 8;
    }
}

// XOR key2 pair (8 bytes) at positions from top_byte_off down to 0 with (v0, v1).
fn xor_key2_pass8(key2: &mut [u32], v0: u32, v1: u32, top_byte_off: usize) {
    let mut off = top_byte_off;
    loop {
        let i = off / 4;
        key2[i] ^= v0;
        key2[i + 1] ^= v1;
        if off < 8 {
            break;
        }
        off -= 8;
    }
}

// XOR key2 quad (16 bytes) at positions from top_byte_off down to 0 with src[0..4].
fn xor_key2_pass16(key2: &mut [u32], src: &[u32], top_byte_off: usize) {
    let mut off = top_byte_off;
    loop {
        let i = off / 4;
        key2[i] ^= src[0];
        key2[i + 1] ^= src[1];
        key2[i + 2] ^= src[2];
        key2[i + 3] ^= src[3];
        if off < 16 {
            break;
        }
        off -= 16;
    }
}

// copy_key_data: reads count from key1[0], copies count dwords with stride 8 into dst,
// then zeros 16 dwords after the copied region.
// key1 layout: [0]=count, [1]=skip, [2]=x0, [3]=skip, [4]=x1, [5]=skip, ...
pub fn copy_key_data(key1: &[u32], dst: &mut [u32]) {
    let count = key1[0] as usize;
    // esi starts at key1+2 (skip [0] count and [1] pad)
    for i in 0..count {
        let src_idx = 2 + i * 2; // stride 8 bytes = 2 dwords
        dst[i] = key1[src_idx];
    }
    // zero 16 dwords after copied region
    for j in count..count + 16 {
        dst[j] = 0;
    }
}

/// Windows-only stateful wrapper: copy key data from State.buf_xor_key1 to buf_key_data.
#[cfg(windows)]
pub fn copy_key_data_from_state(state: &std::sync::Arc<parking_lot::Mutex<crate::state::State>>) {
    let mut st = state.lock();
    let key1: Vec<u32> = st.buf_xor_key1.to_vec();
    let mut dst = vec![0u32; 256];
    copy_key_data(&key1, &mut dst);
    // Store result back to buf_key_data as bytes
    for (i, &v) in dst.iter().enumerate() {
        let off = i * 4;
        if off + 4 <= st.buf_key_data.len() {
            st.buf_key_data[off..off + 4].copy_from_slice(&v.to_le_bytes());
        }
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
    fn test_copy_key_data_t1() {
        let mut key1 = [0u32; 64];
        key1[0] = 3; // count
                     // layout: [2]=x0, [4]=x1, [6]=x2 (stride 2 dwords = 8 bytes)
        key1[2] = 0xAAAAAAAA;
        key1[4] = 0xBBBBBBBB;
        key1[6] = 0xCCCCCCCC;

        let mut dst = [0xFFFFFFFFu32; 64];
        copy_key_data(&key1, &mut dst);

        // 3 data dwords + 16 zeroed dwords = 19 dwords = 76 bytes
        let bytes: Vec<u8> = dst[..19].iter().flat_map(|d| d.to_le_bytes()).collect();
        let expected = concat!(
            "aa aa aa aa bb bb bb bb cc cc cc cc ",
            "00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 ",
            "00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 ",
            "00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 ",
            "00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00"
        )
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ");
        assert_eq!(hex(&bytes), expected);
    }

    #[test]
    fn test_decrypt_key_table_t1() {
        // Mirror the assembly test fixture
        let mut buf_xor_key2 = [0u32; 0x200];
        let mut buf_xor_key3 = [0u32; 0x200];
        let mut buf_key_table = [0u32; 0x200];
        let mut buf_b39c = [0u32; 0x200];

        // seed buf_key_table: value = i+1 for i in 0..0x7F
        for i in 0..0x7Fu32 {
            buf_key_table[i as usize] = i + 1;
        }
        // seed buf_b39c: value = 1 + i*7, while < 0x400
        let mut v = 1u32;
        let mut idx = 0;
        while v < 0x400 {
            buf_b39c[idx] = v;
            idx += 1;
            v = v.wrapping_add(7);
        }

        decrypt_key_table(
            &mut buf_xor_key2,
            &mut buf_xor_key3,
            &buf_key_table,
            &buf_b39c,
            0xAAAA1111,
            0xBBBB2222,
            0xCCCC3333,
            0xDDDD4444,
        );

        let key2_bytes: Vec<u8> = buf_xor_key2[..8]
            .iter()
            .flat_map(|d| d.to_le_bytes())
            .collect();
        assert_eq!(
            hex(&key2_bytes),
            "8b 83 6f 7c db 83 6f 7c c3 83 6f 7c c3 83 6f 7c \
             8b 83 6f 7c db 83 6f 7c c3 83 6f 7c c3 83 6f 7c"
                .split_whitespace()
                .collect::<Vec<_>>()
                .join(" ")
        );

        let key3_bytes: Vec<u8> = buf_xor_key3[..8]
            .iter()
            .flat_map(|d| d.to_le_bytes())
            .collect();
        assert_eq!(
            hex(&key3_bytes),
            "00 00 00 00 18 00 00 00 00 00 00 00 18 00 00 00 \
             00 00 00 00 18 00 00 00 00 00 00 00 18 00 00 00"
                .split_whitespace()
                .collect::<Vec<_>>()
                .join(" ")
        );
    }
}
