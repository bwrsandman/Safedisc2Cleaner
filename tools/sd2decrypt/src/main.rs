// TEA key for runblack.exe (Black & White, SafeDisc 2.05)
const TEA_KEY: [u32; 4] = [0x72621cb2, 0x921799ae, 0x02ca4d22, 0x83b7b18a];
const TEA_DELTA: u32 = 0x9E3779B9;
const TEA_ROUNDS: u32 = 32;

fn sds_bpt_pass0(v: u32) -> u32 {
    let v = v.rotate_left(1);
    let v = v ^ 0x22CF7543;
    let v = v.wrapping_sub(0x8ae90a17);
    let v = v ^ 0x4A745317;
    let v = v.rotate_right(6);
    let v = v.wrapping_sub(0x076f188c);
    let v = v.rotate_left(5);
    let v = v ^ 0x6ca98033;
    let v = v.wrapping_add(0x0e96b86c);
    let v = v ^ 0x76C36F07;
    let v = v.rotate_right(4);
    let v = v.wrapping_add(0x563326D0);
    let v = v.rotate_right(6);
    let v = v ^ 0x0c916b80;
    let v = v.wrapping_sub(0x49CA69D6);
    v
}

fn sds_bpt_pass1(v: u32) -> u32 {
    let v = v.wrapping_add(0x09c5cc00);
    let v = v.rotate_right(6);
    let v = v.wrapping_add(0x1D715839);
    let v = v ^ 0x3EF04020;
    let v = v.wrapping_add(0x16e53b16);
    let v = v.rotate_right(2);
    let v = v.wrapping_sub(0x03B17BD3);
    let v = v ^ 0x719922CF;
    let v = v.wrapping_add(2);
    let v = v.wrapping_neg();
    let v = v.rotate_left(12);
    let v = v.wrapping_add(0x3D183398);
    let v = v.rotate_left(10);
    let v = v.wrapping_neg();
    let v = v.rotate_left(6);
    let v = v.wrapping_neg();
    let v = v.wrapping_add(2);
    let v = v.rotate_right(8);
    let v = v.wrapping_sub(1);
    let v = v.rotate_left(11);
    let v = v.wrapping_sub(1);
    v
}

fn tea_decrypt_block(v0: u32, v1: u32, k: &[u32; 4]) -> (u32, u32) {
    let mut v0 = v0;
    let mut v1 = v1;
    let mut sum = TEA_DELTA.wrapping_mul(TEA_ROUNDS);
    for _ in 0..TEA_ROUNDS {
        v1 = v1.wrapping_sub(
            ((v0 << 4).wrapping_add(k[2])) ^ (v0.wrapping_add(sum)) ^ ((v0 >> 5).wrapping_add(k[3]))
        );
        v0 = v0.wrapping_sub(
            ((v1 << 4).wrapping_add(k[0])) ^ (v1.wrapping_add(sum)) ^ ((v1 >> 5).wrapping_add(k[1]))
        );
        sum = sum.wrapping_sub(TEA_DELTA);
    }
    (v0, v1)
}

fn safedisc_decrypt(chunk: &mut [u8]) {
    let ndwords = chunk.len() / 4;

    // SDS-BPT: counter-XOR, pass 0, counter-XOR, pass 1 (per dword, independent)
    for i in 0..ndwords {
        let off = i * 4;
        let v = u32::from_le_bytes(chunk[off..off + 4].try_into().unwrap());
        let ci = i as u32;
        let counter = (ci << 24) | (ci << 16) | (ci << 8) | ci;
        let v = v ^ counter;
        let v = sds_bpt_pass0(v);
        let v = v ^ counter;
        let v = sds_bpt_pass1(v);
        chunk[off..off + 4].copy_from_slice(&v.to_le_bytes());
    }

    // TEA-32: 8-byte blocks, no chaining
    let nblocks = chunk.len() / 8;
    for b in 0..nblocks {
        let off = b * 8;
        let v0 = u32::from_le_bytes(chunk[off..off + 4].try_into().unwrap());
        let v1 = u32::from_le_bytes(chunk[off + 4..off + 8].try_into().unwrap());
        let (v0, v1) = tea_decrypt_block(v0, v1, &TEA_KEY);
        chunk[off..off + 4].copy_from_slice(&v0.to_le_bytes());
        chunk[off + 4..off + 8].copy_from_slice(&v1.to_le_bytes());
    }
}

fn main() {}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decryption_works() {
        // Values come from the first 64 bytes of runblack.exe and its SafeDisc2Cleaner Output
        let mut buf: [u8; 64] = [
            0xd8, 0x80, 0x0b, 0x6b, 0x34, 0x05, 0x1a, 0x3c,
            0xc6, 0x36, 0xa1, 0xe6, 0xd7, 0x1c, 0x8f, 0x8e,
            0x9f, 0x82, 0x20, 0x36, 0xa0, 0x0d, 0xc9, 0xbf,
            0x7a, 0x29, 0x2a, 0x11, 0x27, 0xd7, 0x1b, 0x2c,
            0xdb, 0x74, 0x59, 0xea, 0xca, 0x0a, 0x32, 0x61,
            0xdd, 0x3c, 0xa7, 0x49, 0x4f, 0x38, 0xea, 0x04,
            0x08, 0xf1, 0xd5, 0x67, 0xce, 0x0d, 0x4b, 0xe7,
            0xcc, 0x84, 0x73, 0x73, 0x0a, 0x04, 0x03, 0xf3,
        ];
        let want: [u8; 64] = [
            0x8b, 0x44, 0x24, 0x0c, 0x53, 0x8b, 0x5c, 0x24,
            0x0c, 0x8b, 0xcb, 0x0f, 0xaf, 0xc8, 0x56, 0x8b,
            0x74, 0x24, 0x0c, 0x03, 0xf1, 0x48, 0x78, 0x14,
            0x55, 0x8b, 0x6c, 0x24, 0x1c, 0x57, 0x8d, 0x78,
            0x01, 0x2b, 0xf3, 0x8b, 0xce, 0xff, 0xd5, 0x4f,
            0x75, 0xf7, 0x5f, 0x5d, 0x5e, 0x5b, 0xc2, 0x10,
            0x00, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90,
            0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90,
        ];
        safedisc_decrypt(&mut buf);
        assert_eq!(buf, want);
    }
}
