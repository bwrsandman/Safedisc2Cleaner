#![allow(dead_code)]
use crate::pe::read_be_dwords;

// Standard MD5 compression function (single-block, no padding).
// Updates state in place: state[i] += rounds_result[i].
// msg must be exactly 64 bytes.
pub fn load_and_decrypt(state: &mut [u32; 4], msg: &[u8; 64]) {
    let mut m = [0u32; 16];
    read_be_dwords(&mut m, msg, 64);

    let (mut a, mut b, mut c, mut d) = (state[0], state[1], state[2], state[3]);

    // Round 1 - F function: F(b,c,d) = (b&c)|(~b&d)
    macro_rules! ff {
        ($a:expr, $b:expr, $c:expr, $d:expr, $mi:expr, $s:expr, $t:expr) => {
            $a = $b.wrapping_add(
                ($a.wrapping_add(($b & $c) | (!$b & $d))
                    .wrapping_add($mi)
                    .wrapping_add($t))
                .rotate_left($s),
            );
        };
    }
    // Round 2 - G function: G(b,c,d) = (b&d)|(c&!d)
    macro_rules! gg {
        ($a:expr, $b:expr, $c:expr, $d:expr, $mi:expr, $s:expr, $t:expr) => {
            $a = $b.wrapping_add(
                ($a.wrapping_add(($b & $d) | ($c & !$d))
                    .wrapping_add($mi)
                    .wrapping_add($t))
                .rotate_left($s),
            );
        };
    }
    // Round 3 - H function: H(b,c,d) = b^c^d
    macro_rules! hh {
        ($a:expr, $b:expr, $c:expr, $d:expr, $mi:expr, $s:expr, $t:expr) => {
            $a = $b.wrapping_add(
                ($a.wrapping_add($b ^ $c ^ $d)
                    .wrapping_add($mi)
                    .wrapping_add($t))
                .rotate_left($s),
            );
        };
    }
    // Round 4 - I function: I(b,c,d) = c^(b|!d)
    macro_rules! ii {
        ($a:expr, $b:expr, $c:expr, $d:expr, $mi:expr, $s:expr, $t:expr) => {
            $a = $b.wrapping_add(
                ($a.wrapping_add($c ^ ($b | !$d))
                    .wrapping_add($mi)
                    .wrapping_add($t))
                .rotate_left($s),
            );
        };
    }

    ff!(a, b, c, d, m[0], 7, 0xD76AA478);
    ff!(d, a, b, c, m[1], 12, 0xE8C7B756);
    ff!(c, d, a, b, m[2], 17, 0x242070DB);
    ff!(b, c, d, a, m[3], 22, 0xC1BDCEEE);
    ff!(a, b, c, d, m[4], 7, 0xF57C0FAF);
    ff!(d, a, b, c, m[5], 12, 0x4787C62A);
    ff!(c, d, a, b, m[6], 17, 0xA8304613);
    ff!(b, c, d, a, m[7], 22, 0xFD469501);
    ff!(a, b, c, d, m[8], 7, 0x698098D8);
    ff!(d, a, b, c, m[9], 12, 0x8B44F7AF);
    ff!(c, d, a, b, m[10], 17, 0xFFFF5BB1);
    ff!(b, c, d, a, m[11], 22, 0x895CD7BE);
    ff!(a, b, c, d, m[12], 7, 0x6B901122);
    ff!(d, a, b, c, m[13], 12, 0xFD987193);
    ff!(c, d, a, b, m[14], 17, 0xA679438E);
    ff!(b, c, d, a, m[15], 22, 0x49B40821);

    gg!(a, b, c, d, m[1], 5, 0xF61E2562);
    gg!(d, a, b, c, m[6], 9, 0xC040B340);
    gg!(c, d, a, b, m[11], 14, 0x265E5A51);
    gg!(b, c, d, a, m[0], 20, 0xE9B6C7AA);
    gg!(a, b, c, d, m[5], 5, 0xD62F105D);
    gg!(d, a, b, c, m[10], 9, 0x02441453);
    gg!(c, d, a, b, m[15], 14, 0xD8A1E681);
    gg!(b, c, d, a, m[4], 20, 0xE7D3FBC8);
    gg!(a, b, c, d, m[9], 5, 0x21E1CDE6);
    gg!(d, a, b, c, m[14], 9, 0xC33707D6);
    gg!(c, d, a, b, m[3], 14, 0xF4D50D87);
    gg!(b, c, d, a, m[8], 20, 0x455A14ED);
    gg!(a, b, c, d, m[13], 5, 0xA9E3E905);
    gg!(d, a, b, c, m[2], 9, 0xFCEFA3F8);
    gg!(c, d, a, b, m[7], 14, 0x676F02D9);
    gg!(b, c, d, a, m[12], 20, 0x8D2A4C8A);

    hh!(a, b, c, d, m[5], 4, 0xFFFA3942);
    hh!(d, a, b, c, m[8], 11, 0x8771F681);
    hh!(c, d, a, b, m[11], 16, 0x6D9D6122);
    hh!(b, c, d, a, m[14], 23, 0xFDE5380C);
    hh!(a, b, c, d, m[1], 4, 0xA4BEEA44);
    hh!(d, a, b, c, m[4], 11, 0x4BDECFA9);
    hh!(c, d, a, b, m[7], 16, 0xF6BB4B60);
    hh!(b, c, d, a, m[10], 23, 0xBEBFBC70);
    hh!(a, b, c, d, m[13], 4, 0x289B7EC6);
    hh!(d, a, b, c, m[0], 11, 0xEAA127FA);
    hh!(c, d, a, b, m[3], 16, 0xD4EF3085);
    hh!(b, c, d, a, m[6], 23, 0x04881D05);
    hh!(a, b, c, d, m[9], 4, 0xD9D4D039);
    hh!(d, a, b, c, m[12], 11, 0xE6DB99E5);
    hh!(c, d, a, b, m[15], 16, 0x1FA27CF8);
    hh!(b, c, d, a, m[2], 23, 0xC4AC5665);

    ii!(a, b, c, d, m[0], 6, 0xF4292244);
    ii!(d, a, b, c, m[7], 10, 0x432AFF97);
    ii!(c, d, a, b, m[14], 15, 0xAB9423A7);
    ii!(b, c, d, a, m[5], 21, 0xFC93A039);
    ii!(a, b, c, d, m[12], 6, 0x655B59C3);
    ii!(d, a, b, c, m[3], 10, 0x8F0CCC92);
    ii!(c, d, a, b, m[10], 15, 0xFFEFF47D);
    ii!(b, c, d, a, m[1], 21, 0x85845DD1);
    ii!(a, b, c, d, m[8], 6, 0x6FA87E4F);
    ii!(d, a, b, c, m[15], 10, 0xFE2CE6E0);
    ii!(c, d, a, b, m[6], 15, 0xA3014314);
    ii!(b, c, d, a, m[13], 21, 0x4E0811A1);
    ii!(a, b, c, d, m[4], 6, 0xF7537E82);
    ii!(d, a, b, c, m[11], 10, 0xBD3AF235);
    ii!(c, d, a, b, m[2], 15, 0x2AD7D2BB);
    ii!(b, c, d, a, m[9], 21, 0xEB86D391);

    state[0] = state[0].wrapping_add(a);
    state[1] = state[1].wrapping_add(b);
    state[2] = state[2].wrapping_add(c);
    state[3] = state[3].wrapping_add(d);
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

    const MD5_IV: [u32; 4] = [0x67452301, 0xEFCDAB89, 0x98BADCFE, 0x10325476];

    #[test]
    fn test_load_and_decrypt_t1() {
        let mut state = MD5_IV;
        let msg = [0u8; 64];
        load_and_decrypt(&mut state, &msg);
        let bytes: Vec<u8> = state.iter().flat_map(|d| d.to_le_bytes()).collect();
        assert_eq!(
            hex(&bytes),
            "ac 1d 1f 03 d0 8e a5 6e b7 67 ab 1f 91 77 31 74"
        );
    }

    #[test]
    fn test_load_and_decrypt_t2() {
        let mut state = MD5_IV;
        let mut msg = [0u8; 64];
        for (i, b) in msg.iter_mut().enumerate() {
            *b = (i + 1) as u8;
        }
        load_and_decrypt(&mut state, &msg);
        let bytes: Vec<u8> = state.iter().flat_map(|d| d.to_le_bytes()).collect();
        assert_eq!(
            hex(&bytes),
            "c1 09 6d 8c 19 38 80 0b 1e dc 49 cf 3c 08 e4 cb"
        );
    }
}
