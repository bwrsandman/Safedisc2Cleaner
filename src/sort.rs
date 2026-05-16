#![allow(dead_code)]
// Lehmer RNG shuffle of index_tbl[0..count].
// RNG: state = state * 0x35E85A6D + 0x361962E9
// Computes shift_bits = ceil(log2(count)), then for each position i:
//   j = (rng_state >> shift_bits) * count >> (32 - shift_bits)
//   if j != i: swap index_tbl[i] and index_tbl[j]
//
// Returns the final rng state (stored back to buf_proc_mem by caller).
pub fn sort_by_rol(count: usize, seed: u32, index_tbl: &mut [u32]) -> u32 {
    // Compute shift_bits = number of shr 1 steps until value hits 0
    let mut shift_bits: u32 = 0;
    let mut tmp = count as u32;
    while tmp != 0 {
        shift_bits += 1;
        tmp >>= 1;
    }

    // Initialize index table 0..count
    for i in 0..count {
        index_tbl[i] = i as u32;
    }

    let mut rng = seed;
    for i in 0..count {
        rng = rng.wrapping_mul(0x35E85A6D).wrapping_add(0x361962E9);
        let j = ((rng >> shift_bits) as u64 * count as u64 >> (32 - shift_bits)) as usize;
        if j != i {
            index_tbl.swap(i, j);
        }
    }
    rng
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
    fn test_sort_by_rol_t1() {
        let mut tbl = [0u32; 8];
        sort_by_rol(8, 0x12345678, &mut tbl);
        let bytes: Vec<u8> = tbl.iter().flat_map(|d| d.to_le_bytes()).collect();
        assert_eq!(
            hex(&bytes),
            "02 00 00 00 07 00 00 00 03 00 00 00 06 00 00 00 \
             05 00 00 00 04 00 00 00 01 00 00 00 00 00 00 00"
                .split_whitespace()
                .collect::<Vec<_>>()
                .join(" ")
        );
    }
}
