//! Offline SafeDisc 2 .text/.rdata decryptor.
//!
//! Pure-Rust, no OS dependencies, no third-party crates.  Takes a packed PE
//! plus the bulk-decrypt TEA key (or the encrypted key + magic XOR delta and
//! derives it) and writes a decrypted copy.
//!
//! USAGE:
//!     sd2decrypt --in <PATH> --out <PATH> --key <HEX16>
//!     sd2decrypt --in <PATH> --out <PATH> --key-post <HEX16> --magic <HEX4>
//!     sd2decrypt --in <PATH> --out <PATH> --key-file <PATH>
//!
//! KEY DERIVATION
//!   --key       : use the 16-byte (32 hex chars) value as the TEA key directly
//!   --key-post  : 16-byte value of dw_bec POST-decrypt as captured by cleaner
//!   --magic     : 4-byte XOR delta to XOR each LE u32 of --key-post against
//!                 (default 0x89E0AD7D as observed for SafeDisc 2.05)
//!   --key-file  : read 16 raw bytes from a file (e.g. tea_key_live.bin)
//!
//! OPTIONS
//!   --section <NAME>        : section to decrypt (repeatable, default ".text")
//!   --start <HEX>           : start file offset of bytes-to-decrypt window
//!                             (default = section's PointerToRawData)
//!   --length <HEX>          : window length (default = section's SizeOfRawData)
//!
//! KNOWN LIMITATIONS
//!   The block-cipher inner core (TEA-32 decrypt) is implemented exactly.  The
//!   SafeDisc loader, however, applies an outer PRE_TRANSFORM to the encrypted
//!   bytes before they reach TEA.  That transform is NOT identified yet -- so
//!   the output of this tool currently produces TEA-of-on-disk-bytes, which
//!   does NOT match the plaintext that SafeDisc produces at runtime.  Use this
//!   tool as a building block; full offline decryption requires identifying
//!   the pre-transform.

use std::fs;
use std::path::PathBuf;
use std::process::ExitCode;

// ---- Pure-Rust TEA-32 decrypt -----------------------------------------------

const TEA_DELTA: u32 = 0x9E37_79B9;

/// Decrypt one 8-byte block in place using 32 rounds of TEA.
///
/// Block layout: two LE u32s.  Key: four LE u32s.
fn tea_decrypt_block(buf: &mut [u8; 8], k: &[u32; 4]) {
    let mut v0 = u32::from_le_bytes(buf[0..4].try_into().unwrap());
    let mut v1 = u32::from_le_bytes(buf[4..8].try_into().unwrap());
    let mut sum: u32 = TEA_DELTA.wrapping_mul(32);
    for _ in 0..32 {
        v1 = v1.wrapping_sub(
            ((v0 << 4).wrapping_add(k[2]))
                ^ v0.wrapping_add(sum)
                ^ ((v0 >> 5).wrapping_add(k[3])),
        );
        v0 = v0.wrapping_sub(
            ((v1 << 4).wrapping_add(k[0]))
                ^ v1.wrapping_add(sum)
                ^ ((v1 >> 5).wrapping_add(k[1])),
        );
        sum = sum.wrapping_sub(TEA_DELTA);
    }
    buf[0..4].copy_from_slice(&v0.to_le_bytes());
    buf[4..8].copy_from_slice(&v1.to_le_bytes());
}

// ---- Minimal PE parsing -----------------------------------------------------

#[derive(Debug, Clone)]
struct Section {
    name: String,
    ptr_raw: u32,
    sz_raw: u32,
    va: u32,
    vsize: u32,
}

fn read_u16(b: &[u8], off: usize) -> u16 {
    u16::from_le_bytes(b[off..off + 2].try_into().unwrap())
}
fn read_u32(b: &[u8], off: usize) -> u32 {
    u32::from_le_bytes(b[off..off + 4].try_into().unwrap())
}

/// Parse PE section headers from a flat file image.
fn parse_sections(pe: &[u8]) -> Result<Vec<Section>, String> {
    if pe.len() < 0x40 || &pe[..2] != b"MZ" {
        return Err("not an MZ executable".into());
    }
    let pe_off = read_u32(pe, 0x3C) as usize;
    if pe_off + 24 > pe.len() || &pe[pe_off..pe_off + 4] != b"PE\0\0" {
        return Err("missing PE signature".into());
    }
    let n_sections = read_u16(pe, pe_off + 6) as usize;
    let opt_hdr_sz = read_u16(pe, pe_off + 20) as usize;
    let sec_tbl = pe_off + 24 + opt_hdr_sz;
    if sec_tbl + n_sections * 40 > pe.len() {
        return Err("section table truncated".into());
    }
    let mut out = Vec::with_capacity(n_sections);
    for i in 0..n_sections {
        let o = sec_tbl + i * 40;
        let name_bytes = &pe[o..o + 8];
        let name = String::from_utf8_lossy(
            &name_bytes[..name_bytes.iter().position(|&b| b == 0).unwrap_or(8)],
        )
        .into_owned();
        out.push(Section {
            name,
            vsize: read_u32(pe, o + 8),
            va: read_u32(pe, o + 12),
            sz_raw: read_u32(pe, o + 16),
            ptr_raw: read_u32(pe, o + 20),
        });
    }
    Ok(out)
}

// ---- CLI --------------------------------------------------------------------

struct Args {
    inp: PathBuf,
    out: PathBuf,
    key: Option<[u8; 16]>,
    key_post: Option<[u8; 16]>,
    magic: u32,
    key_file: Option<PathBuf>,
    sections: Vec<String>,
    start: Option<u32>,
    length: Option<u32>,
}

fn parse_hex_u32(s: &str) -> Result<u32, String> {
    let s = s.strip_prefix("0x").unwrap_or(s);
    u32::from_str_radix(s, 16).map_err(|e| format!("bad hex u32 '{}': {}", s, e))
}

fn parse_hex_16(s: &str) -> Result<[u8; 16], String> {
    let s = s.strip_prefix("0x").unwrap_or(s);
    let cleaned: String = s.chars().filter(|c| !c.is_whitespace()).collect();
    if cleaned.len() != 32 {
        return Err(format!("expected 32 hex chars, got {}", cleaned.len()));
    }
    let mut out = [0u8; 16];
    for i in 0..16 {
        out[i] = u8::from_str_radix(&cleaned[i * 2..i * 2 + 2], 16)
            .map_err(|e| format!("bad hex byte at offset {}: {}", i * 2, e))?;
    }
    Ok(out)
}

fn parse_args() -> Result<Args, String> {
    let mut argv = std::env::args().skip(1);
    let mut a = Args {
        inp: PathBuf::new(),
        out: PathBuf::new(),
        key: None,
        key_post: None,
        magic: 0x89E0_AD7D,
        key_file: None,
        sections: Vec::new(),
        start: None,
        length: None,
    };
    while let Some(arg) = argv.next() {
        match arg.as_str() {
            "--in"        => a.inp = PathBuf::from(argv.next().ok_or("--in needs value")?),
            "--out"       => a.out = PathBuf::from(argv.next().ok_or("--out needs value")?),
            "--key"       => a.key = Some(parse_hex_16(&argv.next().ok_or("--key needs value")?)?),
            "--key-post"  => a.key_post = Some(parse_hex_16(&argv.next().ok_or("--key-post needs value")?)?),
            "--magic"     => a.magic = parse_hex_u32(&argv.next().ok_or("--magic needs value")?)?,
            "--key-file"  => a.key_file = Some(PathBuf::from(argv.next().ok_or("--key-file needs value")?)),
            "--section"   => a.sections.push(argv.next().ok_or("--section needs value")?),
            "--start"     => a.start = Some(parse_hex_u32(&argv.next().ok_or("--start needs value")?)?),
            "--length"    => a.length = Some(parse_hex_u32(&argv.next().ok_or("--length needs value")?)?),
            "-h" | "--help" => { print_help(); std::process::exit(0); }
            other         => return Err(format!("unknown arg: {}", other)),
        }
    }
    if a.inp.as_os_str().is_empty() {
        return Err("--in is required".into());
    }
    if a.out.as_os_str().is_empty() {
        return Err("--out is required".into());
    }
    if a.sections.is_empty() {
        a.sections.push(".text".into());
    }
    Ok(a)
}

fn print_help() {
    eprintln!(
        "{}",
        r#"sd2decrypt -- offline SafeDisc 2 TEA-decrypt tool

USAGE:
  sd2decrypt --in <PATH> --out <PATH> --key <HEX16>
  sd2decrypt --in <PATH> --out <PATH> --key-post <HEX16> [--magic <HEX4>]
  sd2decrypt --in <PATH> --out <PATH> --key-file <PATH>

KEY (one required):
  --key <HEX>            16-byte TEA key (32 hex chars; spaces/0x allowed)
  --key-post <HEX>       16-byte dw_bec post-decrypt; derived as
                         TEA_key = key_post XOR --magic per LE u32
  --magic <HEX>          XOR delta for key-post derivation
                         (default 0x89E0AD7D, observed for SD 2.05)
  --key-file <PATH>      read 16 raw bytes from file (e.g. tea_key_live.bin)

SECTIONS:
  --section <NAME>       section to decrypt; repeatable; default: .text
  --start <HEX>          override decrypt window start (file offset)
  --length <HEX>         override decrypt window length

NOTES:
  The TEA-32 core is exact and verified against captured cipher I/O.  The
  SafeDisc loader applies an outer PRE_TRANSFORM to ciphertext before TEA;
  that transform is still unidentified.  Until it is, this tool decrypts
  ciphertext-bytes as if TEA were applied directly -- output will NOT match
  the runtime plaintext yet.  TEA + key correctness can be tested by feeding
  captured tea_all_inputs.bin directly via --start/--length adjustment.
"#
    );
}

fn main() -> ExitCode {
    let args = match parse_args() {
        Ok(a) => a,
        Err(e) => { eprintln!("error: {}", e); print_help(); return ExitCode::from(2); }
    };

    // Resolve the 16-byte TEA key per the precedence above.
    let key_bytes: [u8; 16] = if let Some(k) = args.key {
        k
    } else if let Some(p) = &args.key_file {
        match fs::read(p) {
            Ok(v) if v.len() == 16 => v.as_slice().try_into().unwrap(),
            Ok(v) => { eprintln!("key-file expected 16 bytes, got {}", v.len()); return ExitCode::from(2); }
            Err(e) => { eprintln!("key-file read: {}", e); return ExitCode::from(2); }
        }
    } else if let Some(kp) = args.key_post {
        let mut out = [0u8; 16];
        for i in 0..4 {
            let w = u32::from_le_bytes(kp[i * 4..i * 4 + 4].try_into().unwrap()) ^ args.magic;
            out[i * 4..i * 4 + 4].copy_from_slice(&w.to_le_bytes());
        }
        out
    } else {
        eprintln!("error: need --key, --key-post, or --key-file");
        print_help();
        return ExitCode::from(2);
    };

    let k: [u32; 4] = [
        u32::from_le_bytes(key_bytes[0..4].try_into().unwrap()),
        u32::from_le_bytes(key_bytes[4..8].try_into().unwrap()),
        u32::from_le_bytes(key_bytes[8..12].try_into().unwrap()),
        u32::from_le_bytes(key_bytes[12..16].try_into().unwrap()),
    ];

    let mut pe = match fs::read(&args.inp) {
        Ok(b) => b,
        Err(e) => { eprintln!("read {}: {}", args.inp.display(), e); return ExitCode::from(1); }
    };

    eprintln!("input:   {} ({} bytes)", args.inp.display(), pe.len());
    eprintln!("output:  {}", args.out.display());
    eprintln!("key:     {}", hex_str(&key_bytes));

    // PE parsing only when we need to resolve section names.  Raw-bytes mode
    // (--start + --length) bypasses PE entirely so callers can decrypt section
    // dumps that lack MZ headers.
    let windows: Vec<(u32, u32)> = if let (Some(s), Some(l)) = (args.start, args.length) {
        eprintln!("mode:    raw window (no PE parsing)");
        vec![(s, l)]
    } else {
        let sections = match parse_sections(&pe) {
            Ok(s) => s,
            Err(e) => { eprintln!("parse: {}", e); return ExitCode::from(1); }
        };
        eprintln!("sections found:");
        for s in &sections {
            eprintln!("  {:<10} va={:#010x} vsize={:#x} ptr_raw={:#x} sz_raw={:#x}",
                      s.name, s.va, s.vsize, s.ptr_raw, s.sz_raw);
        }
        let mut w = Vec::new();
        for want in &args.sections {
            match sections.iter().find(|s| &s.name == want) {
                Some(s) => w.push((s.ptr_raw, s.sz_raw)),
                None => eprintln!("warn: section {:?} not found", want),
            }
        }
        w
    };
    if windows.is_empty() {
        eprintln!("error: no decrypt windows resolved");
        return ExitCode::from(1);
    }

    let mut total_blocks: u64 = 0;
    for (start, length) in windows {
        let end = (start as usize).saturating_add(length as usize);
        if end > pe.len() {
            eprintln!("error: window {:#x}+{:#x} past EOF ({} bytes)", start, length, pe.len());
            return ExitCode::from(1);
        }
        let aligned_len = (length as usize) & !7; // round down to 8-byte multiple
        eprintln!("decrypting {:#x}..{:#x} ({} blocks of 8)",
                  start, start as usize + aligned_len, aligned_len / 8);
        for off in (0..aligned_len).step_by(8) {
            let s = start as usize + off;
            let mut block: [u8; 8] = pe[s..s + 8].try_into().unwrap();
            tea_decrypt_block(&mut block, &k);
            pe[s..s + 8].copy_from_slice(&block);
            total_blocks += 1;
        }
        let tail = (length as usize) - aligned_len;
        if tail > 0 {
            eprintln!("warn: tail {} bytes not 8-aligned, left unchanged", tail);
        }
    }

    if let Err(e) = fs::write(&args.out, &pe) {
        eprintln!("write {}: {}", args.out.display(), e);
        return ExitCode::from(1);
    }
    eprintln!("done.  {} TEA blocks decrypted.  wrote {}", total_blocks, args.out.display());
    ExitCode::SUCCESS
}

fn hex_str(b: &[u8]) -> String {
    let mut s = String::with_capacity(b.len() * 2);
    for v in b {
        s.push_str(&format!("{:02x}", v));
    }
    s
}

// ---- Unit tests -------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    /// Captured (input, output) pair from PANDA replay of safedisc_win7_tight,
    /// using the live-captured TEA key.  Round-trip verifies the TEA-32
    /// implementation matches the SafeDisc loader exactly.
    #[test]
    fn tea_matches_captured_cipher_io() {
        let key = [
            0xb2, 0x1c, 0x62, 0x72, 0xae, 0x99, 0x17, 0x92,
            0x22, 0x4d, 0xca, 0x02, 0x8a, 0xb1, 0xb7, 0x83,
        ];
        let k: [u32; 4] = [
            u32::from_le_bytes(key[0..4].try_into().unwrap()),
            u32::from_le_bytes(key[4..8].try_into().unwrap()),
            u32::from_le_bytes(key[8..12].try_into().unwrap()),
            u32::from_le_bytes(key[12..16].try_into().unwrap()),
        ];
        let pairs: &[(&[u8; 8], &[u8; 8])] = &[
            (b"\x09\x2c\xe6\xb6\x1e\x0c\x04\x9c", b"\x8b\x44\x24\x0c\x53\x8b\x5c\x24"),
            (b"\x97\xb9\x61\x26\x1c\x4f\xf3\x6d", b"\x0c\x8b\xcb\x0f\xaf\xc8\x56\x8b"),
            (b"\x3d\xe1\x13\x75\x15\x19\x20\x69", b"\x74\x24\x0c\x03\xf1\x48\x78\x14"),
        ];
        for (inp, want) in pairs {
            let mut buf: [u8; 8] = (*inp).clone();
            tea_decrypt_block(&mut buf, &k);
            assert_eq!(&buf, *want);
        }
    }

    #[test]
    fn key_post_xor_magic_derives_tea_key() {
        // Captured from cleaner log + panda trace.
        let key_post = [
            0xcf, 0xb1, 0x82, 0xfb, 0xd3, 0x34, 0xf7, 0x1b,
            0x5f, 0xe0, 0x2a, 0x8b, 0xf7, 0x1c, 0x57, 0x0a,
        ];
        let magic: u32 = 0x89E0_AD7D;
        let want = [
            0xb2, 0x1c, 0x62, 0x72, 0xae, 0x99, 0x17, 0x92,
            0x22, 0x4d, 0xca, 0x02, 0x8a, 0xb1, 0xb7, 0x83,
        ];
        let mut got = [0u8; 16];
        for i in 0..4 {
            let w = u32::from_le_bytes(key_post[i * 4..i * 4 + 4].try_into().unwrap()) ^ magic;
            got[i * 4..i * 4 + 4].copy_from_slice(&w.to_le_bytes());
        }
        assert_eq!(got, want);
    }
}
