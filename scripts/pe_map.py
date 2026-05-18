#!/usr/bin/env python3
"""
PE / SafeDisc layout mapper.  Reads any PE32 file and prints a section map
annotated with SafeDisc encryption status.

Usage: pe_map.py <target.exe> [text_decrypted.bin] [text_encrypted.bin]

If the optional dump files are supplied (Phase 0c outputs from the cleaner),
shows how much of the encrypted code has been captured decrypted.
"""

import struct
import sys
import os

# Heuristics for SafeDisc-added section names.  Any section whose name matches
# these is added by the protector, not part of the original PE.
SD_SECTION_NAMES = {
    "stxt774", "stxt371", "SELFMOD", "sdat",
    ".text2", ".txt", ".txt2",  # SafeDisc loader DLL sections
}

# Sections SafeDisc 2.x typically encrypts (the original .text).
ENCRYPTED_HINTS = {".text", "CODE"}

# Sections that stay plain.
PLAIN_HINTS = {".rdata", ".data", ".rsrc", ".reloc", ".bss", ".idata", ".edata"}


def parse_sections(data: bytes):
    if data[:2] != b"MZ":
        raise SystemExit("not a PE file: missing MZ")
    e_lfanew = struct.unpack("<I", data[0x3C:0x40])[0]
    if data[e_lfanew:e_lfanew + 4] != b"PE\0\0":
        raise SystemExit("not a PE file: missing PE\\0\\0 signature")
    nsec = struct.unpack("<H", data[e_lfanew + 6:e_lfanew + 8])[0]
    opt_sz = struct.unpack("<H", data[e_lfanew + 0x14:e_lfanew + 0x16])[0]
    sec_off = e_lfanew + 0x18 + opt_sz
    sections = []
    for i in range(nsec):
        off = sec_off + i * 0x28
        name = data[off:off + 8].rstrip(b"\x00").decode("ascii", "replace")
        vsz = struct.unpack("<I", data[off + 0x08:off + 0x0C])[0]
        va = struct.unpack("<I", data[off + 0x0C:off + 0x10])[0]
        rsz = struct.unpack("<I", data[off + 0x10:off + 0x14])[0]
        raw = struct.unpack("<I", data[off + 0x14:off + 0x18])[0]
        chars = struct.unpack("<I", data[off + 0x24:off + 0x28])[0]
        sections.append({
            "idx": i, "name": name, "va": va, "vsize": vsz,
            "raw": raw, "rsize": rsz, "chars": chars,
        })
    return sections


def detect_safedisc(data: bytes):
    """Return (major, minor, build) or None.  Scans dword-aligned for 'BoG_' marker."""
    limit = min(len(data) - 0x30, 0x100_0000)
    i = 4
    while i < limit:
        if data[i:i + 4] == b"BoG_" and \
           struct.unpack("<I", data[i + 0x10:i + 0x14])[0] == 0x3E79:
            major = struct.unpack("<I", data[i + 0x20:i + 0x24])[0]
            minor = struct.unpack("<I", data[i + 0x24:i + 0x28])[0]
            build = struct.unpack("<I", data[i + 0x28:i + 0x2C])[0]
            if major:
                return (major, minor, build)
        i += 4
    return None


def annotate(name: str, chars: int, is_safedisc: bool) -> str:
    """Return a human-friendly status string for a section."""
    if name in SD_SECTION_NAMES:
        return "SafeDisc-added (loader/stub)"
    if name in PLAIN_HINTS:
        return "plain"
    if is_safedisc and name in ENCRYPTED_HINTS:
        return "ENCRYPTED on disk (SafeDisc-protected)"
    # Heuristic: executable section + SafeDisc present => assume encrypted code.
    is_executable = (chars & 0x20000000) != 0
    if is_safedisc and is_executable:
        return "ENCRYPTED (executable section under SafeDisc)"
    return "plain" if not (chars & 0x80) else "uninitialized"


def fmt_size(n: int) -> str:
    if n >= 1024 * 1024:
        return f"{n / 1024 / 1024:.1f}M"
    if n >= 1024:
        return f"{n / 1024:.1f}K"
    return f"{n}B"


def overlap(a_start: int, a_size: int, b_start: int, b_size: int) -> int:
    lo = max(a_start, b_start)
    hi = min(a_start + a_size, b_start + b_size)
    return max(0, hi - lo)


def main():
    if len(sys.argv) < 2:
        sys.exit(__doc__)
    target = sys.argv[1]
    if not os.path.exists(target):
        sys.exit(f"file not found: {target}")
    with open(target, "rb") as f:
        data = f.read()
    sections = parse_sections(data)
    sd = detect_safedisc(data)
    fsz = len(data)

    print(f"{target}: {fsz:#x} bytes ({fmt_size(fsz)})")
    if sd:
        print(f"  SafeDisc {sd[0]}.{sd[1]:02d}.{sd[2]:03d} signature detected")
    else:
        print("  SafeDisc signature NOT found")
    print()
    print(f"{'idx':>3} {'name':<10} {'VA':>10} {'VSize':>10} "
          f"{'PtrRaw':>10} {'SzRaw':>10}  status")
    print("-" * 100)
    for s in sections:
        status = annotate(s["name"], s["chars"], sd is not None)
        marker = " ***" if s["name"] in SD_SECTION_NAMES else ""
        print(f"{s['idx']:>3} {s['name']:<10} {s['va']:#010x} {s['vsize']:#010x} "
              f"{s['raw']:#010x} {s['rsize']:#010x}  {status}{marker}")

    # Optional Phase 0c dump comparison
    enc_path = sys.argv[2] if len(sys.argv) > 2 else None
    dec_path = sys.argv[3] if len(sys.argv) > 3 else None
    if enc_path and dec_path and os.path.exists(enc_path) and os.path.exists(dec_path):
        with open(enc_path, "rb") as f:
            enc = f.read()
        with open(dec_path, "rb") as f:
            dec = f.read()
        captured = min(len(enc), len(dec))
        # Find which section the capture covers.
        # Phase 0c dump = first N bytes of section[0] starting at PtrRaw.
        s0 = sections[0]
        if captured > 0:
            pct = captured / s0["vsize"] * 100
            print()
            print(f"capture: {fmt_size(captured)} of {s0['name']} ({pct:.2f}%)")
            print(f"  encrypted file range: "
                  f"{s0['raw']:#010x}..{s0['raw'] + captured:#010x}")
            print(f"  decrypted VA range:   "
                  f"{s0['va']:#010x}..{s0['va'] + captured:#010x}")

    # ASCII progress bar across the whole file: which bytes are encrypted vs plain.
    print()
    print("progress bar (each cell = ~1% of file):")
    cells = 60
    cell_size = max(1, fsz // cells)
    for c in range(cells):
        start = c * cell_size
        end = min(fsz, start + cell_size)
        label = "."
        for s in sections:
            if overlap(start, end - start, s["raw"], s["rsize"]) > cell_size // 2:
                status = annotate(s["name"], s["chars"], sd is not None)
                if "ENCRYPTED" in status:
                    label = "#"
                elif "SafeDisc-added" in status:
                    label = "S"
                else:
                    label = "."
                break
        sys.stdout.write(label)
    sys.stdout.write("\n")
    print("legend: # = encrypted code, S = SafeDisc-added section, . = plain")


if __name__ == "__main__":
    main()
