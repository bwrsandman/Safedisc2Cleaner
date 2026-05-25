#!/usr/bin/env python3
"""Verify TEA-32 decrypt against captured ciphertext/plaintext pair."""
import argparse, struct, sys

DELTA = 0x9E3779B9
SUM0  = (DELTA * 32) & 0xFFFFFFFF   # 0xC6EF3720

def tea_decrypt_block(v0, v1, k):
    s = SUM0
    for _ in range(32):
        v1 = (v1 - ((((v0 << 4) & 0xFFFFFFFF) + k[2]) ^
                     ((v0 + s) & 0xFFFFFFFF) ^
                     ((v0 >> 5) + k[3]))) & 0xFFFFFFFF
        v0 = (v0 - ((((v1 << 4) & 0xFFFFFFFF) + k[0]) ^
                     ((v1 + s) & 0xFFFFFFFF) ^
                     ((v1 >> 5) + k[1]))) & 0xFFFFFFFF
        s = (s - DELTA) & 0xFFFFFFFF
    return v0, v1

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--enc", required=True)
    ap.add_argument("--dec", required=True)
    ap.add_argument("--key-hex", required=True,
                    help="16 hex bytes of TEA key, e.g. 'cfb182fbd334f71b5fe02a8bf71c570a'")
    ap.add_argument("--blocks", type=int, default=8, help="blocks to verify")
    args = ap.parse_args()

    enc = open(args.enc, "rb").read()
    dec = open(args.dec, "rb").read()
    key_bytes = bytes.fromhex(args.key_hex.replace(" ", ""))
    if len(key_bytes) != 16:
        sys.exit(f"key must be 16 bytes; got {len(key_bytes)}")
    k = list(struct.unpack("<4I", key_bytes))
    print(f"key (LE u32): {[hex(x) for x in k]}")
    print(f"enc size: {len(enc)}  dec size: {len(dec)}")

    n_match = 0
    for i in range(args.blocks):
        off = i * 8
        v0, v1 = struct.unpack("<II", enc[off:off+8])
        d0, d1 = tea_decrypt_block(v0, v1, k)
        got = struct.pack("<II", d0, d1)
        want = dec[off:off+8]
        ok = (got == want)
        n_match += ok
        print(f"  block {i:>3d} @{off:#06x}: enc={enc[off:off+8].hex()} "
              f"-> got={got.hex()} want={want.hex()} {'OK' if ok else 'MISMATCH'}")
    print(f"\n{n_match}/{args.blocks} blocks match")
    sys.exit(0 if n_match == args.blocks else 1)

if __name__ == "__main__":
    main()
