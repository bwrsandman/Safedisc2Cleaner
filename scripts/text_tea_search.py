#!/usr/bin/env python3
"""
Test TEA / TEA-variant decrypt of .text using every 16-byte key window
from every captured buffer.

Win condition: tea_decrypt(enc[0..8], key) == dec[0..8].
"""
import struct
from pathlib import Path

ROOT = Path(__file__).parent.parent
ENC  = (ROOT / "text_encrypted.bin").read_bytes()
DEC  = (ROOT / "text_decrypted.bin").read_bytes()
SDD  = (ROOT / "sd_dump.bin").read_bytes()
TP   = (ROOT / "tables_pre.bin").read_bytes() if (ROOT / "tables_pre.bin").exists() else b""

# Pick a block where dec differs from enc (= an actually decrypted page).
PAGE = 0x1000
def find_real_block():
    for p in range(0, min(len(ENC), len(DEC)), PAGE):
        if ENC[p:p+8] != DEC[p:p+8]:
            return p
    return 0
OFF = find_real_block()
ENC_BLK = ENC[OFF:OFF+8]
DEC_BLK = DEC[OFF:OFF+8]
print(f"target block @ file offset 0x{OFF:x}")
print(f"  enc = {ENC_BLK.hex()}")
print(f"  dec = {DEC_BLK.hex()}")

# Standard TEA decrypt (32 rounds, 128-bit key).
DELTA = 0x9E3779B9
def tea_decrypt_block(v0, v1, k):
    sum_ = (DELTA * 32) & 0xffffffff
    for _ in range(32):
        v1 = (v1 - ((((v0 << 4) + k[2]) & 0xffffffff)
                    ^ ((v0 + sum_) & 0xffffffff)
                    ^ (((v0 >> 5) + k[3]) & 0xffffffff))) & 0xffffffff
        v0 = (v0 - ((((v1 << 4) + k[0]) & 0xffffffff)
                    ^ ((v1 + sum_) & 0xffffffff)
                    ^ (((v1 >> 5) + k[1]) & 0xffffffff))) & 0xffffffff
        sum_ = (sum_ - DELTA) & 0xffffffff
    return v0, v1

# XTEA decrypt (32 rounds).
def xtea_decrypt_block(v0, v1, k):
    sum_ = (DELTA * 32) & 0xffffffff
    for _ in range(32):
        v1 = (v1 - ((((v0 << 4) ^ (v0 >> 5)) + v0)
                    ^ ((sum_ + k[(sum_ >> 11) & 3]) & 0xffffffff))) & 0xffffffff
        sum_ = (sum_ - DELTA) & 0xffffffff
        v0 = (v0 - ((((v1 << 4) ^ (v1 >> 5)) + v1)
                    ^ ((sum_ + k[sum_ & 3]) & 0xffffffff))) & 0xffffffff
    return v0, v1

# Reduced-round TEA / TEA with different cycle count (some SafeDisc variants).
def tea_decrypt_rounds(v0, v1, k, rounds):
    sum_ = (DELTA * rounds) & 0xffffffff
    for _ in range(rounds):
        v1 = (v1 - ((((v0 << 4) + k[2]) & 0xffffffff)
                    ^ ((v0 + sum_) & 0xffffffff)
                    ^ (((v0 >> 5) + k[3]) & 0xffffffff))) & 0xffffffff
        v0 = (v0 - ((((v1 << 4) + k[0]) & 0xffffffff)
                    ^ ((v1 + sum_) & 0xffffffff)
                    ^ (((v1 >> 5) + k[1]) & 0xffffffff))) & 0xffffffff
        sum_ = (sum_ - DELTA) & 0xffffffff
    return v0, v1

def to_bytes(v0, v1):
    return struct.pack("<II", v0, v1)

# Collect candidate key buffers.
BUFFERS = {}
off = 0x10
while off < len(SDD):
    name = SDD[off:off+32].rstrip(b'\0').decode(errors='replace')
    va, sz = struct.unpack_from("<II", SDD, off+32)
    body = SDD[off+40:off+40+sz]
    if len(body) >= 16:
        BUFFERS[f"sd_dump/{name}"] = body
    off += 40 + sz
if TP:
    BUFFERS["tables_pre"] = TP
# Synthetic: encrypted .text itself, encrypted .rdata, etc.
BUFFERS["enc_text"] = ENC

# Brute over (cipher, buffer, key_offset).
v0e, v1e = struct.unpack("<II", ENC_BLK)
target = DEC_BLK
print(f"\nsearching {sum(len(b) for b in BUFFERS.values()):,} bytes of key material...")

best = []  # (match_bytes, cipher, buf_name, key_off)
def test(cipher_name, decrypt_fn, k, label):
    try:
        v0, v1 = decrypt_fn(v0e, v1e, k)
        out = to_bytes(v0, v1)
    except Exception:
        return
    # Score by leading match.
    n = 0
    while n < 8 and out[n] == target[n]:
        n += 1
    if n >= 4:
        best.append((n, cipher_name, label, out.hex()))

for bname, buf in BUFFERS.items():
    # Step by 4 (DWORD alignment is overwhelmingly likely for the key array).
    for koff in range(0, len(buf) - 16 + 1, 4):
        k = struct.unpack_from("<IIII", buf, koff)
        test("TEA-32", tea_decrypt_block, k, f"{bname}+0x{koff:x}")
        test("XTEA-32", xtea_decrypt_block, k, f"{bname}+0x{koff:x}")
        # SafeDisc may use fewer rounds (older lit. mentions 16-round TEA variants).
        for r in [8, 16, 24, 64]:
            test(f"TEA-{r}",
                 lambda v0,v1,k,r=r: tea_decrypt_rounds(v0,v1,k,r),
                 k, f"{bname}+0x{koff:x}")

best.sort(reverse=True)
print(f"\nTop matches (>=4 byte prefix):")
for n, cipher, label, out in best[:30]:
    print(f"  {n}/8  {cipher:10s} key={label}  out={out}")

if not best:
    print("No 4+ byte prefix match.  Cipher is not plain TEA/XTEA in ECB on the")
    print("first 8 bytes with any tested key slice.")
    print("Probable: chained mode (CBC/CFB) with per-block IV, or per-block")
    print("key derivation from a separate state.")
