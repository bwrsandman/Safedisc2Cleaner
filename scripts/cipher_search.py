#!/usr/bin/env python3
"""
Cipher identification brute search.

Goal: identify the primitive SafeDisc 2 uses to produce the XOR stream that
turns encrypted .text into decrypted .text.  We have:
  - text_xor.bin (4 MB) -- enc XOR dec, the cipher's keystream
  - sd_dump.bin / tables -- key material captured at BP3

Approach: try every (cipher_primitive, key_source, key_slice) combination and
score by longest-matching-prefix against the first 64 bytes of text_xor.bin.
Top matches are reported; perfect match identifies the cipher.

Single-run design: one script tests all candidates; no retries.
"""
import struct, hashlib, sys, os
from pathlib import Path
from collections import Counter

ROOT = Path(__file__).parent.parent
XOR  = (ROOT / "text_xor.bin").read_bytes()
ENC  = (ROOT / "text_encrypted.bin").read_bytes()
DEC  = (ROOT / "text_decrypted.bin").read_bytes()
SDD  = (ROOT / "sd_dump.bin").read_bytes()

# ---- prep: find first 4KB page that was actually decrypted (XOR != 0) -------
PAGE = 0x1000
def find_decrypted_page():
    for p in range(0, len(XOR), PAGE):
        chunk = XOR[p:p+PAGE]
        if any(b != 0 for b in chunk):
            return p
    return 0

ANCHOR = find_decrypted_page()
TARGET = XOR[ANCHOR:ANCHOR+256]
print(f"Anchor at offset 0x{ANCHOR:x}, target stream first 32B: {TARGET[:32].hex()}")
print(f"enc[anchor..+32] = {ENC[ANCHOR:ANCHOR+32].hex()}")
print(f"dec[anchor..+32] = {DEC[ANCHOR:ANCHOR+32].hex()}")

# ---- key sources -----------------------------------------------------------
KEYS = {}

# Slice sd_dump.bin regions
off = 0x10
while off < len(SDD):
    name = SDD[off:off+32].rstrip(b'\0').decode(errors='replace')
    va, sz = struct.unpack_from("<II", SDD, off+32)
    body = SDD[off+40:off+40+sz]
    if body and len(body) >= 16:
        KEYS[f"sd_dump/{name}"] = body
    off += 40 + sz

# Captured key bytes from log
KEYS["log/L_004105E0_first16"] = bytes.fromhex("7dd880d6443a5d5d7df080d66c3a5d75")
KEYS["log/key_block_pre"]      = bytes.fromhex("0b76b3748778f0942930a0c08acb8212")
KEYS["log/key_block_post"]     = bytes.fromhex("cfb182fbd334f71b5fe02a8bf71c570a")
# Constants seen in dispatcher: 0x59416F75, 0x9CFE94E0, 0xD78A3FE9, 0xA167D52E, 0xAB3E1BFC, 0x3D42A236
KEYS["const/xor_seeds_sd230"]  = struct.pack("<I", 0x59416F75)
KEYS["const/xor_seeds_sd240"]  = b''.join(struct.pack("<I", c) for c in
    [0x9CFE94E0, 0xD78A3FE9, 0xA167D52E, 0xAB3E1BFC, 0x3D42A236])

# Tables before bulk decrypt
TP = ROOT / "tables_pre.bin"
if TP.exists():
    KEYS["tables_pre"] = TP.read_bytes()

# Cipher trace + leaf trace excerpts (arg1 sample bytes)
LT = ROOT / "leaf_trace.bin"
if LT.exists() and LT.stat().st_size > 100:
    lt = LT.read_bytes()
    # Strip header (16) and grab arg_bytes from first record if present
    # v1 record: ms(4)+regs(40)+stack(0x40)+arg_bytes(128) = 236
    if len(lt) >= 16 + 236:
        KEYS["leaf_arg_bytes"] = lt[16+44+0x40:16+44+0x40+128]

print(f"\nKey sources: {len(KEYS)}")
for n, k in KEYS.items():
    print(f"  {n:40s} {len(k):6d} bytes  head={k[:8].hex()}")

# ---- cipher primitives -----------------------------------------------------
def rc4(key, n):
    s = list(range(256))
    j = 0
    for i in range(256):
        j = (j + s[i] + key[i % len(key)]) & 0xff
        s[i], s[j] = s[j], s[i]
    out = bytearray()
    i = j = 0
    for _ in range(n):
        i = (i + 1) & 0xff
        j = (j + s[i]) & 0xff
        s[i], s[j] = s[j], s[i]
        out.append(s[(s[i] + s[j]) & 0xff])
    return bytes(out)

def rc4_skip(key, skip, n):
    s = list(range(256))
    j = 0
    for i in range(256):
        j = (j + s[i] + key[i % len(key)]) & 0xff
        s[i], s[j] = s[j], s[i]
    i = j = 0
    out = bytearray()
    for k in range(skip + n):
        i = (i + 1) & 0xff
        j = (j + s[i]) & 0xff
        s[i], s[j] = s[j], s[i]
        if k >= skip:
            out.append(s[(s[i] + s[j]) & 0xff])
    return bytes(out)

def xor_repeat(key, n):
    return bytes(key[i % len(key)] for i in range(n))

def lcg(seed, a, c, m, n, byte_shift=24):
    """ Standard LCG keystream: state*a+c mod m, take high byte each step. """
    s = seed
    out = bytearray()
    while len(out) < n:
        s = (s * a + c) & m
        out.append((s >> byte_shift) & 0xff)
    return bytes(out)

def lfsr_galois(seed, taps, n):
    """ 32-bit Galois LFSR; emit low byte each step. """
    s = seed
    out = bytearray()
    while len(out) < n:
        lsb = s & 1
        s >>= 1
        if lsb:
            s ^= taps
        s &= 0xffffffff
        out.append(s & 0xff)
    return bytes(out)

def tea_encrypt(v0, v1, key):
    """ TEA block encrypt: 32 rounds, 128-bit key. """
    delta = 0x9e3779b9
    sum_ = 0
    for _ in range(32):
        sum_ = (sum_ + delta) & 0xffffffff
        v0 = (v0 + (((v1 << 4) + key[0]) ^ (v1 + sum_) ^ ((v1 >> 5) + key[1]))) & 0xffffffff
        v1 = (v1 + (((v0 << 4) + key[2]) ^ (v0 + sum_) ^ ((v0 >> 5) + key[3]))) & 0xffffffff
    return v0, v1

def tea_ctr(key, n, iv0=0, iv1=0):
    """ TEA in CTR mode: encrypt counter, emit. """
    out = bytearray()
    ctr = 0
    while len(out) < n:
        v0, v1 = tea_encrypt((iv0 + ctr) & 0xffffffff, iv1, key)
        out += struct.pack("<II", v0, v1)
        ctr += 1
    return bytes(out[:n])

def xtea_encrypt(v0, v1, key, rounds=32):
    delta = 0x9e3779b9
    sum_ = 0
    for _ in range(rounds):
        v0 = (v0 + ((((v1 << 4) ^ (v1 >> 5)) + v1) ^ (sum_ + key[sum_ & 3]))) & 0xffffffff
        sum_ = (sum_ + delta) & 0xffffffff
        v1 = (v1 + ((((v0 << 4) ^ (v0 >> 5)) + v0) ^ (sum_ + key[(sum_ >> 11) & 3]))) & 0xffffffff
    return v0, v1

def xtea_ctr(key, n, iv0=0, iv1=0):
    out = bytearray()
    ctr = 0
    while len(out) < n:
        v0, v1 = xtea_encrypt((iv0 + ctr) & 0xffffffff, iv1, key)
        out += struct.pack("<II", v0, v1)
        ctr += 1
    return bytes(out[:n])

def md5_keystream(key, n):
    """ MD5 of key||counter, concat outputs. """
    out = bytearray()
    ctr = 0
    while len(out) < n:
        h = hashlib.md5(key + struct.pack("<I", ctr)).digest()
        out += h
        ctr += 1
    return bytes(out[:n])

def table_lookup(table, n, ofs=0):
    """ Stream = table[pos % len(table)] cycle. """
    return bytes(table[(ofs + i) % len(table)] for i in range(n))

# ---- score helper ----------------------------------------------------------
def prefix_match(a, b):
    """ Count matching bytes from start of a vs b. """
    n = min(len(a), len(b))
    for i in range(n):
        if a[i] != b[i]:
            return i
    return n

# ---- main brute search -----------------------------------------------------
N = 64
results = []  # (score, label)

# 1. RC4 with each key source
for name, key in KEYS.items():
    for klen in [8, 12, 16, 24, 32, 64, len(key)]:
        if klen > len(key): continue
        k = key[:klen]
        out = rc4(k, N)
        s = prefix_match(out, TARGET)
        if s > 0:
            results.append((s, f"RC4/{name}/k{klen}"))
        # Also try RC4 with anchor skip
        if ANCHOR > 0:
            out2 = rc4_skip(k, ANCHOR, N)
            s2 = prefix_match(out2, TARGET)
            if s2 > 0:
                results.append((s2, f"RC4-skip{ANCHOR:#x}/{name}/k{klen}"))

# 2. Repeating-key XOR
for name, key in KEYS.items():
    for klen in [4, 8, 16, 32, 64, 128, 256, 1024, len(key)]:
        if klen > len(key): continue
        out = xor_repeat(key[:klen], N)
        s = prefix_match(out, TARGET)
        if s > 0:
            results.append((s, f"XOR-rep/{name}/k{klen}"))

# 3. LCG with various constants
LCG_PARAMS = [
    # (a, c, m, shift, name)
    (1103515245, 12345, 0x7fffffff, 16, "glibc"),
    (22695477, 1, 0xffffffff, 16, "msvc"),
    (214013, 2531011, 0x7fffffff, 16, "msvc2"),
    (1664525, 1013904223, 0xffffffff, 24, "numerical_recipes"),
    (6364136223846793005 & 0xffffffff, 1442695040888963407 & 0xffffffff, 0xffffffff, 24, "pcg"),
]
for name, key in KEYS.items():
    if len(key) < 4: continue
    seed = struct.unpack_from("<I", key, 0)[0]
    for a, c, m, shift, lcg_name in LCG_PARAMS:
        out = lcg(seed, a, c, m, N, shift)
        s = prefix_match(out, TARGET)
        if s > 0:
            results.append((s, f"LCG-{lcg_name}/{name}/seed=key[0..4]"))

# 4. Galois LFSR (CRC32 polynomial + common taps)
LFSR_TAPS = [0xedb88320, 0x82f63b78, 0x82608edb, 0x80000057, 0x80000062]
for name, key in KEYS.items():
    if len(key) < 4: continue
    seed = struct.unpack_from("<I", key, 0)[0]
    if seed == 0: continue
    for tap in LFSR_TAPS:
        out = lfsr_galois(seed, tap, N)
        s = prefix_match(out, TARGET)
        if s > 0:
            results.append((s, f"LFSR-{tap:#x}/{name}/seed=key[0..4]"))

# 5. TEA / XTEA in CTR mode
for name, key in KEYS.items():
    if len(key) < 16: continue
    k = struct.unpack_from("<IIII", key, 0)
    out = tea_ctr(k, N)
    s = prefix_match(out, TARGET)
    if s > 0:
        results.append((s, f"TEA-CTR/{name}/k[0..16]"))
    out = xtea_ctr(k, N)
    s = prefix_match(out, TARGET)
    if s > 0:
        results.append((s, f"XTEA-CTR/{name}/k[0..16]"))

# 6. MD5 keystream
for name, key in KEYS.items():
    for klen in [16, 32, 64, len(key)]:
        if klen > len(key): continue
        out = md5_keystream(key[:klen], N)
        s = prefix_match(out, TARGET)
        if s > 0:
            results.append((s, f"MD5-CTR/{name}/k{klen}"))

# 7. Direct table lookup (key as raw stream, possibly offset)
for name, key in KEYS.items():
    if len(key) < N: continue
    # exact match check at offset 0
    if key[:N] == TARGET:
        results.append((N, f"DIRECT-MATCH/{name}/at offset 0!"))
    # scan for TARGET[:8] anywhere in key
    needle = TARGET[:8]
    pos = key.find(needle)
    if pos >= 0:
        # See how many bytes match from that position
        s = prefix_match(key[pos:], TARGET)
        if s > 0:
            results.append((s, f"TABLE-FOUND/{name}/at offset 0x{pos:x}"))

# ---- output ----------------------------------------------------------------
results.sort(reverse=True)
print(f"\nTop matches against TARGET[:{N}] (anchor 0x{ANCHOR:x}):")
seen = set()
shown = 0
for score, label in results:
    if label in seen: continue
    seen.add(label)
    bar = "#" * score + "-" * (N - score)
    print(f"  {score:3d}/{N}  [{bar}]  {label}")
    shown += 1
    if shown >= 40: break

if not results:
    print("\nNo prefix matches.  Cipher is more exotic than tested primitives.")
    print("Suggested next steps: try cipher-specific seed derivations, or RE the")
    print("cipher leaf body (sd+0x29e80) statically since dynamic capture is unavailable.")
