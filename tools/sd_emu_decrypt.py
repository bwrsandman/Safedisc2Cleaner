#!/usr/bin/env python3
"""Stage B oracle: decrypt SafeDisc .text by EMULATING the real loader cipher.

Seeds the cipher from a loader memory dump (keymem*.bin/.idx) and runs the actual
per-byte AES-CFB code over the encrypted .text, reproducing the plaintext byte-exact.
This proves the cipher is fully captured (no reimplementation). Verifies against
text_decrypted.bin when present.

2.80.011 (B&W v1.30) entry points (per-run VA from this capture):
  cipher(dst,len,callback)  = 0x3de503c   ; per-byte AES-CFB, decrypts in place
  init(selector)            = 0x3de5190   ; counter=0, CFB IV, [0x3e3a448]=selector
  keystream callback        = 0x3e1d471   ; LCG/SDS-BPT finisher
  selector ([0x3e3a448])    = 3

usage: sd_emu_decrypt.py <keymem.bin> <keymem.idx> <text_encrypted.bin> <N> [text_decrypted.bin]
"""
import sys
sys.path.insert(0, __file__.rsplit('/', 1)[0] if '/' in __file__ else '.')
from sd_emu import Sandbox

CIPHER = 0x3de503c
INIT   = 0x3de5190
CB     = 0x3e1d471
SELECTOR = 3
BUF = 0x20000000

def decrypt(keymem, idx, enc, n):
    s = Sandbox(keymem, idx)
    pages = (n + 0xFFF) & ~0xFFF
    s.uc.mem_map(BUF, max(pages, 0x10000))
    s.write(BUF, enc[:n])
    s.call(INIT, args=[SELECTOR])
    s.call(CIPHER, args=[BUF, n, CB], maxinsn=4000 * n + 1_000_000)
    return bytes(s.read(BUF, n)), s

if __name__ == '__main__':
    keymem, idx, encp, n = sys.argv[1], sys.argv[2], sys.argv[3], int(sys.argv[4])
    enc = open(encp, 'rb').read()
    out, s = decrypt(keymem, idx, enc, n)
    print("decrypted %d bytes; %d API stubs (%d unique)" %
          (n, len(s.api_log), len(set(a for a, _, _ in s.api_log))))
    print("out[:48]:", out[:48].hex())
    if len(sys.argv) > 5:
        dec = open(sys.argv[5], 'rb').read()
        m = sum(1 for i in range(n) if out[i] == dec[i])
        print("vs text_decrypted: %d/%d match%s" % (m, n, "  *** BYTE-EXACT ***" if m == n else ""))
