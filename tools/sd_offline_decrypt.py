#!/usr/bin/env python3
"""Offline SafeDisc .text decryptor — input is the protected runblack.exe + a cipher
capsule; NO game run, NO secdrv, NO dump needed at use time.

Parses the PE, extracts the encrypted .text, runs the REAL loader cipher (emulated
from the capsule) over it, and writes a copy of the exe with .text decrypted.
Deterministic: same input -> same output, every time.

  python sd_offline_decrypt.py <runblack.exe> <capsule> <out.exe> [--verify text_decrypted.bin] [--limit N]

The capsule is captured once per SafeDisc build (sd_make_capsule.py). It holds the
self-decrypted cipher code + the runtime-derived key material/seed. This tool does
NOT re-derive the seed from the PE file alone (that would require emulating the
loader's self-unpack+init); it injects the captured seed and runs the cipher.
"""
import sys, struct
sys.path.insert(0, __file__.rsplit('/', 1)[0] if '/' in __file__ else '.')
import pefile
from sd_emu import Sandbox

# 2.80.011 (B&W v1.30) cipher entry points (capsule VAs):
INIT, CIPHER, CB, SELECTOR, BUF = 0x3de5190, 0x3de503c, 0x3e1d471, 3, 0x20000000

def decrypt_text(capsule, enc, limit=None):
    n = len(enc) if limit is None else min(limit, len(enc))
    s = Sandbox.from_capsule(capsule)
    s.uc.mem_map(BUF, (n + 0xFFF) & ~0xFFF)
    s.write(BUF, enc[:n])
    s.call(INIT, args=[SELECTOR])
    s.call(CIPHER, args=[BUF, n, CB], maxinsn=6000 * n + 1_000_000)
    return bytes(s.read(BUF, n))

def main():
    exe, capsule, out = sys.argv[1], sys.argv[2], sys.argv[3]
    verify = limit = None
    if '--verify' in sys.argv: verify = sys.argv[sys.argv.index('--verify') + 1]
    if '--limit'  in sys.argv: limit  = int(sys.argv[sys.argv.index('--limit') + 1])
    pe = pefile.PE(exe, fast_load=True)
    t = pe.sections[0]
    raw, n = t.PointerToRawData, min(t.Misc_VirtualSize, t.SizeOfRawData)
    data = bytearray(open(exe, 'rb').read())
    enc = bytes(data[raw:raw + n])
    print("[*] %s: .text raw=0x%x size=0x%x" % (exe, raw, n))
    dec = decrypt_text(capsule, enc, limit)
    m = len(dec)
    data[raw:raw + m] = dec
    open(out, 'wb').write(data)
    print("[*] wrote %s (decrypted %d bytes of .text)" % (out, m))
    if verify:
        ref = open(verify, 'rb').read()
        good = sum(1 for i in range(m) if dec[i] == ref[i])
        print("[*] vs %s: %d/%d match  %s" % (verify, good, m,
              "*** BYTE-EXACT ***" if good == m else "MISMATCH @%d" %
              next(i for i in range(m) if dec[i] != ref[i])))

if __name__ == '__main__':
    main()
