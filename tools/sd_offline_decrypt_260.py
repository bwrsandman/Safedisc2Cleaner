#!/usr/bin/env python3
"""Offline .text decryptor for B&W v1.20 (SafeDisc 2.60.052) — the UNIVERSAL regenerating
capsule (mirror of the v1.30 tool). Input is the protected runblack.exe + a cipher capsule;
NO game run / NO CD at use time.

v1.20's .text cipher = custom AES-256 (modified key schedule, 10-round) in byte-wise CFB +
an LCG keystream callback (SafeDisc_Cipher.md S4). The capsule holds the cipher's true .text
BYTE-0 state (counter=0, IV, key-schedule, RNG object graph), captured once via the SD2_SEED
cipher-entry breakpoint that skips the config/key-blob calls (len!=0x1000) and fires on the
first .text page. The emulator runs the REAL cipher from that state, regenerating the keystream
for any input -> any 2.60.052 runblack.exe decrypts offline, deterministically.

  python sd_offline_decrypt_260.py <runblack.exe> <sd260_v120.capsule> <out.exe> [--verify dec] [--limit N]
"""
import sys
sys.path.insert(0, __file__.rsplit('/', 1)[0] if '/' in __file__ else '.')
import pefile
from sd_emu import Sandbox

# 2.60.052 cipher entry points (capsule VAs, ASLR base 0x4b00000 of this capture):
CIPHER, CB, BUF = 0x4b1cf40, 0x4b9374e, 0x20000000

def decrypt_text(capsule, enc, limit=None):
    n = len(enc) if limit is None else min(limit, len(enc))
    s = Sandbox.from_capsule(capsule)
    s.uc.mem_map(BUF, (n + 0xFFF) & ~0xFFF)
    s.write(BUF, enc[:n])
    s.call(CIPHER, args=[BUF, n, CB], maxinsn=6000 * n + 1_000_000)
    return bytes(s.read(BUF, n))

def main():
    exe, capsule, out = sys.argv[1], sys.argv[2], sys.argv[3]
    verify = sys.argv[sys.argv.index('--verify') + 1] if '--verify' in sys.argv else None
    limit = int(sys.argv[sys.argv.index('--limit') + 1]) if '--limit' in sys.argv else None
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
        print("[*] vs %s: %d/%d  %s" % (verify, good, m,
              "*** BYTE-EXACT ***" if good == m else
              "MISMATCH @%d" % next(i for i in range(m) if dec[i] != ref[i])))

if __name__ == '__main__':
    main()
