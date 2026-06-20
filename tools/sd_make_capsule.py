#!/usr/bin/env python3
"""Stage C/D: extract a compact 'cipher capsule' from a 27 MB loader dump.

Runs the emulated decrypt with read/exec page logging, collects exactly the pages
the cipher touches (code + Te-tables + config/seed + key-schedule heap), and writes
them as a small self-contained capsule: a header of (va u32, len u32) records
followed by the raw page bytes. A capsule (~150 KB) replaces the full dump for the
offline decryptor (sd_emu can load it via Sandbox.from_capsule).

usage: sd_make_capsule.py <keymem.bin> <keymem.idx> <text_encrypted.bin> <out.capsule>
"""
import sys, struct
sys.path.insert(0, __file__.rsplit('/', 1)[0] if '/' in __file__ else '.')
from sd_emu import Sandbox
from unicorn import UC_HOOK_MEM_READ, UC_HOOK_MEM_WRITE, UC_HOOK_CODE

INIT, CIPHER, CB, SELECTOR, BUF = 0x3de5190, 0x3de503c, 0x3e1d471, 3, 0x20000000

def build(keymem, idx, enc, probe=2048):
    s = Sandbox(keymem, idx)
    s.uc.mem_map(BUF, 0x10000); s.write(BUF, enc[:probe])
    pages = set()
    def touch(a):
        if BUF <= a < BUF + 0x10000: return
        if 0x10000000 <= a < 0x10200000: return
        if 0x30000000 <= a < 0x31000000: return
        if a >= 0x70000000: return
        pages.add(a & ~0xFFF)
    s.uc.hook_add(UC_HOOK_MEM_READ,  lambda u,ac,a,sz,v,x: touch(a))
    s.uc.hook_add(UC_HOOK_MEM_WRITE, lambda u,ac,a,sz,v,x: touch(a))
    s.uc.hook_add(UC_HOOK_CODE,      lambda u,a,sz,x: touch(a))
    s.call(INIT, args=[SELECTOR])
    s.call(CIPHER, args=[BUF, probe, CB], maxinsn=4000 * probe + 1_000_000)
    # grab one extra page on each side for safety (helpers near the edges)
    expanded = set()
    for p in pages:
        expanded |= {p - 0x1000, p, p + 0x1000}
    recs = []
    for p in sorted(expanded):
        try: recs.append((p, bytes(s.read(p, 0x1000))))
        except Exception: pass
    return recs

if __name__ == '__main__':
    keymem, idx, encp, outp = sys.argv[1:5]
    enc = open(encp, 'rb').read()
    recs = build(keymem, idx, enc)
    hdr = struct.pack('<I', len(recs))
    body = b''
    for va, data in recs: hdr += struct.pack('<II', va, len(data))
    for va, data in recs: body += data
    open(outp, 'wb').write(hdr + body)
    print("capsule: %d pages, %d KB -> %s" % (len(recs), (len(hdr) + len(body)) // 1024, outp))
