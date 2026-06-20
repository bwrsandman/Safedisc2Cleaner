#!/usr/bin/env python3
"""VA-resolving deobfuscating disassembler for SafeDisc loader memory dumps.

Loads a keymem*.bin + keymem*.idx pair (regions of (base u32, len u32)) and
disassembles by virtual address, following real control flow while dropping
SafeDisc's junk: `call <addr-that-is-just-ret>` thunks, short padding jcc, and
`jmp` mazes. Built for the 2.60/2.80 AES-CFB loader RE (Stage A).

usage:
  sd_deob.py <keymem.bin> <keymem.idx> trace  <0xVA> [maxn]
  sd_deob.py <keymem.bin> <keymem.idx> linear <0xVA> <nbytes>
  sd_deob.py <keymem.bin> <keymem.idx> xref   <0xTARGET>
"""
import sys, struct
from capstone import Cs, CS_ARCH_X86, CS_MODE_32

class Img:
    def __init__(self, binp, idxp):
        self.mem = open(binp, 'rb').read()
        idx = open(idxp, 'rb').read()
        self.regs = [struct.unpack_from('<II', idx, o) for o in range(0, len(idx), 8)]
        self.cum = []; c = 0
        for b, l in self.regs:
            self.cum.append((c, c + l, b)); c += l
        self.md = Cs(CS_ARCH_X86, CS_MODE_32)
    def off(self, va):
        for s, e, b in self.cum:
            if b <= va < b + (e - s): return s + (va - b)
        return None
    def va(self, o):
        for s, e, b in self.cum:
            if s <= o < e: return b + (o - s)
        return None
    def insn(self, va):
        o = self.off(va)
        if o is None: return None
        return next(self.md.disasm(self.mem[o:o + 16], va), None)
    def is_ret_thunk(self, va):
        o = self.off(va)
        return o is not None and self.mem[o] == 0xc3
    JCC = {'je','jne','jz','jnz','ja','jae','jb','jbe','jg','jge','jl','jle',
           'jo','jno','js','jns','jp','jnp','jcxz','jecxz'}
    def trace(self, start, maxn=4000):
        """Recursive-descent over reachable code; returns {va: insn}. Follows
        jcc both ways and unconditional jmp; records (but does not inline) calls."""
        seen=set(); work=[start]; out={}; calls=[]
        while work:
            va = work.pop()
            while va not in seen and len(out) < maxn:
                ins = self.insn(va)
                if ins is None: break
                seen.add(va); out[va] = ins
                m = ins.mnemonic; op = ins.op_str; nxt = ins.address + ins.size
                if m.startswith('ret') or m in ('hlt','iretd','iret'): break
                if m == 'call' and op.startswith('0x'):
                    t = int(op, 16)
                    if not self.is_ret_thunk(t): calls.append((va, t))
                    va = nxt; continue
                if m == 'jmp':
                    if op.startswith('0x') and self.off(int(op,16)) is not None:
                        va = int(op,16); continue
                    break
                if m in self.JCC and op.startswith('0x') and self.off(int(op,16)) is not None:
                    work.append(int(op,16))
                va = nxt
        out['_calls'] = calls
        return out
    def xref(self, target, maxhits=64):
        pat = struct.pack('<I', target); hits=[]; i=-1
        while True:
            i = self.mem.find(pat, i+1)
            if i < 0 or len(hits) >= maxhits: break
            v = self.va(i)
            if v is not None: hits.append(v)
        return hits

def fmt(ins):
    return "0x%08x: %-24s %s" % (ins.address,
        " ".join("%02x"%b for b in ins.bytes), ins.mnemonic+" "+ins.op_str)

def main():
    if len(sys.argv) < 4:
        print(__doc__); sys.exit(2)
    img = Img(sys.argv[1], sys.argv[2]); cmd = sys.argv[3]
    if cmd == 'trace':
        start = int(sys.argv[4], 16); maxn = int(sys.argv[5]) if len(sys.argv) > 5 else 4000
        out = img.trace(start, maxn); calls = out.pop('_calls', [])
        for va in sorted(out):
            ins = out[va]
            if ins.mnemonic == 'nop': continue
            print(fmt(ins))
        if calls:
            print("\n-- real calls (non-thunk) --")
            for src, t in calls: print("  0x%08x -> 0x%08x" % (src, t))
    elif cmd == 'linear':
        start = int(sys.argv[4], 16); n = int(sys.argv[5], 16)
        o = img.off(start)
        for ins in img.md.disasm(img.mem[o:o+n], start): print(fmt(ins))
    elif cmd == 'xref':
        for h in img.xref(int(sys.argv[4], 16)): print("0x%08x" % h)

if __name__ == '__main__':
    main()
