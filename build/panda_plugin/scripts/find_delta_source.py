#!/usr/bin/env python3
"""
Wait for FIRST hit of PC=0x10018828 with eax == 0x89E0AD7D, then dump
memory around every GPR + sweep sd_loader + target heap pages for the
4 bytes of the delta.  Find what address holds it.
"""
import argparse, struct
from pandare import Panda

WATCH_PC = 0x10018828
DELTA    = 0x89E0AD7D
DELTA_LE = struct.pack('<I', DELTA)

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--recording", default="/work/safedisc_win7_tight")
    ap.add_argument("--out", default="/work/delta_search.txt")
    args = ap.parse_args()

    extra = ["-show-cursor", "-hda","/work/win7.qcow2", "-hdb","/work/shared.qcow2",
             "-cdrom","/work/bw.iso", "-boot","d",
             "-netdev","user,id=n0", "-device","rtl8139,netdev=n0",
             "-vga","std", "-vnc","0.0.0.0:0"]
    panda = Panda(arch="i386", mem="2048", extra_args=extra)
    state = {"hit": False, "hits_seen": 0}
    outf = open(args.out, "w")

    def reg(cpu, n):
        return panda.arch.get_reg(cpu, n) & 0xFFFFFFFF

    @panda.cb_before_block_exec
    def on_blk(cpu, tb):
        if state["hit"]:
            return 0
        pc = tb.pc & 0xFFFFFFFF
        if pc != WATCH_PC:
            return 0
        eax = reg(cpu, "EAX")
        state["hits_seen"] += 1
        if eax != DELTA:
            return 0
        state["hit"] = True
        ic = panda.rr_get_guest_instr_count()
        outf.write(f"FIRST DELTA HIT  ic={ic}  hits_before={state['hits_seen']}\n")
        regs = {}
        for r in ("EAX","EBX","ECX","EDX","ESI","EDI","EBP","ESP"):
            v = reg(cpu, r)
            regs[r] = v
            outf.write(f"  {r}={v:#010x}\n")
        outf.write("\n")
        outf.flush()
        for r, v in regs.items():
            for base_off, span in [(-0x40, 0x80), (-0x400, 0x800)]:
                start = (v + base_off) & 0xFFFFFFFF
                try:
                    data = panda.virtual_memory_read(cpu, start, span)
                except Exception:
                    continue
                idx = data.find(DELTA_LE)
                if idx >= 0:
                    abs_addr = (start + idx) & 0xFFFFFFFF
                    outf.write(f"  *** DELTA found via {r} (val={v:#x}): "
                               f"addr={abs_addr:#x} ({r}{abs_addr - v:+d})\n")
                    p = max(0, idx - 16); q = min(len(data), idx + 16)
                    outf.write(f"      hex around: {data[p:q].hex()}\n")
        # sd_loader scan
        sd_base = 0x10000000
        for off in range(0, 0x48000, 0x1000):
            try:
                data = panda.virtual_memory_read(cpu, sd_base + off, 0x1000)
            except Exception:
                continue
            idx = data.find(DELTA_LE)
            if idx >= 0:
                outf.write(f"  DELTA in sd_loader @{sd_base+off+idx:#x}\n")
        outf.write("done.\n")
        outf.flush()
        panda.end_analysis()
        return 0

    print(f"replaying {args.recording}", flush=True)
    panda.run_replay(args.recording)
    outf.close()
    print(f"done. hits at watch PC: {state['hits_seen']}", flush=True)

if __name__ == "__main__":
    main()
