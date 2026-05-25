#!/usr/bin/env python3
"""At PC=0x10018828 with eax=0x89E0AD7D, scan EVERY readable page of
target memory for the byte pattern 7d ad e0 89.  Lists all occurrences.
"""
import argparse, struct
from pandare import Panda

WATCH_PC = 0x10018828
DELTA    = 0x89E0AD7D
DELTA_LE = struct.pack('<I', DELTA)

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--recording", default="/work/safedisc_win7_tight")
    ap.add_argument("--out", default="/work/delta_scan.txt")
    args = ap.parse_args()

    extra = ["-show-cursor", "-hda","/work/win7.qcow2", "-hdb","/work/shared.qcow2",
             "-cdrom","/work/bw.iso", "-boot","d",
             "-netdev","user,id=n0", "-device","rtl8139,netdev=n0",
             "-vga","std", "-vnc","0.0.0.0:0"]
    panda = Panda(arch="i386", mem="2048", extra_args=extra)
    state = {"hit": False}
    outf = open(args.out, "w")

    def reg(cpu, n):
        return panda.arch.get_reg(cpu, n) & 0xFFFFFFFF

    @panda.cb_before_block_exec
    def on_blk(cpu, tb):
        if state["hit"]: return 0
        pc = tb.pc & 0xFFFFFFFF
        if pc != WATCH_PC: return 0
        if reg(cpu, "EAX") != DELTA: return 0
        state["hit"] = True
        outf.write(f"PC={pc:#x} ic={panda.rr_get_guest_instr_count()}\n")
        # Sweep address ranges
        ranges = [
            ("target_lo",  0x00400000, 0x02000000, 0x10000),  # exe, decryptor heap
            ("target_hi",  0x02000000, 0x03000000, 0x10000),  # tea key heap region
            ("sd_loader",  0x10000000, 0x10048000, 0x1000),
            ("sd_keys",    0x01850000, 0x01880000, 0x1000),
            ("decryptor",  0x01335000, 0x01340000, 0x1000),
            ("dw_bec_lo",  0x01000000, 0x01400000, 0x10000),
            ("stack",      0x00120000, 0x00130000, 0x1000),
        ]
        for name, lo, hi, stride in ranges:
            for addr in range(lo, hi, stride):
                try:
                    d = panda.virtual_memory_read(cpu, addr, stride)
                except Exception:
                    continue
                idx = 0
                while True:
                    idx = d.find(DELTA_LE, idx)
                    if idx < 0: break
                    abs_a = addr + idx
                    outf.write(f"  [{name}] {abs_a:#010x}\n")
                    idx += 1
            outf.flush()
        outf.write("done.\n")
        outf.flush()
        panda.end_analysis()
        return 0

    print(f"replaying {args.recording}", flush=True)
    panda.run_replay(args.recording)
    outf.close()
    print("done.", flush=True)

if __name__ == "__main__":
    main()
