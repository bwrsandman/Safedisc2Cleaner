#!/usr/bin/env python3
"""Sample memory at 0x0012FB64 every block; record PC when value becomes DELTA."""
import argparse
from pandare import Panda

DELTA_VA = 0x0012FB64
DELTA    = 0x89E0AD7D
WATCH_PC = 0x10018828

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--recording", default="/work/safedisc_win7_tight")
    args = ap.parse_args()

    extra = ["-show-cursor", "-hda","/work/win7.qcow2", "-hdb","/work/shared.qcow2",
             "-cdrom","/work/bw.iso", "-boot","d",
             "-netdev","user,id=n0", "-device","rtl8139,netdev=n0",
             "-vga","std", "-vnc","0.0.0.0:0"]
    panda = Panda(arch="i386", mem="2048", extra_args=extra)
    state = {"prev": None, "done": False, "transitions_to_delta": 0}

    @panda.cb_before_block_exec
    def on_blk(cpu, tb):
        if state["done"]: return 0
        pc = tb.pc & 0xFFFFFFFF
        if not (0x00400000 <= pc < 0x80000000):
            return 0
        try:
            v = int.from_bytes(panda.virtual_memory_read(cpu, DELTA_VA, 4), 'little')
        except Exception:
            return 0
        if v == DELTA and state["prev"] != DELTA:
            ic = panda.rr_get_guest_instr_count()
            state["transitions_to_delta"] += 1
            print(f"[{ic}] value at {DELTA_VA:#x} became DELTA  pc(this_block)={pc:#x}"
                  f"  prev_val={state['prev'] if state['prev'] is None else '%#x'%state['prev']}",
                  flush=True)
        if pc == WATCH_PC and v == DELTA:
            print(f"[{panda.rr_get_guest_instr_count()}] hit WATCH_PC with DELTA on stack -- stopping",
                  flush=True)
            state["done"] = True
            panda.end_analysis()
        state["prev"] = v
        return 0

    print(f"replaying {args.recording}", flush=True)
    panda.run_replay(args.recording)
    print(f"done. transitions_to_delta={state['transitions_to_delta']}", flush=True)

if __name__ == "__main__":
    main()
