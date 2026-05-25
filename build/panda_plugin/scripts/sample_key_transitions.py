#!/usr/bin/env python3
"""Sample key memory each target block; print every value transition."""
import argparse
from pandare import Panda

KEY_VA   = 0x020C4C20
KEY_LEN  = 16
TEA_ENTRY = 0x10002FCA
EXPECTED = bytes.fromhex('b21c6272ae991792224dca028ab1b783')

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--recording", default="/work/safedisc_win7_tight")
    args = ap.parse_args()

    extra = ["-show-cursor", "-hda","/work/win7.qcow2", "-hdb","/work/shared.qcow2",
             "-cdrom","/work/bw.iso", "-boot","d",
             "-netdev","user,id=n0", "-device","rtl8139,netdev=n0",
             "-vga","std", "-vnc","0.0.0.0:0"]
    panda = Panda(arch="i386", mem="2048", extra_args=extra)
    state = {"prev": None, "transitions": 0, "blocks_in_target": 0}

    @panda.cb_before_block_exec
    def on_blk(cpu, tb):
        pc = tb.pc & 0xFFFFFFFF
        if not (0x00400000 <= pc < 0x80000000):
            return 0
        state["blocks_in_target"] += 1
        try:
            v = panda.virtual_memory_read(cpu, KEY_VA, KEY_LEN)
        except Exception:
            return 0
        if v != state["prev"]:
            ic = panda.rr_get_guest_instr_count()
            state["transitions"] += 1
            print(f"[{ic}] transition #{state['transitions']:>3d} "
                  f"pc={pc:#010x} blk_idx={state['blocks_in_target']} val={v.hex()}",
                  flush=True)
            state["prev"] = v
            if v == EXPECTED:
                print("  -> matches expected TEA key.  Stopping.", flush=True)
                panda.end_analysis()
        return 0

    print(f"replaying {args.recording}", flush=True)
    panda.run_replay(args.recording)
    print(f"done. transitions: {state['transitions']}  target_blocks: {state['blocks_in_target']}",
          flush=True)

if __name__ == "__main__":
    main()
