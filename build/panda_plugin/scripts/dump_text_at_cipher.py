#!/usr/bin/env python3
"""At first cipher fn entry, dump 256 bytes at target VA 0x00401000 (.text)."""
import argparse
from pandare import Panda

TEA_ENTRY = 0x10002FCA
TEXT_VA   = 0x00401000

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--recording", default="/work/safedisc_win7_tight")
    ap.add_argument("--out", default="/work/text_at_cipher.bin")
    args = ap.parse_args()
    extra = ["-show-cursor", "-hda","/work/win7.qcow2", "-hdb","/work/shared.qcow2",
             "-cdrom","/work/bw.iso", "-boot","d",
             "-netdev","user,id=n0", "-device","rtl8139,netdev=n0",
             "-vga","std", "-vnc","0.0.0.0:0"]
    panda = Panda(arch="i386", mem="2048", extra_args=extra)
    state = {"done": False}

    @panda.cb_before_block_exec
    def on_blk(cpu, tb):
        if state["done"]: return 0
        if (tb.pc & 0xFFFFFFFF) != TEA_ENTRY: return 0
        state["done"] = True
        try:
            data = panda.virtual_memory_read(cpu, TEXT_VA, 256)
            with open(args.out, "wb") as f:
                f.write(data)
            print(f"wrote {args.out}: first 32 bytes = {data[:32].hex()}", flush=True)
        except Exception as e:
            print(f"read err: {e}", flush=True)
        panda.end_analysis()
        return 0

    print(f"replaying {args.recording}", flush=True)
    panda.run_replay(args.recording)
    print("done", flush=True)

if __name__ == "__main__":
    main()
