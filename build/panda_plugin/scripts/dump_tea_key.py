#!/usr/bin/env python3
"""Replay recording, hook first cipher fn entry (sd+0x2FCA), dump key bytes."""
import argparse, struct
from pandare import Panda

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--recording", default="/work/safedisc_win7_tight")
    ap.add_argument("--cipher-pc", type=lambda s:int(s,0), default=0x10002FCA)
    ap.add_argument("--out", default="/work/tea_key.bin")
    args = ap.parse_args()

    extra = ["-show-cursor", "-hda","/work/win7.qcow2", "-hdb","/work/shared.qcow2",
             "-cdrom","/work/bw.iso", "-boot","d",
             "-netdev","user,id=n0", "-device","rtl8139,netdev=n0",
             "-vga","std", "-vnc","0.0.0.0:0"]
    panda = Panda(arch="i386", mem="2048", extra_args=extra)
    state = {"done": False, "hits": 0}

    @panda.cb_before_block_exec
    def on_blk(cpu, tb):
        if state["done"] or (tb.pc & 0xFFFFFFFF) != args.cipher_pc:
            return 0
        # At fn entry: ESP points to [retaddr, arg0_buf, arg1_key]
        esp = panda.arch.get_reg(cpu, "ESP") & 0xFFFFFFFF
        try:
            stack = panda.virtual_memory_read(cpu, esp, 12)
            ret_addr, buf_ptr, key_ptr = struct.unpack("<III", stack)
            print(f"hit #{state['hits']}: ret={ret_addr:#x} buf={buf_ptr:#x} key={key_ptr:#x}", flush=True)
            key_bytes = panda.virtual_memory_read(cpu, key_ptr, 16)
            print(f"key bytes: {key_bytes.hex()}", flush=True)
            buf_bytes = panda.virtual_memory_read(cpu, buf_ptr, 8)
            print(f"buf bytes (input): {buf_bytes.hex()}", flush=True)
            with open(args.out, "wb") as f:
                f.write(key_bytes)
            print(f"wrote {args.out}", flush=True)
            state["done"] = True
        except Exception as e:
            print(f"read err: {e}", flush=True)
        state["hits"] += 1
        return 0

    print(f"replaying {args.recording}, looking for {args.cipher_pc:#x}", flush=True)
    panda.run_replay(args.recording)
    print("done", flush=True)

if __name__ == "__main__":
    main()
