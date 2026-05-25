#!/usr/bin/env python3
"""Capture EVERY TEA cipher call's 8-byte input + key; write to binary files."""
import argparse, struct
from pandare import Panda

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--recording", default="/work/safedisc_win7_tight")
    ap.add_argument("--out-inputs", default="/work/tea_all_inputs.bin")
    ap.add_argument("--out-outputs", default="/work/tea_all_outputs.bin")
    ap.add_argument("--out-meta",    default="/work/tea_all_meta.txt")
    args = ap.parse_args()

    extra = ["-show-cursor", "-hda","/work/win7.qcow2", "-hdb","/work/shared.qcow2",
             "-cdrom","/work/bw.iso", "-boot","d",
             "-netdev","user,id=n0", "-device","rtl8139,netdev=n0",
             "-vga","std", "-vnc","0.0.0.0:0"]
    panda = Panda(arch="i386", mem="2048", extra_args=extra)

    CIPHER_ENTRY = 0x10002FCA
    inputs_f  = open(args.out_inputs, "wb")
    outputs_f = open(args.out_outputs, "wb")
    meta_f    = open(args.out_meta, "w")
    state = {"calls": 0, "pending": None, "key_first": None}

    def reg(cpu, n):
        return panda.arch.get_reg(cpu, n) & 0xFFFFFFFF

    @panda.cb_before_block_exec
    def on_blk(cpu, tb):
        pc = tb.pc & 0xFFFFFFFF
        if pc == CIPHER_ENTRY:
            esp = reg(cpu, "ESP")
            try:
                ret, buf_ptr, key_ptr = struct.unpack(
                    "<III", panda.virtual_memory_read(cpu, esp, 12))
                inp = panda.virtual_memory_read(cpu, buf_ptr, 8)
                if state["key_first"] is None:
                    key = panda.virtual_memory_read(cpu, key_ptr, 16)
                    state["key_first"] = key
                    meta_f.write(f"key_first @{key_ptr:#x} = {key.hex()}\n"); meta_f.flush()
                state["pending"] = (ret, buf_ptr, inp)
                inputs_f.write(inp)
            except Exception:
                pass
        elif state["pending"] and pc == state["pending"][0]:
            ret, buf_ptr, _ = state["pending"]
            try:
                out = panda.virtual_memory_read(cpu, buf_ptr, 8)
                outputs_f.write(out)
            except Exception:
                outputs_f.write(b"\x00"*8)
            state["calls"] += 1
            if state["calls"] % 50000 == 0:
                print(f"  {state['calls']} cipher calls captured", flush=True)
            state["pending"] = None
        return 0

    print(f"replaying {args.recording}", flush=True)
    panda.run_replay(args.recording)
    print(f"DONE  total calls: {state['calls']}", flush=True)
    meta_f.write(f"total_calls = {state['calls']}\n")
    meta_f.close(); inputs_f.close(); outputs_f.close()

if __name__ == "__main__":
    main()
