#!/usr/bin/env python3
"""Capture (input, output, key, key_ptr, buf_ptr) for first N cipher calls."""
import argparse, struct
from pandare import Panda

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--recording", default="/work/safedisc_win7_tight")
    ap.add_argument("--n", type=int, default=4, help="how many calls to capture")
    ap.add_argument("--out", default="/work/tea_io.txt")
    args = ap.parse_args()

    extra = ["-show-cursor", "-hda","/work/win7.qcow2", "-hdb","/work/shared.qcow2",
             "-cdrom","/work/bw.iso", "-boot","d",
             "-netdev","user,id=n0", "-device","rtl8139,netdev=n0",
             "-vga","std", "-vnc","0.0.0.0:0"]
    panda = Panda(arch="i386", mem="2048", extra_args=extra)

    CIPHER_ENTRY = 0x10002FCA
    CIPHER_PRE_RET = 0x10003078   # 'mov esp,ebp' -- arg0 buf still readable via eax not valid here
    # use 0x10003075 'mov [eax+0x4], ecx' -- eax = buf ptr, [eax]=v0, [eax+4]=v1 (about to write)
    # actually at 0x10003075 v1 hasn't been written yet -- v0 written at 0x1000306D
    # safest: hook at 0x1000307B 'ret' -- buf has full output, but ebp restored
    # better: hook on next instruction AFTER ret in caller -- PC = retaddr
    state = {"hits": 0, "pending": None}
    outf = open(args.out, "w")

    def reg(cpu, n):
        return panda.arch.get_reg(cpu, n) & 0xFFFFFFFF

    @panda.cb_before_block_exec
    def on_blk(cpu, tb):
        if state["hits"] >= args.n:
            panda.end_analysis()
            return 0
        pc = tb.pc & 0xFFFFFFFF
        # Entry: capture input + key
        if pc == CIPHER_ENTRY:
            esp = reg(cpu, "ESP")
            try:
                ret_addr, buf_ptr, key_ptr = struct.unpack(
                    "<III", panda.virtual_memory_read(cpu, esp, 12))
                inp = panda.virtual_memory_read(cpu, buf_ptr, 8)
                key = panda.virtual_memory_read(cpu, key_ptr, 16)
                state["pending"] = {
                    "buf_ptr": buf_ptr, "key_ptr": key_ptr, "ret_addr": ret_addr,
                    "input": inp, "key": key, "esp": esp,
                }
            except Exception as e:
                outf.write(f"err on entry: {e}\n"); outf.flush()
        # Post-ret: re-read buf_ptr to get output
        elif state["pending"] and pc == state["pending"]["ret_addr"]:
            p = state["pending"]
            try:
                out = panda.virtual_memory_read(cpu, p["buf_ptr"], 8)
            except Exception as e:
                out = b"?ERR?"
                outf.write(f"err on post-ret: {e}\n")
            state["hits"] += 1
            outf.write(f"--- call #{state['hits']-1} ---\n")
            outf.write(f"  buf_ptr   = {p['buf_ptr']:#010x}\n")
            outf.write(f"  key_ptr   = {p['key_ptr']:#010x}\n")
            outf.write(f"  ret_addr  = {p['ret_addr']:#010x}\n")
            outf.write(f"  esp@entry = {p['esp']:#010x}\n")
            outf.write(f"  key       = {p['key'].hex()}\n")
            outf.write(f"  input     = {p['input'].hex()}\n")
            outf.write(f"  output    = {out.hex() if isinstance(out,bytes) else out}\n")
            outf.flush()
            print(f"#{state['hits']-1} in={p['input'].hex()} out={out.hex() if isinstance(out,bytes) else out} key={p['key'].hex()}", flush=True)
            state["pending"] = None
        return 0

    print(f"replaying {args.recording}, capturing {args.n} cipher calls", flush=True)
    panda.run_replay(args.recording)
    outf.close()
    print("done", flush=True)

if __name__ == "__main__":
    main()
