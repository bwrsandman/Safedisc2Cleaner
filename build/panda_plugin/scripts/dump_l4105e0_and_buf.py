#!/usr/bin/env python3
"""
Two-in-one capture:
1. At first TEA call: read 256 bytes at L_004105E0 src (target VA 0x01884520)
   AND read 16 bytes at TEA key (0x020C4C20) for sanity AND read 256 bytes
   around the TEA buf_ptr (caller stack frame) to see what surrounds the
   8-byte block being fed to TEA.
2. For first 8 calls: log buf bytes BEFORE the call ENTRY (= TEA input)
   so we can correlate to text_encrypted offsets later.
"""
import argparse, struct
from pandare import Panda

TEA_ENTRY = 0x10002FCA
KEY_VA    = 0x020C4C20
SRC_VA    = 0x01884520        # L_004105E0 src per cleaner log
SRC_LEN   = 0x100             # 256 bytes

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--recording", default="/work/safedisc_win7_tight")
    ap.add_argument("--out-src",   default="/work/L4105E0_src.bin")
    ap.add_argument("--out-context", default="/work/tea_call_context.txt")
    ap.add_argument("--n", type=int, default=8)
    args = ap.parse_args()

    extra = ["-show-cursor", "-hda","/work/win7.qcow2", "-hdb","/work/shared.qcow2",
             "-cdrom","/work/bw.iso", "-boot","d",
             "-netdev","user,id=n0", "-device","rtl8139,netdev=n0",
             "-vga","std", "-vnc","0.0.0.0:0"]
    panda = Panda(arch="i386", mem="2048", extra_args=extra)
    state = {"hits": 0, "src_dumped": False}
    ctxf = open(args.out_context, "w")

    @panda.cb_before_block_exec
    def on_blk(cpu, tb):
        if state["hits"] >= args.n:
            panda.end_analysis()
            return 0
        pc = tb.pc & 0xFFFFFFFF
        if pc != TEA_ENTRY:
            return 0
        esp = panda.arch.get_reg(cpu, "ESP") & 0xFFFFFFFF
        try:
            stack = panda.virtual_memory_read(cpu, esp, 12)
            ret_addr, buf_ptr, key_ptr = struct.unpack("<III", stack)
            inp = panda.virtual_memory_read(cpu, buf_ptr, 8)
            ic = panda.rr_get_guest_instr_count()
            # On FIRST hit, also dump L_004105E0 src
            if not state["src_dumped"]:
                try:
                    src = panda.virtual_memory_read(cpu, SRC_VA, SRC_LEN)
                    with open(args.out_src, "wb") as f:
                        f.write(src)
                    print(f"wrote {args.out_src} ({len(src)} bytes)", flush=True)
                    ctxf.write(f"L_004105E0 src @ 0x{SRC_VA:08x} ({SRC_LEN} bytes):\n")
                    ctxf.write(f"  {src.hex()}\n\n")
                    state["src_dumped"] = True
                except Exception as e:
                    print(f"src dump err: {e}", flush=True)
                # Also dump key memory
                try:
                    key = panda.virtual_memory_read(cpu, KEY_VA, 16)
                    ctxf.write(f"TEA key @ 0x{KEY_VA:08x}: {key.hex()}\n\n")
                except Exception:
                    pass
            # Context around buf_ptr -- 64 bytes before and after the 8-byte input
            ctx_start = (buf_ptr - 0x40) & 0xFFFFFFFF
            try:
                ctx = panda.virtual_memory_read(cpu, ctx_start, 0x80)
            except Exception:
                ctx = b""
            ctxf.write(f"--- call #{state['hits']} @ ic={ic} ret={ret_addr:#x} ---\n")
            ctxf.write(f"  buf_ptr  = {buf_ptr:#010x}\n")
            ctxf.write(f"  key_ptr  = {key_ptr:#010x}\n")
            ctxf.write(f"  TEA_in   = {inp.hex()}  (= bytes at buf_ptr)\n")
            ctxf.write(f"  esp@ent  = {esp:#010x}\n")
            ctxf.write(f"  ctx[{ctx_start:#x}..{ctx_start+0x80:#x}]:\n  {ctx.hex()}\n\n")
            ctxf.flush()
            print(f"#{state['hits']} TEA_in={inp.hex()} buf_ptr={buf_ptr:#x}", flush=True)
            state["hits"] += 1
        except Exception as e:
            print(f"entry err: {e}", flush=True)
        return 0

    print(f"replaying {args.recording}", flush=True)
    panda.run_replay(args.recording)
    ctxf.close()
    print(f"done. captured {state['hits']} TEA calls", flush=True)

if __name__ == "__main__":
    main()
