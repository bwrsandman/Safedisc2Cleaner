#!/usr/bin/env python3
"""
Pre-transform identification via byte-level taint.

Workflow:
1. Label first N bytes (default 256) of text_encrypted region with unique labels.
2. Each label = byte offset in text_encrypted.
3. At each TEA fn call (PC=0x10002FCA), query taint at the 8-byte buf_ptr.
4. Print: for each TEA-input byte, which source offsets it depends on.

Output reveals the SOURCE-byte-set per TEA-input-byte.  Combined with
captured (input, output) pairs, this constrains the pre-transform algorithm.
"""
import argparse, struct
from pandare import Panda

TEA_ENTRY = 0x10002FCA

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--recording", default="/work/safedisc_taint")
    ap.add_argument("--text-va",     type=lambda s:int(s,0), default=0x00401000)
    ap.add_argument("--label-bytes", type=lambda s:int(s,0), default=256,
                    help="number of text_enc bytes to label (more = slower)")
    ap.add_argument("--max-calls",   type=int, default=8,
                    help="how many TEA calls to query (max)")
    ap.add_argument("--out",         default="/work/pretransform_taint.txt")
    args = ap.parse_args()

    extra = ["-show-cursor", "-hda","/work/win7.qcow2", "-hdb","/work/shared.qcow2",
             "-cdrom","/work/bw.iso", "-boot","d",
             "-netdev","user,id=n0", "-device","rtl8139,netdev=n0",
             "-vga","std", "-vnc","0.0.0.0:0"]
    panda = Panda(arch="i386", mem="2048", extra_args=extra)
    panda.enable_llvm()
    panda.enable_llvm_helpers()
    panda.load_plugin("taint2")
    # taint_stringops: propagate taint across rep movs* / stos* / lods*.
    # taint2 emits these as opaque QEMU helper calls, so labels never reach
    # the destination buffer without this assist.  See build/panda_plugin/
    # taint_stringops/ for the plugin source.
    import os
    so = "/work/build/panda_plugin/output/panda_taint_stringops.so"
    dst = "/usr/local/lib/panda/i386/panda_taint_stringops.so"
    if os.path.exists(so) and not os.path.exists(dst):
        import shutil; shutil.copy(so, dst)
    panda.load_plugin("taint_stringops")
    state = {"labelled": False, "calls": 0}
    outf = open(args.out, "w")

    def reg(cpu, n): return panda.arch.get_reg(cpu, n) & 0xFFFFFFFF
    def valid_pa(pa):
        if pa is None: return False
        pa = pa & 0xFFFFFFFFFFFFFFFF
        return pa not in (0, 0xFFFFFFFF, 0xFFFFFFFFFFFFFFFF)

    @panda.cb_before_block_exec
    def on_blk(cpu, tb):
        pc = tb.pc & 0xFFFFFFFF
        if not state["labelled"]:
            # Try labelling text_encrypted byte-by-byte until success.
            if not (0x00400000 <= pc < 0x11000000):
                return 0
            panda.taint_enable()
            n_labelled = 0
            for off in range(args.label_bytes):
                va = args.text_va + off
                try:
                    pa = panda.virt_to_phys(cpu, va)
                except Exception:
                    continue
                if not valid_pa(pa): continue
                try:
                    panda.taint_label_ram(pa, off)   # label = file offset
                    n_labelled += 1
                except Exception:
                    pass
            if n_labelled == 0:
                return 0
            outf.write(f"labelled {n_labelled} bytes of text_enc at PC={pc:#x}\n")
            outf.flush()
            print(f"labelled {n_labelled} bytes of text_enc at PC={pc:#x}", flush=True)
            state["labelled"] = True
        elif pc == TEA_ENTRY:
            if state["calls"] >= args.max_calls:
                panda.end_analysis(); return 0
            esp = reg(cpu, "ESP")
            try:
                _, buf_ptr, _ = struct.unpack(
                    "<III", panda.virtual_memory_read(cpu, esp, 12))
                inp = panda.virtual_memory_read(cpu, buf_ptr, 8)
            except Exception as e:
                outf.write(f"call#{state['calls']}: read err: {e}\n"); state["calls"] += 1; return 0
            outf.write(f"\n--- TEA call #{state['calls']}  buf={buf_ptr:#x}  input={inp.hex()} ---\n")
            for b in range(8):
                try:
                    pa = panda.virt_to_phys(cpu, buf_ptr + b)
                    if valid_pa(pa):
                        labels = panda.taint_get_ram(pa)
                        labels_list = sorted(labels) if labels else []
                        outf.write(f"  byte {b} ({inp[b]:02x}): "
                                   f"labels={labels_list[:20]} "
                                   f"(card={len(labels_list)})\n")
                    else:
                        outf.write(f"  byte {b}: pa invalid\n")
                except Exception as e:
                    outf.write(f"  byte {b}: err: {e}\n")
            outf.flush()
            state["calls"] += 1
        return 0

    print(f"replaying {args.recording}", flush=True)
    panda.run_replay(args.recording)
    outf.close()
    print(f"done. captured {state['calls']} TEA calls", flush=True)

if __name__ == "__main__":
    main()
