#!/usr/bin/env python3
"""
Single-pass live taint of safedisc cipher window.

Defers .text labelling until the target process is executing (PC in target
user range) so virt_to_phys resolves against the target's CR3.  CipherWindow
hypercalls fire from the cleaner process, which has a different address
space -- labelling there would fail with "invalid address".
"""
import argparse
from pathlib import Path
from pandare import Panda

TAGS = {
    0x1000: "CleanerStart", 0x1001: "ArgsParsed", 0x1002: "CleanerExit",
    0x1010: "UnwrapBegin",  0x1020: "SpawnTarget", 0x1021: "TargetSpawned",
    0x1023: "SdBaseKnown",  0x1025: "KeysVaKnown", 0x1027: "KeysReady",
    0x1028: "TargetResumed",
    0x1040: "CipherWindowBegin", 0x1041: "CipherWindowEnd",
    0x1042: "ProcEpReached",
}
CIPHER_BEGIN = 0x1040
CIPHER_END   = 0x1041
PROC_EP      = 0x1042
CLEANER_EXIT = 0x1002

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", default="/work/build/panda_plugin/output/live")
    ap.add_argument("--text-va",   type=lambda s: int(s, 0), default=0x00401000)
    ap.add_argument("--text-size", type=lambda s: int(s, 0), default=0x003ea000)
    ap.add_argument("--text-off",  type=lambda s: int(s, 0), default=0x00001000)
    ap.add_argument("--target-base", type=lambda s: int(s, 0), default=0x00400000)
    ap.add_argument("--target-end",  type=lambda s: int(s, 0), default=0x01000000,
                    help="upper bound of target's image region -- any PC in [base,end) "
                         "treated as target context for labelling")
    args = ap.parse_args()
    outdir = Path(args.out)
    outdir.mkdir(parents=True, exist_ok=True)
    logf = open(outdir / "safedisc_trace.log", "w")
    mapf_path = outdir / "safedisc_taint_map.txt"

    extra = ["-drive", "file=/work/winxp.img,format=raw,if=ide,index=0"]
    if Path("/work/shared.img").exists():
        extra += ["-drive", "file=/work/shared.img,format=raw,if=ide,index=1"]
    if Path("/work/bw.iso").exists():
        extra += ["-drive", "file=/work/bw.iso,format=raw,if=ide,index=2,media=cdrom,readonly=on"]
    extra += ["-vnc", "0.0.0.0:0"]

    panda = Panda(arch="i386", mem="2048", os="windows-32-xpsp3", extra_args=extra)
    # Force LLVM JIT from boot so all TBs have llvm_tc_ptr set.  taint2 needs
    # this when enabled mid-run -- otherwise cpu_tb_exec asserts on cached
    # TCG-only TBs.
    panda.enable_llvm()
    panda.enable_llvm_helpers()
    panda.load_plugin("taint2")
    state = {"phase": "idle"}   # idle -> armed -> labelling_done -> dumping

    def reg(cpu, name):
        try: return panda.arch.get_reg(cpu, name) & 0xFFFFFFFF
        except Exception: return panda.arch.get_reg(cpu, name.lower()) & 0xFFFFFFFF

    def valid_pa(pa):
        if pa is None: return False
        pa = pa & 0xFFFFFFFFFFFFFFFF
        if pa == 0 or pa == 0xFFFFFFFF or pa == 0xFFFFFFFFFFFFFFFF: return False
        return True

    def dump_map(cpu):
        with open(mapf_path, "w") as mapf:
            for off in range(0, args.text_size, 4):
                va = args.text_va + off
                try:
                    pa = panda.virt_to_phys(cpu, va)
                    if not valid_pa(pa): continue
                    card = panda.taint_query_ram(pa)
                    if card and card > 0:
                        mapf.write(f"{va:#010x}  card={card}\n")
                except Exception:
                    continue
        print(f"  -> wrote {mapf_path}")
        logf.write(f"  -> wrote {mapf_path}\n"); logf.flush()

    @panda.cb_guest_hypercall
    def on_hyper(cpu):
        if reg(cpu, "EAX") != 0xDEADBEEF:
            return False
        tag = reg(cpu, "ECX")
        name = TAGS.get(tag, f"unknown(0x{tag:x})")
        ic = panda.rr_get_guest_instr_count()
        print(f"[{ic}] {name}")
        logf.write(f"[{ic}] {name}\n"); logf.flush()
        if tag == CIPHER_BEGIN and state["phase"] == "idle":
            print("  -> armed; waiting for target context to label .text")
            state["phase"] = "armed"
        elif tag in (CIPHER_END, PROC_EP) and state["phase"] == "labelling_done":
            print("  -> cipher window end, dumping taint map")
            dump_map(cpu)
            state["phase"] = "done"
        elif tag == CLEANER_EXIT:
            panda.end_analysis()
        return True

    @panda.cb_before_block_exec
    def on_block(cpu, tb):
        if state["phase"] != "armed":
            return 0
        pc = tb.pc & 0xFFFFFFFF
        if pc < args.target_base or pc >= args.target_end:
            return 0
        # In target context.  Enable taint and label encrypted .text pages.
        panda.taint_enable()
        labelled = 0
        for poff in range(0, args.text_size, 4096):
            va = args.text_va + poff
            try:
                pa = panda.virt_to_phys(cpu, va)
            except Exception:
                continue
            if not valid_pa(pa):
                continue
            page_len = min(4096, args.text_size - poff)
            for b in range(page_len):
                try:
                    panda.taint_label_ram(pa + b, args.text_off + poff + b)
                    labelled += 1
                except Exception:
                    pass
        print(f"  -> labelled {labelled} bytes (target PC={pc:#x})")
        logf.write(f"  -> labelled {labelled} bytes (target PC={pc:#x})\n"); logf.flush()
        state["phase"] = "labelling_done"
        return 0

    print("booting guest -- VNC at 0.0.0.0:5900")
    print("drive cleaner via VNC; taint engages at CipherWindowBegin in target ctx")
    panda.run()
    print("done")
    logf.close()

if __name__ == "__main__":
    main()
