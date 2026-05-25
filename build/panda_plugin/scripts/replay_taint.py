#!/usr/bin/env python3
"""
Replay the 'safedisc' recording with taint2 + hypercall hooks.

CRITICAL: extra_args MUST match the record-time args EXACTLY (device init
order, vga model, network model all influence determinism).

Record-time args (from working CLI invocation):
  -vnc 0.0.0.0:0 -monitor stdio -show-cursor -m 2048
  -hda win7.qcow2 -hdb shared.qcow2 -cdrom bw.iso
  -boot d -netdev user,id=n0 -device rtl8139,netdev=n0 -vga std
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
    0x1043: "TaintWindowBegin",  0x1044: "TaintWindowEnd",
    0x1045: "TeaKeyCaptured",
}
CIPHER_BEGIN = 0x1040
CIPHER_END   = 0x1041
PROC_EP      = 0x1042
TAINT_END    = 0x1044

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--recording", default="/work/safedisc")
    ap.add_argument("--out", default="/work/build/panda_plugin/output/safedisc")
    ap.add_argument("--text-va",   type=lambda s: int(s, 0), default=0x00401000)
    ap.add_argument("--text-size", type=lambda s: int(s, 0), default=0x003ea000)
    ap.add_argument("--text-off",  type=lambda s: int(s, 0), default=0x00001000)
    ap.add_argument("--target-base", type=lambda s: int(s, 0), default=0x00400000)
    ap.add_argument("--target-end",  type=lambda s: int(s, 0), default=0x01000000)
    ap.add_argument("--arm-on-start", action="store_true",
                    help="treat snapshot load as CipherWindowBegin "
                         "(use when recording starts AT or AFTER the begin marker)")
    args = ap.parse_args()

    outdir = Path(args.out)
    outdir.mkdir(parents=True, exist_ok=True)
    logf = open(outdir / "safedisc_trace.log", "w")
    mapf_path = outdir / "safedisc_taint_map.txt"

    # MUST match record-time args exactly.
    extra = [
        "-show-cursor",
        "-hda",     "/work/win7.qcow2",
        "-hdb",     "/work/shared.qcow2",
        "-cdrom",   "/work/bw.iso",
        "-boot",    "d",
        "-netdev",  "user,id=n0",
        "-device",  "rtl8139,netdev=n0",
        "-vga",     "std",
        "-vnc",     "0.0.0.0:0",
    ]

    # No `os=` -- record-time CLI didn't pass -os, so don't either.
    panda = Panda(arch="i386", mem="2048", extra_args=extra)
    # LLVM JIT must be on before any block executes, so taint2 can hook every
    # TB without re-translation collisions.
    panda.enable_llvm()
    panda.enable_llvm_helpers()
    panda.load_plugin("taint2")
    state = {"phase": "armed" if args.arm_on_start else "idle"}
    if args.arm_on_start:
        print("arm-on-start: phase=armed, will label at first target-range block")

    def reg(cpu, name):
        try: return panda.arch.get_reg(cpu, name) & 0xFFFFFFFF
        except Exception: return panda.arch.get_reg(cpu, name.lower()) & 0xFFFFFFFF

    def valid_pa(pa):
        if pa is None: return False
        pa = pa & 0xFFFFFFFFFFFFFFFF
        return pa not in (0, 0xFFFFFFFF, 0xFFFFFFFFFFFFFFFF)

    def dump_map(cpu):
        n = 0
        with open(mapf_path, "w") as mapf:
            for off in range(0, args.text_size, 4):
                va = args.text_va + off
                try:
                    pa = panda.virt_to_phys(cpu, va)
                    if not valid_pa(pa): continue
                    card = panda.taint_query_ram(pa)
                    if card and card > 0:
                        mapf.write(f"{va:#010x}  card={card}\n"); n += 1
                except Exception:
                    continue
        print(f"  -> wrote {n} tainted entries to {mapf_path}")
        logf.write(f"  -> wrote {n} tainted entries\n"); logf.flush()

    @panda.cb_guest_hypercall
    def on_hyper(cpu):
        if reg(cpu, "EAX") != 0xDEADBEEF:
            return False
        tag = reg(cpu, "ECX")
        name = TAGS.get(tag, f"unknown(0x{tag:x})")
        ic = panda.rr_get_guest_instr_count()
        msg = f"[{ic}] {name}"
        print(msg); logf.write(msg + "\n"); logf.flush()
        if tag == CIPHER_BEGIN and state["phase"] == "idle":
            print("  -> armed; waiting for target context to label .text")
            state["phase"] = "armed"
        elif tag in (CIPHER_END, PROC_EP, TAINT_END) and state["phase"] == "labelling_done":
            print("  -> cipher window end, dumping taint map")
            dump_map(cpu)
            state["phase"] = "done"
        elif tag == TAINT_END and state["phase"] == "armed":
            # short-window mode: we never managed to label (no target block hit).
            # Dump what we have anyway.
            print("  -> taint window end while still armed, dumping anyway")
            dump_map(cpu)
            state["phase"] = "done"
        return True

    # Try labelling on EVERY block while armed -- many will return 0 bytes
    # until .text pages are paged into target CR3.  As soon as we get a
    # non-zero label count, lock in.
    @panda.cb_before_block_exec
    def on_block(cpu, tb):
        if state["phase"] != "armed":
            return 0
        pc = tb.pc & 0xFFFFFFFF
        if pc < args.target_base or pc >= args.target_end:
            return 0
        panda.taint_enable()
        labelled = 0
        for poff in range(0, args.text_size, 4096):
            va = args.text_va + poff
            try:
                pa = panda.virt_to_phys(cpu, va)
            except Exception:
                continue
            if not valid_pa(pa): continue
            page_len = min(4096, args.text_size - poff)
            for b in range(page_len):
                try:
                    panda.taint_label_ram(pa + b, args.text_off + poff + b)
                    labelled += 1
                except Exception:
                    pass
        if labelled == 0:
            # Pages not in CR3 yet; try again next block.
            return 0
        print(f"  -> labelled {labelled} bytes (target PC={pc:#x})")
        logf.write(f"  -> labelled {labelled} bytes (target PC={pc:#x})\n"); logf.flush()
        state["phase"] = "labelling_done"
        return 0

    print(f"replaying {args.recording}")
    panda.run_replay(args.recording)
    print("replay complete")
    logf.close()

if __name__ == "__main__":
    main()
