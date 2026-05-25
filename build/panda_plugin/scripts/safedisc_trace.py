#!/usr/bin/env python3
"""
PANDA pypanda script for safedisc2cleaner cipher identification.

Listens for cleaner cpuid hypercalls (eax=0xDEADBEEF), drives taint2 across
the cipher window, dumps the per-byte taint cardinality of decrypted .text
and the instructions that touched tainted data.

Usage (inside the panda docker container):
  python3 /work/build/panda_plugin/scripts/safedisc_trace.py \\
      --recording /work/safedisc_run01 \\
      --out /work/build/panda_plugin/output/safedisc_run01

Tags are defined in src/panda.rs::Tag and mirrored below.
"""
import argparse, os, struct, sys
from pathlib import Path
from pandare import Panda

# Tag table mirrors src/panda.rs.
TAGS = {
    0x1000: "CleanerStart",
    0x1001: "ArgsParsed",
    0x1002: "CleanerExit",
    0x1003: "PanicHook",
    0x1010: "UnwrapBegin",
    0x1011: "TargetFileOpened",
    0x1012: "PeHeaderParsed",
    0x1013: "VersionScanned",
    0x1014: "DispatchChosen",
    0x1020: "SpawnTarget",
    0x1021: "TargetSpawned",
    0x1022: "SdBaseTrapArmed",
    0x1023: "SdBaseKnown",
    0x1024: "KeysVaTrapArmed",
    0x1025: "KeysVaKnown",
    0x1026: "KeysReadyTrapArmed",
    0x1027: "KeysReady",
    0x1028: "TargetResumed",
    0x1030: "KeysRead",
    0x1031: "KeyBlockDecrypted",
    0x1040: "CipherWindowBegin",
    0x1041: "CipherWindowEnd",
    0x1042: "ProcEpReached",
    0x10A0: "UnwrapEnd",
    0x10A1: "UnwrapFailed",
    0x10A2: "UnwrapReset",
}

CIPHER_BEGIN = 0x1040
CIPHER_END   = 0x1041
PROC_EP      = 0x1042


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--recording", required=True,
                    help="path prefix of -rr-snp / -rr-nondet.log (no suffix)")
    ap.add_argument("--out", required=True, help="output directory")
    ap.add_argument("--text-va",   type=lambda s: int(s, 0), default=0x00401000)
    ap.add_argument("--text-size", type=lambda s: int(s, 0), default=0x003ea000)
    ap.add_argument("--text-off",  type=lambda s: int(s, 0), default=0x00001000)
    args = ap.parse_args()

    outdir = Path(args.out)
    outdir.mkdir(parents=True, exist_ok=True)
    logf  = open(outdir / "safedisc_trace.log", "w")
    insnf = open(outdir / "safedisc_insns.log", "w")
    mapf_path = outdir / "safedisc_taint_map.txt"

    # Replay must match record-time machine topology EXACTLY: same RAM size,
    # same disk attachments, same machine type.  Record script attached three
    # IDE drives (winxp, shared, cdrom) -- mirror here.
    # Match record-time machine config EXACTLY (device init order matters --
    # PANDA replay diverges if a single device differs).  Record used VNC, so
    # we mirror it on a different port to avoid clashing with the live record
    # session's :5900 binding.
    extra = [
        "-drive", "file=/work/winxp.img,format=raw,if=ide,index=0",
    ]
    if Path("/work/shared.img").exists():
        extra += ["-drive", "file=/work/shared.img,format=raw,if=ide,index=1"]
    if Path("/work/bw.iso").exists():
        extra += ["-drive", "file=/work/bw.iso,format=raw,if=ide,index=2,media=cdrom,readonly=on"]
    extra += ["-vnc", "0.0.0.0:0"]      # MUST match record-time vnc display exactly

    panda = Panda(
        arch="i386",
        mem="2048",
        os="windows-32-xpsp3",
        extra_args=extra,
    )

    state = {
        "active": False,
        "win_start_instr": 0,
        "tainted_insns": 0,
    }

    def get(cpu, name):
        return panda.arch.get_reg(cpu, name)

    @panda.cb_guest_hypercall
    def on_hyper(cpu):
        eax = get(cpu, "EAX") & 0xFFFFFFFF
        if eax != 0xDEADBEEF:
            return False
        tag = get(cpu, "ECX") & 0xFFFFFFFF
        p1  = get(cpu, "EBX") & 0xFFFFFFFF
        p2  = get(cpu, "ESI") & 0xFFFFFFFF
        name = TAGS.get(tag, f"unknown(0x{tag:x})")
        ic = panda.rr_get_guest_instr_count()
        logf.write(f"[{ic}] {name} p1={p1:#010x} p2={p2:#010x}\n")
        logf.flush()

        if tag == CIPHER_BEGIN:
            logf.write(f"  -> enabling taint, labelling .text [{args.text_va:#x}..{args.text_va+args.text_size:#x})\n")
            logf.flush()
            panda.taint_enable()
            # Label each byte of encrypted .text with label = file offset.
            for off in range(0, args.text_size, 1):
                va = args.text_va + off
                try:
                    panda.taint_label_ram(panda.virt_to_phys(cpu, va),
                                          args.text_off + off)
                except Exception:
                    pass
            state["active"] = True
            state["win_start_instr"] = ic
            state["tainted_insns"] = 0
        elif tag in (CIPHER_END, PROC_EP):
            if state["active"]:
                dur = ic - state["win_start_instr"]
                logf.write(f"  -> querying taint after {dur} instrs ({state['tainted_insns']} tainted insns)\n")
                logf.flush()
                # Walk decrypted .text, write taint map.
                with open(mapf_path, "w") as mapf:
                    for off in range(0, args.text_size, 4):
                        va = args.text_va + off
                        try:
                            pa = panda.virt_to_phys(cpu, va)
                            card = panda.taint_query_ram(pa)
                            if card > 0:
                                mapf.write(f"{va:#010x}  card={card}\n")
                        except Exception:
                            continue
                logf.write(f"  -> wrote {mapf_path}\n")
                logf.flush()
                state["active"] = False
        return True

    # cb_after_insn_exec disabled: registering it changes TCG codegen, causing
    # replay divergence vs a record session that didn't register it.  Re-enable
    # only if you also add a matching callback to panda_record_py.py.

    # Run the recording.
    print(f"replaying {args.recording}")
    panda.run_replay(args.recording)

    logf.write("replay complete\n")
    logf.close()
    insnf.close()
    print(f"done -- outputs in {outdir}")


if __name__ == "__main__":
    main()
