#!/usr/bin/env python3
"""
Record a cleaner run using pypanda.  Because pypanda controls the QEMU
process directly, the replay (driven by the same pypanda config) is
guaranteed to match this record's machine topology -- no divergence on
device init order.

Workflow:
  1. Run this script inside the panda docker container.
  2. It boots the XP guest under panda with -vnc on 0.0.0.0:5900.
  3. VNC in (localhost:5900), drive the cleaner to completion.
  4. When cleaner reaches `CleanerExit` hypercall (tag 0x1002), recording
     auto-ends and files appear in /work.

Usage:
  python3 /work/build/panda_plugin/scripts/panda_record_py.py \\
      --name safedisc_run02
"""
import argparse
from pathlib import Path
from pandare import Panda

# Tag table mirrors src/panda.rs::Tag.  Used to print human-readable names.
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


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--name", default="safedisc_run", help="recording name (prefix)")
    ap.add_argument("--workdir", default="/work")
    # Default: bracket just the cipher window.  Use --arm 0x1000 --disarm 0x1002
    # to record the whole cleaner run.
    ap.add_argument("--arm",    default="0x1028",
                    help="hex tag that starts recording (default TargetResumed)")
    ap.add_argument("--disarm", default="0x1042",
                    help="hex tag that ends recording (default ProcEpReached)")
    args = ap.parse_args()
    arm_tag    = int(args.arm,    0)
    disarm_tag = int(args.disarm, 0)

    extra = [
        "-drive", f"file={args.workdir}/winxp.img,format=raw,if=ide,index=0",
    ]
    if Path(f"{args.workdir}/shared.img").exists():
        extra += ["-drive", f"file={args.workdir}/shared.img,format=raw,if=ide,index=1"]
    if Path(f"{args.workdir}/bw.iso").exists():
        extra += ["-drive", f"file={args.workdir}/bw.iso,format=raw,if=ide,index=2,media=cdrom,readonly=on"]
    extra += ["-vnc", "0.0.0.0:0"]

    panda = Panda(
        arch="i386",
        mem="2048",
        os="windows-32-xpsp3",
        extra_args=extra,
    )

    state = {"recording": False}

    def reg(cpu, name):
        try:
            return panda.arch.get_reg(cpu, name) & 0xFFFFFFFF
        except Exception:
            return panda.arch.get_reg(cpu, name.lower()) & 0xFFFFFFFF

    @panda.cb_guest_hypercall
    def on_hyper(cpu):
        if reg(cpu, "EAX") != 0xDEADBEEF:
            return False
        tag = reg(cpu, "ECX")
        p1  = reg(cpu, "EBX")
        p2  = reg(cpu, "ESI")
        name = TAGS.get(tag, f"unknown(0x{tag:x})")
        extra = f" p1={p1:#010x} p2={p2:#010x}" if (p1 or p2) else ""
        print(f"[hyper] {name}{extra}")
        if tag == arm_tag and not state["recording"]:
            print(f"  -> begin_record {args.name}")
            panda.record(f"{args.workdir}/{args.name}")
            state["recording"] = True
        elif tag == disarm_tag and state["recording"]:
            print(f"  -> end_record")
            panda.end_record()
            state["recording"] = False
            panda.end_analysis()
        return True

    print(f"booting guest -- VNC at 0.0.0.0:5900 (host port 5900)")
    print(f"recording will arm when cleaner emits {TAGS[arm_tag]} hypercall")
    panda.run()
    print("done")


if __name__ == "__main__":
    main()
