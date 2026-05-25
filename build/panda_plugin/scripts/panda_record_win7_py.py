#!/usr/bin/env python3
"""
Record a cleaner run on the Win7 qcow2 VM, armed/disarmed by cleaner hypercalls.

Match the working CLI args exactly (qcow2 disks, rtl8139, vga std):
  -hda win7.qcow2 -hdb shared.qcow2 -cdrom bw.iso -boot d
  -netdev user,id=n0 -device rtl8139,netdev=n0 -vga std

Workflow:
  1. Run inside panda docker.
  2. VNC in (localhost:5900), drive the cleaner.
  3. Recording begins at --arm tag, ends at --disarm tag.

Default brackets just the cipher window (TargetResumed -> ProcEpReached).
"""
import argparse
from pathlib import Path
from pandare import Panda

TAGS = {
    0x1000: "CleanerStart", 0x1001: "ArgsParsed", 0x1002: "CleanerExit",
    0x1003: "PanicHook",    0x1010: "UnwrapBegin", 0x1011: "TargetFileOpened",
    0x1012: "PeHeaderParsed", 0x1013: "VersionScanned", 0x1014: "DispatchChosen",
    0x1020: "SpawnTarget",  0x1021: "TargetSpawned", 0x1022: "SdBaseTrapArmed",
    0x1023: "SdBaseKnown",  0x1024: "KeysVaTrapArmed", 0x1025: "KeysVaKnown",
    0x1026: "KeysReadyTrapArmed", 0x1027: "KeysReady", 0x1028: "TargetResumed",
    0x1030: "KeysRead",     0x1031: "KeyBlockDecrypted",
    0x1040: "CipherWindowBegin", 0x1041: "CipherWindowEnd", 0x1042: "ProcEpReached",
    0x10A0: "UnwrapEnd",    0x10A1: "UnwrapFailed", 0x10A2: "UnwrapReset",
}

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--name", default="safedisc_win7", help="recording name prefix")
    ap.add_argument("--workdir", default="/work")
    ap.add_argument("--arm",    default="0x1028",
                    help="hex tag that starts recording (default TargetResumed)")
    ap.add_argument("--disarm", default="0x1042",
                    help="hex tag that ends recording (default ProcEpReached)")
    args = ap.parse_args()
    arm_tag    = int(args.arm,    0)
    disarm_tag = int(args.disarm, 0)

    extra = [
        "-show-cursor",
        "-hda",     f"{args.workdir}/win7.qcow2",
        "-hdb",     f"{args.workdir}/shared.qcow2",
    ]
    if Path(f"{args.workdir}/bw.iso").exists():
        extra += ["-cdrom", f"{args.workdir}/bw.iso", "-boot", "d"]
    extra += [
        "-netdev",  "user,id=n0",
        "-device",  "rtl8139,netdev=n0",
        "-vga",     "std",
        "-vnc",     "0.0.0.0:0",
    ]

    panda = Panda(arch="i386", mem="2048", extra_args=extra)
    state = {"recording": False}

    def reg(cpu, name):
        try: return panda.arch.get_reg(cpu, name) & 0xFFFFFFFF
        except Exception: return panda.arch.get_reg(cpu, name.lower()) & 0xFFFFFFFF

    @panda.cb_guest_hypercall
    def on_hyper(cpu):
        if reg(cpu, "EAX") != 0xDEADBEEF:
            return False
        tag = reg(cpu, "ECX")
        p1  = reg(cpu, "EBX")
        p2  = reg(cpu, "ESI")
        name = TAGS.get(tag, f"unknown(0x{tag:x})")
        extra_s = f" p1={p1:#010x} p2={p2:#010x}" if (p1 or p2) else ""
        print(f"[hyper] {name}{extra_s}", flush=True)
        if tag == arm_tag and not state["recording"]:
            print(f"  -> begin_record {args.name}", flush=True)
            panda.record(f"{args.workdir}/{args.name}")
            state["recording"] = True
        elif tag == disarm_tag and state["recording"]:
            print(f"  -> end_record", flush=True)
            panda.end_record()
            state["recording"] = False
            panda.end_analysis()
        return True

    print("booting guest -- VNC at 0.0.0.0:5900 (host port 5900)", flush=True)
    print(f"recording will arm when cleaner emits {TAGS.get(arm_tag,hex(arm_tag))}", flush=True)
    panda.run()
    print("done", flush=True)

if __name__ == "__main__":
    main()
