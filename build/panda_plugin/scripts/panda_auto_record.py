#!/usr/bin/env python3
"""
Auto-record bracketed by cleaner hypercalls, using HMP run_monitor_cmd
(out-of-callback path) instead of mid-callback panda.record().

panda.record() called from a guest hypercall callback produces recordings
that replay diverges from at ~instr 100.  run_monitor_cmd goes through the
QEMU main loop / monitor parser and yields a recording that replays cleanly.

Workflow:
  1. docker run ... panda_auto_record.py --name <recording>
  2. VNC in (localhost:5900), drive cleaner.
  3. Recording auto-armed at --arm tag, auto-ended at --disarm tag.
  4. End-of-recording status printed clearly.

Defaults bracket cipher window tight (TargetResumed -> ProcEpReached).
"""
import argparse
from pathlib import Path
from pandare import Panda
from pandare.utils import blocking

TAGS = {
    0x1000:"CleanerStart", 0x1001:"ArgsParsed", 0x1002:"CleanerExit",
    0x1003:"PanicHook",    0x1010:"UnwrapBegin", 0x1011:"TargetFileOpened",
    0x1012:"PeHeaderParsed", 0x1013:"VersionScanned", 0x1014:"DispatchChosen",
    0x1020:"SpawnTarget",  0x1021:"TargetSpawned", 0x1022:"SdBaseTrapArmed",
    0x1023:"SdBaseKnown",  0x1024:"KeysVaTrapArmed", 0x1025:"KeysVaKnown",
    0x1026:"KeysReadyTrapArmed", 0x1027:"KeysReady", 0x1028:"TargetResumed",
    0x1030:"KeysRead",     0x1031:"KeyBlockDecrypted",
    0x1040:"CipherWindowBegin", 0x1041:"CipherWindowEnd", 0x1042:"ProcEpReached",
    0x1043:"TaintWindowBegin",  0x1044:"TaintWindowEnd",  0x1045:"TeaKeyCaptured",
    0x10A0:"UnwrapEnd",    0x10A1:"UnwrapFailed", 0x10A2:"UnwrapReset",
}

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--name", default="safedisc_auto", help="recording name prefix")
    ap.add_argument("--workdir", default="/work")
    ap.add_argument("--arm",    default="0x1028",
                    help="hex tag that starts recording (default 0x1028 TargetResumed). "
                         "For taint-mode use 0x1043 TaintWindowBegin.")
    ap.add_argument("--disarm", default="0x1042",
                    help="hex tag that ends recording (default 0x1042 ProcEpReached). "
                         "For taint-mode use 0x1044 TaintWindowEnd.")
    ap.add_argument("--exit-on", default="0x1002",
                    help="hex tag that ends pypanda session (default CleanerExit)")
    args = ap.parse_args()
    arm_tag    = int(args.arm,    0)
    disarm_tag = int(args.disarm, 0)
    exit_tag   = int(args.exit_on, 0)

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
    state = {
        "recording": False,
        "armed_ever": False,
        "disarmed_ever": False,
        "start_ic": 0,
        "end_ic": 0,
        "rec_name": None,
    }

    def reg(cpu, name):
        try: return panda.arch.get_reg(cpu, name) & 0xFFFFFFFF
        except Exception: return panda.arch.get_reg(cpu, name.lower()) & 0xFFFFFFFF

    @blocking
    def do_begin_record(name):
        print(f"  [async] begin_record {name}", flush=True)
        result = panda.run_monitor_cmd(f"begin_record {name}")
        print(f"  [async] begin_record result: {result.strip() or 'OK'}", flush=True)

    @blocking
    def do_end_record():
        print("  [async] end_record", flush=True)
        result = panda.run_monitor_cmd("end_record")
        print(f"  [async] end_record result: {result.strip() or 'OK'}", flush=True)

    @panda.cb_guest_hypercall
    def on_hyper(cpu):
        if reg(cpu, "EAX") != 0xDEADBEEF:
            return False
        tag = reg(cpu, "ECX")
        name = TAGS.get(tag, f"unknown(0x{tag:x})")
        ic = panda.rr_get_guest_instr_count()
        print(f"[{ic}] {name}", flush=True)
        if tag == arm_tag and not state["recording"]:
            rec_name = f"{args.workdir}/{args.name}"
            state["rec_name"] = rec_name
            state["start_ic"] = ic
            state["recording"] = True
            state["armed_ever"] = True
            panda.queue_async(lambda: do_begin_record(rec_name))
        elif tag == disarm_tag and state["recording"]:
            state["end_ic"] = ic
            state["recording"] = False
            state["disarmed_ever"] = True
            panda.queue_async(do_end_record)
        elif tag == exit_tag:
            print("[exit] cleaner exited, ending analysis", flush=True)
            panda.end_analysis()
        return True

    print("booting guest -- VNC at 0.0.0.0:5900", flush=True)
    print(f"will arm at {TAGS.get(arm_tag, hex(arm_tag))} ({hex(arm_tag)})", flush=True)
    print(f"will disarm at {TAGS.get(disarm_tag, hex(disarm_tag))} ({hex(disarm_tag)})", flush=True)
    panda.run()

    # Final status summary
    print("=" * 60, flush=True)
    print("RECORDING SUMMARY", flush=True)
    print("=" * 60, flush=True)
    if state["armed_ever"] and state["disarmed_ever"]:
        dur = state["end_ic"] - state["start_ic"]
        print(f"  name:         {state['rec_name']}", flush=True)
        print(f"  start_instr:  {state['start_ic']:,}", flush=True)
        print(f"  end_instr:    {state['end_ic']:,}", flush=True)
        print(f"  duration:     {dur:,} instrs", flush=True)
        snp = Path(f"{state['rec_name']}-rr-snp")
        nlog = Path(f"{state['rec_name']}-rr-nondet.log")
        for f in (snp, nlog):
            if f.exists():
                print(f"  {f.name}: {f.stat().st_size:,} bytes", flush=True)
            else:
                print(f"  {f.name}: MISSING", flush=True)
    else:
        print(f"  armed={state['armed_ever']}  disarmed={state['disarmed_ever']}", flush=True)
        print(f"  start_ic={state['start_ic']}  end_ic={state['end_ic']}", flush=True)
    print("=" * 60, flush=True)

if __name__ == "__main__":
    main()
