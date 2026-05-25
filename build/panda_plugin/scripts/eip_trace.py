#!/usr/bin/env python3
"""
Lightweight EIP trace of cipher window -- no taint, no LLVM JIT.
Dumps every block executed in target's .text range between CipherWindow
hypercalls (or whole replay window if --always-on).

Memory bounded: ~tens of MB regardless of replay length.
"""
import argparse
from pathlib import Path
from pandare import Panda

TAGS = {
    0x1000:"CleanerStart", 0x1010:"UnwrapBegin", 0x1021:"TargetSpawned",
    0x1023:"SdBaseKnown", 0x1025:"KeysVaKnown", 0x1027:"KeysReady",
    0x1028:"TargetResumed",
    0x1040:"CipherWindowBegin", 0x1041:"CipherWindowEnd", 0x1042:"ProcEpReached",
    0x1043:"TaintWindowBegin",  0x1044:"TaintWindowEnd",  0x1045:"TeaKeyCaptured",
}
CIPHER_BEGIN, CIPHER_END, PROC_EP = 0x1040, 0x1041, 0x1042

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--recording", default="/work/safedisc_win7")
    ap.add_argument("--out", default="/work/build/panda_plugin/output/eip_trace")
    ap.add_argument("--target-base", type=lambda s:int(s,0), default=0x00400000)
    ap.add_argument("--target-end",  type=lambda s:int(s,0), default=0x01000000)
    ap.add_argument("--always-on", action="store_true",
                    help="trace whole replay (no hypercall gate)")
    args = ap.parse_args()
    outdir = Path(args.out); outdir.mkdir(parents=True, exist_ok=True)
    eipf  = open(outdir/"eip_trace.log", "w")
    logf  = open(outdir/"summary.log", "w")

    extra = ["-show-cursor", "-hda","/work/win7.qcow2", "-hdb","/work/shared.qcow2",
             "-cdrom","/work/bw.iso", "-boot","d",
             "-netdev","user,id=n0", "-device","rtl8139,netdev=n0",
             "-vga","std", "-vnc","0.0.0.0:0"]
    panda = Panda(arch="i386", mem="2048", extra_args=extra)
    state = {"active": args.always_on, "count": 0, "hypercalls": 0}

    def reg(cpu, name):
        try: return panda.arch.get_reg(cpu, name) & 0xFFFFFFFF
        except Exception: return panda.arch.get_reg(cpu, name.lower()) & 0xFFFFFFFF

    @panda.cb_guest_hypercall
    def on_h(cpu):
        if reg(cpu,"EAX") != 0xDEADBEEF:
            return False
        tag = reg(cpu,"ECX")
        ic = panda.rr_get_guest_instr_count()
        name = TAGS.get(tag, f"unk_{tag:#x}")
        state["hypercalls"] += 1
        msg = f"[{ic}] {name}"
        print(msg, flush=True); logf.write(msg+"\n"); logf.flush()
        if tag == CIPHER_BEGIN:
            state["active"] = True
        elif tag in (CIPHER_END, PROC_EP):
            state["active"] = False
            print(f"  traced {state['count']} target blocks so far", flush=True)
        return True

    @panda.cb_before_block_exec
    def on_blk(cpu, tb):
        if not state["active"]:
            return 0
        pc = tb.pc & 0xFFFFFFFF
        if pc < args.target_base or pc >= args.target_end:
            return 0
        eipf.write(f"{pc:08x} eax={reg(cpu,'EAX'):08x} ebx={reg(cpu,'EBX'):08x} "
                   f"ecx={reg(cpu,'ECX'):08x} edx={reg(cpu,'EDX'):08x} "
                   f"esi={reg(cpu,'ESI'):08x} edi={reg(cpu,'EDI'):08x}\n")
        state["count"] += 1
        return 0

    print(f"replaying {args.recording}", flush=True)
    panda.run_replay(args.recording)
    msg = f"DONE  hypercalls={state['hypercalls']} target_blocks={state['count']}"
    print(msg, flush=True); logf.write(msg+"\n")
    eipf.close(); logf.close()

if __name__ == "__main__":
    main()
