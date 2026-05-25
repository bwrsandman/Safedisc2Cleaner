#!/usr/bin/env python3
"""At delta-hit moment, walk stack frame to find caller's ret addr,
which lets us identify this fn's entry PC."""
import argparse, struct
from pandare import Panda

WATCH_PC = 0x10018828
DELTA    = 0x89E0AD7D

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--recording", default="/work/safedisc_win7_tight")
    ap.add_argument("--out", default="/work/call_stack.txt")
    args = ap.parse_args()

    extra = ["-show-cursor", "-hda","/work/win7.qcow2", "-hdb","/work/shared.qcow2",
             "-cdrom","/work/bw.iso", "-boot","d",
             "-netdev","user,id=n0", "-device","rtl8139,netdev=n0",
             "-vga","std", "-vnc","0.0.0.0:0"]
    panda = Panda(arch="i386", mem="2048", extra_args=extra)
    state = {"hit": False}
    outf = open(args.out, "w")

    def reg(cpu, n): return panda.arch.get_reg(cpu, n) & 0xFFFFFFFF

    @panda.cb_before_block_exec
    def on_blk(cpu, tb):
        if state["hit"]: return 0
        if (tb.pc & 0xFFFFFFFF) != WATCH_PC: return 0
        if reg(cpu, "EAX") != DELTA: return 0
        state["hit"] = True
        ic = panda.rr_get_guest_instr_count()
        ebp = reg(cpu, "EBP")
        esp = reg(cpu, "ESP")
        outf.write(f"ic={ic}  ebp={ebp:#x}  esp={esp:#x}\n\n")
        # Dump stack from esp-0x20 to ebp+0x40
        try:
            stack = panda.virtual_memory_read(cpu, esp - 0x20, (ebp - esp + 0x60))
            outf.write(f"stack dump esp-0x20 .. ebp+0x40 ({len(stack)} B):\n  {stack.hex()}\n\n")
        except Exception as e:
            outf.write(f"stack read err: {e}\n")
        # Walk frames
        cur_ebp = ebp
        outf.write("frame walk (ebp -> saved_ebp -> ...):\n")
        for i in range(6):
            try:
                saved_ebp = struct.unpack("<I", panda.virtual_memory_read(cpu, cur_ebp, 4))[0]
                ret_addr  = struct.unpack("<I", panda.virtual_memory_read(cpu, cur_ebp + 4, 4))[0]
            except Exception as e:
                outf.write(f"  walk err @{cur_ebp:#x}: {e}\n"); break
            # Read 5 bytes at ret_addr - 5 (the call instruction)
            try:
                call_ins = panda.virtual_memory_read(cpu, ret_addr - 5, 5)
            except Exception:
                call_ins = b"?"
            # If call_ins[0] == 0xE8, it's a direct call; target = ret_addr + rel32
            target = None
            if len(call_ins) == 5 and call_ins[0] == 0xE8:
                rel32 = struct.unpack("<i", call_ins[1:5])[0]
                target = (ret_addr + rel32) & 0xFFFFFFFF
            outf.write(f"  frame[{i}]: ebp={cur_ebp:#x} saved_ebp={saved_ebp:#x} ret={ret_addr:#x}\n"
                       f"            call_ins={call_ins.hex()} fn_entry={'%#x'%target if target else '?'}\n")
            if saved_ebp == 0 or saved_ebp <= cur_ebp:
                break
            cur_ebp = saved_ebp
        outf.flush()
        panda.end_analysis()
        return 0

    print(f"replaying {args.recording}", flush=True)
    panda.run_replay(args.recording)
    outf.close()
    print("done", flush=True)

if __name__ == "__main__":
    main()
