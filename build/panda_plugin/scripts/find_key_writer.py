#!/usr/bin/env python3
"""Find PC + register state of every write to TEA-key memory."""
import argparse
from pandare import Panda

KEY_VA   = 0x020C4C20
KEY_LEN  = 16
EXPECTED = bytes.fromhex('b21c6272ae991792224dca028ab1b783')
TEA_ENTRY = 0x10002FCA

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--recording", default="/work/safedisc_win7_tight")
    args = ap.parse_args()

    extra = ["-show-cursor", "-hda","/work/win7.qcow2", "-hdb","/work/shared.qcow2",
             "-cdrom","/work/bw.iso", "-boot","d",
             "-netdev","user,id=n0", "-device","rtl8139,netdev=n0",
             "-vga","std", "-vnc","0.0.0.0:0"]
    panda = Panda(arch="i386", mem="2048", extra_args=extra)
    state = {"writes": 0}

    @panda.hook_virt_mem_write(KEY_VA, KEY_VA + KEY_LEN, on_before=False, on_after=True)
    def on_write(cpu, mad):
        ic = panda.rr_get_guest_instr_count()
        state["writes"] += 1
        pc   = mad.pc & 0xFFFFFFFF
        addr = mad.addr & 0xFFFFFFFF
        size = int(mad.size)
        try:
            data = bytes(mad.buf[0:size]) if size else b""
        except Exception:
            data = b"?"
        # Read current memory state after write
        try:
            cur = panda.virtual_memory_read(cpu, KEY_VA, KEY_LEN)
            cur_hex = cur.hex()
        except Exception:
            cur_hex = "?"
        print(f"[{ic}] write#{state['writes']:>4d} pc={pc:#010x} "
              f"addr={addr:#x} size={size} data={data.hex()} "
              f"-> mem={cur_hex}", flush=True)
        if state["writes"] > 200:
            panda.end_analysis()

    print(f"replaying {args.recording}", flush=True)
    panda.run_replay(args.recording)
    print(f"done. total writes: {state['writes']}", flush=True)

if __name__ == "__main__":
    main()
