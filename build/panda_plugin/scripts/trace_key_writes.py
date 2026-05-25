#!/usr/bin/env python3
"""
Find what writes the TEA key.  Reads 0x020C4C20 only when PC is in target
user-mode range (else VA not in current CR3 -> EFAULT).
"""
import argparse
from pandare import Panda

KEY_VA   = 0x020C4C20
KEY_LEN  = 16
TEA_ENTRY = 0x10002FCA
EXPECTED = bytes.fromhex('b21c6272ae991792224dca028ab1b783')

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--recording", default="/work/safedisc_win7_tight")
    args = ap.parse_args()

    extra = ["-show-cursor", "-hda","/work/win7.qcow2", "-hdb","/work/shared.qcow2",
             "-cdrom","/work/bw.iso", "-boot","d",
             "-netdev","user,id=n0", "-device","rtl8139,netdev=n0",
             "-vga","std", "-vnc","0.0.0.0:0"]
    panda = Panda(arch="i386", mem="2048", extra_args=extra)
    state = {"first_read": None, "blocks_in_target": 0, "key_seen_when": None}

    @panda.cb_before_block_exec
    def on_blk(cpu, tb):
        pc = tb.pc & 0xFFFFFFFF
        # Only attempt read when in target/loader user space
        in_target = (0x00400000 <= pc < 0x80000000)
        if not in_target:
            return 0
        state["blocks_in_target"] += 1
        # Sample every 1000 target blocks to avoid spam
        if state["blocks_in_target"] % 1000 != 1 and pc != TEA_ENTRY:
            return 0
        try:
            v = panda.virtual_memory_read(cpu, KEY_VA, KEY_LEN)
        except Exception:
            return 0
        ic = panda.rr_get_guest_instr_count()
        if state["first_read"] is None:
            state["first_read"] = (ic, v.hex())
            print(f"[{ic}] first successful read @{KEY_VA:#x}: {v.hex()}",
                  flush=True)
        if v == EXPECTED and state["key_seen_when"] is None:
            state["key_seen_when"] = ic
            print(f"[{ic}] KEY MATCHES at PC={pc:#x} (target_blocks={state['blocks_in_target']})",
                  flush=True)
            panda.end_analysis()
        elif pc == TEA_ENTRY:
            print(f"[{ic}] TEA fn entry, key value: {v.hex()}",
                  flush=True)
            if v == EXPECTED:
                panda.end_analysis()
        return 0

    print(f"replaying {args.recording}", flush=True)
    panda.run_replay(args.recording)
    print(f"done. blocks_in_target={state['blocks_in_target']}", flush=True)
    if state["first_read"]:
        ic, v = state["first_read"]
        print(f"first key value at ic={ic}: {v}", flush=True)
    if state["key_seen_when"]:
        print(f"key first matched at ic={state['key_seen_when']}", flush=True)

if __name__ == "__main__":
    main()
