#!/usr/bin/env python3
"""
Streaming analysis of eip_trace.log -- handles 50+ GB files.

Output (to stdout / --out-dir):
  hot_blocks.txt    -- top-N PCs by frequency
  pc_regions.txt    -- distribution by 4KB page
  const_scan.txt    -- crypto constant hits in register values
  cluster.txt       -- best contiguous PC range that holds top X% of hits
"""
import argparse, sys, re
from collections import Counter
from pathlib import Path

# Crypto constants worth flagging.  Add more as needed.
CONSTS = {
    0x9E3779B9: "TEA/XTEA delta",
    0xC6EF3720: "TEA sum after 32 rounds",
    0x67452301: "MD5/SHA-1 H0",
    0xEFCDAB89: "MD5/SHA-1 H1",
    0x98BADCFE: "MD5/SHA-1 H2",
    0x10325476: "MD5/SHA-1 H3",
    0xC3D2E1F0: "SHA-1 H4",
    0x6A09E667: "SHA-256/Blake2 H0",
    0xBB67AE85: "SHA-256 H1",
    0x3C6EF372: "SHA-256 H2",
    0xA54FF53A: "SHA-256 H3",
    0x510E527F: "SHA-256 H4",
    0x9B05688C: "SHA-256 H5",
    0x1F83D9AB: "SHA-256 H6",
    0x5BE0CD19: "SHA-256 H7",
    0x428A2F98: "SHA-256 K[0]",
    0xD807AA98: "SHA-256 K (mid)",
    0xE9E9E9E9: "byte fill 0xE9 (JMP imm32 pattern)",
    0x01020304: "endianness probe",
    0xDEADBEEF: "magic (incl. our PANDA marker)",
}

LINE_RE = re.compile(
    r"^([0-9a-f]{8}) eax=([0-9a-f]{8}) ebx=([0-9a-f]{8}) ecx=([0-9a-f]{8}) "
    r"edx=([0-9a-f]{8}) esi=([0-9a-f]{8}) edi=([0-9a-f]{8})$"
)

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--in", dest="inp", required=True, help="eip_trace.log path")
    ap.add_argument("--out-dir", required=True, help="output directory")
    ap.add_argument("--top", type=int, default=200, help="top-N hot PCs to dump")
    ap.add_argument("--coverage", type=float, default=0.90,
                    help="fraction of hits the 'cluster' must cover (default 0.90)")
    args = ap.parse_args()

    out = Path(args.out_dir); out.mkdir(parents=True, exist_ok=True)
    pc_hits   = Counter()
    page_hits = Counter()
    const_hits = Counter()
    const_examples = {}      # const -> first (pc, line)
    total_blocks = 0
    parse_errs = 0

    with open(args.inp, "r") as f:
        for line_no, line in enumerate(f, 1):
            m = LINE_RE.match(line.rstrip())
            if not m:
                parse_errs += 1
                continue
            pc = int(m.group(1), 16)
            regs = [int(m.group(i), 16) for i in range(2, 8)]
            pc_hits[pc] += 1
            page_hits[pc & ~0xFFF] += 1
            for r in regs:
                if r in CONSTS:
                    const_hits[r] += 1
                    if r not in const_examples:
                        const_examples[r] = (pc, line.rstrip())
            total_blocks += 1
            if total_blocks % 10_000_000 == 0:
                print(f"  processed {total_blocks:,} blocks", file=sys.stderr, flush=True)

    print(f"total_blocks={total_blocks:,}  unique_pcs={len(pc_hits):,}  "
          f"unique_pages={len(page_hits):,}  parse_errs={parse_errs:,}")

    # --- hot_blocks.txt
    with open(out / "hot_blocks.txt", "w") as f:
        f.write(f"# top {args.top} PCs by block-exec count (total={total_blocks:,})\n")
        for pc, n in pc_hits.most_common(args.top):
            f.write(f"{pc:#010x}  {n:>12,}  ({100.0*n/total_blocks:5.2f}%)\n")

    # --- pc_regions.txt
    with open(out / "pc_regions.txt", "w") as f:
        f.write(f"# 4 KB pages by hit count\n")
        for page, n in page_hits.most_common():
            f.write(f"{page:#010x}  {n:>12,}  ({100.0*n/total_blocks:5.2f}%)\n")

    # --- const_scan.txt
    with open(out / "const_scan.txt", "w") as f:
        f.write("# crypto constants observed in register values\n")
        if not const_hits:
            f.write("(none)\n")
        else:
            for c, n in const_hits.most_common():
                name = CONSTS.get(c, "?")
                pc, ex = const_examples[c]
                f.write(f"{c:#010x}  {name:<32}  hits={n:>10,}  first@{pc:#010x}\n  ex: {ex}\n")

    # --- cluster.txt: find smallest contiguous PC range covering >= coverage of total
    sorted_pcs = sorted(pc_hits.keys())
    cum = []
    s = 0
    for pc in sorted_pcs:
        s += pc_hits[pc]
        cum.append(s)
    need = int(total_blocks * args.coverage)
    # Sliding window via binary-search-style two-pointer
    best = None    # (size, lo, hi, hits)
    lo = 0
    for hi in range(len(sorted_pcs)):
        # Tighten lo while we still have enough hits
        while lo <= hi:
            hits_in_window = cum[hi] - (cum[lo-1] if lo > 0 else 0)
            if hits_in_window < need:
                break
            size = sorted_pcs[hi] - sorted_pcs[lo] + 1
            if best is None or size < best[0]:
                best = (size, sorted_pcs[lo], sorted_pcs[hi], hits_in_window)
            lo += 1
    with open(out / "cluster.txt", "w") as f:
        f.write(f"# smallest contiguous PC range covering >= {args.coverage*100:.0f}% of "
                f"{total_blocks:,} blocks\n")
        if best is None:
            f.write("(not found)\n")
        else:
            size, plo, phi, hits = best
            f.write(f"range: {plo:#010x} .. {phi:#010x}  ({size:,} bytes)\n")
            f.write(f"hits:  {hits:,} ({100.0*hits/total_blocks:5.2f}%)\n")
            unique_in = sum(1 for p in sorted_pcs if plo <= p <= phi)
            f.write(f"unique PCs in range: {unique_in:,}\n")

    print(f"wrote {out}/hot_blocks.txt, pc_regions.txt, const_scan.txt, cluster.txt")

if __name__ == "__main__":
    main()
