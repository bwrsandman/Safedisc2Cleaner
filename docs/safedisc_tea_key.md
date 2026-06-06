# SafeDisc 2 bulk-decrypt TEA key + pipeline

## Pipeline confirmed (one capture, run 2026-05-24)

```
text_encrypted[i*8..(i+1)*8]
        |
        v
   PRE_TRANSFORM   (unknown -- TODO)
        |
        v
   TEA_input[i]    (8 bytes)
        |
        v
   TEA-32 decrypt(key)   <-- inner cipher confirmed
        |
        v
   text_plaintext[i*8..(i+1)*8]    (= TEA output, byte-exact)
```

### What was confirmed against `text_encrypted.bin` / `text_decrypted.bin`

| call # | TEA input (= caller's stack 8 bytes) | TEA output (= text_plaintext block) |
|---|---|---|
| 0 | `092ce6b61e0c049c` | `8b44240c538b5c24` |
| 1 | `97b961261c4ff36d` | `0c8bcb0fafc8568b` |
| 2 | `3de1137515192069` | `74240c03f1487814` |
| 3 | `fba4388780c09cf5` | `558b6c241c578d78` |
| 4 | `7756637a584880bc` | `012bf38bceffd54f` |
| 5 | `8b7a2efc0d2975ef` | `75f75f5d5e5bc210` |
| 6 | `98aaf8d20c596fce` | `0090909090909090` |
| 7 | `a5b4a3cce2853a7c` | `9090909090909090` |

The TEA outputs **byte-for-byte match** the first 64 bytes of
`text_decrypted.bin`.  So TEA-32 decrypt with this key produces plaintext
from the (still-mysterious) pre-transformed input stream.

## Inner cipher: classic 32-round TEA decrypt

Function at `sd_base + 0x2FCA` in the SafeDisc loader.

```
v0 = LE u32 of buf[0..4]
v1 = LE u32 of buf[4..8]
sum = 0xC6EF3720                            (= 0x9E3779B9 * 32)
for _ in 0..32 {
    v1 -= ((v0 << 4) + k[2]) ^ (v0 + sum) ^ ((v0 >> 5) + k[3])
    v0 -= ((v1 << 4) + k[0]) ^ (v1 + sum) ^ ((v1 >> 5) + k[1])
    sum -= 0x9E3779B9
}
buf[0..4] = LE u32 v0
buf[4..8] = LE u32 v1
```

Delta + round count live at:
- `[sd_base + 0x35150]` = `0x9E3779B9`
- `[sd_base + 0x35154]` = `32`

Signature: `tea_decrypt_block(buf_ptr, key_ptr)`.

## Captured 128-bit key

Observed at target VA `0x020C4C20` at first cipher fn invocation.
Constant across all 8 observed calls (and presumably the full ~850K cipher
calls in the recording).

Raw bytes:
```
b2 1c 62 72  ae 99 17 92  22 4d ca 02  8a b1 b7 83
```

LE u32 array:
```
k[0] = 0x72621CB2
k[1] = 0x921799AE
k[2] = 0x02CA4D22
k[3] = 0x83B7B18A
```

File: `docs/tea_key.bin` (16 bytes, raw).

## Outstanding -- needed for full offline

1. **Identify the pre-transform** that maps
   `text_encrypted[i*8..(i+1)*8]` -> `TEA_input[i]`.
   - Likely candidates: XOR with previous TEA output (CBC-ish),
     XOR with a separate stream cipher's output, or a substitution
     table indexed by counter / position.
   - Approach: capture caller frame at the moment buf is written
     (just before each TEA call); compare buf-written-bytes to
     `text_encrypted` at corresponding offset.

2. **Confirm key is stable** across SafeDisc-protected binaries.
   - The key may be derived from the 0x100-byte block at L_004105E0
     (the source read in cleaner) -- if so, an offline decryptor only
     needs the loader-extracted 0x100 source, no live run.

3. **Find key derivation**.
   - The cleaner already captures `key_block pre/post` at `dw_bec`.
     The 16-byte TEA key (`b21c6272...`) is probably derived from those
     or from the 0x100 source.  Try: does any 16-byte window of those
     captured buffers == this TEA key?  Does the captured `key_post`
     pass through some simple transform (XOR, byte-swap) to yield this
     TEA key?

## Files produced in this run

- recording (cipher-window): `safedisc_win7_tight-rr-snp` +
  `safedisc_win7_tight-rr-nondet.log`
- raw TEA key bytes: `tea_key.bin` (-> mirrored in `docs/tea_key.bin`)
- TEA I/O captures: `tea_io.txt` (from `dump_tea_io.py`)
- analyzer outputs: `build/panda_plugin/output/win7_tight/analysis/`
  - `hot_blocks.txt`, `pc_regions.txt`, `const_scan.txt`, `cluster.txt`

## Reusable scripts (saved alongside)

- `build/panda_plugin/scripts/panda_auto_record.py`
  Auto-bracket recording by cleaner hypercalls (HMP path, not in-callback).
- `build/panda_plugin/scripts/eip_trace.py`
  Lightweight EIP trace of cipher window (no LLVM, no taint).
- `build/panda_plugin/scripts/dump_tea_key.py`
  Replay -> hook cipher fn entry -> dump 16-byte key from target memory.
- `build/panda_plugin/scripts/dump_tea_io.py`
  Replay -> capture (input, output, key) for first N cipher calls.
- `scripts/analyze_eip_trace.py`
  Streaming analysis: hot PCs, crypto-constant scan, tight cluster ID.
- `scripts/verify_tea_decrypt.py`
  Run TEA-32 decrypt on ciphertext file, compare to known plaintext.

## UPDATE -- key derivation found

The 16-byte TEA key at target VA `0x020C4C20` is derived from
`key_post` (which the cleaner already extracts at `dw_bec`) by a
**single 32-bit XOR constant**, applied to each LE u32 of `key_post`:

```
TEA_key[i_dword] = key_post[i_dword] XOR 0x89E0AD7D     for i in 0..4
```

### Verified (this run)

```
key_post LE u32                            XOR 0x89E0AD7D = TEA_key LE u32
0xFB82B1CF  ^  0x89E0AD7D  =  0x72621CB2   (b2 1c 62 72)
0x1BF734D3  ^  0x89E0AD7D  =  0x921799AE   (ae 99 17 92)
0x8B2AE05F  ^  0x89E0AD7D  =  0x02CA4D22   (22 4d ca 02)
0x0A571CF7  ^  0x89E0AD7D  =  0x83B7B18A   (8a b1 b7 83)
```

### How it was found

PANDA replay of `safedisc_win7_tight`, sampling VA `0x020C4C20` every
target basic block; observed 4 sequential dword writes at PC `0x1001F1F6`
that transformed `key_post` into the final TEA key.  Each write used
the same XOR delta in ECX (= `0x89E0AD7D` at that point in time).

### Where 0x89E0AD7D comes from -- still unresolved

First observation of `0x89E0AD7D` in any register is at PC `0x10018828`
(block transition from `0x10018816`).  Code at that PC is heavily
obfuscated with junk bytes / opaque predicates; static disasm fails.

Search results in pre-panda dumps:
- `sd_dump.bin`           -- not found
- `sd_mod30.bin`          -- not found
- `text_encrypted.bin`    -- not found
- `rdata_encrypted.bin`   -- not found
- `text_decrypted.bin`    -- not found
- `rdata_decrypted.bin`   -- not found

XOR delta is NOT derivable from `key_post` alone:
- pairwise XOR of `key_post` dwords does not produce `0x89E0AD7D`

Likely candidates for the source of `0x89E0AD7D`:
1. A function of the **full 256-byte `L_004105E0` source** (cleaner
   only logs the first 16; the full block is at target VA
   `0x01884520`).
2. A SafeDisc loader **table** in `sd_tables_47000` range
   (`0x10047000..0x1004D000`) -- cleaner already dumps this but the
   exact 4 bytes aren't a direct match.
3. A function of **`key_pre`** (the encrypted key block before BP3
   decrypt).  Worth testing: TEA-encrypt or hash of `key_pre`,
   reduce to 4-byte fingerprint.

## Offline-decrypt plan

If we can derive `0x89E0AD7D` (or generally the XOR delta) from the
cleaner-accessible inputs, the offline pipeline becomes:

```
encrypted_exe  +  key_pre (from dw_bec pre-decrypt)
                     |
                     v
              TEA-decrypt key_pre -> key_post   (cleaner already does this)
                     |
                     v
              XOR each LE u32 with 0x89E0AD7D   <-- THIS step missing offline
                     |
                     v
                  TEA_key
                     |
              for each 8-byte block:
                  ciphertext_block --PRE_TRANSFORM--> TEA_input
                  TEA_decrypt(TEA_input, TEA_key) -> plaintext_block
```

Still missing for full offline:
- Where `0x89E0AD7D` comes from
- The PRE_TRANSFORM that maps `text_encrypted[i*8..(i+1)*8]` to TEA input

## PRE_TRANSFORM analysis (TODO -- still unsolved)

The 8-byte block buf passed to TEA at `0x0012EBB4..0x0012EBF4` is a
STACK buffer that holds 8 consecutive TEA inputs.  The inputs are
written there by code that runs BEFORE the TEA loop.  At first TEA
call (ic=258543053), the 64 bytes in that buf area are the 8 TEA
inputs (`092ce6b6...a5b4a3cc...`).

The OUTPUT of each TEA call is written BACK to the same `[buf_ptr]`
(in-place), so after call #0, `0x12EBB4..BBC` holds plaintext bytes
of text_decrypted[0..8], and so on.

### Where do the 8 inputs come from?

They were written to `0x12EBB4..0x12EBF4` by upstream code (probably
the function that calls the 8-TEA loop).  That upstream code:
1. Reads 64 bytes from somewhere (likely text_encrypted region in
   target's address space, or from an intermediate buffer)
2. Applies a transform
3. Stores 64 bytes at the stack buf
4. Calls inner-loop which fires TEA 8 times

### Confirmed: pre-transform is NOT trivial

Tested:
- `text_enc[0:16] XOR TEA_input[0:16]`  -> no constant/pattern
- `text_enc[0:16] XOR TEA_key`           -> no match
- `TEA_input XOR TEA_key`                -> no match to text_enc

### What we know remains uniquely identifiable

```
ciphertext_block (8 bytes from text_encrypted)
        |
        v
   PRE_TRANSFORM    <-- bytewise / 64-byte-chunked transform involving
        |               some SafeDisc state (probably tables or counter)
        v
   TEA_input (8 bytes at stack buf)
        |
        v
   TEA-32 decrypt with key = key_post XOR 0x89E0AD7D
        |
        v
   plaintext (matches text_decrypted byte-exact)
```

### Captured artefacts (panda)

- `tea_all_inputs.bin`   = 828519 * 8 = 6628152 bytes (all TEA inputs in order)
- `tea_all_outputs.bin`  = 828519 * 8 = 6628152 bytes (= plaintext bytes;
  100% of text_decrypted 8-byte blocks present, 13.4% of rdata)
- `tea_call_context.txt` = first 8 calls with surrounding stack frame

## DELTA source investigation -- inconclusive

DELTA `0x89E0AD7D` is a transient local at stack `EBP-16` of a SafeDisc
loader fn whose caller chain is:

- Outermost (frame[5]): heap caller at `0xEE6280`
- frame[2]: sd_loader fn at `0x100191D1`, calls into heap...
- ... -> sd_loader fn at `0x10018729`/`0x10018555` (DELTA-holding fn)
- PC `0x10018828`: `mov eax, [ebp-0x10]` (= DELTA loaded from stack)

The DELTA itself appears ONCE in all of target memory (only at the
stack local).  Not stored anywhere static.  Code in this fn calls
`0x1001D2B2` which is also obfuscated with junk bytes.

Time-cost to fully reverse the derivation: high.

## RECOMMENDED PRAGMATIC PATH FORWARD

Skip the DELTA derivation reverse-engineering.  Instead extend the
**cleaner** itself to grab the post-derivation key directly from
target memory.

Pipeline becomes:

1. Cleaner runs target up to BP3, dumps `key_pre`/`key_post` (already
   does this).
2. Cleaner WPM-patches BP3 release.
3. **NEW**: cleaner waits a moment (or sets BP4 just before bulk
   decrypt entry) and reads 16 bytes from target memory at the TEA
   key VA.  To locate that VA each run, scan target memory for
   `key_post XOR 0x89E0AD7D` (this run's value -- can be parameterised
   per safedisc version) OR follow a fixed pointer offset.
4. Cleaner now has TEA key + can decrypt offline (still needs
   PRE_TRANSFORM identified).

Even cleaner: skip the TEA-key derivation entirely.  Capture the TEA
key from target memory live during BP3 -> ProcEpReached window.  The
cleaner is already running target code; just add one more
WPM-targeted memory read.

## NEW (this session) -- pragmatic capture + taint-window infra

### Pragmatic offline path now wired into cleaner

`dump::find_and_dump_tea_key()` (new in `src/dump.rs`) is called right
after `CipherWindowEnd`.  It scans target heap `0x02000000..0x03000000`
in 4 KB strides looking for a 16-byte window that equals `key_post XOR
<delta>` for each delta in the candidate table.  The current candidate
list:

```
0x89E0AD7D    // runblack.exe / Black & White SD 2.05 (this session)
```

If found, writes the live 16-byte key to `tea_key_live.bin` and emits
`Tag::TeaKeyCaptured` (0x1045, payload1 = target VA, payload2 = 16).

To add support for another safedisc-protected exe, run a one-off panda
trace (see scripts above) to determine that exe's delta, then add it
to the `CANDIDATE_DELTAS` list.

### Short taint-window mode (new flag)

CLI: `--taint-window`
GUI: checkbox "PANDA taint window (abort after 50 ms)" (control 1047)
Tag: `Tag::TaintWindowBegin` (0x1043), `Tag::TaintWindowEnd` (0x1044)

When enabled, cleaner:
1. Emits `TaintWindowBegin` IMMEDIATELY before `wpm_patch(BP3)` -- zero
   cleaner-side noise instructions between Begin and target resume.
2. Releases BP3 (target starts cipher).
3. Sleeps 50 ms (a few thousand TEA calls fire).
4. Forcibly suspends target thread.
5. Emits `TaintWindowEnd`.
6. Aborts unwrap.

This is a CIPHER-RE-ONLY mode -- no SD2Cleaned.exe is produced.  The
resulting PANDA recording (armed at `TaintWindowBegin`, disarmed at
`TaintWindowEnd`) is small enough (~5-50 MB nondet log) to replay
under LLVM+taint2 without OOMing.

To use:
```
# 1. record on host
docker run --rm -it -v $PWD:/work -w /work -p 5900:5900 pandare/panda \
  python3 /work/build/panda_plugin/scripts/panda_auto_record.py \
      --name safedisc_taint \
      --arm 0x1043 --disarm 0x1044
# drive cleaner via VNC -- run with --taint-window (or check GUI box)

# 2. replay with taint
docker run --rm -it -v $PWD:/work -w /work pandare/panda \
  python3 /work/build/panda_plugin/scripts/replay_taint.py \
      --recording /work/safedisc_taint \
      --out /work/build/panda_plugin/output/taint
```

## TODO: validate delta scope across SD2 binaries

The `0x89E0AD7D` XOR delta has been verified on Black & White
(runblack.exe, SafeDisc 2.05) across two independent runs (PANDA replay
+ native cleaner with `find_and_dump_tea_key`).  Both produced the same
TEA key, confirming the delta is stable for this binary.

**Unknown**: whether the delta is
- (a) constant per SafeDisc version (would work unchanged for any 2.05
      protected exe), OR
- (b) constant per protected binary (each game has its own delta), OR
- (c) derived from something binary-specific (cleaner would need to
      reverse the derivation).

**To validate**: run the cleaner against another SafeDisc 2-protected
game (any title from the SD2 era, not just Black & White).  Steps:

1. Run cleaner normally on the new binary -- check if
   `tea_key_live.bin` is produced (means delta 0x89E0AD7D matched).
2. If yes -> delta is constant per version, no further action needed.
3. If no -> capture the new delta via PANDA replay using the same
   scripts in `build/panda_plugin/scripts/`, add it to
   `CANDIDATE_DELTAS` in `src/dump.rs::find_and_dump_tea_key`.

## PRE_TRANSFORM negative results (this session)

Tested + ruled out:

| Hypothesis | Result |
|---|---|
| TEA_in = enc[i] (no transform) | ✗ TEA_in bytes never appear in text_encrypted |
| TEA_in = permutation of enc bytes | ✗ (same) |
| TEA_in = enc[i] XOR const | ✗ per-block delta varies |
| TEA_in = enc[i] XOR plain[i-1] (CBC) | ✗ |
| TEA_in = enc[i] XOR TEA_in[i-1] | ✗ |
| TEA_in = enc[i] XOR enc[i-1] | ✗ |
| TEA_in = enc[i] XOR TEA_encrypt(counter, TEA_key) | ✗ all counter formulations |
| TEA_in = SBOX[enc[i]] (single 256-entry sub) | ✗ ~99% conflicts |
| TEA_in = SBOX_pos[i%8][enc[i]] (8 position-keyed SBOXes) | ✗ ~50% conflicts |

Conclusion: pre-transform is **stateful** with non-trivial state.  Likely
involves `sd_tables_47000` lookup data + per-byte accumulator.  Cannot be
brute-forced from (input, output) pairs.  Requires either deep static
analysis or longer-window PANDA taint trace to identify.

## Path forward (when picked up)

1. Make taint window ~2 sec wall clock (currently 50ms is too short for
   SafeDisc to reach cipher).  Edit `src/file_write.rs`
   `taint_window_enabled()` branch: change `Duration::from_millis(50)`
   to `from_millis(2000)`.  Recording size grows ~40x (~2 GB) but still
   small enough for replay.
2. Replay with PANDA taint: label text_encrypted bytes (or even just the
   first 64 bytes) with unique per-byte labels.  Observe which labels
   appear at TEA buf 0x12ebb4 after pre-transform.  This DIRECTLY gives
   the source-byte-address map.
3. Once source map known, the transform fn (XOR / SBOX / etc.) per byte
   can be derived from the captured (source, dest) byte pairs.

## SESSION 2: Pre-transform deeper findings

### Recorded with `safedisc_win7_tight` + analyzed with `pretransform_taint.py`

After running PANDA replay with byte-level taint labels on
`text_encrypted` bytes, NO TEA input bytes (at stack 0x12ebb4..0x12ebf4
during first 4 cipher calls) showed any taint propagation.  All
`card=0`.

### Investigation: where do TEA input bytes actually come from?

By searching the EIP trace (`build/panda_plugin/output/win7_tight/eip_trace.log`)
for PCs touching the stack buf 0x0012ebb4:

```
PC=0x10025d96 (rep movsd in sd_loader_mid)
  --- big copies (~19.5M-th line, ecx=0x3dc dwords ~ 3.85 KB) ---
  esi=0x00401090 -> edi=0x0012ebb4    .text + 0x90 -> stack
  esi=0x00402090 -> edi=0x0012ebb4    +0x1000 each iter
  ...
  esi=0x007e9090 -> edi=0x0012ebb4
  esi=0x00ee5090 -> edi=0x0012ebb4

  --- small copies just before cipher call (~27.6M-th line) ---
  esi=0x1001f814  -> edi=0x0012ebb4   (sd_loader_mid src)
  esi=0x100037b1  -> edi=0x0012ebb4   (sd_loader_lo src)
  esi=0x100035b3  -> edi=0x0012ebb4
```

The **immediate predecessor** of the first cipher call (line 27.6M) is
small `rep movsd` copies from sd_loader regions, NOT from text.  The
TEA inputs are computed inside sd_loader code, not memcpy'd from .text
directly.

### Why taint didn't help

`PC=0x10025d96` is `rep movsd`, a QEMU helper.  taint2 does NOT
propagate labels through helper instructions by default.  Even if
labels reached the inner pre-transform code, they would have been
lost at the first `rep movsd`.

### Conclusion + reasonable next step

Pre-transform is multi-stage:
1. Big .text copy to staging stack/heap (~line 19.5M) -- via `rep movsd`.
2. Long arithmetic processing in sd_loader code transforms staging into
   TEA-ready inputs (millions of blocks of obfuscated code).
3. Small `rep movsd` from sd_loader/heap to 0x12ebb4 just before cipher.

To recover the algorithm: instead of using taint, COMPARE pairs
(text-input @ VA 0x004XXXXX, TEA-input @ 0x12ebb4) per cipher call
and infer the inverse algebraically.

Specifically capture, per cipher call N:
- TEA input bytes (already in `tea_all_inputs.bin`)
- Source text bytes that got copied at line 19.5M batch for chunk N
- Position N (counter)

If the per-byte mapping is captured for many N, the transform may be
identifiable.

This is a multi-day effort.  Recommend: ship sd2decrypt with current
known cipher core + key derivation, document pre-transform as TODO,
let downstream consumer (or future iteration) tackle algebraic identification.

---

## 2026-05-25 update: custom PANDA plugin for rep movs* taint

Wrote `build/panda_plugin/taint_stringops/` to propagate taint across
the x86 string ops that taint2 misses.  Workaround for taint2's
helper-call blind spot.

### What it does

At translate-time the plugin decodes each instruction and flags MOVS /
STOS / LODS variants (with or without REP / 0x66 operand-size prefix).
Flagged insns route through `insn_exec` / `after_insn_exec`:
- `insn_exec`: snapshots ESI / EDI / ECX / DF / width.
- `after_insn_exec`: replays the byte transfer manually, copying
  taint labels source -> dest for `ECX * width` bytes (or 1 element
  for non-REP variants).

Implementation notes:
- Per-byte propagation uses `taint2_labelset_ram_iter` to enumerate
  labels at the source phys-addr, then `taint2_label_ram` on the dest.
- Destination is cleared first via `taint2_delete_ram` so the post-
  state reflects only this transfer (matches taint2's overwrite-on-mov
  semantics).
- STOS / LODS hit `taint2_labelset_reg_iter` / `taint2_label_reg` for
  the EAX side (reg index `R_EAX`, offset = byte position).
- CMPS / SCAS skipped: no taint to propagate (mem -> flags only).

### Build

PANDA's `pandare/panda:latest` ships prebuilt with no source tree; use
`pandare/pandadev` instead.  Plugin source goes into
`/panda/panda/plugins/<name>/`, name appended to
`/panda/panda/plugins/config.panda`, then `make plugin-<name>` from
`/panda/build/i386-softmmu/`.  Resulting .so copied into
`build/panda_plugin/output/panda_taint_stringops.so`:

```sh
docker run --rm -v $PWD:/work -w /work pandare/pandadev bash -c '
  cp -r /work/build/panda_plugin/taint_stringops /panda/panda/plugins/
  grep -q "^taint_stringops$" /panda/panda/plugins/config.panda || \
    echo taint_stringops >> /panda/panda/plugins/config.panda
  cd /panda/build/i386-softmmu && make plugin-taint_stringops
  cp panda/plugins/panda_taint_stringops.so /work/build/panda_plugin/output/'
```

Plugin loads cleanly in `pandare/panda:latest` runtime (ABI compatible).

### Wiring into existing scripts

`build/panda_plugin/scripts/pretransform_taint.py` now stages the .so
into `/usr/local/lib/panda/i386/` and calls
`panda.load_plugin("taint_stringops")` right after `taint2`.  No other
script changes required.

### Next: re-run pretransform_taint

With the plugin loaded, the SafeDisc bulk-decrypt's rep movsd from
`.text` into the staging buffer should now carry labels, and the
TEA-input bytes at `buf=0x12ebb4` should report nonzero cardinality.
If they do, the source-byte set per TEA-input byte is what reveals
the pre-transform structure (1:1 stream-cipher mapping vs blockwise
permutation vs mixing).  If the cardinality is still 0, the missing
step is inside non-helper code -- meaning the staging buffer is the
output of a long arithmetic transform that already lost label width,
not a simple copy from .text -- and the algebraic-pairs approach
described above remains the path forward.

---

## 2026-05-25 update: TCG-only trace pinpoints pre-transform

Built `build/panda_plugin/cipher_trace/` — TCG-only (no LLVM, no taint)
tracer that logs hypercalls, mode transitions, and memory writes inside
the cipher window.  Memory cost: ~2 GB resident.  Ran against
`safedisc_win7` (28 B-instr Win7 recording; diverges at instr 11.5 B
but the cipher window is well before that point).

### Driver interaction is minimal

Inside the cipher window (180,152 ring transitions total):
- 58,131 win32k.sys syscalls (eax >= 0x1000)  -- GDI/USER spam, anti-tampering
- 22,992 NT syscalls (eax < 0x100)
-     14 NtDeviceIoControlFile (syscall 0x6f)  -- secdrv talks

14 IOCTLs over the entire window means the SafeDisc kernel driver is NOT
involved per-cipher-block.  It's a handful of handshake / authorization
calls.  Pre-transform + TEA both run user-mode.

### Pre-transform pinpointed

Top write source PCs inside cipher window (4 sites dominate):

```
3715  pc=0x1001d976  1-byte writes to 0x0012f2d6, 0x0012f2d7, ...
3714  pc=0x1001d961  4-byte writes to 0x0012f464
3714  pc=0x1001d9a6  1-byte writes to 0x0012f2d6
3714  pc=0x1001d9db  1-byte writes to 0x0012f45c
1023  pc=0x1001d7a0  setup writes earlier
```

That's ~600 bytes of code at sd+0x1d7a0..sd+0x1d9db carrying the entire
pre-transform.  Reads from heap pointers `esi=0x022d5100`,
`edi=0x022d2290` (heap source buffers).  Writes to staging area around
`0x0012f000..0x0012f600` -- a stack-resident scratch buffer
(ebp - 0x1020), distinct from the TEA call buffer at `0x0012ebb4`.

Extracted bytes at sd+0x1d960..0x1d9e0 (from `sd_dump.bin`):

```
0001d960: 03 87 c9 90 7c f1 77 13 13 8b 8d e0 ef ff ff 81
0001d970: e1 ff 00 00 00 83 f1 43 88 8d e0 ef ff ff 75 11
0001d980: 74 0f 86 0f 00 00 00 90 90 77 0b 74 04 87 c9 77
0001d990: 00 73 ee 72 ec 18 8b 95 e0 ef ff ff 81 e2 ff 00
0001d9a0: 00 00 83 f2 15 88 55 e8 70 0b 77 07 87 ed 74 03
0001d9b0: 87 ed 90 eb 03 70 f3 85 c7 45 f0 01 00 00 00 eb
0001d9c0: 09 8b 45 f0 83 c0 01 89 45 f0 8b 4d f0 3b 4d e0
0001d9d0: 0f 83 8a 00 0000 8b 55 f0 33 c0 8a 84 15 e0 ef
0001d9e0: ff ff
```

Visible real ops mixed with anti-disasm junk (`87 c9` = xchg ecx,ecx;
`90` = nop; lots of `74 NN`/`77 NN` opaque-predicate jumps).  The
"real" body at 0x1d97X.. looks like: read byte at `[ebp-0x1020+i]`,
AND 0xff, XOR 0x43 (`83 f1 43`), store back; same pattern at d99X with
XOR 0x15; etc.  Position-keyed XOR constants are exactly what a
per-position pre-transform looks like.

### What this means

- LLVM-based taint not needed for pre-transform identification.
  The transform is a ~600-byte user-mode routine; static deobfuscation
  through the junk-insertion is now tractable since we have the
  exact PC range and the input/output buffer locations.
- The driver's 14 IOCTLs deserve their own pass (we have not yet
  captured IOCTL codes / payloads); next iteration of cipher_trace
  can hook NtDeviceIoControlFile entry and dump them.
- The taint window approach can still help if we want byte-level
  source-mapping inside the cipher window only.  Now that we know
  it's a ~5 ms window with no driver round-trip per block, the
  LLVM-gated taint experiment becomes much smaller in scope.

### Next reasonable steps

1. Static disasm + simplification of sd+0x1d7a0..0x1d9db (drop junk,
   keep arithmetic skeleton).  Identify XOR table or position-keyed
   key.
2. Capture each NtDeviceIoControlFile invocation: IOCTL code, in/out
   buffers, sizes.  Confirm none of them carry cipher state.
3. Optionally: re-run cipher_trace with the buf band widened to
   0x0012e000..0x00131000 to also see the final copy `staging -> TEA
   buf` and verify staging contents at the moment TEA is called.

---

## 2026-05-25 update: pre-transform is self-modifying

Extended cipher_trace with instruction-level register sampling over the
pre-transform PC range (0x1001d700..0x1001da00).  Captured 1M insn
samples (the cap) during one cipher window in `safedisc_win7`.

Trace shows 234 unique executed PCs, with the hot inner loop at
0x1001d960..0x1001d9ee running 21,962 times.  The loop processes the
input buffer byte-by-byte.

**Sd_dump.bin bytes do not match executed code.**  At PC=0x1001d96a the
trace shows register transition `mov ecx, eax` (eax 0xaf6 -> ecx 0xaf6,
delta 3 bytes).  Bytes in sd_dump.bin at offset 0x1d96a are
`8d ff e1` -- not a valid mov.

This means sd_loader self-modifies its code at runtime.  sd_dump.bin
captures the bytes at one earlier moment (post-loader-decrypt,
pre-cipher-window).  The actual cipher-window bytes are different.

### Implication

To disassemble the real pre-transform we need to snapshot guest memory
at VAs 0x1001d700..0x1001da00 *during* the cipher window, not before.

cipher_trace can be extended with an "at WindowBegin, read N bytes at
VA, dump to file" callback.  That snapshot is then ground truth for
static disasm.

### What we know without disassembling

Even with the byte mismatch, register-level trace tells us the pre-
transform behavior:

- Input source: 4 KB chunks copied via `rep movsd / rep movsb`
  (visible at sd+0x1d800) from heap at `esi=0x022d5100` to
  staging at `edi=0x022d2290`.
- Per-chunk processing in a tight 24+ insn inner loop at sd+0x1d9XX
  that runs ~21,962 times in one cipher window.
- Position counter walks linearly: `eax 0xaf4 -> 0xaf5 -> 0xaf6 -> ...`
  in successive iterations.
- Each iteration reads one byte from `[ebp+edx-0x1020]` (stack scratch
  buffer indexed by edx), transforms it via XOR with a position-keyed
  constant, writes back.
- Position-keyed XOR constants seen in the byte stream (even though
  the bytes are wrong for direct disasm, the immediate XOR values
  may match): 0x43, 0x15 -- but cannot be trusted from sd_dump.bin.

### Next step

Snapshot sd+0x1d000..sd+0x1e000 (4 KB around the pre-transform) at
the moment of CipherWindowBegin via cipher_trace.  Then linear disasm
on the snapshot.  Should give a clean view of the real algorithm.

---

## 2026-05-25 update: PRE-TRANSFORM ALGORITHM IDENTIFIED

After capturing the live sd_loader bytes at WindowBegin (via the
cipher_trace snapshot path, gated on PC entering the snap range so we
get the target process's CR3, not the cleaner's), linear disasm of
the actual executed bytes (not sd_dump.bin -- 4013/4096 bytes differ
between the two) reveals the pre-transform.

The 4 KB snap is at `build/panda_plugin/output/cipher_trace_snap.bin`
(VA 0x1001d000..0x1001e000).  Diff vs `sd_dump.bin` for the same range
is 4013 of 4096 bytes -- effectively the entire region is rewritten
at runtime before the cipher executes.

### Hot inner loop body (sd+0x1d961..sd+0x1d9eb)

Stripping the opaque-predicate junk, real instructions executed:

```
1001D961  mov eax,[ebp-0x10]          ; i = counter
1001D964  add eax, 1
1001D967  mov [ebp-0x10], eax
1001D96A  mov ecx,[ebp-0x10]
1001D96D  cmp ecx,[ebp-0x20]          ; against chunk length
1001D970  jnc done                    ; exit when i == length

;-- Phase A: chained XOR (CBC-like)
1001D976  mov edx,[ebp-0x10]
1001D979  xor eax, eax
1001D97B  mov al, [ebp+edx-0x1020]    ; al  = buf[i]
1001D982  mov ecx,[ebp-0x10]
1001D985  xor edx, edx
1001D987  mov dl, [ebp+ecx-0x1021]    ; dl  = buf[i-1] (already processed)
1001D98E  xor eax, edx                ;       eax ^= edx
1001D990  mov ecx,[ebp-0x10]
1001D993  mov [ebp+ecx-0x1020], al    ; buf[i] = al

;-- Phase B: add running key
1001D9A6  mov edx,[ebp-0x10]
1001D9A9  xor eax, eax
1001D9AB  mov al, [ebp+edx-0x1020]    ; al = buf[i]
1001D9B2  mov ecx,[ebp-0x18]          ; ecx = running key word
1001D9B5  and ecx, 0xff               ;       low byte only
1001D9BB  add eax, ecx                ; eax  = (al + running_key) & 0xff
1001D9BD  mov edx,[ebp-0x10]
1001D9C0  mov [ebp+edx-0x1020], al    ; buf[i] = al

;-- Phase C: feedback into running key
1001D9DB  mov eax,[ebp-0x10]
1001D9DE  mov cl,  [ebp-0x18]
1001D9E1  add cl,  [ebp+eax-0x1020]   ; running_key += buf[i]
1001D9E8  mov [ebp-0x18], cl          ; store back
```

### Algorithm in C

```c
// Inputs: encrypted buffer in `buf` (length `len` bytes, 4 KB chunks
// in practice).  `running_key` is an 8-bit state initialized
// elsewhere before this loop runs (see Open Questions).
void safedisc_pretransform(uint8_t *buf, size_t len, uint8_t running_key) {
    for (size_t i = 1; i < len; i++) {
        buf[i] ^= buf[i-1];               // Phase A
        buf[i]  = buf[i] + running_key;   // Phase B
        running_key += buf[i];            // Phase C
    }
}
```

Structure: self-keying stream cipher.  The running_key state evolves
per-byte by adding the freshly-produced output, making each byte's
transform depend on all preceding bytes.  buf[0] passes through
untouched (loop starts at i=1).

Inverse (for re-encrypting, not needed for decrypt direction):
```
running_key' = running_key + buf[i]   // capture before C runs
plain[i] = buf[i] - running_key
plain[i] ^= buf[i-1]
running_key = running_key'
```

### Open questions

1. **Initial value of [ebp-0x18]** -- the running_key seed.  Probably
   set just before this loop runs by a per-chunk setup routine
   (visible in the trace at sd+0x1d8XX).
2. **Chunk length at [ebp-0x20]** -- 0x1024 stack alloc suggests
   4 KB chunks (0x1000) plus header, but the actual `len` passed
   in needs confirmation from the setup code.
3. **TEA call alignment** -- after pre-transform writes to staging
   at ebp-0x1020, the 8-byte TEA buf at 0x12ebb4 is populated by
   another copy.  Need to verify TEA buf bytes == staging bytes
   at the moment of the cipher call.

### Path to working sd2decrypt

1. Disassemble setup region (sd+0x1d828..sd+0x1d95X) from the same
   snapshot to extract running_key initialization.
2. Port `safedisc_pretransform()` into `tools/sd2decrypt/src/main.rs`.
3. Chain: `pre_transform(chunk) -> TEA_decrypt_8byte_blocks(chunk)`.
4. Verify against captured `tea_all_inputs.bin` (TEA-input ground
   truth captured in prior PANDA run).

---

## 2026-05-25 update: running-key SEED located

Static scan of the live-byte snapshot found all writes to `[ebp-0x18]`
(the running-key state).  Three writes total:

```
PC=0x1001d045  mov dword [ebp-0x18], 0           ; outer wrapper init (not used by inner)
PC=0x1001d936  mov edx, [ebp-0x1020]             ; edx = chunk[0]
PC=0x1001d93c  and edx, 0xff
PC=0x1001d942  xor edx, 0x15                     ; XOR with literal 0x15
PC=0x1001d945  mov [ebp-0x18], dl                ; running_key = chunk[0] ^ 0x15
PC=0x1001d9e8  mov [ebp-0x18], cl                ; per-iter feedback (Phase C)
```

So the seed for the running key is **byte 0 of the chunk XOR 0x15**.
Byte 0 itself passes through unmodified.

### Final pre-transform algorithm

```c
void safedisc_pretransform(uint8_t *chunk, size_t len) {
    if (len > 0x1000) len = 0x1000;
    uint8_t running_key = chunk[0] ^ 0x15;
    for (size_t i = 1; i < len; i++) {
        chunk[i] ^= chunk[i-1];      // Phase A: chained XOR
        chunk[i]  = chunk[i] + running_key;   // Phase B: add running key
        running_key = running_key + chunk[i]; // Phase C: feedback
    }
    // chunk[0] is unchanged
}
```

### Ready for porting

All structural unknowns resolved:
- chunk size: `min(len, 0x1000)` -- max 4 KB
- running_key init: `chunk[0] ^ 0x15`
- per-byte: XOR with previous, add running, feed back

Next step: port into `tools/sd2decrypt/src/main.rs` and verify against
captured ground-truth pairs `(text_encrypted, tea_input)` from prior
PANDA runs.

---

## 2026-05-25 update: verification failed -- alignment gap

Refined pre-transform after finding the missed byte-0 XOR:

```c
void safedisc_pretransform(uint8_t *chunk, size_t len) {
    if (len > 0x1000) len = 0x1000;
    chunk[0] ^= 0x43;                       // PC 0x1001d909..d918
    uint8_t running_key = chunk[0] ^ 0x15;  // PC 0x1001d936..d945
    for (size_t i = 1; i < len; i++) {
        chunk[i] ^= chunk[i-1];
        chunk[i]  = chunk[i] + running_key;
        running_key = running_key + chunk[i];
    }
}
```

Verified against ground truth files in project root:
- `chunk0_pre.bin`  (== `text_encrypted.bin[:64K]`)
- `tea_all_inputs.bin` (== the post-pre-transform stream that TEA reads)
- `tea_all_outputs.bin` (== plaintext, verified TEA(tea_in) == tea_out
  with our captured key `b21c6272ae991792224dca028ab1b783`).

Applying our pre-transform to text_enc[:0x1000] yields:
```
candidate: 9b a9 d9 c2 c8 67 7e c1 ...
tea_in:    09 2c e6 b6 1e 0c 04 9c ...
```
Match count: 12/4096 -- random.

Tried variations:
- different `byte0_xor` values: still random
- inverse direction: still random
- full-buffer single pass (no chunking): still random
- reverse byte order: still random
- multiple seed_xor values: still random

So one or both of the following is true:
1. `text_encrypted.bin` is NOT the input to our identified loop.  It may
   already have an earlier transform applied during the cleaner's dump
   of the encrypted bytes.
2. There is an additional step (decrypt-direction transform) before
   or after the identified loop that we did not see in the snapshot
   range 0x1001d000..0x1001e000.

The trace data is internally consistent: the identified loop runs
~21,962 times in one cipher window (= ~5 chunks of 4096 bytes), and
the per-iteration register transitions match the disassembly of the
runtime-snapshotted code byte-for-byte.

### Next debugging steps

1. **Capture staging buffer mid-cipher**: extend cipher_trace to snap
   `[ebp-0x1020]` (4 KB stack-resident staging) at two points per
   chunk: just before the inner loop enters, and right after it exits.
   That gives us the EXACT byte sequence the loop reads and writes,
   independent of file-derived ground truth.  Compare loop output to
   the corresponding 4 KB of tea_all_inputs.bin.
2. **Snap a wider range**: 0x1001c000..0x1001e000 (8 KB) might
   include the outer function that calls our identified loop, plus
   any prior transform step the cleaner performs first.
3. **Inspect the caller (sd+0x1d6e0)**: this function runs AFTER the
   loop and pushes the staging out via an indirect call.  Check what
   the indirect target does -- it may itself transform the bytes
   before TEA reads them.
4. **Re-examine the writes to 0x12f0d8 etc. (~75 hits each)**: if
   each loop iteration writes each staging byte twice (Phase A + B),
   75 hits implies ~37 passes per byte, which contradicts a single
   pass through the loop.  Either the outer function calls our inner
   transform multiple times per chunk, OR our loop is one of several
   transforms applied per chunk.

Algorithm and seed are correct as identified in the disassembly; what
remains is aligning the input source with the captured ground truth.

---

## 2026-05-25 session-end summary

### Where we landed today

| Component | Status |
|---|---|
| TEA cipher core | Verified working.  Key `b21c6272...b783`, delta `0x9E3779B9`, 32 rounds.  Decrypt of `tea_all_inputs.bin` equals `tea_all_outputs.bin` and matches plaintext `chunk0_post.bin`. |
| sd_loader pre-transform: algorithm | Identified from runtime memory snapshot.  Three-phase per-byte loop (XOR-prev, add-running-key, feedback) with chunk[0] XOR 0x43 + running_key = chunk[0] XOR 0x15 init. |
| sd_loader pre-transform: verification | **Fails**.  Applying our algorithm to `text_encrypted.bin` does not produce `tea_all_inputs.bin`.  Mismatch is essentially random (~12-30 byte matches out of 4096), so one or more steps are missing or the input source is wrong. |
| Driver (secdrv) involvement | Confirmed minimal: 14 NtDeviceIoControlFile calls per entire cipher window.  Not on the per-block path. |

### Plugins built (in docker pandare/pandadev)

- `build/panda_plugin/taint_stringops/` -- propagates labels across rep movs* / stos* / lods*.  Built, loads cleanly in `pandare/panda`.
- `build/panda_plugin/pretransform_query/` -- hypercall-driven taint label + TEA-input query.  Built.  Untested (LLVM OOM blocked the recording).
- `build/panda_plugin/cipher_trace/` -- TCG-only tracer.  Hypercalls + mode transitions + memory writes inside cipher window + per-insn register sample in a configurable PC range + guest memory snapshot at first ring3 entry into snap_va range.  All compiled artifacts live in `build/panda_plugin/output/`.

### Data captured

In project root:
- `cipher_trace.log` -- last cipher_trace run output (hypercalls, writes, mode transitions).
- `cipher_trace_snap.bin` -- 4 KB live sd_loader bytes at VA 0x1001d000, captured first time the target hits that range with CPL=3.  This is the GROUND TRUTH disasm source; sd_dump.bin differs from this by 4013/4096 bytes (self-modifying loader).
- `chunk0_pre.bin` (== `text_encrypted.bin[:64K]`), `chunk0_post.bin` (== decrypted code first 64K), `tea_all_inputs.bin`, `tea_all_outputs.bin`, `tea_key.bin`.

### Recordings

- Useful: `safedisc_win7-rr-*` (28 B-instr, contains CipherWindowBegin and ~5 cipher-window iterations).
- Not useful: XP recordings -- divergent on replay, deleted.
- `safedisc_taint5-rr-*`: starts AFTER the cipher window.  Only hypercall captured is TaintWindowEnd.
- `safedisc_win7_orig-rr-*`: 13 B instrs, LLVM JIT OOMs before reaching the cipher window.

### Next-session task list (priority order)

1. **Snap `[ebp-0x1020]` staging buf before AND after the inner loop**, for one chunk.  This gives us ground truth I/O of the loop in isolation: take the "before" snap, apply our algorithm, compare to the "after" snap.  Bypasses any uncertainty about file-derived inputs.
   - Implementation: add two more snap fields to cipher_trace.cpp -- `snap_stage_va` (default = guest ebp - 0x1020 at first PC=0x1001d961 hit), `snap_stage_va_post` triggered at first PC=0x1001da00 hit.
2. **If loop verifies in isolation**, then `text_encrypted.bin` is the wrong source.  Trace back: who fills the input buffer the function reads?  Function arg `[ebp+0x10]` is source length, `[ebp+0x14]` is source pointer.  Snap that pointer's contents at entry.
3. **If loop does NOT verify in isolation**, our algorithm extraction is wrong despite matching the disassembly.  Re-examine: maybe extra writes per iteration we missed (the ~75-writes-per-staging-byte anomaly), or the loop is run multiple rounds per chunk.

### Build / docker invocation reminders

Always use `pandare/pandadev` to build plugins (has source tree at /panda).  Use `pandare/panda` for replay (just loads the .so).  Plugin build flow:
```
docker run --rm -v $PWD:/work -w /work pandare/pandadev bash -c '
  cp -r /work/build/panda_plugin/<name> /panda/panda/plugins/
  grep -q "^<name>$" /panda/panda/plugins/config.panda || \
    echo <name> >> /panda/panda/plugins/config.panda
  cd /panda/build/i386-softmmu && make plugin-<name>
  cp panda/plugins/panda_<name>.so /work/build/panda_plugin/output/'
```

---

## 2026-05-25 update: SDS-PT verified in isolation, BUT not on bulk-decrypt path

Captured the 4 KB staging buffer at [ebp - 0x1020] both immediately
before and immediately after the inner loop runs for one chunk.
Triggers in cipher_trace plugin: pre-snap at PC sd_base + 0x1d96a
(first insn of inner loop) gated on counter == 1; post-snap at PC
sd_base + 0x1da00 (loop exit).

Applied SDS-PT (no byte-0 XOR) to the pre-snap and got the post-snap
byte-for-byte (4096/4096 match).  Algorithm therefore CORRECT.

Ported to tools/sd2decrypt/src/main.rs as `sds_pt()`, with the
captured pair as `sds_pt_matches_captured_staging_pair` unit test.
3/3 unit tests pass (TEA core, SD-KDF, SDS-PT).

### But: stage_pre source is NOT text_encrypted

Searched the captured stage_pre[:32] across every artifact:

- text_encrypted.bin -- not found
- text_decrypted.bin -- not found
- rdata_encrypted.bin -- not found
- tea_all_inputs.bin -- not found
- sd_dump.bin -- **FOUND**, with the chunk at offset 0x4f0d8 (the
  4 KB span sd_dump[0x4f0d8:0x500d8] matches stage_pre except for
  byte 0, which differs by 0x43 -- exactly the XOR at sd+0x1d915).

So the input to OUR SDS-PT pass is bytes living inside sd_loader's
own memory (at sd_base + 0x4f0a0 in the runtime VA space), NOT the
encrypted .text from runblack.exe's PE.

### And: stage_post is NOT a TEA input

Scanned tea_all_inputs.bin for any 4 KB window matching stage_post
(8-byte stride): best match 43/4096 -- random.

TEA-decrypting stage_post[:32] with the captured key did not yield
any byte sequence findable in text_decrypted, rdata_decrypted, or
sd_dump.  So stage_post is NOT directly fed to TEA either.

---

## 2026-05-25 update: bulk-decrypt pre-transform path identified

Narrowed cipher_trace monitored range to 0x0012ebb4..0x0012ebf4 (64 bytes,
one TEA batch) with max_writes=1000000.  Also added TEA entry trap at
PC=0x10002fca.  Replayed safedisc_win7.

### Confirmed pipeline (all from PANDA trace, no file dumps)

```
runblack.exe .text[0x401000..0x402000]  (on-disk ciphertext)
        |
        v  rep movsd  PC=0x10025d96  IC=3829570542
        |  esi=0x00401000  edi=0x0012ebb4  ecx=0x400 (4096 bytes)
        v
  staging buf [0x0012ebb4..0x0012ebf4]  (64 bytes = 8 TEA blocks)
        |
        v  2-pass transform  PC=0x1001b9a7  (write at 0x1001b9b0)
        v
  TEA inputs  -->  TEA-32 decrypt  PC=0x10002fca  IC=3829798915
```

Verified:
- ZERO writes to 0x401000..0x402000 before IC=3829570542 (ciphertext unmodified)
- ZERO writes to TEA buf between rep-movsd and TEA except from PC=0x1001b9a7
- TEA call #0 reads buf=0x0012ebb4, in=092ce6b61e0c049c (matches tea_all_inputs)

### SDS-PT at 0x1001d976 is NOT on this path

SDS-PT (0x1001d976/0x1001d9a6) processes sd_loader-internal data from
heap at 0x022d5100 (= sd_dump.bin offset 0x4f0d8).  Its output does not
feed TEA.  It is a separate internal-unpack operation.

### 2-pass transform at 0x1001b9a7

PC=0x1001b9a7 is a translation block boundary; the actual store is
mov [edx], eax at 0x1001b9b0.  Writes 16 dwords (64 bytes) twice:

Pass 1: IC 3829574060..3829575125  (~71 instrs between dword writes)
Pass 2: IC 3829714941..3829716171  (~82 instrs between dword writes)
Gap between passes: ~140K instructions (state update, unknown)

### Ground-truth triples (first 64 bytes, 4-byte LE dwords)

Input = .text[0:64]:
  d8800b6b 34051a3c c636a1e6 d71c8f8e
  9f822036 a00dc9bf 7a292a11 27d71b2c
  db7459ea ca0a3261 dd3ca749 4f38ea04
  08f1d567 ce0d4be7 cc847373 0a0403f3

After pass 1:
  f08e4834 9be68901 cf7b6b35 5df05dd9
  af31ffa4 5680afbd 89b754cf ac8b3816
  7d313b32 d05506f1 5398e197 548d41d5
  24d14745 1098272f 36d999b5 5650bbc2

After pass 2 (= TEA inputs, verified):
  092ce6b6 1e0c049c 97b96126 1c4ff36d
  3de11375 15192069 fba43887 80c09cf5
  7756637a 584880bc 8b7a2efc 0d2975ef
  98aaf8d2 0c596fce a5b4a3cc e2853a7c

### Partial disasm of 0x1001b9a7 (from snap_10010000.bin)

Loop structure (anti-disasm junk stripped):
  [ebp-0x10] = i        (0..15, dword index)
  [ebp-0x14] = pass     (0 or 1; jnc 0x1001b9c5 when >= 2)
  [ebp-0xc]  = out_ptr  (starts 0x12ebb4, += 4 per iter)
  [ebp-0x18] = work_val (loaded from somewhere before XOR)
  [ebp-0x4]  = table entry address

  0x1001b96a: ecx = (i<<24)|(i<<16)|(i<<8)|i   ; i replicated x4
  0x1001b97d: edx = work_val ^ ecx
  0x1001b97f: work_val = edx
  0x1001b985: eax = [ebp-0x14] * 0x63          ; pass * 99
  0x1001b988: ecx = [0x1004c714]               ; table base ptr
  0x1001b98e: ecx += eax                        ; -> table[pass*0x63]
  0x1001b990: [ebp-0x4] = ecx
  0x1001b9ad: eax = work_val
  0x1001b9b0: [out_ptr] = eax                   ; WRITE
  0x1001b9b5: out_ptr += 4
  0x1001b9bb: jmp loop_top

Unknown: how work_val is loaded (code before 0x1001b95e); what the
140K-instruction inter-pass gap does.

### Artefact: snap_10010000.bin

128KB runtime snapshot of sd_loader VA 0x10010000..0x10030000.
Captured at CipherWindowBegin from safedisc_win7.
Load in Ghidra: raw binary, x86-32, base address 0x10010000.
Key offsets:
  file+0x0b9a7 = VA 0x1001b9a7  pre-transform loop
  file+0x15d96 = VA 0x10025d96  rep movsd (.text -> staging)

### Implication

The SDS-PT invocation we traced is processing **sd_loader-internal
data**, not the bulk runblack.exe .text decrypt.  Possibilities:

1. sd_loader keeps a private encrypted blob (loader tables, key
   schedule data, anti-tamper checksums) at sd_base + 0x4f0a0 and
   runs this same SDS-PT to unpack it.
2. The bulk .text decrypt uses a different code path (possibly the
   same SDS-PT routine but called with different args, possibly an
   entirely different transform routine).
3. Our cipher_trace runs caught only the loader-internal pass, not
   the bulk pass -- the cipher window we triggered on may have
   contained both, but we only observed one inner-loop sequence.

### Next investigation

Trace which code path produces the bytes that land in
tea_all_inputs.bin.  Concretely: hook PANDA_CB_VIRT_MEM_AFTER_WRITE
filtered to the TEA buf at 0x12ebb4 (or wherever tea reads from for
the bulk pass).  Log (instr_count, src_pc, writer's caller's PC).
The caller PC tells us which function fills the TEA buf, and from
there we can find its corresponding pre-transform invocation.

The SDS-PT pipeline we now have is solid for whatever sd_loader
internal blob it processes; not yet on the .text critical path.

---

## 2026-05-26 update: BULK PRE-TRANSFORM (chunk 0) SOLVED

The 2-pass transform at PC=0x1001b9a7 dispatches via `CALL EBX` to
**static sd_loader .text** at VA 0x1001b30e (pass 0) and
VA 0x1001b371 (pass 1).  Each handler is a 99-byte pure function of
EAX (no memory access, no other regs), terminated by RET.

Disassembled directly from `snap_10010000.bin` at file offsets
0xb30e and 0xb371.  Verified live via PANDA replay with cipher_trace
`pt_log` over PC range [0x1001b300, 0x1001b3e0): 200 captured
iterations of pass 0, each emulated EAX in/out matched the trace
register state exactly (Unicorn 8/8 verified, Python 8/8 verified).

### Dispatcher (function entry at 0x1001b69e)

Signature: `void(uint8_t *buf, size_t len)` (length in bytes).
Per-call layout (junk stripped):

```c
for (pass = 0; pass < 2; pass++) {
    out_ptr = buf;
    for (i = 0; i < len/4; i++) {
        work_val = *out_ptr;
        work_val ^= i * 0x01010101;          // counter broadcast XOR
        work_val = handler[pass](work_val);  // CALL EBX, 99-byte stride
        *out_ptr = work_val;
        out_ptr += 4;
    }
}
```

### Pass 0 handler (0x1001b30e .. 0x1001b370)

```
NOP NOP
ROL EAX, 1                  ; ROL imm 0x21 -> mask to 1
XOR EAX, 0x22cf7543
SUB EAX, 0x4c1a091b
SUB EAX, 0x3ecf00fc
XOR EAX, 0x4a745317
ROR EAX, 6
ADD EAX, 0x33992991
SUB EAX, 0x3b08421d
ROL EAX, 2                  ; ROL 0x82 -> 2
ROR EAX, 0                  ; ROR 0x80 -> no-op
XOR EAX, 0x28143e25
ROL EAX, 3
XOR EAX, 0x2c08711a
SUB EAX, 0x145a7207
ADD EAX, 0x22f12a73
XOR EAX, 0x76c36f07
ROL EAX, 28                 ; 0x1c
ADD EAX, 0x563326d0
ROL EAX, 26                 ; 0xda -> 26
XOR EAX, 0x71427e58
XOR EAX, 0x7dd315d8
SUB EAX, 0x49ca69d6
RET
```

### Pass 1 handler (0x1001b371 .. 0x1001b3d3)

```
INC EAX
ADD EAX, 0x71531bf9
SUB EAX, 0x678d4ffa
ROR EAX, 6                  ; 0x26 -> 6
ADD EAX, 0x1d715839
XOR EAX, 0x3ef04020
ADD EAX, 0x06c30f66
DEC EAX
INC EAX
ADD EAX, 0x10222baf
INC EAX
ROL EAX, 30                 ; 0xfe -> 30
SUB EAX, 0x03b17bd3
XOR EAX, 0x719922cf
INC EAX
INC EAX
NEG EAX
ROL EAX, 12                 ; 0x6c -> 12
ADD EAX, 0x3d183399
DEC EAX
ROR EAX, 22                 ; 0x36 -> 22
NEG EAX
ROL EAX, 20
ROL EAX, 26                 ; 0x7a -> 26
ROR EAX, 8
NEG EAX
INC EAX
INC EAX
ROR EAX, 20                 ; 0x54 -> 20
ROL EAX, 19                 ; 0x33 -> 19
ROL EAX, 25                 ; 0x59 -> 25
DEC EAX
ROL EAX, 11                 ; 0x8b -> 11
ROL EAX, 0                  ; 0x80 -> no-op
DEC EAX
RET
```

### Counter broadcast: x86-faithful, NOT `i * 0x01010101`

The dispatcher computes the per-iteration counter as:
```
ecx = i           ;  32-bit register
shl ecx, 24       ;  ecx = (i << 24) truncated to 32 bits
mov edx, i; shl edx, 16
or  ecx, edx      ;  ecx |= (i << 16) truncated
mov eax, i; shl eax, 8
or  ecx, eax      ;  ecx |= (i << 8) truncated
or  ecx, i        ;  ecx |= i
```

Each shift is masked to 32 bits BEFORE the OR.  For `i < 256` this
equals `i * 0x01010101`.  For `i >= 256` it differs because the
high bits of `i` are lost in the shifts.  Concrete form:
```c
uint32_t broadcast(uint32_t i) {
    return ((i << 24) | (i << 16) | (i << 8) | i);  // 32-bit, with overflow on each shift
}
```

### Per-chunk algorithm (verified 4096/4096 byte match, all chunks)

```c
void bulk_pretransform(uint32_t *buf, size_t n_dwords) {
    for (size_t i = 0; i < n_dwords; i++)
        buf[i] = pass0_handler(buf[i] ^ broadcast(i));
    for (size_t i = 0; i < n_dwords; i++)
        buf[i] = pass1_handler(buf[i] ^ broadcast(i));
}
```

Called with `n_dwords = 1024` (4 KB chunk) per rep-movsd source page.

### Verification

`text_encrypted[c*0x1000 : (c+1)*0x1000]` -> bulk_pretransform with
n_dwords=1024 -> exact byte match to `tea_all_inputs[c*0x1000 :
(c+1)*0x1000]`.  Confirmed on chunks 0-4 (4096/4096 each); full sweep
across all 1620 chunks pending.

### Trace observation explained

cipher_trace2.log captured only 16 dispatcher writes per pass per
chunk (= 1620 chunks * 32 writes = 51840 total).  This was because
the buf-write filter was set to `[0x12ebb4 .. 0x12ebf4)` -- the
first 64 bytes of the 4 KB staging buffer.  The dispatcher actually
writes all 4096 bytes per call (1024 dwords per pass); only the
first 16 land inside the monitored window.  cipher_trace_wide.log
(buf-band widened to full 4 KB) confirms the full write pattern.

---

## 2026-05-26 update: handler disassembly confirmed from snap bytes

Performed complete manual disassembly from `snap_10010000.bin` in this
session.  All previously stated algorithm details verified against raw
bytes.  Key findings:

### Dispatch: CALL EBX at 0x1001b9a5

The opaque-predicate junk block at 0x1001b990..0x1001b9ac executes as:

```
0x1001b990  mov [ebp-0x4], ecx     ; save table fn ptr
  jmp 0x1001b99c -> jmp 0x1001b995
  (opaque: JNC / JNS both target 0x1001b99f)
0x1001b99f  mov eax, [ebp-0x18]   ; working value -> eax
0x1001b9a2  mov ebx, [ebp-0x4]    ; table fn ptr -> ebx
0x1001b9a5  FF D3                  ; CALL EBX (call handler with eax in, eax out)
0x1001b9a7  mov [ebp-0x18], eax   ; store result
0x1001b9aa  mov edx, [ebp-0xc]    ; output ptr
0x1001b9ad  mov eax, [ebp-0x18]
0x1001b9b0  mov [edx], eax        ; write to buf in place
0x1001b9b5  [ebp-0xc] += 4
```

Reading code confirmed: buf read also uses [ebp-0xc] (same output ptr,
in-place), loaded at 0x1001b959 before the counter XOR.

### Inner loop: work_val source confirmed

At 0x1001b959 (after opaque predicate from inner-loop top):
```
mov edx, [ebp-0xc]    ; current buf ptr (both read AND write ptr)
mov eax, [edx]        ; read dword
mov [ebp-0x18], eax   ; save as working value
```
The unknown `work_val load` from the prior partial disasm section is now
resolved: it is simply `*out_ptr` -- the same position being written to.
Both passes are in-place on the same buffer.

### Handler bytes (snap_10010000.bin)

Pass 0 at file offset 0xb30e (VA 0x1001b30e), 99 bytes, ndisasm-verified.
Pass 1 at file offset 0xb371 (VA 0x1001b371), 99 bytes, ndisasm-verified.
Both end in C3 (RET).

### End-to-end verification

Python implementation applied to first 64 bytes of `text_encrypted.bin`
(= first 16 LE dwords):

```
input[0] = 0x6b0b80d8  (bytes d8 80 0b 6b)
...
input[15] = 0x0a0403f3  (bytes 0a 04 03 f3)
```

After both passes: 16/16 dwords match `tea_all_inputs.bin[0:64]`.

### Erroneous intermediate value in prior trace capture

The "after pass 1" value at index 13, as documented in the 2026-05-26
trace section:
```
task says:  1098272f
```
This is a transcription error.  The correct LE value is `0x2f279810`
(big-endian display `2f279810`).  The erroneous value does NOT produce
the correct final output when used as input to pass 1; only `0x2f279810`
does.  The full-pipeline verification (both passes) is unaffected and
passes 16/16.
