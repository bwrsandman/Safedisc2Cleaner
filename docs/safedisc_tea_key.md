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
