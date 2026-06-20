# Black & White — SafeDisc protection analysis (runblack.exe)

Analysis of the SafeDisc copy protection on `runblack.exe`, on a Windows 11 host
with no `secdrv.sys`. Three game versions were studied; each ships a different
SafeDisc build with a different `.text` cipher.

| Game | SafeDisc | `.text` cipher | Status |
|------|----------|----------------|--------|
| v1.10 (`BW110/BW/runblack.exe`) | 2.30.033 | SDS-BPT + TEA-32 | Key recovered; offline-decryptable |
| v1.20 (`BW120/runblack.exe`)    | 2.60.052 | SDS-BPT + custom AES-256 (CFB + LCG) | **SOLVED** — universal offline capsule decryptor, full `.text` byte-exact (`SafeDisc_v120_Regenerator.md`) |
| v1.30 (`BW/runblack.exe`, Mar 2003) | 2.80.011 | SDS-BPT + AES-CFB (2.60 family) | Dumped (`SD2cleaned.exe`); SDS-BPT handlers proven identical, no static key (§7) |

Version is read from the `BoG_ *90.0&!!  Yy>` signature at file offset `0xfd4`; the
three LE u32 at sig+0x20 are major/minor/build.

> Note: the `1.30` patch DLL bundle (`dlls/130/runblack.exe`, Jun 2002) is still SafeDisc
> **2.60.052** — identical to v1.20. The actually-installed retail v1.30 image
> (`BW/runblack.exe`, Mar 6 2003) was re-wrapped with SafeDisc **2.80.011**.
> "v1.30" here means that installed 2.80.011 image.

---

## 1. Bypassing the protection (all versions)

SafeDisc requires `secdrv.sys` (kernel driver) + the media (CD) check, and runs
anti-debug/anti-tamper. On Win10/11 `secdrv` is absent. The replacement used is
**SafeDiscShim** (RibShark): a user-mode `drvmgt.dll` delivered via an AppCompat SDB
that emulates the secdrv IOCTLs and neutralises the anti-debug, installed after the
loader's checks.

Constraints:
- The shim applies only to Explorer/shell launches, not to a process the cleaner
  spawns itself (a cleaner-spawned child shows the secdrv "admin" dialog).
- The CD must be in the drive — SafeDisc's media check is separate from secdrv and
  gates the bulk decrypt. Without it, `.text` stays encrypted in memory.
- Running the game free crashes the host (old D3D on Win11), so the decrypted image
  must be captured under suspension, before the game's entry point runs.

## 2. Capturing the decrypted code — crash-safe OEP dump

Implemented in `src/inject.rs::oep_dump` (env `SD2_OEP_DUMP`):

1. Scan-only: the user double-clicks `runblack.exe`; the cleaner watches for the
   process (it relaunches itself, so there are 2 PIDs) and `NtSuspendProcess` each
   instance the instant it appears, freezing it before it can crash.
2. Step under suspension (`NtResumeProcess`/`NtSuspendProcess` bursts: 30 ms through
   the loader, 3 ms near the end) until `.text` is fully decrypted (probe the end of
   the section), still before the OEP.
3. Snapshot decrypted `.text`/`.rdata` → `SD2cleaned.exe` + `text_decrypted.bin`.
4. `TerminateProcess` everything.

This yields the fully decrypted game code for both versions; load `SD2cleaned.exe` in
IDA/Ghidra to read the game code. It is not a runnable no-CD exe (the loader stub, OEP,
and imports are untouched). v1.20 OEP = `0x7ca49f` (from the loader entry's `jmp`).

## 3. v1.10 (SafeDisc 2.30.033)

Cipher per 4 KB chunk: SDS-BPT (per-dword: counter-XOR, `pass0`, counter-XOR, `pass1`;
counter = `(i<<24)|(i<<16)|(i<<8)|i`) then TEA-32 (8-byte blocks, 32 rounds, δ=0x9E3779B9).

The TEA key cannot be derived from plaintext, so it is read from the loader's heap: dump
the suspended loader's memory (`SD2_DUMP_MEM` → `keymem.bin`), then brute-search every
16-byte window `K` for `TEA_decrypt(SDS-BPT(enc_block0), K) == dec_block0`.

TEA key = `40 62 80 63 c3 4b b1 d8 f5 3b 77 f8 31 ff 40 a0` (heap VA ~0x4fdffa0).
Offline `SDS-BPT + TEA(key)` reproduces the runtime dump 100%. Wired into
`tools/sd2decrypt` (`sd2decrypt <in> <out>`) for a no-run offline decrypt.

The SDS-BPT `pass0`/`pass1` constants are identical to the older 2.05 build; only the
TEA key changed. The repo's hardcoded `b2 1c 62 72…` is the 2.05 key, not this one.

## 4. v1.20 (SafeDisc 2.60.052)

2.60 keeps the same SDS-BPT (`pass0`/`pass1` disassembled byte-for-byte identical:
`rol1; xor 0x22cf7543; … xor 0x76c36f07; … sub 0x49ca69d6`; passes 0x63 bytes apart)
but replaces TEA with AES-256:

- AES T-table round in the loader: 4× 256-entry tables (`Te0[0]=0xc66363a5`, Te1/2/3 at
  +0x400/+0x800/+0xc00), byte-extract + XOR + round keys, `cmp ecx,3` rounds loop.
- AES block-encrypt fn at `0x4a8ac50`: ESP-frame, `input[i] ^ roundkey[i]` then Te rounds;
  round keys at `0x4b339d8+`.
- A self-consistent AES-256 key candidate in the decrypt arena:
  `1d19914e 40e47a98 2c023f61 deba0a12 11ca6be9 c4f32ce4 c83406d8 dbad0ab0` (full
  60-word FIPS-197 expansion matched memory). A second, run-varying schedule sits in the
  live context at `0x4b339d8`. See `SafeDisc_Offline_Decryption_Analysis.md`: a later
  scan over both dumps found 0 self-consistent static keys, so neither is a usable static
  `.text` key.

### Decryption pipeline (mapped via `_src/deob.py`)

```
media check (disc ok → status 0xfa)
  → LCG config decrypt    : a 198-byte config blob decrypted byte-wise by an LCG
                            (keystream = state&0xff; state *= mult [0x4b339c4]; out = ks XOR in)
  → AES-256 key derivation: 0x4a8c95a/0x4a8cf37 AES-process 0x20/0x18-byte key material
                            (the .text master key is computed at runtime from the config)
  → SDS-BPT               : the 2.05/2.30 pass0/pass1 keystream generator
  → combine               : XOR a generated keystream into .text
```

The combine is XOR with a keystream, and the keystream (`enc XOR dec`) is available from
the dump. What is not reproduced offline by a *fixed key* is the keystream generation chain
(config → AES-derived key → SDS-BPT → keystream). The master key feeding it is derived at
runtime, which is why no fixed key + standard mode reproduces `enc → dec`.
*(SUPERSEDED 2026-06-19: the generation chain IS reproduced offline — not by a fixed key but by
emulating the real cipher from a captured byte-0 capsule. See the §4 SOLVED banner /
`SafeDisc_v120_Regenerator.md`.)*

Confirmed primitives in the loader:
- LCG byte cipher (`out=ks^in; ks=state&0xff; state*=mult`) — config blobs.
- AES-256 block encrypt (T-tables, round keys @`0x4b339d8`) — key derivation.
- SDS-BPT pass0/pass1 (identical to 2.05/2.30) — keystream generation.

### Full `.text` cipher

Recovered from the captured stack of the live AES round (return addresses → call chain)
and traced with `_src/deob.py`.

Driver `0x4a73bcd` decrypts `.text` in 0x1000 (4 KB) pages:
```
per page:  read encrypted page → 0x4a8f9f0   into a 0x1000 stack buffer
           cipher(buf, len, callback=0x4b0374e) = 0x4a8cf40   [cipher, in place]
           write(ctx=[0x4b33820], dst, len, buf) = 0x4a8fbe0
```

Cipher `0x4a8cf40` — a byte-wise AES-CFB stream cipher. Per output byte:
```
[0x4b339d0]++                                   ; global byte counter
stage1: memops(key material [0x4b33ae8], 0x20)  ; 0x4ac7720 / 0x4ac7390
        0x4a8caf0(buf,0x20)  -> loads 8 dwords as AES round keys @0x4b339d8
        0x4a8ac50(reg=[0x4b33ad8], rk, out)      ; AES round over the 16-byte CFB register
stage2: ... 0x18-byte ... 0x4a8bd10(...)         ; second AES variant
stage3: ... 0x10-byte ... 0x4a8c520(...)         ; third AES variant
0x4ad0870(...,3)                                 ; mix
ks = callback 0x4b0374e(result,4)[0]             ; LCG over the 4-byte result -> 1 keystream byte
out = (*buf) XOR ks                              ; combine
*buf = out ; [0x4b33ad8] = out                   ; CFB feedback (plaintext into AES register)
buf++
```

Primitives (all confirmed in the loader):
- `0x4a8caf0` load-round-keys (buf → `0x4b339d8..`).
- `0x4a8ac50`/`0x4a8bd10`/`0x4a8c520` three AES-round variants (Te-tables + round keys).
- `0x4b0374e` LCG byte transform (`out=(state&0xff)^in; state*=mult [0x4b339c4]`).
- combine = XOR (`xor dl,cl` @ `0x4a8d0a0`).
- feedback = CFB (decrypted byte shifts into `[0x4b33ad8]`), so the keystream has no
  period and no static key/mode reproduces it.
- phase params `[0x4b071d0..e0] = {10,4,4,50000,150000}` — counter thresholds
  (`cmp [0x4b339d0],0xc350/0x249f0`); keystream construction changes after byte 50000/150000.

CFB feedback verified against the live process: at the mid-bulk capture, counter
`[0x4b339d0]` = 2182016 (44.7%), and the live AES register `[0x4b33ad8]` first dword =
`fe d9 2f e8` = the last 4 decrypted bytes `dec[ctr-4..ctr]` = `e8 2f d9 fe` byte-reversed.
The register holds the most-recent decrypted dword.

### Offline regenerator status

**✅ SOLVED 2026-06-19 — UNIVERSAL OFFLINE CAPSULE WORKS (mirror of v1.30).**
`tools/sd_offline_decrypt_260.py` + `BW260/sd260_v120.capsule` (232 KB) decrypt any 2.60.052
`runblack.exe` `.text` **byte-exact, offline, no CD** (verified 16384/16384 on a fresh copy with
the capsule alone). The breakthrough: the cipher `0x1cf40` is **reused** — its first invocations
decrypt the config/key blobs (`len` = 0xe2/0x23/0x173/0xc6), and only a **`len==0x1000`** call is a
`.text` page. Capturing byte-0 at the *first* cipher call grabbed the **config** state (consistent
but wrong for `.text`, which is why every verified input still gave wrong output). The `SD2_SEED`
breakpoint now reads the length arg `[esp+8]`, skips+re-arms non-`0x1000` calls, and snapshots the
first `.text` page → the true `.text` byte-0 state. The full cipher (below) then decrypts correctly.
Capsule = the cipher's touched-page working set snapshotted from the counter=0 state (probe to find
pages, then snapshot from a *fresh* load since the probe advances the counter). Slow (~1.3 KB/s
emulated; full 4.9 MB ≈ 1 hr) but universal and deterministic. Everything below was correct once the
right (`.text`, not config) byte-0 state was used.

**UPDATE 2026-06-18 — the cipher ENGINE is now PROVEN byte-exact by emulation (no
reimplementation needed).** A fresh v1.20 runtime dump was captured (`BW260/`, the watcher
caught pid 9408 at .text-bulk-complete; `keymem*.bin` + `text_decrypted.bin`). In that dump the
loader maps at base `0x4bb0000` (native ImageBase `0x10000000`), an ASLR delta of **`+0x140000`**
over the addresses in this section — established exactly (AES round fn `0x4a8ac50+0x140000 =
0x4bcac50`, first Te0 ref at `+0x84`; SDS-BPT immediates at `0x4c433c4`; end byte-counter anchor).
Driving the REAL cipher `0x4a8cf40+D = 0x4bccf40(buf,len,cb=0x4c4374e)` under Unicorn
(`sd_emu.Sandbox`) from the dump's live state decrypts **byte-exact**: 64/64 and 4096/4096 bytes
regenerated from the 45.3%-counter seed match `text_decrypted.bin`. So emulation handles the 3
AES variants + LCG + C++ RNG + anti-disasm junk for free — no need to reimplement them.
The one missing piece for a *universal* (any-input) capsule is a **counter-0 seed**: v1.20 is one
continuous CFB stream (global counter `[0x4b339d0]`), and the captured seeds are at 45% (coherent)
and 6% (state zeroed/unusable); a clean byte-0 dump needs an injector tweak to dump at counter 0.
**Deliverable shipped for B&W v1.20 specifically:** `BW260/sd_v120_keystream.bin` (the genuine
CFB keystream, sha1 `bf32fe49…`, independently confirmed by the engine) + `tools/sd_decrypt_v120.py`
→ XOR onto any copy of B&W's v1.20 `runblack.exe` = byte-exact `.text`, offline, no CD
(taste-tested 4,880,733/4,880,733 on a fresh copy). For a different 2.60.052 title, capture a
byte-0 seed and run the proven engine.

**UPDATE 2026-06-19 — byte-0 capture BUILT; universal capsule blocked at the RNG object graph.**
Extended the OEP dumper with `SD2_SEED` (inject.rs): it region-scans for the ~df cipher module by
load-time PE-header fields (`ImageBase 0x10000000` + `SizeOfImage 0xcf000` + `TimeDateStamp 0x3c76503b`
— unique among ~7 decoy modules that all share ImageBase 0x10000000), then dumps the loader at every
`.text` byte-counter==0 step, keeping the last → `keymem_seed` at **counter=0, CFB IV=0, key-material
derived** (`…0022367760323677306b3477…`). That capture works. BUT it is **not a usable seed**:
1. At counter==0 the ~df is still **mid-self-decrypt** — its own code is only partly decrypted (cipher
   `@+0x1cf40` OK, but SDS handler `@+0x933c4` is still ciphertext). The `.text` counter stays 0 through
   the entire self-decrypt (self-decrypt is the ~df's *own* code, not `.text`), and the final setup +
   RNG-creation + first byte all happen inside the last <1 ms before counter→1, below Sleep granularity.
2. The per-byte keystream **C++ RNG object** (`ptr @+0xc47b0`) is **null at counter 0** — it is created
   lazily (non-null only ~byte 15508 in observed runs) by the driver/setup, *not* the cipher.
3. **Splice test:** take the fully-decrypted 45% dump (live RNG) and reset counter/IV/key-material to the
   byte-0 values → decrypts **0/64**. The RNG's evolved internal state matters and cannot be reset by
   patching data. Nulling the RNG ptr and calling the cipher hangs (cipher does not self-create it).
Driver (`@+0x3bcd`): `push ebp; mov ebp,esp; mov eax,0x101c; call __chkstk` (4 KB page buffer), mazed,
calls a secdrv-gated `READ`/`WRITE` I/O object (checks `[obj+8]==0x64`) per page. RNG **creator** located:
`mov [0x3f347b0],ecx` near RVA `0x56ec0`. So the universal capsule needs emulating the driver's
RNG-creation+seeding from a fully-decrypted dump (the C++ object graph) — the multi-week effort below.
Assets banked: `BW260/keymem_seed.bin` (byte-0), `keymem_early.bin` (45%, full code + live RNG),
the `SD2_SEED` injector. The proven engine + shipped B&W v1.20 keystream decryptor are unaffected.

A byte-exact offline *reimplementation* was specified but never needed — instead the real cipher
is **emulated** from a captured capsule (SOLVED, see banner at the top of this section). The
analysis below remains accurate for understanding why a static-key reimplementation is hard.
The per-byte round keys
are produced by a C++ object at `[0x4b347b0]` via virtual dispatch
(`vt=[obj]; call [vt+0x10] -> obj2; call [[obj2]+4]`) — an RNG/key-schedule class
hierarchy whose data resolves to the AES T-tables wrapped in C++ objects
(`[obj+0xc]` → array of 16-byte records `{vtable 0x4b08878, table_ptr=0x4ce2ea8+n*0x408,
size=0x400, 0x10}`). Everything is wrapped in anti-disassembly: junk
`call <addr-that-is-just-ret>` thunks (push/pop-balanced no-ops), per-basic-block `jmp`
mazes, and ESP-frames.

A byte-exact regenerator therefore requires reimplementing the 3 AES variants, `0x4a8caf0`,
the LCG `0x4b0374e`, the memops `0x4ac7720`/`0x4ac7390`, and the C++ RNG class (vtables +
concrete virtual methods + per-object state), plus a clean byte-boundary initial state (AES
register IV + key material `[0x4b33ae8]` + round-key seed from the LCG-config + AES
key-derivation stages). It reproduces output already obtainable by dumping the running game
(`SD2cleaned.exe`), so it was not pursued. The structure is fully specified; entry points
above are the starting point.

## 5. Reusable tooling

- `oep_dump` (inject.rs): suspend-on-find, step-to-decryption, mid-bulk snapshot
  (`SD2_DUMP_MEM_EARLY`, fine-step to land mid-decrypt), page-by-page low-256MB dump,
  `log_thread_eips` (full CONTEXT; the non-ntdll thread's EIP pinpoints the live cipher;
  dumps its EIP/ESP/EBX regions).
- `_src/deob.py` — recursive-descent de-obfuscating disassembler: follows real control flow,
  drops the junk-`jmp` maze + filler. Required for reading SafeDisc 2.60 code.
- Key recovery from a dump: scan for a 16/24/32-byte window whose FIPS-197 expansion is
  self-consistent (AES key); for TEA, a known-plaintext window scan.
- Reverting the host: `sdbinst -u SafeDiscShim.sdb` + delete `drvmgt.dll` from System32 and
  SysWOW64. (A 32-bit `drvmgt.dll` must live in SysWOW64.)

## 6. No-CD rebuild (v1.20)

`runblack_nocd.exe` is a clean unpacked, no-CD, no-SafeDisc executable that reaches the
original game entry point. Pipeline:

1. OEP-trap dump (`SD2_UNPACK`, inject.rs): trap `EB FE` at OEP `0x7ca49f` after the loader
   resolves imports, dump the fully-loaded image (`dumpimg.bin`) + `modules.txt`.
2. Import tracer (`_src/imptrace.py`, Unicorn): emulate each SafeDisc import-redirection stub
   through the resolver offline (GDT/FS+TEB for the resolver's SEH; reset resolver globals per
   stub), capturing the import at the `GetProcAddress(hMod,name)` call or the fast-path
   trampoline. 183/184 stubs resolved (1 deep anti-dump VirtualProtect-loop stub
   placeholdered). The real game IAT (`0x8a9000`, 596 imports) has 184 stubs + 413 direct.
3. Rebuild (`_src/rebuild_nocd.py`): resolve the full IAT, group by the IAT's
   null-terminated per-DLL runs, build a fresh `.import` section whose FirstThunks point at
   the game IAT, set EP = OEP rva `0x3ca49f`, make the IAT section writable, zero the checksum
   → `runblack_nocd.exe` (22 DLLs, 596 imports).

Two reconstruction bugs found and fixed via loader-snap diagnosis (`_src/debugload.py`):
1. kernel32→ntdll forwarders: the fast path captured the ntdll target (`RtlAllocateHeap`)
   instead of the kernel32 export the game imports (`HeapAlloc`); mapped back.
2. name truncation at 80 chars cut long C++-mangled exports
   (`?CheckSavedPacketsAvail@LHMPPacketSave@@…`) → loader `STATUS_ENTRYPOINT_NOT_FOUND`;
   raised to 400.

Validation: debug-launch to the OEP breakpoint (debugger hidden via 32-bit WoW64 PEB; loader
snaps on) reaches OEP `0x7ca49f` with 75 DLLs loaded and all imports resolved, SafeDisc loader
bypassed. Running past the OEP runs the game itself (same old-D3D-on-Win11 issue, unrelated to
the unpack).

## 7. v1.30 (SafeDisc 2.80.011) — first look

`BW/runblack.exe` (Mar 6 2003, 9,964,466 bytes) is the installed v1.30 image, re-wrapped with
**SafeDisc 2.80.011** — a build newer than the 2.30.033 (v1.10) and 2.60.052 (v1.20) studied
above. Version u32 triple at sig+0x20 = `02 00 00 00 / 50 00 00 00 / 0b 00 00 00` = 2.80.011.
(The `dlls/130/runblack.exe` in the patch bundle is still 2.60.052; only the installed retail
exe is 2.80.)

### PE layout (static)

```
ImageBase     0x400000
EntryPoint    RVA 0xc4a05e  (VA 0x104a05e)  -> inside stxt371 (the SafeDisc loader)
SizeOfImage   0xc4e000      8 sections
Imports       26 funcs / 22 DLLs (loader's own minimal IAT; the game's real IAT is rebuilt at runtime)

 Section   VA          VSize       RawPtr      RawSize     Flags        role
 .text     0x00001000  0x004acadd  0x00001000  0x004ad000  0x60000020   game code  — ENCRYPTED
 .rdata    0x004ae000  0x00197894  0x004ae000  0x00198000  0x40000040   game rodata — PLAINTEXT
 .data     0x00646000  0x005fafc0  0x00646000  0x00278000  0xc0000040   game data
 .data1    0x00c41000  0x00000b40  0x008be000  0x00001000  0xc0000040   loader data
 SELFMOD   0x00c42000  0x00000bed  0x008bf000  0x00001000  0xc0000040   self-modifying loader code
 .rsrc     0x00c43000  0x0000393e  0x008c0000  0x00004000  0x40000040   resources
 stxt774   0x00c47000  0x000020de  0x008c5000  0x00003000  0xe0000020   SafeDisc loader (rwx)
 stxt371   0x00c4a000  0x0000367a  0x008c8000  0x00004000  0xe0000020   SafeDisc loader + EP (rwx)
```

The `SELFMOD` / `stxt774` / `stxt371` section names are the standard SafeDisc 2.x loader layout
(same family as v1.10/v1.20, just a different per-version offset map). EP is in `stxt371`.

### What is and isn't encrypted on disk (entropy)

- **`.text` — bulk-encrypted across its *entire* 0x4ad000 extent** (entropy 7.93–7.99 in every
  64 KB window, not just a prefix). SafeDisc decrypts this in memory at startup.
- **`.rdata` — plaintext** (entropy 5.0). Printable B&W type strings are directly readable on
  disk: `HBTown`, `Forest`, `Citadel`, `CitadelPart`, `Villager`, `Animal`, `Creature`,
  `MagicLiving`, `LumpOfPoo`, … This is a **change from v1.10/2.30**, where `.rdata` shared the
  `.text` cipher. In 2.80 only the code section is encrypted; read-only data (Info/GThing type
  names, strings, tables) can be read without any decrypt.
- `.data` (3.4), `.rsrc` (4.2), `.data1` (4.7) low-entropy; loader sections `SELFMOD`/`stxt774`/
  `stxt371` 5.9–6.6 (packed loader stubs, partially self-decrypting at runtime).

### Cipher: not statically identifiable (loader is packed)

A whole-file scan for every cipher fingerprint we know found **zero hits**:
TEA delta `0x9E3779B9` / sum `0xC6EF3720`; AES `Te0[0]=0xC66363A5`; AES S-box `63 7c 77 7b …`;
SDS-BPT pass-0 immediates (`0x22CF7543`, `0x4A745317`, `0x76C36F07`, `0x49CA69D6`); SDS-BPT
pass-1 immediates (`0x71531BF9`, `0x719922CF`, `0x3EF04020`). As in 2.60, the loader's cipher
code does not exist in disassemblable form on disk — it self-decrypts during startup — so
**which primitive 2.80 uses (static-key TEA like 2.30, stateful AES-CFB like 2.60, or something
new) cannot be determined statically.** It must be read from a runtime snapshot.

### Runtime dump — DONE (defeated)

Ran the cipher-agnostic capture (`SD2_OEP_DUMP` + `SD2_OEP_SCAN`, user shell-launch under
SafeDiscShim v0.9.0, CD in drive), stepping the suspended loader through the bulk decrypt:

- 4 `runblack.exe` instances spawned; the decrypting one (pid 10804) reached **".text bulk
  decrypt complete" at step 4060**, still suspended before the OEP.
- Captured **`SD2cleaned.exe`** (decrypted `.text` 4,901,597 B / `.rdata` 1,669,268 B),
  plus `text_{encrypted,decrypted,xor}.bin` and 27 MB loader snapshots `keymem{,_early}.bin`.
- Decryption verified real: `.text` entropy 7.99 → **6.41**, 519 valid `push ebp;mov ebp,esp`
  prologues, and `dec[0:8]=8b44240c538b5c24` (the same early CRT function seen in v1.10).
- Live cipher thread caught mid-bulk at **EIP `0x3e1d471`** (loader base ≈ `0x3e1d000`),
  inside the SDS-BPT dispatcher (`EBX`/`EDI` = handler pointers ~`0x3e3a438`).

### Cipher identified: 2.60 AES-CFB family (stateful, no static key)

From the loader snapshots (`keymem_early.bin`, `eipcode_03e1d000.bin`):

- **SDS-BPT pass0 @ VA `0x3e1d133`, pass1 @ `0x3e1d192` — byte-for-byte identical immediates
  to 2.05/2.30/2.60** (`0x22CF7543 … 0x49CA69D6` / `0x71531BF9 … 0x719922CF`). The live EIP sits
  just past them in the dispatcher. **This resolves the "handler universality" open question:
  the 99-byte SDS-BPT handlers are constant across 2.05, 2.30, 2.60 *and* 2.80.**
- **AES Te-tables real and complete** (`Te0[0..3] = c66363a5 f87c7c84 ee777799 f67b7b8d`) at
  `0x3e21208`; AES S-box present. The `0xc6` (198-byte) LCG-config-blob constant from the 2.60
  pipeline appears in the live driver. Same anti-disasm (junk `call <ret>` thunks, `jmp` mazes).
- **TEA params present but as a *data* block** `{δ=0x9E3779B9, 0x20(=32 rounds), 0x80, 0x0a}` at
  `0x3e211e8` — not a code immediate; vestigial / loader-internal, not the bulk cipher.

Two independent proofs that there is **no static key** (so no offline `sd2decrypt` like 2.30):

1. *Heap key scan (assumption-free):* if 2.80 used SDS-BPT+TEA like 2.30, the 16-byte key would
   be heap-resident. A full scan of **both** 27 MB dumps (every 4-aligned window, verified on 2
   blocks) found **no TEA key**. So it is not the 2.30 scheme.
2. *Structural ECB test:* SDS-BPT the encrypted `.text`, group by repeated *plaintext* block.
   The NOP-padding block `9090909090909090` occurs **5605×** but maps back to **2217 distinct**
   pre-transform inputs (16-byte blocks: 1160× → 964 distinct). A static-key ECB block cipher
   (TEA or AES-ECB) forces one input per plaintext block; the spread proves the cipher is
   **stateful/chained (CFB-like)** — the same plaintext-fed feedback as 2.60's AES-CFB.

So 2.80's `.text` cipher is the **2.60 family: SDS-BPT + byte-wise AES-CFB**, stateful and
runtime-seeded — there is no portable static key. As with v1.20, the offline regenerator is
specified-but-redundant; the deliverable is the dumped image. (Full per-byte trace of 2.80's
driver `0x3e1d471` not re-done — the 2.60 map in §4 applies; only the loader base differs.)

### Artifacts + next steps

- Outputs live in `BW/` next to the game: `SD2cleaned.exe` + `text_*.bin` + `keymem*.bin` +
  `eipcode_*.bin`. Load `SD2cleaned.exe` in Ghidra/IDA to read the v1.30 game code (note: its
  `.rdata` was already plaintext on disk).
- Not yet produced: a v1.30 **no-CD rebuild** (`runblack_nocd.exe`). The `SD2_UNPACK` path (§6)
  ports structurally but needs the v1.30 game **OEP** (read the loader-entry `jmp` target from a
  runtime snapshot — the on-disk EP `0x104a05e` is the loader) and a fresh import-table trace.
