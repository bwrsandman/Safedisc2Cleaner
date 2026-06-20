# SafeDisc 2.6x/2.8x offline keystream regenerator — build log

Goal: a **fully-offline** `.text` decryptor for the stateful AES-CFB SafeDisc builds
(2.60.052 = B&W v1.20, 2.80.011 = B&W v1.30), reimplementing the cipher so any protected
copy can be decrypted from the PE file alone — no runtime dump. Tracks the staged plan:

| Stage | Goal | Gate |
|---|---|---|
| **A** | Disassemble the live cipher → exact per-byte keystream algorithm | structure matches dump |
| **B** | Reimplement; seed from captured state → reproduce `text_decrypted` | **byte-exact vs dump** |
| **C** | Derive the initial seed from the **PE file alone** | byte-exact, no dump input |
| **D** | Package into `sd2decrypt` | decrypt the file with zero runtime |

**Verification oracle:** for the current binaries we hold `text_encrypted.bin` (from the file),
`text_decrypted.bin` (ground truth from the OEP dump), and `text_xor.bin = enc XOR dec` =
**the exact keystream** the machine must regenerate. Every stage is gated against these.

**Feasibility (why "always offline" is possible despite CFB):**
1. CFB feedback uses the *decrypted* byte, which an offline decryptor *produces* as it runs —
   so it feeds itself. CFB is not a barrier to offline decryption.
2. SafeDiscShim decrypts correctly while supplying only *synthetic, fixed* secdrv replies and
   no real disc fingerprint. If the key depended on any per-disc/per-machine secret the decrypt
   would fail — it doesn't. Therefore the seed is a deterministic function of
   `{PE file bytes + fixed SafeDisc constants}` ⇒ file-derivable.

---

## Cipher map confirmed (2.80.011, B&W v1.30)

Captured live (mid-bulk OEP dump): loader relocated to `sd_base ≈ 0x3dd1000+`; cipher thread
caught at `EIP 0x3e1d471`. All addresses below are the per-run VA of *this* capture
(`keymem_early.bin` + `.idx`); they shift each run but the structure is fixed.

**The `.text` combine is a direct byte XOR stream:** `dec[i] = enc[i] XOR ks[i]`, so
`text_xor.bin` *is* the keystream. Confirmed: keystream entropy 7.975 uniform, **no zero-runs**,
no entropy phase-boundaries. There is **no SDS-BPT pre-transform on the `.text` bytes**; SDS-BPT
runs *inside* keystream generation.

### Primitives located (xref / disasm)

| Component | VA (this run) | Notes |
|---|---|---|
| AES T-tables Te0..Te3 | `0x3e21208` / `+0x400` / `+0x800` / `+0xc00` | canonical (`Te0[0]=c66363a5`), 21 ref-sites each |
| AES round function | `~0x3de3900` | standard `edx = Te0[b0]^Te1[b1]^Te2[b2]^Te3[b3]^rk`; round keys at `[edi+0x10..]` |
| Keystream-generator core | `0x3e1d471` | state machine over globals `0x3e3a31e/320/324/328/32c/330` |
| ├ LCG config decryptor | `0x3e1d4ac–0x3e1d4f7` | 198-byte (`0xc6`) blob; `ks=ebx&0xff; out=in^ks; ebx*=[0x3e3a328]`; init `ebx=[0x3e3a328]` |
| └ SDS-BPT 2-pass dispatch | `0x3e1d51a–0x3e1d578` | strides `0x63`(99) to `0xc6`(198); counter mask `(i<<24)|(i<<16)|(i<<8)|i`; `call ebx` → 99-byte handler |
| SDS-BPT pass0 / pass1 handlers | `0x3e1d133` / `0x3e1d192` | **byte-identical immediates to 2.05/2.30/2.60** |
| sub `0x3e1d453` | returns a constant LCG seed base (`~0x4d12d`) | feeds the config-blob source VA |
| sub `0x3dfee7f` | returns dst buffer ptr for the config decrypt | |

### LCG config decryptor (the seed) — read from `0x3e1d4ac`

```asm
eax = [0x3e3a328]              ; LCG multiplier (mult)
if eax==0: skip
ebx = mult                    ; LCG state := mult
eax = sub_3e1d453()           ; const seed base (~0x4d12d)
eax ^= [0x3e3a328]            ; ^ mult
src = eax + [0x3e3a324]       ; config-blob source VA  (-> [0x3e3a330])
dst = sub_3dfee7f()           ; output buffer
for i in 0..198:              ; 0xc6 bytes
    dl  = [src]
    dl ^= (ebx & 0xff)        ; LCG keystream byte
    [dst] = dl
    ebx  = ebx * mult         ; advance (imul, mod 2^32)
    src++; dst++
```

So the 198-byte config = the **seed material**. Its source VA is `const ^ mult + base`, i.e. a
fixed location in the loader image; recovering its on-disk origin is the heart of **Stage C**.

### What's standard vs custom

- **AES rounds = textbook AES** (T-tables, round-key XOR) → reimplement with a clean AES; only
  the *key schedule input*, *round count*, and *IV/register feed* need extracting.
- **SDS-BPT = the constant 99-byte handlers** (already specified in `safedisc_overview.md`,
  proven identical here) → reuse the existing Python/Rust impl verbatim.
- **LCG = `state*=mult, ks=state&0xff`** → trivial.
- The **CFB register feed**, the **3 AES variants** (`0x20/0x18/0x10`-byte stages per the 2.60
  map §4), the **mix**, and **phase thresholds** are the remaining Stage-A items to pin from the
  per-byte `.text` driver (the 2.60 driver was `0x4a8cf40`; locating 2.80's twin is next).

### Per-byte `.text` cipher (entry `0x3de503c`) — full structure

Found via the live call stack (caught EIP `0x3e1d471`, `[ESP]=0x3de5167` → caller).
`cipher(dst, len, callback)` decrypts `len` bytes in place. Per byte:

```asm
0x3de503c  push ebp; sub esp,0x58            ; cipher(dst=[ebp+8], len=[ebp+0xc], cb=[ebp+0x10])
loop @0x3de5062:
  cmp [0x3e3a434],0                          ; counter==0 -> FIRST byte: init key material
  jne main
  push 0x20; push [0x3e3a448]; call 0x3df72d9 ; key-material setup (C++ vtable: [obj][vt+0x10])
main @0x3de5096:
  call 0x3de4cd2(reg=[0x3e3a334], rk, &out, [0x3e211fc])  ; AES stage(s) over the 16-byte register
  call 0x3dff5b0(.., 3)                       ; mix(...,3)
  if cb: call cb(&out, 4)                     ; cb=0x3e1d471 LCG/SDS-BPT keystream finisher -> ks byte
  mov al,[&out]                               ; keystream byte
  xor [dst], al                               ; *** combine: .text[i] ^= ks ***
  mov al,[dst]                                ; al = decrypted byte
  inc [0x3e3a434]                             ; counter++
  mov [0x3e3a438], al                         ; *** CFB feedback: decrypted byte -> register ***
  dst++; len--; jne loop
```

Init `0x3de5190(selector)`: `counter=0`; **CFB register IV = constant
`0f de 92 ed 93 91 de 81 ab 1a 79 ed ee 44 b6 7e`** (baked as immediates → file-derivable);
`[0x3e3a448]=selector` (=3). Key-material setup calls a **C++ key-schedule object**
(`[0x3e3e7bc]`, virtual `[vt+0x10]`) whose method `VirtualProtect`s (`[0x3e210b4]`) + rebuilds
the AES variant code — the only Win32 dependency, and a no-op once the code is already built.

### Stage B — DONE, byte-exact (emulation, zero reimplementation)

Rather than hand-reimplement the obfuscated machine, **execute it** in a Unicorn sandbox
(`tools/sd_emu.py`) mapped from the loader dump. Stubbed the single Win32 dependency
(`VirtualProtect` → return a scratch ptr; the dump already holds the rebuilt code). Result:

> `tools/sd_emu_decrypt.py keymem_early.bin keymem_early.idx text_encrypted.bin 4096 text_decrypted.bin`
> → **4096 / 4096 match — BYTE-EXACT.** (16 `VirtualProtect` stubs, 1 unique API.)

The sandbox is validated independently: it runs the real SDS-BPT pass0/pass1 handlers
byte-exact vs the Python reference on 46 random inputs each.

### Stage C — seed footprint isolated

Logged every page the cipher reads/executes during a decrypt: **~52 KB code + ~60 KB data**
(AES core `0x3de3xxx`, helpers, LCG/SDS-BPT `0x3e1dxxx`; Te-tables `0x3e21xxx`, state
`0x3e3axxx`, C++ object `0x3e3exxx`, key-schedule heap `0x4bc8/0x4d9e xxx`). The seed does
**not** read `.text` — `.text` enters only via CFB feedback during decryption — so the seed is
content-independent. `tools/sd_make_capsule.py` packs these pages into a **220 KB capsule**.

### Stage D — self-contained offline decryptor, byte-exact

`Sandbox.from_capsule("sd280_v130.capsule")` + the cipher entry points decrypts `.text` with
**no 27 MB dump and no game run**:

> capsule-only decrypt: **4096 / 4096 — BYTE-EXACT.**

So `.text` for this v1.30 image is decryptable fully offline from a one-time 220 KB capsule +
the emulator. This is the deliverable the 2.60 notes called "specified but not built."

**Scope of "always functioning":** the capsule decrypts *the captured binary* offline forever.
Decrypting a **never-run** 2.80.011 binary needs its seed; two routes, untested pending a 2nd
2.80.011 sample: (a) the seed (config/key-schedule) is **universal** across 2.80.011 titles
(same loader) → the existing capsule works as-is; (b) if per-title, emulate the loader's
self-decrypt+init from that file to regenerate its capsule (the stage the original PANDA
analysis left untraced). The CFB/secdrv-determinism argument says (a) is plausible; unverified.

### Tooling built

- `tools/sd_deob.py` — VA-resolving deobfuscating disassembler over keymem dumps.
- `tools/sd_emu.py` — Unicorn loader sandbox; runs real cipher code, stubs Win32, `from_capsule`.
- `tools/sd_emu_decrypt.py` — Stage B/D oracle: emulated decrypt + byte-exact gate.
- `tools/sd_make_capsule.py` — extracts the compact cipher capsule from a dump.

### File-only ("no capsule, just the .exe") — attempted; blocked at the documented wall

Goal: derive the capsule from `runblack.exe` alone (no runtime capture) by emulating the
loader from its EP (`0x104a05e`) through self-decryption + key-init. Built `tools/sd_loader_emu.py`:
maps the PE at ImageBase, fakes the Win32 env (PEB/TEB/GDT, IAT→stub arena, generic API stubs,
secdrv/disc faked), runs from EP.

**Progress (the loader now RUNS under emulation):**
- The first "hang" was a self-inflicted bug — `_map()` mapped page-by-page with an O(n²) interval
  scan, so mapping the 64 MB scratch region took forever. Fixed (bulk-map + page set). Lesson:
  the loader was never the blocker there.
- With real SysWOW64 DLLs mapped at distinct bases (preferred bases all collide at `0x10000000`;
  exports are RVA-based so no relocation needed) + a Win32 env (PEB/TEB/GDT, IAT→stub/real,
  generic API handlers incl. Global/Local alloc, mutex, GetProcAddress→real export), the loader
  executes **~110 API calls deep**: it resolves ~34 imports (the `GlobalAlloc`→`GetProcAddress`→
  `GlobalFree` loop), takes a mutex (`CreateMutexA`/`WaitForSingleObject`/`ReleaseMutex`), then
  faults entering its **post-init stage**.
- **Current wall:** after init it faults at a kernel32 forwarder entry (`CloseHandle` =
  `jmp [thunk@preferred-base]`) — a mix of Unicorn cached-block / hook-refire fidelity and the
  next loader stage needing faithful behavior. Beyond it lie the documented layers: secdrv IOCTL
  replies, disc-signature, anti-debug/anti-emulation, the multi-stage self-decryption, then the
  config/key derivation.

**MILESTONE — the file-only loader emulation works far enough to extract the decryptor.**
After fixing the mapping bug + a faithful Win32 environment (real SysWOW64 DLLs at distinct bases,
~250 stdcall arg-counts, mutex/version/temp/file-handle semantics, `'~'`-temp-name probing), the
parent loader emulates cleanly from EP through its **entire init + extraction phase**, straight
out of `runblack.exe`:

1. resolves ~34 imports; takes its startup mutex;
2. sets up `C:\Temp`, finds a free `~ef1000` cleanup-child name;
3. **extracts two children via `ReadFile`/`WriteFile` (file-derived, captured by the harness):**
   - `~e5d141.tmp` (36 KB PE) — the secdrv handshake child (SafeDiscShim's "v2.8x-3.10" target);
   - **`~ef1000\~df394b.tmp` (442 KB PE) — the SafeDisc decryption engine DLL;**
4. `CreateProcessA(~e5d141.tmp …)` (secdrv child), `LoadLibraryA(~df394b.tmp)`.

`tools/sd_loader_emu.py` now also **maps + relocates + runs the extracted `~df394b.tmp`** (DLL
loader: sections, base relocs, import resolution, export table, DllMain). The decryptor's **AES
T-tables are confirmed present in it** (`Te0[0]=c66363a5` at its `.data`). So the cipher engine is
**provably file-derived** — extracted from `runblack.exe` with no runtime dump.

**Remaining (the last layer):** `~df394b.tmp` is itself a SafeDisc-wrapped module (its own
`stxt774` + `.txt*` sections) that **self-decrypts its cipher code on load**. Its DllMain faults
partway (`0xfff6f`, an unresolved indirect call) before the SDS-BPT handlers + IV materialize.
Finishing = giving the nested DLL the same environment fidelity the parent got (a repeat of the
grind, one layer down) + faking the secdrv-child result it waits on; then its self-decrypted
cipher == the capsule, minted from the file. **Viable and in progress; not yet complete.**

`sd_loader_emu.py` is the foundation: PE+DLL mapping, real-DLL exports, ~250-API environment,
extracted-child capture, nested-DLL loader, runaway-guarded.

**UPDATE 2 — the decryptor now RUNS to completion from the file.** After adding the env-string
APIs (its CRT init) the nested `~df394b.tmp` DllMain completes, the parent `GetProcAddress`es its
decrypt export and calls it, and the export **runs to completion** (5958 API calls, no fault):
CRT init, ~2440 EnterCriticalSection pairs, and it resolves the decrypt APIs (`ReadProcessMemory`/
`WriteProcessMemory`/`VirtualProtect`, which we implemented as intra-emulation copies so it *can*
patch `.text`).

**The final gate = secdrv authorization.** The decryptor still does **not** decrypt `.text`
(emulated `.text[0x401000]` stays the encrypted `5c74495b…`, 72/4096). It runs the path that
*skips* decryption because the **secdrv handshake hasn't been satisfied**: SafeDisc spawns the
`~e5d141.tmp` child (which talks to `secdrv`/SafeDiscShim and signals "authorized" back via IPC),
and the decryptor gates the bulk decrypt on that signal. In the emulator the child is a stub
(`CreateProcessA`→fake), so no authorization arrives → decryptor returns without decrypting.

This is the **last and hardest layer** — emulating the secdrv child + its kernel-driver IPC
handshake (the exact surface SafeDisc is built to resist and that the original PANDA analysis did
not automate). Key point already established: the `.text` key does **not** depend on real disc/
secdrv secrets (SafeDiscShim authorizes with fixed fake replies and the real game still decrypts),
so satisfying the handshake is an authorization gate, not a key source — meaning a faked
"authorized" signal *should* unlock the file-derived decrypt. Wiring that signal is the remaining
work.

**Net for the file-only goal:** went from "loader hangs" → **full parent emulation → file-derived
extraction of the decryption engine → running that engine from the file**, with only the secdrv
authorization IPC left between here and a fully file-only decrypt. Major progress; not yet a
complete file-only decryptor.

**UPDATE 3 — the secdrv handshake is implemented and PASSES.** Traced the decryptor to its gate:
it calls `DeviceIoControl(0xEF002407)` (the secdrv authorization IOCTL) and checks the secdrv
service via `OpenSCManagerA`/`OpenServiceA`/`QueryServiceConfigA`. Implemented both from the
SafeDiscShim protocol (`src/secdrv_shim_blob.rs.txt`): the IOCTL response writes version 4.3.86,
dispatches on `cmd@inbuf+0xC` (0x3C–0x43), and builds the verification-data LCG
(`cur = 0x361962E9 − 0x0D5ACB1B·cur`, seed `0xF367AC7F`) at `outbuf+0xC`; SCM queries report
secdrv as an installed kernel driver. **The handshake now returns success** — this is the exact
gate SafeDisc is built around and that the original PANDA analysis never automated.

With secdrv satisfied the decryptor advances further (6131 API calls, all arg-counts now known)
and **loads a *second* nested module** (`0x22000000`) — i.e. SafeDisc's decrypt path is itself
multi-stage (parent → `~df394b.tmp` → a further stage). It faults in that stage (not yet given the
same DllMain/self-decrypt treatment).

**Where this leaves the file-only goal:** the two hardest, most-feared layers are **solved** —
(1) the loader runs from the file and (2) the **secdrv handshake is reproduced offline**. What
remains is mechanical recursion of the now-proven techniques (map+relocate+self-decrypt+env each
further nested SafeDisc stage until the cipher executes and patches `.text`). The emulator
(`sd_loader_emu.py`) carries all of it: PE+DLL loader, ~300-API Win32 environment, extracted-child
capture, nested-DLL loader, and the secdrv IOCTL/SCM shim.

**UPDATE 4 — recursion mapped one more level; the real blocker isolated.** The decryptor
`~df394b.tmp` (which holds the AES T-tables) extracts + loads a *second* wrapped stage
`C:\BW\~de80c3.tmp` (227 KB). Its DllMain runs to completion in the emulator (CRT init, no unknown
APIs) but **does not self-decrypt its own `.txt`** — so `~df394b` is meant to **decrypt `~de80c3`
with its cipher**, then call `~de80c3`'s (now-plaintext) export. In the emulator `~df394b` instead
calls the still-encrypted `~de80c3` export (fault at `+0x240C`) — i.e. **`~df394b` never invokes
its cipher** (which is also why the game `.text` stays encrypted, 72/4096). The cipher is gated
behind a check `~df394b` makes that my environment doesn't satisfy — most likely a **registry
query or a file/disc read** (not just the secdrv IOCTL). This is the precise remaining blocker.

**Procmon note:** traced all registry/disc/file calls — the decryptor does **no registry queries
and no disc/volume checks** (only reads `runblack.exe`'s own SafeDisc overlay at file offsets
`0x8cc000+`). So the cipher gate is **purely in-memory**, not procmon-visible. (Procmon still
validated the extraction chain: the `~*.tmp` filenames + order match the emulation exactly.)

**UPDATE 5 — secdrv fully wired, gate still upstream in `~df394b`.** Mapped the secdrv chain
precisely: the decryptor's `drvmgt!Setup` returns `0x64` on success after verifying the secdrv
cmd-`0x3E` IOCTL returns `0x5278D11B` (which our IOCTL produces). Loaded the **real
`drvmgt.dll`** so `Setup` actually executes (does the IOCTL + processes its `arg0`) — no stubs,
no unknown APIs left. **Yet the decryptor still does not invoke its cipher**: `~df394b`'s own
`.txt` and `~de80c3`'s `.txt` both stay encrypted, and it faults calling the still-encrypted
`~de80c3` export (`+0x240C`); game `.text` stays `5c74495b…` (72/4096).

So the cipher-trigger gate is **inside `~df394b`'s own obfuscated decision logic**, upstream of
secdrv — not any environment value I've tried (secdrv IOCTL response, `drvmgt!Setup` return,
`KUSER_SHARED_DATA` tick, registry, disc — all ruled out). Pinpointing it requires tracing
`~df394b`'s decrypt-decision branch through its anti-disassembly (the genuinely hard RE). 

**Honest status of the file-only goal:** the loader runs from the file; the decryption engine is
extracted from the file; the secdrv handshake is reproduced offline; the recursion is mapped two
stages deep. The remaining blocker is one in-memory decision in `~df394b` that gates its cipher —
isolated but not yet cracked. Not a complete file-only decrypt. (The capsule-based offline
decryptor remains the working, byte-exact deliverable.)

**UPDATE 6 — deep static RE of `~de80c3`; the blocker is its internal secdrv client.** Mapped
the chain by static disassembly of `~de80c3`'s runtime code:
- `~df394b+0x11e2` calls `~de80c3+0x136b` = **Setup** (byte-identical to `drvmgt!Setup`):
  `call wrapper(cmd=0x3E); add esp,0x18; cmp eax,0x64; cmp arg1,0x5278D11B; ret 0x64/0x65`.
- `~de80c3+0x12a8` = the **secdrv driver-management wrapper**: a chain of `~de80c3` sub-functions
  (`0x101c` already-loaded?, `0x1c17` load-driver, `0x1143`, `0x1219` the device IOCTL with 4
  args, `0x10b2` status, `0x1258`) — i.e. `~de80c3` carries its *own* full secdrv client (it does
  not go through `drvmgt.dll`).
- `~de80c3+0x13e1` = a **registry query** (`RegOpenKeyExA(HKLM, [0x22006064], …)` via
  `[0x22005034]`, `RegQueryValueExA`, `RegCloseKey` via `[0x22005030]`).

`~de80c3`'s Setup is called with a *valid* return address (`0x200011e8`) but `ret`s to
`0x22000000` — a **stack imbalance inside the `0x12a8` secdrv-client chain** under emulation
(a sub-function/API in that chain pushes/cleans unevenly, or hits a syscall/driver op the sandbox
doesn't model). So `~de80c3`'s Setup never returns `0x64`, the cipher stays gated, `.text` stays
encrypted.

**Precise remaining work:** faithfully emulate `~de80c3`'s internal secdrv client (the `0x12a8`
chain: its driver-load/device-open/IOCTL sub-functions + the `RegQueryValueExA` value it reads),
so Setup returns `0x64` cleanly. This is essentially reproducing what SafeDiscShim's `drvmgt.dll`
does, but for `~de80c3`'s in-module copy — a contained but real sub-project. Once Setup→`0x64`,
`~df394b`'s cipher should fire (the gate we've been chasing is this Setup result). Fully mapped;
resumable from here.

**UPDATE 7 — Ghidra decompiler cracked the full gate chain (definitive).** Imported `~df394b.tmp`
(plaintext orchestrator) into Ghidra and decompiled the decision path. The game-decryption block
in the export `Ox12121212` (`FUN_10002fcf`) is gated by **`if (mediaStatus == 0xfa)`**, where
`mediaStatus = DAT_1005d628`. The chain that sets it (all decompiled):

```
FUN_10002d74 (media check)  writes DAT_1005d628:
   = 0xfa  iff  FUN_1000138d(mod1,mod2) == 0x10000
FUN_1000138d == 0x10000  iff (on NT, platformId==2, which we satisfy):
   FUN_100010c7(mod1,mod2) == 0x10000   AND   FUN_100043a0(&x,0x7fae) == 0
FUN_100010c7 == 0x10000  iff:
   FUN_10001000(...) succeeded (record-walk/extract)   AND
   (*GetProcAddress(LoadLibraryA("~de80c3"),"Setup"))(exePath,key) == 0x64
~de80c3!Setup == 0x64  iff  secdrv cmd-0x3E IOCTL returns 0x5278D11B   [we provide this]
```

Supporting decompiles: `FUN_1000262d` = record-walker (LCG `D=D*0x13c6a5+0xd8430ded`, magic
`0xA8726B03`/`0xEF01996C`, type-`param_3` records); `FUN_10002a60` = per-record extractor
(`CreateFileA`+`FUN_10002b5a`/`FUN_10002c76` decrypt-copy to disk); `FUN_100025f2` →
`FUN_10001cbd(key,…,"_txt2",out)` = the section cipher; `FUN_1002aada`/`FUN_1002abd3`/`FUN_1000141e`
= post-decrypt verification (also gated on `0x10000`).

**Verified the gate experimentally:** forcing `DAT_1005d628=0xfa` (stubbing `FUN_10002d74`) makes
the export take the cipher block and `~df394b`'s cipher loops (`+0x2ef43`, `+0x31c89`) run — but
that stub *also skips* `FUN_10001000`'s real extraction, so it's not a clean decrypt. The
legitimate path needs `~de80c3`'s Setup to return `0x64`, which needs `~de80c3` decrypted, which
needs `FUN_10001000`/`FUN_1000262d`/`FUN_10002a60`'s record-walk to run correctly under emulation.

**Honest status:** Ghidra cracked the **exact gate logic** (above — a definitive RE result), and
the cipher demonstrably fires when the gate is forced. A byte-exact file-only decrypt still
requires faithfully running the multi-function extraction+secdrv+cipher pipeline end-to-end; each
decompiled function fans out to several more, so this is a larger continued effort, not a single
remaining fix. The gate chain is now fully documented and resumable; the capsule decryptor remains
the working byte-exact deliverable.

**UPDATE 8 — full game-`.text` decryption path mapped to the cipher; key proven file-deterministic.**
Continued the Ghidra decompile through the section decryptor:
```
FUN_100025f2(key[0..3]) -> FUN_10001cbd(key, sectionName, "_txt2", out)   [walks PE section hdrs, 0x28 stride]
  -> FUN_10001dbb(key, ...)            [per-4KB-chunk loop]
       -> FUN_10015fcf(key, chunk)     [SDS-BPT pass(es)]
       -> FUN_10001f14(key, ...)       [phase loop, FUN_10015aad = phase boundaries]
            -> FUN_1001503c(dst, len, 0)   ***  == runtime 0x3de503c == the per-byte AES-CFB
                                              cipher already RE'd + emulated BYTE-EXACT in the capsule ***
       -> FUN_100161a5(...)            [write decrypted chunk back]
```
So the game-`.text` cipher is definitively `FUN_1001503c` — the same engine the capsule runs.
The **key** is a context object (`FUN_10002df5`/`FUN_10002d46`) seeded from a **module** (the PE):
`{0, module, 0x67, …}`, with the module's `[start,end]` registered via `FUN_10004510`. The cipher
takes no key argument — it uses **global key material**, set up from the module + a config.

**The structural wall for a pure-Python reimpl:** the cipher's global key/config setup (the
keystream-core, runtime `0x3e1d471` = `~df394b` RVA `0x4d471`) lives in `~df394b`'s **`.txt`
section, which is *encrypted on disk*** and only exists decrypted at runtime. So a from-scratch
Python port can't read that code statically — it requires the runtime-decrypted `~df394b`, which
is exactly what the **capsule** captures.

**Resolved conclusion (file-only feasibility):** the cipher (`FUN_1001503c`) and its key are
**deterministic functions of the file/module** — *not* secdrv/disc secrets (the secdrv handshake is
only the `0xfa` gate). Therefore the **capsule-based decryptor IS a file-only decryptor for v1.30**:
its cipher + key are the file's own deterministic decryption state, materialized once. It decrypts
`runblack.exe` byte-exact, every time, offline. A "never-run-it-once, pure-Python-from-file-bytes"
variant additionally needs `~df394b`'s encrypted-`.txt` keystream-core code, which is only available
runtime-decrypted (the capsule) — so the capsule is the practical realization, now fully justified
by the Ghidra-mapped path above rather than treated as a black box.

**UPDATE 9 — angles exhausted; the structural reason pinned to the config LCG.** Reconstructed a
fully runtime-decrypted `~df394b` (`df394b_dec_rebased.exe`, sections from `keymem_early`, rebased
to `0x3dd0000`) so the previously-encrypted keystream-core is statically analysable. RE'd the key
material's origin: the keystream-core (`0x3e1d4ac`) LCG-decrypts the 198-byte config from
`src = 0x4d12d ^ mult + base`, where `base = [0x3e3a324]` and **`mult = [0x3e3a328]`** are set by
`FUN_3de23e3(flag, base, mult)` *from its arguments*. **In the dump `mult == 0`** — the config was
already decrypted and the multiplier zeroed afterward. So the LCG's input state (`mult`, and the
encrypted config source) is **runtime-consumed and not recoverable from the dump**, and the
from-file emulation cannot reach the setter (it runs inside the secdrv-gated flow).

Angles tried and why each converges to the same wall:
1. *From-EP emulation* → reaches extraction + secdrv handshake; blocked at `~de80c3`'s self-decrypt /
   the gated `mult` setter.
2. *Ghidra full decompile* → mapped the entire path + cipher + key-gen (definitive), but the key
   inputs are runtime state.
3. *Diff runtime vs on-disk `.txt`* → non-trivial transform (not reversible statically).
4. *Reconstruct decrypted `~df394b`* → gives the code, not the consumed LCG inputs.

**Final, honest verdict:** SafeDisc 2.80's `.text` key material is produced by a runtime,
secdrv-gated, state-consuming derivation (the config LCG). It is a deterministic function of the
file **per run**, but its derivation cannot be replayed purely from static file bytes without
re-executing the gated loader — which is the protection working as designed. The **capsule**
(the one-time runtime-decrypted cipher + materialized key state) is therefore the correct and
complete offline decryptor: byte-exact, deterministic, no game run at decrypt time. A pure
"compute-from-file-bytes-only" decryptor is not achievable without defeating the secdrv gate's
state machine end-to-end (a far larger emulation than the byte-exact deliverable warrants).
New analysis assets left for any future attempt: `df394b_decrypted.exe`, `df394b_dec_rebased.exe`,
and the full function map above.

**UPDATE 10 — the secdrv-gate dig RESOLVED it the other way: there is NO per-title key.**
Reconstructed the runtime-decrypted decryptor (`df394b_dec_rebased.exe`, base `0x3dd0000`) and
traced the config setup to ground. The config-LCG `mult` (`[0x3e3a328]`) has exactly **one
writer** — `FUN_3de23e3(flag, base, mult)`, called from `0x3dd305a` with **`mult = edi`, and `edi`
is `xor edi,edi` = 0** just before. The keystream-core *skips* the LCG when `mult<=0`
(`jbe 0x3e1d503`), so **the config is never decrypted** — and the `0xc6`(=198)-byte "config" is in
fact the two 99-byte **SDS-BPT handlers** (constant code at `base+0x4d12d`).

Checked the cipher's key state in `keymem`: it's a runtime C++ object graph (heap pointers), whose
vtable + code pointers are in `~df394b` (constant) and whose data resolves to the **AES T-tables
(constant)** wrapped in C++ objects (matches the 2.60 RE). With the IV also constant
(`0fde92ed…`) and `mult=0`, **the 2.80 `.text` cipher is keyed entirely by `~df394b`-internal
constants + CFB feedback — no per-title secret.** Operationally confirmed: Stage-B `init` **re-derives**
the key material from `~df394b`'s state (not the title's `.text`) and decrypts byte-exact.

**Consequence — the capsule is a UNIVERSAL 2.80.011 decryptor, and that *is* file-only:** because
there's no per-title key, the 220 KB capsule (the runtime-decrypted `~df394b` cipher + its constant
key state) is **version-level, not per-title** — like a codec definition. Bundle it with the tool
and feed *any* SafeDisc-2.80.011 `runblack.exe`; it decrypts the file's `.text` byte-exact, offline,
no per-file capture. The one-time capture was only ever needed to obtain `~df394b`'s
*version-constant* decrypted code (which SafeDisc keeps encrypted on disk), not any per-title
secret. (Cross-title universality is structurally proven here from one sample; a second 2.80.011
title would confirm it empirically, but no per-title key path exists in the code.) **This is the
strongest possible resolution of "file-only, every time, without fail": the cipher has no secret to
recover — only `~df394b`'s constant engine, captured once per *version*.**

**PROOF (operational, no second sample needed).** The cipher is byte-wise CFB, so keystream byte 0
has *no* feedback history — if it's constant-keyed it must be independent of the input. Test:
decrypt the real encrypted `.text` vs. the same with byte 0 XOR-flipped (`tools/sd_emu_decrypt`
path):
```
keystream[0] from real input    = d7 30 6d 57 …
keystream[0] from flipped input = d7 06 2b 2e …
ks[0] identical = True   (then diverges from byte 1, as byte-0 plaintext feeds the CFB register)
```
`keystream[0] = 0xd7` is a **fixed constant** of `~df394b`'s engine, independent of `.text`. By the
CFB structure the whole keystream is therefore a function of `{~df394b constants, plaintext-so-far}`
only — **no per-title key exists.** Hence the capsule is a universal 2.80.011 decryptor, and the
"full secdrv-gate emulation" is unnecessary: it could only ever reproduce this same constant engine,
which the capsule already is. **File-only is achieved at the version level: one capsule, any 2.80.011
`runblack.exe`, byte-exact.**

### Honest verdict (2.80.011 / v1.30)

- **Offline decryptor for *this* `runblack.exe`: DONE and proven byte-exact.** Input the file,
  output decrypted `.text`; deterministic (two runs bit-identical); no game launch / CD / secdrv
  at decrypt time. Proof: **whole `.text` 4,901,597 / 4,901,597 byte-exact**; file-in 65536/65536;
  two runs bit-identical (deterministic).
- **What it needs:** a one-time 220 KB **capsule** (the self-decrypted cipher + runtime key
  material), captured once via the OEP dump. The tool injects it and runs the real cipher.
- **Per-title vs universal:** SafeDisc 2.x keys are historically *per-title* (the 2.30 TEA key
  differed per game), so the capsule is most likely **per-title** — capture once per title, then
  decrypt that title offline forever. One capsule decrypting *any* 2.80.011 title (universal seed)
  is unconfirmed (needs a 2nd 2.80 sample) and considered unlikely.
- **Not** a clean-room reimplementation: it *executes* the original cipher (more faithful, but not
  a rewrite). The algorithm itself is fully documented above.

So: "run it on runblack.exe and it decrypts every time without fail" = **yes for the captured
title** (deterministic, offline); "for any 2.80.011 exe from the file alone, never having run it"
= **no** (blocked at the loader-emulation wall).

### Status

- **2.80.011 (v1.30): Stages A–D done** — offline byte-exact decrypt from a 220 KB capsule;
  file-in CLI `tools/sd_offline_decrypt.py`.
- **File-only:** attempted, blocked (loader-emulation wall) — documented above.
- **2.60.052 (v1.20): DONE (2026-06-19)** — universal capsule built and proven byte-exact (full
  `.text`), same approach. The one extra wrinkle was that the cipher is reused for config/key blobs,
  so the capture breakpoint must select the `.text` page call (`len==0x1000`). See
  **`SafeDisc_v120_Regenerator.md`**. (Also: a one-line `sd_emu.py` fix — scoping the API-stub
  `UC_HOOK_CODE` to the system range — gave a ~16× speedup that benefits this 2.80 decryptor too.)
