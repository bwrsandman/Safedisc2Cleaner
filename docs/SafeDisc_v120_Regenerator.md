# SafeDisc 2.60.052 (Black & White v1.20) — Universal Offline `.text` Decryptor

**Status: SOLVED (2026-06-19).** A 232 KB cipher *capsule* plus an emulating decryptor turn
any v1.20 `runblack.exe` into byte-exact plaintext **offline, with no CD and no game run at use
time** — the direct counterpart of the v1.30 (2.80.011) regenerator.

| Artifact | Role |
|---|---|
| `BW260/sd260_v120.capsule` (232 KB) | the cipher's true `.text` byte-0 state (code + key schedule + RNG graph + IV) |
| `tools/sd_offline_decrypt_260.py` | `runblack.exe` + capsule → byte-exact `.text` (any 2.60.052 copy) |
| `BW260/keymem_seed_TEXT_byte0.bin` (88 MB) | the source dump the capsule was carved from |
| `tools/sd_emu.py` | the Unicorn sandbox that runs the real cipher from the capsule |

```
python tools/sd_offline_decrypt_260.py runblack.exe sd260_v120.capsule out.exe --verify text_decrypted.bin
```

---

## 1. The cipher (fully reverse-engineered)

v1.20's `.text` is encrypted with a **custom AES-256 in byte-wise CFB, with an LCG keystream
callback** — runtime-seeded, **no static key** (so it cannot be decrypted from the file alone;
the key state must be materialised by running the protected loader once, then captured).

Per output byte (driver `0x4a73bcd` → cipher `0x4a8cf40`, RVAs `0x3bcd`/`0x1cf40` off the
loader's relocation base):

```
at counter==0 only (one-time init):
    sub_57720(keymat,0x20); sub_57390(keymat,&local); LOAD_RK(&local,0x20)
        -> derives + expands the AES-256 key schedule into [+0xc39d8]
        keymat[0] is a RECORD SELECTOR -> picks one of the 6 RNG key records
per byte:
    result = AES1(phase_param=10, CFB_register[+0xc3ad8], &local)   ; AddRoundKey + 10 T-table rounds
    MIX(CFB_register)                                               ; shift the 16-byte register
    ks = LCG_callback(0x4b0374e)(result, 4)                         ; 4-byte result -> 1 keystream byte
    out = enc ^ ks            (xor @ rva 0x1d0a4)
    *buf = out ; CFB_register[0] = out                             ; CFB feedback (plaintext-fed)
    counter++
```

Notes proven during RE:
- **AES1 is *not* standard AES-256-ECB** — the key schedule is a *modified* FIPS-197 expansion
  (first 32 bytes = the key, then the expansion diverges), and only **10 rounds** are used (the
  `phase_param`), not 14. It runs as real loader code, so the exact modification needn't be
  re-derived.
- The AES T-tables (`Te0[0]=0xc66363a5` at rva `0x971e8`), `phase_param=10`, and the LCG state
  words (`[+0xc39b8]=1`, `[+0xc39c8]=0`, `[+0xc39cc]` lazily → a code pointer) were all verified.
- The keystream is CFB (plaintext-fed feedback) so there is **no portable static key and no
  fixed XOR pad** — a regenerating engine seeded at byte 0 is required.

## 2. The capture — the hard part, and the trap

The cipher `0x1cf40` is **reused**. Before it ever touches `.text`, the loader calls it to
decrypt the **config / key blobs** (`len` = `0xe2`, `0x23`, `0x173`, `0xc6` …). A naive
"break at the first cipher call" captures the **config's** byte-0 state — which is fully
self-consistent (correct key schedule, IV, LCG state for *the config*) and therefore passes
every internal check, yet decrypts `.text` to garbage. This cost a long detour; the tell was
that the captured runblack `.text@0x401000` still equalled `text_encrypted` (decryption had not
started) even though a "valid" byte-0 cipher state had been caught.

**Discriminator:** a `.text` page decrypt is the only cipher call with **`len == 0x1000`**.
The capture tool (`safedisc2cleaner.exe`, `SD2_SEED` mode in `inject.rs`) therefore:

1. Region-scans the suspended process for the `~df` cipher module by **load-time PE header**
   (`ImageBase 0x10000000` + `SizeOfImage 0xcf000` + `TimeDateStamp 0x3c76503b`) — unique among
   ~7 decoy modules that all share `ImageBase 0x10000000`.
2. Writes a `jmp $` breakpoint (`EB FE`) at the cipher entry once its prologue (`8b 44 24 08`)
   is decrypted.
3. On each hit, reads the length arg `[esp+8]`. If `!= 0x1000` (a config blob), it **restores
   the prologue, lets the call run, and re-arms** for the next call. On the first `len==0x1000`
   call it snapshots full process memory → the **true `.text` byte-0 state**.

This needs the B&W PLAY CD in the drive once (SafeDiscShim handles secdrv/anti-debug). It is the
only step that touches the protected runtime.

## 3. The capsule + the decryptor

`sd_emu.Sandbox` maps a memory dump (or a capsule) into Unicorn and calls functions in it. The
decryptor maps the encrypted `.text` into a scratch buffer and calls the real cipher
`0x1cf40(buf, len, callback=0x9374e)` from the byte-0 state; the cipher regenerates the keystream
and decrypts in place — for **any** input, because the generator only depends on the captured
seed, not on the plaintext (the CFB feedback is computed live from whatever it decrypts).

The **capsule** is the cipher's touched-page working set, carved compact from the 88 MB dump:
probe-decrypt a few KB to record every page the cipher reads/writes/executes, then snapshot those
pages **from a freshly re-loaded counter=0 Sandbox** (the probe itself advances the counter — a
subtle bug that produced a `counter=4096` capsule on the first try). Result: **58 pages, 232 KB.**

## 4. Fast-path optimisation

The emulator's API-stub is a `UC_HOOK_CODE` hook. Registered globally it fires a Python callback
on **every instruction** (~thousands per decrypted byte) → ~1.3 KB/s (≈1 hr for full `.text`).
**Scoping the hook to the system-DLL range only** (`>= 0x70000000`, so it fires solely on API
entries, never on cipher code) gives a **~16× speedup → ~21 KB/s, full 4.9 MB in ~4 min** — and
is byte-exact for both v1.20 and v1.30 (regression-checked).

## 5. Verification

- **16,384 / 16,384 byte-exact** decrypting a *fresh* copy of `runblack.exe` with the capsule alone.
- **Full 4.9 MB `.text`** decrypt matches the runtime ground truth (`text_decrypted.bin`).
- Deterministic and universal across any 2.60.052 `runblack.exe` (the seed is version-level, not
  per-file — same family / no static key as v1.30, see `SafeDisc_Cipher.md` §4, §7).

## 6. Family summary

| Version | SafeDisc | `.text` cipher | Offline decryptor |
|---|---|---|---|
| v1.10 | 2.30.033 | SDS-BPT + TEA | static key recovered (`tools/sd2decrypt`) |
| v1.20 | 2.60.052 | SDS-BPT + **custom AES-256 / CFB / LCG** | **universal capsule** (`sd260_v120.capsule`) |
| v1.30 | 2.80.011 | SDS-BPT + AES-CFB | universal capsule (`sd280_v130.capsule`) |
