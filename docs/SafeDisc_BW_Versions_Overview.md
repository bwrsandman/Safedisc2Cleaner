# Black & White copy-protection — mechanisms across versions (overview)

A comparative map of how each patch of *Black & White* (2001) is protected, how the protections
evolved, and how each was defeated offline. The three retail builds reverse-engineered here are
**v1.10, v1.20, v1.30**. (Note on naming: B&W patch versions map to *different SafeDisc builds*;
"v1.40/v1.42" is the patch the byte-exact **decompilation** targets — `BW1E142` — and is worked
from an already-decrypted image, so its SafeDisc layer is out of scope for this document. Where
this file says "the latest analyzed protection," that is **v1.30 / SafeDisc 2.80.011**.)

| B&W build | SafeDisc | Release | `.text` cipher | Offline decryptor | Status |
|---|---|---|---|---|---|
| v1.0  | 2.05      | 2001 | SDS-BPT + TEA-32 | static key | decryptable |
| **v1.10** | **2.30.033** | 2001 | SDS-BPT + TEA-32 | **static 16-byte key** | ✅ `tools/sd2decrypt` |
| **v1.20** | **2.60.052** | 2002 | SDS-BPT + **custom AES-256** (CFB + LCG) | **universal capsule** (no static key) | ✅ `sd260_v120.capsule` |
| **v1.30** | **2.80.011** | Mar 2003 | SDS-BPT + AES-CFB (2.60 family) | **universal capsule** (no static key) | ✅ `sd280_v130.capsule` |

---

## 1. The common architecture (all SafeDisc 2.x)

Every build wraps the same game with the same *shape* of protection; only the inner `.text`
cipher and key model change.

```
runblack.exe (SafeDisc-wrapped)
  ├── secdrv.sys handshake     — the disc-presence / anti-debug gate (IOCTL 0xEF002407)
  │                              must return OK before any decryption runs
  ├── a loader stub (~df*.tmp / sd_loader)  — self-decrypts, then:
  │     ├── decrypts a small CONFIG / key blob   (the runtime seed material)
  │     └── decrypts the game's .text/.rdata in 4 KB pages, in memory, at load
  └── OEP jump — control transfers to the real game entry point once .text is plaintext
```

Two pieces are **invariant across v1.0 → v1.30**:

- **The disc/secdrv gate.** Defeated at runtime by **SafeDiscShim** (RibShark) — a user-mode
  `drvmgt.dll` + AppCompat SDB that fakes secdrv, so the loader self-decrypts with no real check.
  None of the `.text` cryptography depends on it; secdrv is an *authorization* gate, not a key.
- **SDS-BPT** ("SafeDisc Scramble — Bit Permutation Transform"). A per-dword 2-pass scramble
  (`pass0`/`pass1`, two 99-byte handlers) applied to every 4 KB chunk *before* the block/stream
  cipher. Its constant immediates (`rol1; xor 0x22cf7543; … xor 0x76c36f07; … sub 0x49ca69d6`,
  passes `0x63` bytes apart) are **byte-identical in 2.05, 2.30, 2.60, and 2.80**. SDS-BPT is the
  obfuscation skeleton; the cipher bolted onto it is what changed.

So the version-to-version arms race is entirely about **the cipher and how its key is held.**

## 2. The `.text` cipher, version by version

### v1.0 / v1.10 — SDS-BPT + TEA-32, **static key**

```
per 4 KB chunk:  SDS-BPT(chunk)  ->  TEA-32 decrypt, 8-byte blocks, 32 rounds, key K
```

- **TEA-32** (Tiny Encryption Algorithm), delta `0x9E3779B9`, 32 rounds, `tea_decrypt_block(buf, key)`.
- **The key is a fixed 16 bytes.** It materialises at a per-run VA but is derived deterministically:
  `TEA_key[i] = key_post[i] XOR 0x89E0AD7D`. Recovered values: v1.0 (2.05) and v1.10 (2.30.033)
  each have their own constant key (the repo's old hardcoded `b2 1c 62 72…` is the 2.05 key).
- **Consequence:** because the key is static and TEA is a deterministic block cipher, `SDS-BPT +
  TEA(K)` reproduces the decryption of **any** copy with **no runtime state** — a pure file→file
  decryptor. This is the weakest model: lift 16 bytes, done. Shipped as `tools/sd2decrypt`.

### v1.20 — SDS-BPT + **custom AES-256 in CFB**, with an LCG keystream callback — **no static key**

This is the deliberate hardening step. The block cipher is replaced by a *stateful stream* cipher.

```
one-time init (counter==0):  derive+expand a CUSTOM AES-256 key schedule from per-run key material
                             (keymat[0] selects one of 6 RNG key records)
per byte:
    result = AES1(CFB_register)        ; AddRoundKey + 10 T-table rounds  (NOT 14 — custom)
    MIX(CFB_register)                  ; shift the 16-byte register
    ks     = LCG_callback(result, 4)   ; 4-byte AES result -> 1 keystream byte
    out    = enc ^ ks ;  CFB_register[0] = out      ; CFB feedback = the decrypted byte
```

What changed vs v1.10 and why it's harder:

- **AES-256, not TEA**, and a **modified key schedule** (first 32 bytes = the key, then the FIPS-197
  expansion diverges) running only **10 rounds**. A standard AES library will *not* reproduce it.
- **CFB feedback** — the keystream depends on the plaintext it just produced, so there is **no
  fixed keystream and no static key to lift** (verified: a full AES-256 schedule scan over the
  dumps finds 0 usable keys).
- The per-byte round keys come from a **C++ RNG object graph** (vtables, lazily-computed key
  records on the heap) — i.e. the key is the *running state of an object*, not a constant.

**Why it's still defeated:** capture the cipher's **`.text` byte-0 state once** (counter=0, the
expanded schedule, the IV, the LCG state, the RNG records) and replay the *real* cipher code over
any input. Because the generator depends only on that captured seed (not the plaintext — the CFB
feedback is recomputed live), a single 232 KB **capsule** decrypts **any** v1.20 `runblack.exe`
offline, byte-exact. Full RE + the capture subtlety (the cipher is reused for the config blob, so
the breakpoint must select the `.text` page, `len==0x1000`) are in `SafeDisc_v120_Regenerator.md`.

### v1.30 — SDS-BPT + AES-CFB (same 2.60 family) — **no static key**

The retail v1.30 image (`runblack.exe`, Mar 6 2003) is **SafeDisc 2.80.011** — a re-wrap of the
*same* v1.20-family cipher. (Confusingly, `dlls/130/runblack.exe` in the patch bundle is still
2.60.052; only the installed retail exe is 2.80.) The SDS-BPT handlers are byte-identical to
2.05/2.30/2.60; the cipher is the byte-wise AES-CFB stream, runtime-seeded, **no static key**.

Practically, 2.80 is *easier to package* than 2.60 even though it's newer: its keystream
generator factors into a cleaner, constants-driven state that snapshots into a self-contained
capsule directly, whereas 2.60's C++ object graph made finding the right byte-0 state the hard
part. **Newer ≠ stronger to defeat** — a tidy reimplementation is easier to lift than a tangle
of lazily-initialised objects, even when cryptographically equivalent. Decryptor:
`sd_offline_decrypt.py` + `sd280_v130.capsule` (`SafeDisc_Offline_Regenerator.md`).

## 3. The arms race, summarized

| Axis | v1.10 (2.30) | v1.20 (2.60) | v1.30 (2.80) |
|---|---|---|---|
| Block vs stream | block (TEA-32) | stream (AES-CFB) | stream (AES-CFB) |
| Cipher | TEA-32 | custom AES-256 (10-round) | AES-CFB family |
| Key model | **static 16-byte key** | runtime C++ key-machine | runtime key state |
| Keystream | fixed given key | plaintext-fed (CFB) | plaintext-fed (CFB) |
| Static key exists? | yes | no | no |
| What you lift | the **key** (16 B) | the **byte-0 cipher state** (232 KB capsule) | the **byte-0 cipher state** (220 KB capsule) |
| Offline decryptor | file→file from key | universal capsule | universal capsule |
| Hardest part | finding the key derivation | RNG object graph + reused-cipher capture | (none major) |

The single real cryptographic escalation is **v1.10 → v1.20**: static-key block cipher →
runtime-seeded stateful stream cipher (no liftable key). v1.20 → v1.30 is a re-wrap, not a new
scheme. In every case the disc gate (secdrv) and SDS-BPT are unchanged.

## 4. How each is defeated (two independent routes)

1. **Cipher route (offline decryptor of `.text`):**
   - v1.10: recover the static TEA key → `SDS-BPT + TEA(K)` reproduces `.text` for any copy.
   - v1.20 / v1.30: capture the cipher's `.text` byte-0 *state* once → a capsule + the emulated
     real cipher decrypts any copy. (No static key; the *state* is the portable artifact.)

2. **Unpack route (no-CD executable), version-independent:**
   ```
   run once under SafeDiscShim -> loader decrypts .text + resolves imports in memory
     -> dump the image at the OEP        (SD2_OEP_DUMP -> SD2cleaned.exe)
     -> rebuild the import table, set EntryPoint = OEP, neuter the loader (runblack_nocd.exe)
   ```
   This yields a runnable, disc-free exe regardless of the inner cipher, and is how the
   byte-exact **decompilation** baseline (v1.42) is obtained.

## 5. Tooling index

| Purpose | Tool / asset |
|---|---|
| Runtime unpack / OEP dump | `safedisc2cleaner.exe` (`src/inject.rs`; `SD2_OEP_DUMP`, `SD2_SEED`) |
| secdrv bypass | SafeDiscShim (RibShark) |
| v1.10 offline decrypt | `tools/sd2decrypt` (static TEA key) |
| v1.20 offline decrypt | `tools/sd_offline_decrypt_260.py` + `BW260/sd260_v120.capsule` |
| v1.30 offline decrypt | `tools/sd_offline_decrypt.py` + `BW/sd280_v130.capsule` |
| Cipher emulator | `tools/sd_emu.py` (Unicorn sandbox; runs the real cipher from a capsule/dump) |
| Capsule builder | probe-and-snapshot from a counter=0 seed (`sd_make_capsule.py` and the 2.60 variant) |

## 6. Per-version deep dives

- `SafeDisc_Cipher.md` — §3 v1.10 (TEA), §4 v1.20 (AES-256 pipeline), §7 v1.30 (2.80) cipher ID.
- `safedisc_tea_key.md` — v1.10/2.05 TEA-32 key derivation and verified I/O.
- `SafeDisc_v120_Regenerator.md` — v1.20 universal capsule (cipher RE, capture, fast path).
- `SafeDisc_Offline_Regenerator.md` — v1.30 universal capsule.
- `SafeDisc_Offline_Decryption_Analysis.md` — static-key vs capsule feasibility (corrected).
