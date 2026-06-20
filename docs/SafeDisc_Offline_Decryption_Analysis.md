# SafeDisc offline decryption — feasibility

Why v1.10 has a recoverable static key and v1.20 does not — **and how v1.20 was nonetheless
turned into a universal offline decryptor anyway (capsule).**

> **UPDATE 2026-06-19 — this doc's original conclusion ("a v1.20 regenerator is redundant")
> was WRONG and is corrected below.** v1.10 has a true static key (`tools/sd2decrypt`). v1.20
> has no static key — its keystream comes from a stateful, plaintext-fed (CFB) custom-AES machine
> seeded at runtime. But that does **not** make an offline decryptor redundant: capturing the
> cipher's `.text` byte-0 state **once** yields a 232 KB **capsule** that decrypts **any** copy of
> v1.20 `runblack.exe` offline, byte-exact, with no CD — exactly like the v1.30 capsule.
> Built and proven: `tools/sd_offline_decrypt_260.py` + `BW260/sd260_v120.capsule`,
> full 4,880,733/4,880,733 byte-exact. See **`SafeDisc_v120_Regenerator.md`**.

---

## The two protections are different ciphers

| | v1.10 (SafeDisc 2.30.033) | v1.20 (SafeDisc 2.60.052) |
|---|---|---|
| `.text` cipher | SDS-BPT + TEA-32 (keyed block cipher) | SDS-BPT + byte-wise AES-CFB (stateful stream) |
| The "key" | 16 bytes, static | a stateful C++ key-machine |
| Keystream | fixed given the key | plaintext-dependent (CFB feedback) |
| Per-byte key material | one TEA key | regenerated every byte by a C++ object graph |
| Portable / reusable? | yes (16-byte key) | yes (232 KB capsule = the byte-0 cipher state) |
| Decrypt any copy offline? | yes, from the key | yes, from the capsule (no static key needed) |

v1.10 key (in `tools/sd2decrypt`): `40628063 c34bb1d8 f53b77f8 31ff40a0`.
`SDS-BPT + TEA(key)` reproduces the runtime decryption 100%.

## v1.20 has no static key — verified

- Self-consistent AES-256 schedule scan (`_src/aes_keyscan.py`, full FIPS-197 expansion
  present in memory) over both the mid-bulk dump and the OEP dump: 0 keys found.
  (`expand256` validated against FIPS-197 A.3: `w8 = 9ba35411`.)
- Direct byte search for the candidate noted during analysis (`1d19914e…`): absent (not even
  the first 8 bytes) in the final dumps. It was a transient/mislabeled value, not a usable key.

The cause is structural (see `SafeDisc_Cipher.md`): v1.20's `.text` cipher regenerates its
per-stage key material (`0x20/0x18/0x10` bytes) every byte via a C++ object graph, and the
keystream depends on the plaintext it just produced (CFB). There is no fixed 16/32-byte value
to lift, and no static key reproduces the keystream.

## Why the regenerator is NOT redundant (correcting the original claim)

The original argument was: "you need a dump to build it, and the dump already *is* the
decryption (`SD2cleaned.exe`), so it's circular." That conflates two different things:

- A **dump** is per-run and per-binary: it is the decrypted output of *that* execution.
- The **capsule** is built once from one dump but is the cipher's **byte-0 state**, so it
  decrypts **any** v1.20 `runblack.exe` offline — including a never-run copy — with no CD.

That is precisely the value (and exactly how the accepted v1.30 capsule works). The "no static
key" finding only means you can't lift a 16/32-byte constant; it does **not** prevent a portable
offline decryptor. You capture the *state* once instead of the *key*.

The genuine subtlety was the capture, not the cryptography: the cipher `0x1cf40` is **reused**,
and its first calls decrypt config/key blobs (`len != 0x1000`), not `.text` (`len == 0x1000`).
A breakpoint on the *first* cipher call captures the **config** byte-0 state — self-consistent but
wrong for `.text`. The fix is a length-aware breakpoint that skips the config calls and snapshots
the first `.text` page. See `SafeDisc_v120_Regenerator.md`.

## How SafeDisc 2.x is defeated here

By unpacking, not by reimplementing the cipher:

```
run the game once  ->  loader decrypts .text in memory + resolves imports
  ->  dump the decrypted image at the OEP        (SD2_UNPACK / SD2cleaned.exe)
  ->  reconstruct the import table               (imptrace.py -> rebuild_nocd.py)
  ->  set EntryPoint = OEP, neuter the loader     (runblack_nocd.exe)
```

Result: `runblack_nocd.exe` loads with no disc and no SafeDisc and reaches the original game
entry point (`OEP 0x7ca49f`), validated by debug-launch to the OEP with all imports resolved.

## Summary

- v1.10: a static key exists; recover it → offline decryptor (`tools/sd2decrypt`).
- v1.20: no static key, but a **universal offline capsule** decryptor (`sd_offline_decrypt_260.py`
  + `sd260_v120.capsule`) — built, full `.text` byte-exact, no CD. Plus the unpacked image
  (`runblack_nocd.exe`) and the full cipher RE (`SafeDisc_Cipher.md` §4, `SafeDisc_v120_Regenerator.md`).
- v1.30: same as v1.20 (universal capsule, `sd280_v130.capsule`).
