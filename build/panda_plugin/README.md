# safedisc_trace -- PANDA plugin

Drives blind cipher identification of the safedisc2cleaner target's bulk
decrypt phase, via PANDA replay + byte-level taint propagation.

## How it works

1. Cleaner emits `cpuid` hypercalls at lifecycle events (see `src/panda.rs`).
2. This plugin listens for the cpuid with `eax = 0xDEADBEEF`.
3. At `CipherWindowBegin` (tag 0x1040):
   - enables taint2
   - labels every byte of the target's encrypted `.text` page-range
     with a unique label (= file offset in the encrypted exe)
4. SafeDisc bulk-decrypts `.text` -- taint propagates through cipher.
5. At `CipherWindowEnd` (tag 0x1041):
   - walks the now-decrypted `.text` VA range
   - dumps `(decrypted_byte_VA, taint_cardinality)` to `safedisc_taint_map.txt`
6. Every instruction that touched tainted data during the window is also
   logged to `safedisc_insns.log`.

The instruction log = the cipher body, no anti-disasm interference, deterministic.

## Docker setup (recommended)

PANDA ships as `pandare/panda:latest`.  This directory contains a `docker-compose.yml` that mounts the project read-write (project root -> `/work` in the container), exposes VNC + QMP, and keeps the container alive for interactive use.

Uses the existing project disks:
- `winxp.img` -- raw 4 GB XP boot disk
- `shared.img` -- raw 512 MB FAT transfer disk (cleaner outputs land here)
- `bw.iso` -- Black & White CD

```
cd build/panda_plugin
docker compose up -d
```

Connect a VNC viewer to `localhost:5900` to see / drive the guest desktop.
QMP control on TCP `localhost:4444` for scripted record / replay.

**Note**: PANDA record/replay requires TCG emulation -- KVM is NOT used.
Expect ~5-10x slowdown vs `emu.sh`.

## Build the plugin inside the container

```
docker compose exec panda bash
cp -r /work/build/panda_plugin/safedisc_trace /panda/panda/plugins/
cd /panda && ./build.sh --target-list=i386-softmmu
```

## Record a cleaner run

```
docker compose exec panda /work/build/panda_plugin/scripts/panda_record.sh
```

The script boots the XP guest with `vm/xp.qcow2` as the system disk and `bw.iso`
(if present at project root) as a CDROM on the secondary IDE.  Drive the
cleaner inside the guest from your VNC viewer; trigger `begin_record` /
`end_record` via the QMP socket on `localhost:4444`.

## Replay with taint

```
docker compose exec panda /work/build/panda_plugin/scripts/panda_replay.sh safedisc_run01
```

Output lands in `build/panda_plugin/output/`:
- `safedisc_trace.log` -- hypercall sequence + progress
- `safedisc_insns.log` -- every tainted instruction during cipher window
- `safedisc_taint_map.txt` -- per-byte taint cardinality of decrypted .text

Output files (cwd of panda):
- `safedisc_trace.log` -- hypercall sequence and progress
- `safedisc_insns.log` -- every tainted instruction during cipher window
- `safedisc_taint_map.txt` -- per-byte taint cardinality of decrypted .text

## Interpreting the output

`safedisc_insns.log` lines look like:
```
<instr_count>  <EIP>  eax=.. ebx=.. ecx=.. edx=.. esi=.. edi=..
```

A typical TEA-style decrypt body shows up as a tight repeating cluster of ~50
instructions per 8-byte block: shifts (`shl`, `shr`), adds, XORs, with the
TEA delta (0x9E3779B9) loaded from a constant address.  Other ciphers show
different but equally recognizable patterns.

`safedisc_taint_map.txt` tells you which decrypted bytes are tainted (= which
input bytes contributed).  In a block cipher each 8-byte decrypted block is
tainted by exactly 8 source bytes (its corresponding ciphertext block); in
a stream cipher the per-byte mapping is 1:1.  The structure of the mapping
identifies the mode.
