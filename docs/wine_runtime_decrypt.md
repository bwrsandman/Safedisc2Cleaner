# Running the runtime cleaner on Linux/Wine (no Windows VM)

## Summary

The cleaner is a **runtime unpacker**: it launches the protected target, lets the
target's own SafeDisc loader decrypt itself in memory, then snapshots and rebuilds
a clean PE. The whole flow runs under Wine on Linux; the output's decrypted code
section is byte-identical to a Windows-VM-produced reference.

## Why the VM seemed necessary

SafeDisc 2's loader depends on a kernel-mode driver (`secdrv`). Wine has no
kernel-mode driver support, so the driver fails to load. The loader's key
derivation then queries the driver, gets nothing, and the target self-terminates
very early — long before any decryption happens.

## What unblocks it

The driver is only ever reached through a small, well-defined user-mode interface:
a device open plus a single device-control code carrying a handful of commands. The
driver's responses for a passing check are effectively constant (the modern driver
revision returns fixed values per command). So the driver can be replaced by a
**user-mode shim** that answers those control requests directly — no kernel
component, fully Wine-compatible.

This is the same approach the public `SafeDiscShim` project takes. The shim lives
in `tools/secdrv_shim/`. It hooks:

- `ntdll!NtDeviceIoControlFile` — IOCTL `0xef002407` → faked `ProcessMainIoctl`
- `kernel32!CreateFileA` — `\\.\Secdrv` → returns a dummy handle
- `ntdll!NtLoadDriver` → returns `STATUS_SUCCESS`

The cleaner injects the shim into the target right after spawning it (target starts
suspended, shim is loaded via remote `LoadLibrary`, then normal unpack proceeds).
Injection is gated by `SD2_SHIM_DLL` so default behavior is unchanged.

## How to run

### 1. Build the cleaner

```bash
cargo xwin build --release --target i686-pc-windows-msvc --xwin-arch x86
```

Binary: `target/i686-pc-windows-msvc/release/safedisc2cleaner.exe`

### 2. Build the shim

Requires `i686-w64-mingw32-g++` and MinHook (vendored in `tools/secdrv_shim/`):

```bash
cd tools/secdrv_shim
make
# produces: drvmgt.dll
```

### 3. Run

Must be invoked from a directory containing the target's own runtime DLLs
(e.g. `IFC22.dll` for Black & White). If those are missing the target pops a
blocking missing-DLL dialog before decryption starts.

```bash
cd /path/to/game/dir      # must contain IFC22.dll etc.

WINEPREFIX=$HOME/.sd2_wineprefix \
SD2_SHIM_DLL=/path/to/tools/secdrv_shim/drvmgt.dll \
  wine /path/to/safedisc2cleaner.exe target.exe
```

Output: `SD2cleaned.exe` in the current directory.

## Result / validation

With the shim active the full pipeline completes under Wine: the loader passes its
checks, in-memory decryption runs, the bulk-decrypt key is recovered live, import
and call fix-ups run, and a cleaned PE is written. Output `.text` and `.rdata`
match the Windows-VM reference byte-for-byte. The `.data` tail differs only by the
chosen output-size variant and the documented runtime-sourced data blocks.

## Caveats

- The synthesized driver replies include one value derived from a volatile system
  counter. Key derivation consumed only the constant per-command values in
  validation; confirm this holds for other protected titles/versions.
- A genuine media/disc check is separate from the driver check and did not block
  decryption in the tested run. It may matter for other titles.
- Validated on a single title/version (SD 2.10.030). Driver-reply constants are
  expected to be protection-wide but should be checked against more samples.
