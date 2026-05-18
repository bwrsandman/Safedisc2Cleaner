# SafeDisc2Cleaner v1.2 -- Reassembly

Byte-for-byte reassembly of SafeDisc2Cleaner v1.2 (2001-2003, r!sc / waste_me / bOOls eYe).

**Compiler:** TASM 5.0 + TLINK32 (Borland Turbo Assembler)  
**Language:** x86 Win32 assembly  
**Packer:** UPX

## Directory layout

```
orig/                       Packed original exe (UPX)
res/                        Resource sources (.rc, .bmp, .ico)
scripts/                    make_asm.py -- RE tool: ndisasm output -> TASM
build/                      Build artifacts (gitignored)
build.py                    Cross-platform build + verify script
src/
  winmain.asm               Root file (TASM entry point): model, externs, segment
                            declarations, includes all other units, WinMain +
                            dialog proc + UI helper, END WinMain
  entry.asm                 L_start: launch child process via CreateProcessA
  pe_scan.asm               PE section reader + XOR decrypt utilities
  inject_phase1.asm         Injection phase 1: section scan, import table build
  file_write.asm            File write + thread context wait loop
  big_decrypt.asm           Large XOR decryption block (shellcode key setup)
  pe_loader.asm             PE loading with stack-frame functions
  import_parse.asm          Import table parsing
  import_resolve.asm        Import resolution
  relocations.asm           Relocation and fixup
  patches.asm               SafeDisc-specific patches + error handlers
  data/
    shellcode.asm           Raw shellcode blobs injected into target process
    big_table.asm           Large encrypted data table
    patches_data.asm        Patch byte templates written into target process
    strings.asm             Null-terminated strings
    openfilename_data.asm   OPENFILENAME struct instance + zeroed buffers
    variables.asm           BSS: all uninitialized working buffers
```

## Known binary matches

| Section  | Match        | Notes                                       |
|----------|--------------|---------------------------------------------|
| CODE     | IDENTICAL    | All 37,888 bytes                            |
| DATA     | IDENTICAL    | All 22,016 bytes (init) + BSS               |
| .idata   | layout only  | Import table ordering differs               |
| .reloc   | layout only  | Relocation entries differ                   |
| .rsrc    | layout only  | BRCC32 5.0 quirks: bitmap sizes off by 2B each, icon `biSizeImage` set, VERSION `wType` fields |

Entry point, section sizes, and virtual addresses match exactly.

## Build requirements

| Tool    | Source                                                                       |
|---------|------------------------------------------------------------------------------|
| Python  | python.org (3.8+)                                                            |
| upx     | `apt install upx` / `brew install upx` / upx.github.io                       |
| TASM    | https://github.com/qb40/tasm/releases/download/1.0.0/tasm.zip                |
| wine    | Linux/macOS only -- `apt install wine` / `brew install wine`                 |

## Quick start

```sh
python3 build.py --tasm /path/to/tasm   # directory containing BIN/ and LIB/
```

On Windows, wine is not needed -- TASM runs natively:

```cmd
python build.py --tasm C:\tasm
```

## PE / SafeDisc layout map

`scripts/pe_map.py` prints a section map of any PE file with SafeDisc
encryption status annotated.  Works on the cleaner's own outputs (cleaned
or original) and on any SafeDisc 2.x protected target.

```sh
python3 scripts/pe_map.py path/to/target.exe
```

Optional second/third args: Phase 0c dump files (`text_encrypted.bin`,
`text_decrypted.bin`) -- shows how much of the encrypted section has been
captured.

```sh
python3 scripts/pe_map.py target.exe text_encrypted.bin text_decrypted.bin
```

Example output:

```
target.exe: 0x81b58f bytes (8.1M)
  SafeDisc 2.10.030 signature detected

idx name           VA       VSize      PtrRaw      SzRaw  status
  0 .text     0x00001000 0x003e91cd 0x00001000 0x003ea000  ENCRYPTED on disk
  1 .rdata    0x003eb000 0x0010a2de 0x003eb000 0x0010b000  plain
  2 .data     0x004f6000 0x005e9b00 0x004f6000 0x00268000  plain
  3 SELFMOD   0x00ae0000 0x00000bed 0x0075e000 0x00001000  SafeDisc-added ***
  4 .rsrc     0x00ae1000 0x0000393e 0x0075f000 0x00004000  plain
  5 stxt774   0x00ae5000 0x00000571 0x00764000 0x00001000  SafeDisc-added ***
  6 stxt371   0x00ae6000 0x00003764 0x00765000 0x00003800  SafeDisc-added ***

capture: 64.0K of .text (1.60%)

progress bar (each cell = ~1% of file):
#############################...............................
legend: # = encrypted code, S = SafeDisc-added section, . = plain
```

## Tests

Two TASM-built console exes exercise the assembly with deterministic inputs and
dump results to stdout. Captured output is committed under `tests/vectors/` and
serves as the known-answer reference for future ports.

```sh
python3 tests/build_tests.py --tasm /path/to/tasm
```

- `tests/test_runner.asm` -- self-contained runner that copies pure PROCs
  verbatim from `src/` (crypto primitives, PE section walks, Lehmer RNG, MD5,
  TEA, etc.). Output: `tests/vectors/asm_output.txt`.
- `tests/heavy_runner.asm` -- pulls the full `src/` tree via a single
  `INCLUDE patches.asm` and stubs out `set_status_text`, error handlers, and
  dialog constants so the chain assembles. Exercises orchestration routines
  (decrypt_imports, demangle, fix_opcodes, fix_calls, ...) against synthetic
  fixtures. Output: `tests/vectors/heavy_output.txt`.

## About

From the version info: *"(c) r!sc, waste_me & bOOls eYe"*  
Homepage: http://boolseye.cjb.net (defunct)

The binary is a small Win32 dialog app that patches SafeDisc 2.x protected games
by rewriting the protection loader in a suspended process.
It uses `WriteProcessMemory` / `SetThreadContext` / `ResumeThread` to inject a fix.

Source: https://sta.c64.org/winprg.html
