# SafeDisc2Cleaner v1.2 — Reassembly

Byte-for-byte reassembly of SafeDisc2Cleaner v1.2 (2001–2003, r!sc / waste_me / bOOls eYe).

**Compiler:** TASM 5.0 + TLINK32 (Borland Turbo Assembler)  
**Language:** x86 Win32 assembly  
**Packer:** UPX

## Directory layout

```
orig/     Packed original exe (UPX)
src/      TASM source
res/      Resource sources (.rc, .bmp, .ico)
scripts/  make_asm.py — RE tool: ndisasm output → TASM (used to bootstrap src/)
build/    Build artifacts (gitignored)
build.py  Cross-platform build + verify script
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
| upx     | `apt install upx` / `brew install upx` / upx.github.io                     |
| TASM    | https://github.com/qb40/tasm/releases/download/1.0.0/tasm.zip               |
| wine    | Linux/macOS only — `apt install wine` / `brew install wine`                 |

## Quick start

```sh
python3 build.py --tasm /path/to/tasm   # directory containing BIN/ and LIB/
```

On Windows, wine is not needed — TASM runs natively:

```cmd
python build.py --tasm C:\tasm
```

## About

From the version info: *"(c) r!sc, waste_me & bOOls eYe"*  
Homepage: http://boolseye.cjb.net (defunct)

The binary is a small Win32 dialog app that patches SafeDisc 2.x protected games
by rewriting the protection loader in a suspended process.
It uses `WriteProcessMemory` / `SetThreadContext` / `ResumeThread` to inject a fix.

Source: https://sta.c64.org/winprg.html
