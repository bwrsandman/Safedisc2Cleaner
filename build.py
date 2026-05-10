#!/usr/bin/env python3
"""
Build script for SafeDisc2Cleaner v1.2 reassembly.
Runs on Linux, macOS, Windows.

Steps:
  1. Unpack orig/Safedisc2Cleaner.exe  (reference for verification only)
  2. Assemble   src/safedisc2cleaner.asm
  3. Compile    res/safedisc2cleaner.rc
  4. Link       → build/rebuilt.exe
  5. Verify     CODE and DATA sections byte-identical; layout matches for others

Requirements:
  - Python 3.8+
  - upx        (in PATH)
  - TASM 5.0   (pass via --tasm)
                Download: https://github.com/qb40/tasm/releases/download/1.0.0/tasm.zip
  - wine       (Linux/macOS only — not needed on Windows)
"""

import os, sys, struct, subprocess, platform, shutil, argparse

ROOT  = os.path.dirname(os.path.abspath(__file__))
BUILD = os.path.join(ROOT, 'build')
IS_WIN = platform.system() == 'Windows'

# ── Helpers ───────────────────────────────────────────────────────────────────
def run_tasm(tasm_root, exe_name, *args, cwd=None):
    exe = os.path.join(tasm_root, 'BIN', exe_name)
    cmd = [exe] + list(args) if IS_WIN else ['wine', exe] + list(args)
    r = subprocess.run(cmd, capture_output=True, text=True, cwd=cwd)
    lines = [l for l in (r.stdout + r.stderr).splitlines()
             if not (l.startswith('00') and ':fixme:' in l)]
    return r.returncode, '\n'.join(lines)

def to_win(path):
    if IS_WIN:
        return path
    r = subprocess.run(['winepath', '-w', path], capture_output=True, text=True)
    return r.stdout.strip()

def get_sections(path):
    d = open(path, 'rb').read()
    pe  = struct.unpack_from('<I', d, 0x3c)[0]
    ns  = struct.unpack_from('<H', d, pe+6)[0]
    osz = struct.unpack_from('<H', d, pe+20)[0]
    ep  = struct.unpack_from('<I', d, pe+24+16)[0]
    so  = pe+24+osz
    secs = {}
    for i in range(ns):
        o = so+i*40
        nm = d[o:o+8].rstrip(b'\x00').decode('ascii', 'replace')
        vs,va,rs,ro = struct.unpack_from('<IIII', d, o+8)[:4]
        secs[nm] = dict(vaddr=va, vsize=vs, rawsize=rs, data=d[ro:ro+rs])
    return ep, secs

# ── Steps ──────────────────────────────────────────────────────────────────────
def step_unpack():
    print('[1/4] Unpacking reference...')
    out = os.path.join(BUILD, 'unpacked.exe')
    if os.path.exists(out):
        print('  (cached)')
        return out
    r = subprocess.run(['upx', '-d', os.path.join(ROOT, 'orig', 'Safedisc2Cleaner.exe'),
                        '-o', out], capture_output=True, text=True)
    if r.returncode != 0:
        sys.exit(f'ERROR: upx failed:\n{r.stdout}{r.stderr}')
    print(f'  {os.path.getsize(out):,} bytes')
    return out

def step_assemble(tasm_root):
    print('[2/4] Assembling...')
    src_dir = os.path.join(ROOT, 'src')
    asm = os.path.join(src_dir, 'winmain.asm')
    obj = os.path.join(BUILD, 'safedisc2cleaner.obj')
    rc, out = run_tasm(tasm_root, 'TASM32.EXE', '/ml', '/m5', to_win(asm), to_win(obj),
                       cwd=src_dir)
    for l in out.splitlines():
        if any(k in l for k in ('Error', 'Warning', 'Passes')):
            print(' ', l)
    if 'Error messages:    None' not in out:
        sys.exit('ERROR: Assembly failed')
    return obj

def step_resources(tasm_root):
    print('[3/4] Compiling resources...')
    res_dir = os.path.join(ROOT, 'res')
    rc_file = os.path.join(res_dir, 'safedisc2cleaner.rc')
    res_out = os.path.join(BUILD, 'safedisc2cleaner.res')
    cmd = ([os.path.join(tasm_root, 'BIN', 'BRCC32.EXE'), '-fo', res_out, rc_file]
           if IS_WIN else
           ['wine', os.path.join(tasm_root, 'BIN', 'BRCC32.EXE'),
            '-fo', to_win(res_out), to_win(rc_file)])
    r = subprocess.run(cmd, cwd=res_dir, capture_output=True, text=True)
    lines = [l for l in (r.stdout + r.stderr).splitlines()
             if not (l.startswith('00') and ':fixme:' in l)]
    errors = [l for l in lines if 'Error' in l]
    if errors:
        sys.exit('ERROR: BRCC32 failed:\n' + '\n'.join(errors))
    print('  OK')
    return res_out

def step_link(tasm_root, obj, res):
    print('[4/4] Linking...')
    lib = os.path.join(tasm_root, 'LIB', 'IMPORT32.LIB')
    exe = os.path.join(BUILD, 'rebuilt.exe')
    rsp = os.path.join(BUILD, 'link.rsp')
    open(rsp, 'w').write(
        f'{to_win(obj)}, {to_win(exe)}, , {to_win(lib)}, , {to_win(res)}\n')
    rc, out = run_tasm(tasm_root, 'TLINK32.EXE', '-aa', '-Tpe', '-c', '-x',
                       f'@{to_win(rsp)}')
    errors = [l for l in out.splitlines() if 'Error' in l or 'Unresolved' in l]
    if errors:
        sys.exit('ERROR: Link failed:\n' + '\n'.join(errors))
    print(f'  {os.path.getsize(exe):,} bytes → {exe}')
    return exe

def step_verify(unpacked, rebuilt):
    print('\n=== Verification ===')
    orig_ep,  O = get_sections(unpacked)
    built_ep, B = get_sections(rebuilt)
    fail = False

    ep_ok = orig_ep == built_ep
    print(f"EP  orig={hex(orig_ep)} built={hex(built_ep)}  {'OK' if ep_ok else 'FAIL'}")
    if not ep_ok:
        fail = True

    EXACT  = ('CODE', 'DATA')
    LAYOUT = ('.idata', '.reloc', '.rsrc')

    for nm in EXACT + LAYOUT:
        o = O.get(nm); b = B.get(nm)
        if o is None or b is None:
            print(f'{nm:10} MISSING  FAIL'); fail = True; continue

        va_ok  = o['vaddr']   == b['vaddr']
        rs_ok  = o['rawsize'] == b['rawsize']
        dat_ok = o['data']    == b['data']

        if nm in EXACT:
            ok = va_ok and rs_ok and dat_ok
            nd = (sum(x != y for x, y in zip(o['data'], b['data']))
                  if rs_ok and not dat_ok else 0)
            data_note = 'IDENTICAL' if dat_ok else f'{nd} byte diffs'
            print(f'{nm:10} vaddr={"OK" if va_ok else "FAIL"} '
                  f'rawsize={"OK" if rs_ok else "FAIL"} data={data_note}  '
                  f'{"OK" if ok else "FAIL"}')
            if not ok:
                fail = True
        else:
            ok = va_ok and rs_ok
            note = ''
            if not dat_ok and rs_ok:
                nd = sum(x != y for x, y in zip(o['data'], b['data']))
                note = f' ({nd} byte diffs in data — known BRCC32 limitation)'
            print(f'{nm:10} vaddr={"OK" if va_ok else "FAIL"} '
                  f'rawsize={"OK" if rs_ok else "FAIL"}{note}  '
                  f'{"OK" if ok else "FAIL"}')
            if not ok:
                fail = True

    print()
    print('PASS' if not fail else 'FAIL')
    return 0 if not fail else 1

# ── Main ───────────────────────────────────────────────────────────────────────
def main():
    ap = argparse.ArgumentParser(description='Build SafeDisc2Cleaner reassembly')
    ap.add_argument('--tasm', required=True,
                    help='TASM root directory (contains BIN/ and LIB/). '
                         'Download: https://github.com/qb40/tasm/releases/download/1.0.0/tasm.zip')
    ap.add_argument('--verify-only', action='store_true',
                    help='Skip build; only verify existing build/rebuilt.exe')
    args = ap.parse_args()
    args.tasm = os.path.abspath(args.tasm)

    os.makedirs(BUILD, exist_ok=True)

    unpacked = step_unpack()

    if not args.verify_only:
        obj = step_assemble(args.tasm)
        res = step_resources(args.tasm)
        exe = step_link(args.tasm, obj, res)
    else:
        exe = os.path.join(BUILD, 'rebuilt.exe')

    sys.exit(step_verify(unpacked, exe))

if __name__ == '__main__':
    main()
