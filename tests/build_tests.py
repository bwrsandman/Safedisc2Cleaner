#!/usr/bin/env python3
"""
Build + run the SafeDisc2Cleaner assembly test suite.

Steps:
  1. Assemble tests/test_runner.asm -> build/test_runner.obj
  2. Link -> build/test_runner.exe (console subsystem)
  3. Run via wine; capture stdout to tests/vectors/asm_output.txt

The captured stdout is the oracle for downstream Rust port unit tests.
"""

import os, sys, subprocess, platform, argparse

ROOT     = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
TESTS    = os.path.join(ROOT, 'tests')
BUILD    = os.path.join(ROOT, 'build')
VECTORS  = os.path.join(TESTS, 'vectors')
IS_WIN   = platform.system() == 'Windows'


def to_win(path):
    if IS_WIN:
        return path
    r = subprocess.run(['winepath', '-w', path], capture_output=True, text=True)
    return r.stdout.strip()


def run_tasm(tasm_root, exe_name, *args, cwd=None):
    exe = os.path.join(tasm_root, 'BIN', exe_name)
    cmd = [exe] + list(args) if IS_WIN else ['wine', exe] + list(args)
    r = subprocess.run(cmd, capture_output=True, text=True, cwd=cwd)
    lines = [l for l in (r.stdout + r.stderr).splitlines()
             if not (l.startswith('00') and ':fixme:' in l)]
    return r.returncode, '\n'.join(lines)


def assemble(tasm_root, asm_name, obj_name, cwd):
    asm = os.path.join(TESTS, asm_name)
    obj = os.path.join(BUILD, obj_name)
    rc, out = run_tasm(tasm_root, 'TASM32.EXE', '/ml', '/m5',
                       to_win(asm), to_win(obj), cwd=cwd)
    for l in out.splitlines():
        if any(k in l for k in ('Error', 'Warning', 'Passes')):
            print(' ', l)
    if 'Error messages:    None' not in out:
        sys.exit(f'ERROR: Assembly of {asm_name} failed\n' + out)
    return obj


def link(tasm_root, obj, exe_name, rsp_name):
    lib = os.path.join(tasm_root, 'LIB', 'IMPORT32.LIB')
    exe = os.path.join(BUILD, exe_name)
    rsp = os.path.join(BUILD, rsp_name)
    open(rsp, 'w').write(f'{to_win(obj)}, {to_win(exe)}, , {to_win(lib)}\n')
    rc, out = run_tasm(tasm_root, 'TLINK32.EXE', '-ap', '-Tpe', '-c', '-x',
                       f'@{to_win(rsp)}')
    errors = [l for l in out.splitlines() if 'Error' in l or 'Unresolved' in l]
    if errors:
        sys.exit('ERROR: Link failed:\n' + '\n'.join(errors))
    print(f'  {os.path.getsize(exe):,} bytes -> {exe}')
    return exe


def run_and_capture(exe, out_filename):
    cmd = [exe] if IS_WIN else ['wine', exe]
    r = subprocess.run(cmd, capture_output=True, text=True)
    if r.returncode != 0:
        sys.exit(f'ERROR: runner {exe} exited {r.returncode}\n{r.stderr}')
    stdout_lines = [l for l in r.stdout.splitlines() if l.strip()]
    if not stdout_lines:
        sys.exit(f'ERROR: runner {exe} produced no output')
    os.makedirs(VECTORS, exist_ok=True)
    out_path = os.path.join(VECTORS, out_filename)
    with open(out_path, 'w') as f:
        f.write('\n'.join(stdout_lines) + '\n')
    print(f'  captured {len(stdout_lines)} lines -> {out_path}')
    return out_path, stdout_lines


def main():
    ap = argparse.ArgumentParser(description='Build + run assembly test suite')
    ap.add_argument('--tasm', required=True,
                    help='TASM root directory (contains BIN/ and LIB/)')
    args = ap.parse_args()
    args.tasm = os.path.abspath(args.tasm)

    os.makedirs(BUILD, exist_ok=True)
    SRC = os.path.join(ROOT, 'src')

    # ---- test_runner: copy-paste pure routines, run from tests/ ------------
    print('[test_runner] assemble + link + run')
    obj = assemble(args.tasm, 'test_runner.asm', 'test_runner.obj', cwd=TESTS)
    exe = link(args.tasm, obj, 'test_runner.exe', 'test_link.rsp')
    _, lines1 = run_and_capture(exe, 'asm_output.txt')

    # ---- heavy_runner: INCLUDE src tree, run from src/ ---------------------
    print('\n[heavy_runner] assemble + link + run')
    obj = assemble(args.tasm, 'heavy_runner.asm', 'heavy_runner.obj', cwd=SRC)
    exe = link(args.tasm, obj, 'heavy_runner.exe', 'heavy_link.rsp')
    _, lines2 = run_and_capture(exe, 'heavy_output.txt')

    print('\n--- test_runner vectors ---')
    print('\n'.join(lines1))
    print('\n--- heavy_runner vectors ---')
    print('\n'.join(lines2))
    print('\nPASS')


if __name__ == '__main__':
    main()
