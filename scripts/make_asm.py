#!/usr/bin/env python3
"""Convert ndisasm + binary DATA into a reassemblable TASM .asm file."""

import re, struct, os, argparse

def _defaults():
    here = os.path.dirname(os.path.abspath(__file__))
    return dict(
        exe     = os.path.join(here, '..', 'build', 'unpacked.exe'),
        ndisasm = os.path.join(here, '..', 'build', 'safedisc_code.ndisasm'),
        out     = os.path.join(here, '..', 'build', 'safedisc2cleaner.asm'),
    )

ap = argparse.ArgumentParser()
ap.add_argument('--exe',     default=None)
ap.add_argument('--ndisasm', default=None)
ap.add_argument('--out',     default=None)
_args = ap.parse_args()
_d = _defaults()

EXE_PATH = _args.exe     or _d['exe']
NDISASM  = _args.ndisasm or _d['ndisasm']
OUT_ASM  = _args.out     or _d['out']

IMAGE_BASE   = 0x400000
CODE_VA      = 0x401000
CODE_END     = 0x40b000
DATA_VA      = 0x40b000
DATA_RAW_END = 0x410600   # DATA_VA + rawsize 0x5600
DATA_BSS_END = 0x426000
EP_VA        = 0x409ed9

THUNK_START  = 0x40a11e
THUNK_END    = 0x40a226 + 6

IAT_MAP = {
    0x426110: 'LoadLibraryA',    0x426114: 'GetFileSize',
    0x426118: 'ResumeThread',    0x42611c: 'GetFileTime',
    0x426120: 'FreeLibrary',     0x426124: 'CloseHandle',
    0x426128: 'SetThreadContext', 0x42612c: 'GetProcAddress',
    0x426130: 'ReadProcessMemory', 0x426134: 'ReadFile',
    0x426138: 'GetTickCount',    0x42613c: 'HeapAlloc',
    0x426140: 'HeapCreate',      0x426144: 'CreateProcessA',
    0x426148: 'CreateThread',    0x42614c: 'GetThreadContext',
    0x426150: 'SetFileTime',     0x426154: 'SetFileAttributesA',
    0x426158: 'ExitProcess',     0x42615c: 'GetModuleHandleA',
    0x426160: 'CreateFileA',     0x426164: 'Sleep',
    0x426168: 'SuspendThread',   0x42616c: 'VirtualAlloc',
    0x426170: 'VirtualFree',     0x426174: 'VirtualProtect',
    0x426178: 'WriteFile',       0x42617c: 'WriteProcessMemory',
    0x426180: 'HeapDestroy',
    0x426188: 'CharLowerA',      0x42618c: '_wsprintfA',
    0x426190: 'SendMessageA',    0x426194: 'MoveWindow',
    0x426198: 'MessageBoxA',     0x42619c: 'LoadIconA',
    0x4261a0: 'IsDlgButtonChecked', 0x4261a4: 'GetWindowRect',
    0x4261a8: 'GetDlgItemTextA', 0x4261ac: 'GetDesktopWindow',
    0x4261b0: 'EndDialog',       0x4261b4: 'DialogBoxParamA',
    0x4261b8: 'SendDlgItemMessageA', 0x4261bc: 'CheckRadioButton',
    0x4261c0: 'CheckDlgButton',  0x4261c8: 'GetOpenFileNameA',
}

THUNK_MAP = {}
thunk_va = THUNK_START
for iat_va in sorted(IAT_MAP.keys()):
    THUNK_MAP[thunk_va] = IAT_MAP[iat_va]
    thunk_va += 6

ALL_FUNCS = list(dict.fromkeys(IAT_MAP.values()))

def is_code(va):  return CODE_VA <= va < CODE_END
def is_data(va):  return DATA_VA <= va < DATA_BSS_END
def is_thunk(va): return THUNK_START <= va < THUNK_END

def fmt_hex(val):
    s = f'{val:X}h'
    if s[0].isalpha(): s = '0' + s
    return s

def bh(b):
    s = f'{b:02X}h'
    return ('0' + s) if s[0].isalpha() else s

def label(va):
    if va == EP_VA:   return 'WinMain'
    if va == CODE_VA: return 'L_start'
    return f'L_{va:08X}'

def sym(va):
    if va in THUNK_MAP: return THUNK_MAP[va]
    return label(va)

def split_ops(s):
    depth = 0; parts = []; cur = []
    for c in s:
        if c == '[': depth += 1
        elif c == ']': depth -= 1
        if c == ',' and depth == 0:
            parts.append(''.join(cur).strip()); cur = []
        else:
            cur.append(c)
    if cur: parts.append(''.join(cur).strip())
    return parts

_HEX_IN_BRACKET = re.compile(r'0x([0-9a-fA-F]+)')
_BRACKET_EXPR   = re.compile(r'\[([^\]]+)\]')
_BARE_HEX       = re.compile(r'0x([0-9a-fA-F]+)')

def convert_va_in_operand(op, is_branch):
    """Replace 0x hex VAs with symbolic names.
    Pass 1: replace all 0xVA inside [...] with label.
    Pass 2: replace bare 0xVA with offset label (data) or label (branch).
    """
    def sub_mem(m):
        inner = m.group(1)
        def sub_inner(mm):
            v = int(mm.group(1), 16)
            if is_code(v) or is_data(v): return sym(v)
            return fmt_hex(v)
        new_inner = _HEX_IN_BRACKET.sub(sub_inner, inner)
        return f'[{new_inner}]'
    op = _BRACKET_EXPR.sub(sub_mem, op)

    def sub_imm(m):
        v = int(m.group(1), 16)
        if is_code(v) or is_data(v):
            return sym(v) if is_branch else f'offset {sym(v)}'
        return fmt_hex(v)
    op = _BARE_HEX.sub(sub_imm, op)
    return op

def fixhex(op):
    def sub(m):
        v = int(m.group(1), 16)
        return str(v) if v < 0x10 else fmt_hex(v)
    return re.sub(r'0x([0-9a-fA-F]+)', sub, op)

SIZE_KEYWORDS = re.compile(r'\b(byte|word|dword)\b(?!\s+ptr)', re.I)
def add_ptr(s):
    return SIZE_KEYWORDS.sub(lambda m: m.group(1) + ' ptr', s)

REG_SIZES = {
    **{r: 'dword' for r in ('eax','ebx','ecx','edx','esi','edi','esp','ebp')},
    **{r: 'word'  for r in ('ax','bx','cx','dx','si','di','sp','bp')},
    **{r: 'byte'  for r in ('al','bl','cl','dl','ah','bh','ch','dh')},
}
_HAS_SIZE = re.compile(r'\b(byte|word|dword)\s+ptr\b', re.I)
_MEM_ANY  = re.compile(r'\[([^\]]+)\]')  # any memory ref

def fix_mem_size(parts):
    """Add size ptr to memory refs that lack one when the register implies a specific size."""
    sz = None
    for p in parts:
        ps = p.strip().lower()
        if ps in REG_SIZES:
            sz = REG_SIZES[ps]
            break
    if sz is None or sz == 'dword':
        return parts
    result = []
    for p in parts:
        if _MEM_ANY.search(p) and not _HAS_SIZE.search(p):
            p = _MEM_ANY.sub(lambda m: f'{sz} ptr [{m.group(1)}]', p)
        result.append(p)
    return result

def clamp_imm(ops_str):
    """Clamp 64-bit immediates (NASM sign-extension display) to 32-bit."""
    def sub(m):
        try:
            v = int(m.group(1).rstrip('hH'), 16)
        except ValueError:
            return m.group(0)
        if v > 0xFFFFFFFF:
            v &= 0xFFFFFFFF
            return fmt_hex(v)
        return m.group(0)
    return re.sub(r'\b(0[0-9A-Fa-f]{8,}h)\b', sub, ops_str)

BRANCHES = {
    'call','jmp',
    'jz','jnz','je','jne',
    'jl','jnl','jle','jnle','jg','jng','jge','jnge',
    'ja','jna','jae','jnae','jb','jnb','jbe','jnbe',
    'jc','jnc',
    'js','jns','jo','jno','jp','jnp','jpe','jpo',
    'jcxz','jecxz','loopz','loopnz','loop','loope','loopne',
}

_BARE_MEM_HEX = re.compile(r'\[(\d[0-9A-Fa-f]+h)\]')

def add_ds_to_bare_addrs(ops_str):
    """TASM requires ds: prefix for absolute hex addresses without a segment/label.
    E.g. [439AF0h] → ds:[439AF0h], [0C3004034h] → ds:[0C3004034h].
    """
    return _BARE_MEM_HEX.sub(lambda m: f'[ds:{m.group(1)}]', ops_str)

_SHIFT1_MNEMS = {'shr','shl','sar','sal','ror','rol','rcr','rcl'}

def convert_instruction(mnem, operands):
    mnem_l = mnem.lower()
    is_branch = mnem_l in BRANCHES

    if not operands:
        return mnem_l, ''

    # ndisasm shows D1-form (shift-by-1 implied) as 'shr reg,0x0' — fix to 1
    if mnem_l in _SHIFT1_MNEMS and operands.endswith(',0x0'):
        operands = operands[:-3] + '1'

    parts = split_ops(operands)
    out = []
    for i, p in enumerate(parts):
        p = p.replace('dword near ', 'dword ptr ')
        p = p.replace('short ', '')
        p = convert_va_in_operand(p, is_branch and i == 0)
        p = fixhex(p)
        p = add_ptr(p)
        out.append(p)

    out = fix_mem_size(out)
    ops = ', '.join(out)
    ops = re.sub(r'dword ptr (offset \w+)$', r'\1', ops)
    ops = add_ds_to_bare_addrs(ops)
    ops = clamp_imm(ops)
    return mnem_l, ops


# ─── Pass 1: parse ndisasm + collect label targets ────────────────────────────
ndisasm_lines = open(NDISASM).readlines()

label_targets = {CODE_VA, EP_VA}
parsed = []

for line in ndisasm_lines:
    line = line.rstrip()
    if not line: continue
    m = re.match(r'^([0-9A-Fa-f]{8})\s+([0-9A-Fa-f]+)\s+(.*)', line)
    if not m: continue
    addr, raw, rest = m.group(1), m.group(2), m.group(3).strip()
    va = int(addr, 16)
    parts = rest.split(None, 1)
    mnem = parts[0] if parts else ''
    operands = parts[1] if len(parts) > 1 else ''
    raw_bytes = bytes.fromhex(raw)
    raw_len = len(raw_bytes)
    parsed.append((va, raw_len, mnem, operands, raw_bytes))

    if mnem.lower() in BRANCHES:
        m2 = re.search(r'0x([0-9a-fA-F]+)\s*$', operands)
        if m2:
            tgt = int(m2.group(1), 16)
            if is_code(tgt) and not is_thunk(tgt):
                label_targets.add(tgt)
    for m2 in re.finditer(r'0x([0-9a-fA-F]{6,8})', operands):
        ref = int(m2.group(1), 16)
        if is_data(ref):
            label_targets.add(ref)
        elif is_code(ref) and not is_thunk(ref) and mnem.lower() not in BRANCHES:
            label_targets.add(ref)


# ─── Pass 2: emit TASM source ────────────────────────────────────────────────
out = []
out += [
    '; SafeDisc2Cleaner v1.2.0 — TASM 5.0 reassembly',
    '.386',
    'MODEL FLAT',
    '',
]
for fn in ALL_FUNCS:
    out.append(f'EXTRN {fn}:PROC')
out.append('')
out += [
    'CODE SEGMENT USE32 PARA PUBLIC USE32 "CODE"',
    'ASSUME CS:CODE, DS:DATA, ES:DATA, SS:DATA, FS:NOTHING',
    '',
]

def emit_raw_bytes_split(va, raw_bytes_local):
    """Emit bytes as db, inserting labels at label_target offsets within the span."""
    i = 0
    n = len(raw_bytes_local)
    while i < n:
        cur_va = va + i
        if cur_va in label_targets:
            out.append(f'{label(cur_va)}:')
        # Find next label boundary within this instruction
        next_split = next((v - va for v in label_targets
                           if va < v < va + n and v > cur_va), n)
        chunk = raw_bytes_local[i:next_split]
        if not chunk:
            chunk = raw_bytes_local[i:i+1]
        out.append('\tdb\t' + ', '.join(bh(b) for b in chunk))
        i += len(chunk)

for va, raw_len, mnem, operands, raw_bytes in parsed:
    # Skip thunk stubs and all post-thunk content (TLINK32 regenerates thunks + padding)
    if va >= THUNK_START:
        continue

    # Check for labels that fall INSIDE this instruction (overlapping streams)
    mid_labels = [v for v in label_targets if va < v < va + raw_len]
    if mid_labels:
        if va in label_targets:
            out.append(f'{label(va)}:')
        emit_raw_bytes_split(va, raw_bytes)
        continue

    # 00 00 padding bytes
    if mnem.lower() == 'add' and operands == '[eax],al':
        if va in label_targets:
            out.append(f'{label(va)}:')
        out.append('\tdb\t0, 0')
        continue

    mnem_out, ops_out = convert_instruction(mnem, operands)

    if va in label_targets:
        out.append(f'{label(va)}:')

    asm_line = f'\t{mnem_out}'
    if ops_out:
        asm_line += f'\t{ops_out}'
    out.append(asm_line)

out += ['', 'CODE ENDS', '']

# ─── DATA segment ─────────────────────────────────────────────────────────────
rawdata   = open(EXE_PATH, 'rb').read()
DATA_RAW_OFF  = 0x9a00
DATA_RAW_SIZE = 0x5600
data_bytes = rawdata[DATA_RAW_OFF : DATA_RAW_OFF + DATA_RAW_SIZE]

out += ['DATA SEGMENT PARA PUBLIC USE32 "DATA"', '']

i = 0
while i < len(data_bytes):
    va = DATA_VA + i
    if va in label_targets:
        out.append(f'{label(va)} LABEL DWORD')
    next_label_va = min((v for v in label_targets if DATA_VA <= v < DATA_RAW_END and v > va),
                        default=DATA_RAW_END)
    max_i = min(next_label_va - DATA_VA, len(data_bytes))
    # string run
    run = []; j = i
    while j < max_i and 0x20 <= data_bytes[j] <= 0x7e:
        run.append(chr(data_bytes[j])); j += 1
    if len(run) >= 4:
        s = ''.join(run).replace("'", "''")
        out.append(f"\tdb\t'{s}'")
        i = j
    else:
        chunk = data_bytes[i:min(i+16, max_i)]
        if not chunk: i += 1; continue
        out.append('\tdb\t' + ', '.join(bh(b) for b in chunk))
        i += len(chunk)

# BSS with labels
bss_labels = sorted(v for v in label_targets if DATA_RAW_END <= v < DATA_BSS_END)
bss_cur = DATA_RAW_END
for lva in bss_labels:
    gap = lva - bss_cur
    if gap > 0:
        out.append(f'\tdb\t{gap} dup(?)')
    out.append(f'{label(lva)} LABEL DWORD')
    bss_cur = lva
remaining = DATA_BSS_END - bss_cur
if remaining > 0:
    out.append(f'\tdb\t{remaining} dup(?)')

out += ['', 'DATA ENDS', '', 'END WinMain']

result = '\n'.join(out)
open(OUT_ASM, 'w').write(result)

n_code_labels = sum(1 for v in label_targets if is_code(v))
n_data_labels = sum(1 for v in label_targets if is_data(v))
print(f'Written {len(out)} lines → {OUT_ASM}')
print(f'Code labels: {n_code_labels}  Data labels: {n_data_labels}  Thunks stripped: {len(THUNK_MAP)}')
