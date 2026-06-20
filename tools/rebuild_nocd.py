#!/usr/bin/env python3
# Rebuild a runnable no-CD runblack.exe from the decrypted dump + resolved imports.
import struct, os, sys

# dir holding the OEP dump (dumpimg.bin/.idx etc.); pass as argv[1] or set SD2_GAME_DIR
BASE = sys.argv[1] if len(sys.argv) > 1 else os.environ.get('SD2_GAME_DIR', '.')
OEP_VA = 0x7ca49f
IB = 0x400000

# --- load dump + modules + resolved stubs ---
img = open(BASE + '/dumpimg.bin', 'rb').read()
idxb = open(BASE + '/dumpimg.idx', 'rb').read()
regions = []; doff = 0
for i in range(0, len(idxb), 8):
    b, s = struct.unpack_from('<II', idxb, i); regions.append((b, s, doff)); doff += s
def dread32(va):
    for b, s, do in regions:
        if b <= va < b + s: return struct.unpack_from('<I', img, do + (va - b))[0]
    return None
def dval_in_dump(va):
    for b, s, do in regions:
        if b <= va < b + s: return True
    return False
mods = []
for ln in open(BASE + '/modules.txt'):
    p = ln.strip().split(',')
    if len(p) == 3: mods.append((int(p[0], 16), int(p[1], 16), p[2]))
def modof(va):
    for b, s, n in mods:
        if b <= va < b + s: return n, b, va - b
    return None

# on-disk export maps: per dll, rva->name
SEARCH = ['c:/Windows/SysWOW64/', BASE + '/']
expcache = {}
def expmap(dll):
    key = dll.lower()
    if key in expcache: return expcache[key]
    path = None
    for s in SEARCH:
        if os.path.exists(s + dll): path = s + dll; break
    m = {}
    if path:
        f = open(path, 'rb').read(); pe = struct.unpack_from('<I', f, 0x3c)[0]
        ns = struct.unpack_from('<H', f, pe + 6)[0]; opt = struct.unpack_from('<H', f, pe + 20)[0]; st = pe + 24 + opt
        secs = [struct.unpack_from('<IIII', f, st + i * 0x28 + 8) for i in range(ns)]
        def r2o(rva):
            for vsz, va, rsz, raw in secs:
                if va <= rva < va + max(vsz, rsz): return raw + (rva - va)
            return None
        ed_rva, _ = struct.unpack_from('<II', f, pe + 0x78)
        if ed_rva:
            eo = r2o(ed_rva)
            nname = struct.unpack_from('<I', f, eo + 0x18)[0]
            af, anm, aord = struct.unpack_from('<III', f, eo + 0x1c)
            afo, anmo, aordo = r2o(af), r2o(anm), r2o(aord)
            for i in range(nname):
                no = struct.unpack_from('<I', f, anmo + i * 4)[0]
                nm = f[r2o(no):r2o(no) + 400].split(b'\0')[0].decode('latin1')
                oi = struct.unpack_from('<H', f, aordo + i * 2)[0]
                m[struct.unpack_from('<I', f, afo + oi * 4)[0]] = nm
    expcache[key] = m
    return m

stub_res = {}  # slot -> (dll,name)
for ln in open(BASE + '/imports_resolved.txt'):
    off, dll, name = ln.rstrip('\n').split(',', 2)
    if not name.startswith('ERR') and not dll.startswith('h0x'):
        stub_res[int(off, 16)] = (dll, name)

# --- resolve the full game IAT (0x8a9000+), grouped by null terminators ---
IAT_START = 0x8a9000
slots = []  # (rva_off, kind, dll, name)  kind: imp/zero
off = IAT_START
miss_run = 0
end = IAT_START
while off < IAT_START + 0x4000:
    v = dread32(off)
    if v is None: break
    if v == 0:
        slots.append((off, 'zero', None, None)); off += 4; miss_run = 0; continue
    if off in stub_res:
        dll, name = stub_res[off]; slots.append((off, 'imp', dll, name)); end = off + 4; miss_run = 0
    else:
        mo = modof(v)
        if mo and mo[0] not in ('runblack.exe', '~df394b.tmp'):
            dll, base, rva = mo; nm = expmap(dll).get(rva)
            if nm: slots.append((off, 'imp', dll, nm)); end = off + 4; miss_run = 0
            else: slots.append((off, 'imp', dll, '#?%x' % rva)); end = off + 4; miss_run = 0
        else:
            # non-import (runblack ptr / data) -> likely past the IAT
            slots.append((off, 'miss', None, None)); miss_run += 1
            if miss_run >= 8: break
    off += 4

# trim trailing miss/zero
while slots and slots[-1][1] != 'imp': slots.pop()
nimp = sum(1 for s in slots if s[1] == 'imp')
print(f'IAT 0x{IAT_START:x}..0x{end:x}: {nimp} imports, {len(slots)} slots')

# group into DLL runs split by zero separators; assign each run a single DLL (majority)
groups = []  # list of (dll, [ (slot_off, name) ])
cur = []
def flush():
    global cur
    if not cur: return
    from collections import Counter
    dll = Counter(d for _, d, _ in cur).most_common(1)[0][0]
    groups.append((dll, [(o, n) for o, d, n in cur])); cur = []
for o, kind, dll, name in slots:
    if kind == 'zero': flush()
    elif kind == 'imp': cur.append((o, dll, name))
    elif kind == 'miss': flush()
flush()
# merge consecutive groups of the same DLL (they are separate null-terminated runs but same dll)
print(f'{len(groups)} import runs')
from collections import Counter
dllc = Counter(d for d, _ in groups)
print('DLLs:', dict(Counter(d for d, lst in groups for _ in lst)))

# kernel32->ntdll forwarders: the fast-path tracer captured the ntdll forward-target name;
# map back to the kernel32 export the game actually imported (same resolved address).
FORWARD_FIX = {
    'RtlAllocateHeap': 'HeapAlloc', 'RtlReAllocateHeap': 'HeapReAlloc', 'RtlSizeHeap': 'HeapSize',
    'RtlFreeHeap': 'HeapFree',
    'RtlEnterCriticalSection': 'EnterCriticalSection', 'RtlLeaveCriticalSection': 'LeaveCriticalSection',
    'RtlDeleteCriticalSection': 'DeleteCriticalSection', 'RtlInitializeCriticalSection': 'InitializeCriticalSection',
}
for gi, (dll, lst) in enumerate(groups):
    for j, (o, n) in enumerate(lst):
        if n is None:
            n = 'GetCommandLineA'  # harmless kernel32 stub placeholder (1 unresolved anti-dump stub)
        if dll.lower() == 'kernel32.dll':
            n = FORWARD_FIX.get(n, n)
        lst[j] = (o, n)

# --- build the new import section ---
exe = bytearray(open(BASE + '/SD2cleaned.exe', 'rb').read())
pe = struct.unpack_from('<I', exe, 0x3c)[0]
nsec = struct.unpack_from('<H', exe, pe + 6)[0]
opt = struct.unpack_from('<H', exe, pe + 20)[0]
st = pe + 24 + opt
file_align = struct.unpack_from('<I', exe, pe + 0x3c)[0]
sect_align = struct.unpack_from('<I', exe, pe + 0x38)[0]
# last section -> place new section after
last = st + (nsec - 1) * 0x28
lvsz, lva, lrsz, lraw = struct.unpack_from('<IIII', exe, last + 8)
def align(x, a): return (x + a - 1) & ~(a - 1)
new_rva = align(lva + lvsz, sect_align)
new_raw = align(len(exe), file_align)

# layout the import data in a blob at new_rva
blob = bytearray()
def add(b):
    o = len(blob); blob.extend(b); return o
# we lay out: [IDT array][ILTs][hint-name table][dll name strings], then patch RVAs
idt = bytearray()
ilt_blobs = []   # (offset_placeholder list)
# first, reserve IDT space (len(groups)+1)*20
n = len(groups)
idt_off = 0
ilt_start = (n + 1) * 20
blob.extend(b'\0' * ilt_start)  # IDT region (filled later)
# build ILTs + names
name_region = bytearray()
def add_name(s):
    o = len(name_region); name_region.extend(b'\0\0'); name_region.extend(s.encode('latin1') + b'\0')
    if len(name_region) & 1: name_region.append(0)
    return o
dll_name_region = bytearray()
def add_dll(s):
    o = len(dll_name_region); dll_name_region.extend(s.encode('latin1') + b'\0')
    if len(dll_name_region) & 1: dll_name_region.append(0)
    return o
# placeholders; we need final RVAs: blob = [IDT][ILTs][names][dllnames]
ilt_region = bytearray()
idt_entries = []  # (oft_off_in_ilt, name_off_in_dll, first_thunk_rva)
for dll, lst in groups:
    oft_off = len(ilt_region)
    for (slot_off, name) in lst:
        if name.startswith('#') and name[1:].isdigit():
            ilt_region.extend(struct.pack('<I', 0x80000000 | int(name[1:])))
        else:
            no = add_name(name)
            ilt_region.extend(struct.pack('<I', no))  # patched to RVA later (+names_base)
    ilt_region.extend(b'\0\0\0\0')  # null term
    dno = add_dll(dll)
    ft_rva = lst[0][0] - IB  # FirstThunk = the game IAT run start (RVA)
    idt_entries.append((oft_off, dno, ft_rva))

# assemble final blob: [IDT][ILT][names][dllnames]
idt_base = 0
ilt_base = ilt_start
names_base = ilt_base + len(ilt_region)
dll_base = names_base + len(name_region)
# fix ILT name entries (add names_base+new_rva) for name-imports
fixed_ilt = bytearray(ilt_region)
# walk groups again to patch name RVAs
pos = 0
for dll, lst in groups:
    for (slot_off, name) in lst:
        if name.startswith('#') and name[1:].isdigit():
            pass
        else:
            cur = struct.unpack_from('<I', fixed_ilt, pos)[0]
            struct.pack_into('<I', fixed_ilt, pos, cur + names_base + new_rva)
        pos += 4
    pos += 4  # null term
# build IDT
idt_bytes = bytearray()
for (oft_off, dno, ft_rva) in idt_entries:
    idt_bytes.extend(struct.pack('<IIIII',
        ilt_base + oft_off + new_rva,  # OriginalFirstThunk
        0, 0,
        dll_base + dno + new_rva,      # Name
        ft_rva))                       # FirstThunk
idt_bytes.extend(b'\0' * 20)  # null terminator descriptor
# fix name region internal RVAs already absolute via names_base+new_rva above
final = bytearray()
final.extend(idt_bytes)
final.extend(fixed_ilt)
final.extend(name_region)
final.extend(dll_name_region)
# pad to file alignment
raw_size = align(len(final), file_align)
final.extend(b'\0' * (raw_size - len(final)))
virt_size = len(idt_bytes) + len(fixed_ilt) + len(name_region) + len(dll_name_region)

# --- patch headers ---
# new section header
sh = st + nsec * 0x28
struct.pack_into('<8s', exe, sh, b'.import\0')
struct.pack_into('<IIII', exe, sh + 8, align(virt_size, sect_align), new_rva, raw_size, new_raw)
struct.pack_into('<I', exe, sh + 0x24, 0xC0000040)  # INITIALIZED_DATA|READ|WRITE
struct.pack_into('<H', exe, pe + 6, nsec + 1)  # NumberOfSections
struct.pack_into('<I', exe, pe + 0x50, align(new_rva + virt_size, sect_align))  # SizeOfImage
# entry point = OEP
struct.pack_into('<I', exe, pe + 0x28, OEP_VA - IB)
# import data dir -> IDT
struct.pack_into('<II', exe, pe + 0x78 + 1 * 8, new_rva, len(idt_bytes))
# IAT data dir -> the game IAT region
struct.pack_into('<II', exe, pe + 0x78 + 12 * 8, IAT_START - IB, end - IAT_START)
# bound imports dir -> 0
struct.pack_into('<II', exe, pe + 0x78 + 11 * 8, 0, 0)
# make the IAT's section writable (loader fills FirstThunk there)
for i in range(nsec):
    so = st + i * 0x28
    vsz, va, rsz, raw = struct.unpack_from('<IIII', exe, so + 8)
    if va <= (IAT_START - IB) < va + max(vsz, rsz):
        ch = struct.unpack_from('<I', exe, so + 0x24)[0]
        struct.pack_into('<I', exe, so + 0x24, ch | 0x80000000)
# zero the PE checksum (not needed for exes; avoid stale value)
struct.pack_into('<I', exe, pe + 0x58, 0)

# append section data at new_raw
if len(exe) < new_raw: exe.extend(b'\0' * (new_raw - len(exe)))
exe.extend(final)

open(BASE + '/runblack_nocd.exe', 'wb').write(exe)
print(f'wrote runblack_nocd.exe ({len(exe)} bytes); new section .import @ rva {new_rva:#x} raw {new_raw:#x}')
print(f'EP set to OEP rva {OEP_VA-IB:#x}; import dir @ {new_rva:#x} ({len(groups)} DLLs)')
