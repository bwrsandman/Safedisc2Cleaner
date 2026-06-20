#!/usr/bin/env python3
# SafeDisc import tracer: emulate each stub through the resolver (Unicorn), capture the API it calls.
import struct, os, sys
from unicorn import *
from unicorn.x86_const import *

# dir holding the OEP dump (dumpimg.bin/.idx etc.); pass as argv[1] or set SD2_GAME_DIR
BASE_DIR = sys.argv[1] if len(sys.argv) > 1 else os.environ.get('SD2_GAME_DIR', '.')
SEARCH = [os.environ.get('SD2_SYSWOW64', 'c:/Windows/SysWOW64/'), BASE_DIR + '/']

img = open(BASE_DIR + '/dumpimg.bin', 'rb').read()
idxb = open(BASE_DIR + '/dumpimg.idx', 'rb').read()
regions = []  # (base,size,doff)
doff = 0
for i in range(0, len(idxb), 8):
    b, s = struct.unpack_from('<II', idxb, i); regions.append((b, s, doff)); doff += s
def dread(va, n):
    for b, s, do in regions:
        if b <= va < b + s:
            off = do + (va - b); return img[off:off + min(n, b + s - va)]
    return None
def dread32(va):
    x = dread(va, 4); return struct.unpack('<I', x)[0] if x and len(x) == 4 else None

mods = []
for ln in open(BASE_DIR + '/modules.txt'):
    p = ln.strip().split(',')
    if len(p) == 3: mods.append((int(p[0], 16), int(p[1], 16), p[2]))
def modof(va):
    for b, s, n in mods:
        if b <= va < b + s: return n, b, va - b
    return None
def base_for_name(s):
    s = s.lower().strip()
    if not s.endswith('.dll'): s2 = s + '.dll'
    else: s2 = s
    for b, sz, n in mods:
        nn = n.lower()
        if nn == s or nn == s2: return b
    for b, sz, n in mods:  # prefix match (handle paths)
        if n.lower().rsplit('\\', 1)[-1] in (s, s2): return b
    return 0
def find_dll(name):
    for s in SEARCH:
        if os.path.exists(s + name): return s + name
    return None

uc = Uc(UC_ARCH_X86, UC_MODE_32)
mapped = []  # list of (base,end) ranges
def is_mapped(p):
    for b, e in mapped:
        if b <= p < e: return True
    return False
def umap(base, size):
    a = base & ~0xfff; e = (base + size + 0xfff) & ~0xfff
    # split into maximal sub-ranges not already mapped, map each in one call
    p = a
    while p < e:
        if is_mapped(p): p += 0x1000; continue
        q = p
        while q < e and not is_mapped(q): q += 0x1000
        try:
            uc.mem_map(p, q - p); mapped.append((p, q))
        except Exception:
            # fall back page-by-page
            for pg in range(p, q, 0x1000):
                try: uc.mem_map(pg, 0x1000); mapped.append((pg, pg + 0x1000))
                except: pass
        p = q
def uwrite(va, data):
    try: uc.mem_write(va, data)
    except: pass

# map dump regions
for b, s, do in regions:
    umap(b, s); uwrite(b, img[do:do + s])

api_map = {}        # addr -> (dll,name)
exp_by_name = {}    # (dll_lower,name) -> addr
def map_pe(base, path, dllname):
    f = open(path, 'rb').read(); pe = struct.unpack_from('<I', f, 0x3c)[0]
    sizeimg = struct.unpack_from('<I', f, pe + 0x50)[0]
    hdrsz = struct.unpack_from('<I', f, pe + 0x54)[0]
    in_dump = is_mapped(base)  # low DLLs already captured in dumpimg (loaded+relocated)
    if not in_dump:
        umap(base, sizeimg); uwrite(base, f[:hdrsz])
    ns = struct.unpack_from('<H', f, pe + 6)[0]; opt = struct.unpack_from('<H', f, pe + 20)[0]; st = pe + 24 + opt
    secs = []
    for i in range(ns):
        vsz, va, rsz, raw = struct.unpack_from('<IIII', f, st + i * 0x28 + 8)
        secs.append((va, vsz, raw, rsz))
        if raw and rsz and not in_dump: uwrite(base + va, f[raw:raw + rsz])
    def r2o(rva):
        for va, vsz, raw, rsz in secs:
            if va <= rva < va + max(vsz, rsz): return raw + (rva - va)
        return None
    ed_rva, ed_sz = struct.unpack_from('<II', f, pe + 0x78)
    if ed_rva:
        eo = r2o(ed_rva)
        nfunc, nname = struct.unpack_from('<II', f, eo + 0x14)
        af, anm, aord = struct.unpack_from('<III', f, eo + 0x1c)
        afo, anmo, aordo = r2o(af), r2o(anm), r2o(aord)
        for i in range(nname):
            no = struct.unpack_from('<I', f, anmo + i * 4)[0]
            nm = f[r2o(no):r2o(no) + 400].split(b'\0')[0].decode('latin1')
            oi = struct.unpack_from('<H', f, aordo + i * 2)[0]
            frva = struct.unpack_from('<I', f, afo + oi * 4)[0]
            api_map[base + frva] = (dllname, nm); exp_by_name[(dllname.lower(), nm)] = base + frva

for b, s, n in mods:
    if n.lower() in ('runblack.exe', '~df394b.tmp'): continue
    p = find_dll(n)
    if p:
        try: map_pe(b, p, n)
        except Exception as e: print('map fail', n, e)
print(f'mapped {len(mapped)} pages, {len(api_map)} exports')

# stack
STK_BASE = 0x60000000; STK_SIZE = 0x100000
umap(STK_BASE, STK_SIZE)
SENTINEL = 0x0badf00d

# set up a full GDT (flat CS/DS/SS/ES + TEB-based FS) so the resolver's SEH (fs:[0]) works
def gdt_entry(base, limit, access, flags):
    v = limit & 0xffff
    v |= (base & 0xffffff) << 16
    v |= (access & 0xff) << 40
    v |= ((limit >> 16) & 0xf) << 48
    v |= (flags & 0xf) << 52
    v |= ((base >> 24) & 0xff) << 56
    return struct.pack('<Q', v)
TEB_BASE = 0x100000
umap(TEB_BASE, 0x3000)
GDT_ADDR = 0xc0000000
umap(GDT_ADDR, 0x10000)
def we(idx, base, limit, access, flags):
    uc.mem_write(GDT_ADDR + idx * 8, gdt_entry(base, limit, access, flags))
we(1, 0, 0xfffff, 0x9a, 0xc)         # CS flat code
we(2, 0, 0xfffff, 0x92, 0xc)         # DS/SS/ES flat data
we(3, TEB_BASE, 0xfffff, 0x92, 0xc)  # FS -> TEB
uc.reg_write(UC_X86_REG_GDTR, (0, GDT_ADDR, 0x10000 - 1, 0))
uc.reg_write(UC_X86_REG_CS, 1 * 8)
uc.reg_write(UC_X86_REG_DS, 2 * 8)
uc.reg_write(UC_X86_REG_ES, 2 * 8)
uc.reg_write(UC_X86_REG_SS, 2 * 8)
uc.reg_write(UC_X86_REG_FS, 3 * 8)
uc.mem_write(TEB_BASE + 0, struct.pack('<I', 0xffffffff))  # SEH chain head = end
uc.mem_write(TEB_BASE + 0x18, struct.pack('<I', TEB_BASE))  # TEB self
uc.mem_write(TEB_BASE + 0x30, struct.pack('<I', TEB_BASE))  # PEB-ish (nonzero)

# resolver helper APIs to step over (name -> stdcall arg count). The game's real import is
# the first API entered that is NOT one of these.
ARGS = {
    'WaitForSingleObject': 2, 'SetEvent': 1, 'ResetEvent': 1, 'EnterCriticalSection': 1,
    'LeaveCriticalSection': 1, 'InitializeCriticalSection': 1, 'DeleteCriticalSection': 1,
    'GetLastError': 0, 'SetLastError': 1, 'GetCurrentThreadId': 0, 'GetCurrentProcessId': 0,
    'GetCurrentProcess': 0, 'TlsGetValue': 1, 'TlsSetValue': 2, 'TlsAlloc': 0,
    'LoadLibraryA': 1, 'LoadLibraryW': 1, 'LoadLibraryExA': 3, 'GetModuleHandleA': 1, 'GetModuleHandleW': 1,
    'VirtualProtect': 4, 'VirtualAlloc': 4, 'VirtualFree': 3, 'VirtualQuery': 3, 'CreateEventA': 4,
    'Sleep': 1, 'GetTickCount': 0, 'GetVersion': 0, 'GetVersionExA': 1, 'HeapAlloc': 3, 'HeapFree': 3,
    'GetProcessHeap': 0, 'RtlAllocateHeap': 3, 'RtlFreeHeap': 3, 'lstrlenA': 1, 'lstrcmpiA': 2,
    'lstrcmpA': 2, 'lstrcpyA': 2, 'GetSystemTimeAsFileTime': 1, 'QueryPerformanceCounter': 1,
    'InterlockedIncrement': 1, 'InterlockedDecrement': 1, 'IsBadReadPtr': 2, 'IsBadWritePtr': 2,
}
HELPERS = set(ARGS)

GPA = exp_by_name.get(('kernel32.dll', 'GetProcAddress')) or exp_by_name.get(('kernel32.dll'.upper().lower(), 'GetProcAddress'))
GPA2 = exp_by_name.get(('kernelbase.dll', 'GetProcAddress'))
captured = {}  # set by hook
dbg = []
def read_cstr(va, mx=400):
    out = b''
    for i in range(mx):
        c = uc.mem_read(va + i, 1)
        if c == b'\x00': break
        out += c
    return out

def hook_code(uc, addr, size, ud):
    if addr == GPA or addr == GPA2:
        esp = uc.reg_read(UC_X86_REG_ESP)
        hmod, lpname = struct.unpack('<II', uc.mem_read(esp + 4, 8))
        dlln = modof(hmod)
        dll = dlln[0] if dlln else f'h{hmod:#x}'
        if lpname < 0x10000:
            name = f'#{lpname}'  # ordinal
        else:
            name = read_cstr(lpname).decode('latin1', 'replace')
        captured['res'] = (dll, name, hmod, lpname)
        uc.emu_stop(); return
    if addr in api_map:
        dll, nm = api_map[addr]
        esp = uc.reg_read(UC_X86_REG_ESP)
        ret = struct.unpack('<I', uc.mem_read(esp, 4))[0]
        dbg.append((dll, nm, ret))
        if ret == SENTINEL:
            # trampoline returns straight to the game -> this IS the resolved import
            captured['res'] = (dll, nm, addr, 0)
            uc.emu_stop(); return
        if nm in HELPERS:
            # step over the resolver's own helper call
            rv = 1
            if nm in ('GetModuleHandleA', 'LoadLibraryA', 'LoadLibraryExA'):
                lp = struct.unpack('<I', uc.mem_read(esp + 4, 4))[0]
                rv = 0x400000 if lp == 0 else base_for_name(read_cstr(lp).decode('latin1', 'replace'))
            elif nm in ('GetModuleHandleW', 'LoadLibraryW'):
                lp = struct.unpack('<I', uc.mem_read(esp + 4, 4))[0]
                rv = 0x400000 if lp == 0 else base_for_name(uc.mem_read(lp, 64).decode('utf-16le', 'replace').split('\x00')[0])
            elif nm == 'VirtualProtect':
                lpfl = struct.unpack('<I', uc.mem_read(esp + 0x10, 4))[0]
                if lpfl: uwrite(lpfl, struct.pack('<I', 0x40))
            uc.reg_write(UC_X86_REG_EAX, rv or 1)
            uc.reg_write(UC_X86_REG_ESP, esp + 4 + ARGS[nm] * 4)
            uc.reg_write(UC_X86_REG_EIP, ret)
        else:
            # fast-path trampoline: execution reached the real game import
            captured['res'] = (dll, nm, addr, 0)
            uc.emu_stop()

def hook_unmapped(uc, access, addr, size, value, ud):
    captured['err'] = ('unmapped', addr, uc.reg_read(UC_X86_REG_EIP))
    return False

uc.hook_add(UC_HOOK_CODE, hook_code)
uc.hook_add(UC_HOOK_MEM_READ_UNMAPPED | UC_HOOK_MEM_WRITE_UNMAPPED | UC_HOOK_MEM_FETCH_UNMAPPED, hook_unmapped)

def reset_mem():
    # restore resolver's mutable globals (loader data + stub/table arena) to original dump state
    for b, s, do in regions:
        if b >= 0x4000000:  # ~df394b.tmp loader + stub/table arena live above 64MB
            uc.mem_write(b, img[do:do + s])

def trace_stub(stub):
    reset_mem()
    uc.mem_write(TEB_BASE + 0, struct.pack('<I', 0xffffffff))
    sp = STK_BASE + STK_SIZE // 2
    uc.mem_write(sp, struct.pack('<I', SENTINEL))
    for r in (UC_X86_REG_EAX, UC_X86_REG_EBX, UC_X86_REG_ECX, UC_X86_REG_EDX, UC_X86_REG_ESI, UC_X86_REG_EDI, UC_X86_REG_EBP):
        uc.reg_write(r, 0x11110000 + r)
    uc.reg_write(UC_X86_REG_ESP, sp)
    captured.clear(); dbg.clear()
    try:
        uc.emu_start(stub, SENTINEL, 0, 500000)
    except UcError as e:
        captured.setdefault('err', ('ucerr', str(e), uc.reg_read(UC_X86_REG_EIP)))
    return captured.get('res'), captured.get('err')

print('GPA =', hex(GPA) if GPA else None)

if len(sys.argv) > 1 and sys.argv[1] != 'all':
    stub = int(sys.argv[1], 16)
    res, err = trace_stub(stub)
    print(f'stub {stub:#x}: res={res} err={err}')
    for d in dbg[-25:]: print('   ',d)
else:
    # collect all IAT slots pointing into the stub arena, resolve each
    IAT_LO, IAT_HI = 0x8a9000, 0x8b0000
    slots = []
    for off in range(IAT_LO, IAT_HI, 4):
        v = dread32(off)
        if v and v > 0x1000000 and dread(v, 1) is not None and modof(v) is None:
            slots.append((off, v))
    print(f'{len(slots)} stub slots to resolve')
    out = []
    ok = 0; fail = 0
    for i, (off, v) in enumerate(slots):
        res, err = trace_stub(v)
        if res:
            dll, name, hmod, lpname = res
            out.append((off, dll, name)); ok += 1
        else:
            out.append((off, '?', f'ERR:{err}')); fail += 1
        if i % 200 == 0: print(f'  {i}/{len(slots)} ok={ok} fail={fail}', flush=True)
    print(f'done: ok={ok} fail={fail}')
    with open(BASE_DIR + '/imports_resolved.txt', 'w') as f:
        for off, dll, name in out:
            f.write(f'{off:#x},{dll},{name}\n')
    print('wrote imports_resolved.txt')
    from collections import Counter
    print('sample:', out[:10])
