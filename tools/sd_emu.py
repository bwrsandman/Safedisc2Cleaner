#!/usr/bin/env python3
"""SafeDisc loader sandbox (Unicorn) — execute the REAL cipher from a memory dump.

Maps a keymem*.bin + .idx dump at its captured VAs and lets you CALL any loader
function (cdecl) with given args/registers, running until it returns. Used to
reproduce the AES-CFB keystream byte-exact without reimplementing the obfuscated
code (Stage B oracle). The dumped cipher code is already self-decrypted, so it
runs as-is; it touches no Win32 APIs during keystream generation.

API:
  s = Sandbox("keymem_early.bin", "keymem_early.idx")
  s.write(va, bytes); s.read(va, n)
  ret_eax = s.call(func_va, args=[...], regs={'ebx':..}, maxinsn=...)
  s.getreg('eax')
"""
import struct
from unicorn import *
from unicorn.x86_const import *
from capstone import Cs, CS_ARCH_X86, CS_MODE_32

STACK_BASE = 0x10000000
STACK_SIZE = 0x200000
SENTINEL   = 0x0BADF00D          # return address trap

class Sandbox:
    @classmethod
    def from_capsule(cls, path, verbose=False):
        """Load a compact capsule (header of (va,len) records + page bytes) instead
        of a full keymem dump. Self-contained offline decryptor input."""
        blob = open(path, 'rb').read()
        n = struct.unpack_from('<I', blob, 0)[0]
        recs = [struct.unpack_from('<II', blob, 4 + i * 8) for i in range(n)]
        self = cls.__new__(cls)
        self.verbose = verbose
        self.uc = Uc(UC_ARCH_X86, UC_MODE_32)
        self.md = Cs(CS_ARCH_X86, CS_MODE_32)
        self._retn_cache = {}
        self._mapped = []
        off = 4 + n * 8
        for va, ln in recs:
            pg = va & ~0xFFF
            if not any(a <= pg < b for a, b in self._mapped):
                self.uc.mem_map(pg, (ln + 0xFFF) & ~0xFFF)
                self._mapped.append((pg, pg + ((ln + 0xFFF) & ~0xFFF)))
            self.uc.mem_write(va, blob[off:off + ln]); off += ln
        self._post_init()
        return self

    def __init__(self, binp, idxp, verbose=False):
        self.verbose = verbose
        mem = open(binp, 'rb').read()
        idx = open(idxp, 'rb').read()
        self.regs = [struct.unpack_from('<II', idx, o) for o in range(0, len(idx), 8)]
        self.uc = Uc(UC_ARCH_X86, UC_MODE_32)
        self.md = Cs(CS_ARCH_X86, CS_MODE_32)
        self._retn_cache = {}
        # Map every dumped region (page-aligned, merge overlaps). Use a page SET for O(1)
        # overlap checks and a running offset -- the dump can be 80+ MB / hundreds of regions.
        self._mapped = []
        self._mapped_pages = set()
        off = 0
        for base, ln in self.regs:
            self._map_region(base, ln, mem, off)
            off += ln
        self._post_init()

    def _find_free(self, size):
        npg = (size + 0xFFF) // 0x1000
        a = 0x08000000
        while a < 0x70000000:
            if all((a + i * 0x1000) not in self._mapped_pages for i in range(npg)):
                return a
            a += 0x100000
        raise RuntimeError("no free space for 0x%x" % size)

    def _safe_map(self, base, size):
        pg0 = base & ~0xFFF; pg1 = (base + size + 0xFFF) & ~0xFFF
        for pg in range(pg0, pg1, 0x1000):
            if pg in self._mapped_pages: continue
            try:
                self.uc.mem_map(pg, 0x1000)
                self._mapped_pages.add(pg); self._mapped.append((pg, pg + 0x1000))
            except UcError: pass

    def _post_init(self):
        # full keymem dumps (with system DLLs) occupy the old fixed stack/scratch slots,
        # so pick free ranges. Build the page set if a caller (from_capsule) didn't.
        if not hasattr(self, '_mapped_pages'):
            self._mapped_pages = set()
            for a, b in self._mapped:
                for pg in range(a, b, 0x1000): self._mapped_pages.add(pg)
        self.stack_base = self._find_free(STACK_SIZE)
        self._safe_map(self.stack_base, STACK_SIZE)
        self._safe_map(SENTINEL & ~0xFFF, 0x1000)
        self._fault = None
        self.uc.hook_add(UC_HOOK_MEM_READ_UNMAPPED | UC_HOOK_MEM_WRITE_UNMAPPED |
                         UC_HOOK_MEM_FETCH_UNMAPPED, self._unmapped)
        # API stubbing: calls into the system-DLL range (>=0x70000000) can't run
        # (they hit syscalls). Stub them: clean stdcall args (from the API's `ret N`),
        # return a fresh scratch pointer (nonzero => success-checks pass; valid ptr =>
        # allocator returns usable). The dump already holds the post-init cipher code,
        # so VirtualProtect/alloc are effectively no-ops for our purposes.
        self._scratch = self._find_free(0x1000000)
        self._safe_map(self._scratch, 0x1000000)
        self._scratch_next = self._scratch
        self.api_log = []
        # Scope the API-stub code hook to the system-DLL range ONLY. Unscoped it fires a
        # Python callback on EVERY instruction (~1000s/byte for the cipher) -> ~1 KB/s.
        # Scoped to >=SYS_BASE it fires only on API entries -> ~100x faster bulk decrypt.
        self.uc.hook_add(UC_HOOK_CODE, self._stub_hook, None, self.SYS_BASE, 0xFFFFFFFF)

    SYS_BASE = 0x70000000
    def _retn_of(self, va):
        """Find the stdcall arg-bytes N from the API's terminal `ret N` (c2 nn nn)."""
        if va in self._retn_cache: return self._retn_cache[va]
        try:
            blob = bytes(self.uc.mem_read(va, 0x600))
        except UcError:
            return 0
        n = 0
        for i, ins in enumerate(self.md.disasm(blob, va)):
            if ins.mnemonic == 'ret':
                n = int(ins.op_str, 16) if ins.op_str else 0
                break
            if i > 400: break
        self._retn_cache[va] = n
        return n
    def _argbytes_from_callsite(self, ret):
        """For an API whose code isn't mapped, recover stdcall arg bytes by counting the
        consecutive `push` instructions immediately before the call at `ret`."""
        try:
            win = bytes(self.uc.mem_read(ret - 0x24, 0x24))
        except UcError:
            return 0
        for start in range(0x24):
            addr0 = ret - 0x24 + start
            insns = list(self.md.disasm(win[start:], addr0))
            idx = next((k for k, ins in enumerate(insns)
                        if ins.address + ins.size == ret and ins.mnemonic == 'call'), None)
            if idx is None:
                continue
            n = 0; j = idx - 1
            while j >= 0 and insns[j].mnemonic == 'push':
                n += 1; j -= 1
            return min(n, 16) * 4
        return 0
    def _stub_hook(self, uc, addr, size, user):
        if addr < self.SYS_BASE: return
        # Only stub at a function entry reached via call (return addr on stack points
        # back into loader space). Pop it, clean args, return scratch ptr.
        import struct as _s
        esp = uc.reg_read(UC_X86_REG_ESP)
        ret = _s.unpack('<I', uc.mem_read(esp, 4))[0]
        n = self._retn_of(addr)
        # If the API code isn't in the dump (system DLLs aren't captured), `ret N` can't be
        # read -> n==0 -> stdcall args leak and corrupt the stack. Recover the arg count by
        # counting the pushes immediately before the call site (return addr - call insn).
        if n == 0:
            n = self._argbytes_from_callsite(ret)
        self.api_log.append((addr, ret, n))
        # Return a fresh, ZEROED scratch block -- the loader calls RtlAllocateHeap with
        # HEAP_ZERO_MEMORY and relies on the buffer being zeroed (and Heap/critsec APIs
        # treat nonzero as success). Dirty scratch -> wrong keystream init.
        ptr = self._scratch_next; self._scratch_next += 0x40000
        uc.mem_write(ptr, b'\x00' * 0x40000)
        uc.reg_write(UC_X86_REG_EAX, ptr)
        uc.reg_write(UC_X86_REG_ESP, esp + 4 + n)
        uc.reg_write(UC_X86_REG_EIP, ret)

    def _cum_off(self, base):
        o = 0
        for b, l in self.regs:
            if b == base: return o
            o += l
        return None

    def _map_region(self, base, ln, mem, foff):
        pg0 = base & ~0xFFF
        pg1 = (base + ln + 0xFFF) & ~0xFFF
        # Coalesce contiguous unmapped pages into one mem_map call (fast for big regions).
        run = None
        def flush(run):
            if run is None: return
            a, b = run
            try: self.uc.mem_map(a, b - a)
            except UcError: pass
        for pg in range(pg0, pg1, 0x1000):
            if pg in self._mapped_pages:
                flush(run); run = None
                continue
            self._mapped_pages.add(pg)
            self._mapped.append((pg, pg + 0x1000))
            if run is None: run = [pg, pg + 0x1000]
            elif run[1] == pg: run[1] = pg + 0x1000
            else: flush(run); run = [pg, pg + 0x1000]
        flush(run)
        self.uc.mem_write(base, mem[foff:foff + ln])

    def _unmapped(self, uc, access, address, size, value, user):
        # Lazily map zero-pages so stray reads don't abort the cipher; record it.
        try:
            uc.mem_map(address & ~0xFFF, 0x1000)
            self._mapped.append((address & ~0xFFF, (address & ~0xFFF) + 0x1000))
            if self.verbose:
                print("  [lazy-map 0x%08x for %s @0x%08x]" % (address & ~0xFFF,
                      'fetch' if access == UC_MEM_FETCH_UNMAPPED else 'data', address))
            return True
        except UcError:
            self._fault = (access, address)
            return False

    def read(self, va, n):  return self.uc.mem_read(va, n)
    def write(self, va, b): self.uc.mem_write(va, bytes(b))
    def getreg(self, name): return self.uc.reg_read(globals()['UC_X86_REG_' + name.upper()])
    def setreg(self, name, v): self.uc.reg_write(globals()['UC_X86_REG_' + name.upper()], v)

    def call(self, func_va, args=(), regs=None, maxinsn=2_000_000):
        """cdecl call: push args R->L, push SENTINEL return, run to SENTINEL. -> EAX"""
        sp = self.stack_base + STACK_SIZE - 0x1000
        for a in reversed(args):
            sp -= 4; self.uc.mem_write(sp, struct.pack('<I', a & 0xFFFFFFFF))
        sp -= 4; self.uc.mem_write(sp, struct.pack('<I', SENTINEL))
        self.uc.reg_write(UC_X86_REG_ESP, sp)
        self.uc.reg_write(UC_X86_REG_EBP, sp)
        if regs:
            for k, v in regs.items(): self.setreg(k, v & 0xFFFFFFFF)
        self._fault = None
        try:
            self.uc.emu_start(func_va, SENTINEL, 0, maxinsn)
        except UcError as e:
            eip = self.uc.reg_read(UC_X86_REG_EIP)
            raise RuntimeError("emu fault %s at EIP=0x%08x fault=%s" % (e, eip, self._fault))
        return self.uc.reg_read(UC_X86_REG_EAX)
