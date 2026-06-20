#!/usr/bin/env python3
"""FILE-ONLY SafeDisc loader emulator (the frontier): map the protected runblack.exe
straight from disk and emulate its loader from EP, faking the Win32/secdrv/disc
environment, so the cipher code + config (the 'capsule') is regenerated from the FILE
alone — no runtime capture. Empirical recon first: run, log API sequence + self-mod of
the loader image + where it stops.

usage: sd_loader_emu.py <runblack.exe> [maxinsn]
"""
import sys, struct
from unicorn import *
from unicorn.x86_const import *
from capstone import Cs, CS_ARCH_X86, CS_MODE_32
import pefile

STUB = 0x7F000000          # fake API stub arena (one addr per resolved import)
SCRATCH = 0x50000000       # bump-allocator for VirtualAlloc/Heap/handles
TEB_BASE = 0x00200000
PEB_BASE = 0x00210000
GDT_ADDR = 0xC0000000
STK = 0x40000000; STK_SZ = 0x200000

# stdcall arg counts (extend as the loader surprises us)
ARGS = {
 'GetVersion':0,'GetVersionExA':1,'GetModuleHandleA':1,'GetModuleHandleW':1,'GetModuleFileNameA':3,
 'LoadLibraryA':1,'LoadLibraryW':1,'LoadLibraryExA':3,'GetProcAddress':2,'FreeLibrary':1,
 'VirtualAlloc':4,'VirtualFree':3,'VirtualProtect':4,'VirtualQuery':3,'GetProcessHeap':0,
 'HeapAlloc':3,'HeapFree':3,'HeapCreate':3,'HeapDestroy':1,'HeapReAlloc':4,
 'GetCurrentProcess':0,'GetCurrentProcessId':0,'GetCurrentThreadId':0,'GetLastError':0,'SetLastError':1,
 'TlsAlloc':0,'TlsGetValue':1,'TlsSetValue':2,'TlsFree':1,
 'CreateFileA':7,'CreateFileW':7,'ReadFile':5,'SetFilePointer':4,'CloseHandle':1,'DeviceIoControl':8,
 'NtDeviceIoControlFile':10,'ZwDeviceIoControlFile':10,'NtCreateFile':11,'NtClose':1,
 'GetCommandLineA':0,'GetStartupInfoA':1,'GetSystemTimeAsFileTime':1,'GetTickCount':0,
 'QueryPerformanceCounter':1,'QueryPerformanceFrequency':1,'Sleep':1,'IsDebuggerPresent':0,
 'InitializeCriticalSection':1,'EnterCriticalSection':1,'LeaveCriticalSection':1,'DeleteCriticalSection':1,
 'GetSystemInfo':1,'GetSystemDirectoryA':2,'GetWindowsDirectoryA':2,'GetEnvironmentVariableA':3,
 'CreateThread':6,'ExitProcess':1,'GetModuleHandleExA':3,'lstrlenA':1,'lstrcpyA':2,'lstrcatA':2,
 'lstrcmpA':2,'lstrcmpiA':2,'MessageBoxA':4,'FindWindowA':2,'wsprintfA':-1,'GetProcAddress':2,
 'InterlockedIncrement':1,'InterlockedDecrement':1,'InterlockedExchange':2,'RaiseException':4,
 'SetUnhandledExceptionFilter':1,'UnhandledExceptionFilter':1,'GetFileType':1,'WriteFile':5,
 'GlobalAlloc':2,'GlobalLock':1,'GlobalUnlock':1,'GlobalFree':1,'GlobalReAlloc':3,'GlobalSize':1,
 'LocalAlloc':2,'LocalLock':1,'LocalUnlock':1,'LocalFree':1,'LocalReAlloc':3,'GlobalHandle':1,
 'GlobalFlags':1,'GetModuleHandleExA':3,'GetProcAddress':2,'FlushInstructionCache':3,
 'SetErrorMode':1,'GetVersionExW':1,'CreateFileMappingA':6,'MapViewOfFile':5,'UnmapViewOfFile':1,
 'GetCurrentThread':0,'GetThreadContext':2,'SetThreadContext':2,'OutputDebugStringA':1,
 'GetStdHandle':1,'WideCharToMultiByte':8,'MultiByteToWideChar':6,'RtlReAllocateHeap':4,
 # synchronization
 'CreateMutexA':3,'CreateMutexW':3,'OpenMutexA':3,'ReleaseMutex':1,'WaitForSingleObject':2,
 'WaitForSingleObjectEx':3,'WaitForMultipleObjects':4,'CreateEventA':4,'CreateEventW':4,
 'SetEvent':1,'ResetEvent':1,'PulseEvent':1,'CreateSemaphoreA':4,'ReleaseSemaphore':3,
 'OpenEventA':3,'InitializeCriticalSectionAndSpinCount':2,'TryEnterCriticalSection':1,
 # process/thread/handle
 'OpenProcess':3,'TerminateProcess':2,'ResumeThread':1,'SuspendThread':1,'GetExitCodeProcess':2,
 'DuplicateHandle':7,'SetHandleCount':1,'GetExitCodeThread':2,'SetThreadPriority':2,
 'GetThreadPriority':1,'SetPriorityClass':2,'CreateProcessA':10,'CreateProcessW':10,
 'GetExitCodeThread':2,'TlsFree':1,
 # memory/module extras
 'IsBadCodePtr':1,'IsBadStringPtrA':2,'GetModuleFileNameA':3,'GetModuleFileNameW':3,
 'VirtualAllocEx':5,'VirtualProtectEx':5,'WriteProcessMemory':5,'ReadProcessMemory':5,
 'GlobalMemoryStatus':1,'GetSystemMetrics':1,'GetSystemTime':1,'GetLocalTime':1,
 # string/locale
 'lstrcatA':2,'lstrcpynA':3,'CharNextA':1,'CharPrevA':2,'CharUpperA':1,'CharLowerA':1,
 'GetStringTypeA':5,'GetStringTypeW':4,'LCMapStringA':6,'GetCPInfo':2,'GetACP':0,'GetOEMCP':0,
 'CompareStringA':6,'GetLocaleInfoA':4,'GetThreadLocale':0,'GetUserDefaultLCID':0,
 'IsValidCodePage':1,'GetTimeZoneInformation':1,'FormatMessageA':7,
 # file
 'GetFileSize':2,'GetFileAttributesA':1,'SetFilePointerEx':5,'FlushFileBuffers':1,
 'FindFirstFileA':2,'FindNextFileA':2,'FindClose':1,'GetFullPathNameA':4,'GetTempPathA':2,
 'GetDriveTypeA':1,'GetLogicalDrives':0,'GetVolumeInformationA':8,'DeleteFileA':1,
 # registry (advapi32)
 'RegOpenKeyExA':5,'RegQueryValueExA':6,'RegCloseKey':1,'RegCreateKeyExA':9,'RegSetValueExA':6,
 'RegQueryValueA':4,'RegOpenKeyA':3,'RegEnumKeyExA':8,
 # user32
 'GetDesktopWindow':0,'GetSystemMetrics':1,'wsprintfA':-1,'CharUpperBuffA':2,'MessageBoxW':4,
 'LoadStringA':4,'GetKeyboardType':1,'GetActiveWindow':0,'wvsprintfA':3,
 # exception/debug
 'IsProcessorFeaturePresent':1,'SetUnhandledExceptionFilter':1,'GetThreadTimes':5,
 'RtlUnwind':4,'RaiseException':4,'GetProcessAffinityMask':3,'EncodePointer':1,'DecodePointer':1,
 'IsDBCSLeadByte':1,'IsDBCSLeadByteEx':2,'GetTempPathA':2,'GetTempPathW':2,'GetTempFileNameA':4,
 'GetShortPathNameA':3,'GetLongPathNameA':3,'SetCurrentDirectoryA':1,'GetCurrentDirectoryA':2,
 'CreateDirectoryA':2,'RemoveDirectoryA':1,'MoveFileA':2,'CopyFileA':3,'SetFileAttributesA':2,
 'GetPrivateProfileStringA':6,'WritePrivateProfileStringA':4,'GetProfileStringA':5,
 'ExpandEnvironmentStringsA':3,'SetEnvironmentVariableA':2,'GetEnvironmentStrings':0,
 'FreeEnvironmentStringsA':1,'GetEnvironmentStringsA':0,'SetStdHandle':2,'PeekNamedPipe':6,
 'GetConsoleMode':2,'SetConsoleMode':2,'GetConsoleCP':0,'GetConsoleOutputCP':0,'AreFileApisANSI':0,
 'GetDateFormatA':6,'GetTimeFormatA':6,'GetNumberFormatA':6,'EnumSystemLocalesA':2,
 'IsValidLocale':2,'GetUserDefaultLangID':0,'GetSystemDefaultLangID':0,'SetThreadLocale':1,
 'GetStartupInfoW':1,'GetFileInformationByHandle':2,'SetEndOfFile':1,'LockFile':5,'UnlockFile':5,
 'CreateFileW':7,'DeleteFileW':1,'GetFileAttributesW':1,'FindFirstFileW':2,'GetDiskFreeSpaceA':5,
 'SetLastError':1,'RestoreLastError':1,'GetCommandLineW':0,'GetEnvironmentVariableW':3,
 'TerminateThread':2,'GetCurrentDirectoryW':2,'SearchPathA':6,'lstrcmpW':2,'lstrlenW':1,
 'lstrcpyW':2,'lstrcpynW':3,'GetModuleHandleExW':3,'LoadResource':2,'FindResourceA':3,
 'SizeofResource':2,'LockResource':1,'FreeResource':1,'LoadLibraryExW':3,'DisableThreadLibraryCalls':1,
 'InterlockedExchangeAdd':2,'InterlockedCompareExchange':3,'QueryPerformanceFrequency':1,
 'GetProcessTimes':5,'GetSystemTimeAsFileTime':1,'FileTimeToSystemTime':2,'SystemTimeToFileTime':2,
 'FileTimeToLocalFileTime':2,'CompareFileTime':2,'DosDateTimeToFileTime':3,
 'HeapValidate':3,'HeapSize':3,'HeapLock':1,'HeapUnlock':1,'HeapWalk':2,'HeapSetInformation':4,
 'GetProcessHeaps':2,'GlobalGetAtomNameA':3,'GlobalAddAtomA':1,'GlobalFindAtomA':1,
 'SetConsoleCtrlHandler':2,'GenerateConsoleCtrlEvent':2,'AllocConsole':0,'FreeConsole':0,
 'GetNumberOfConsoleInputEvents':2,'ReadConsoleInputA':4,'WriteConsoleA':5,'GetConsoleScreenBufferInfo':2,
 'CreateNamedPipeA':8,'ConnectNamedPipe':2,'WriteConsoleW':5,'GetConsoleTitleA':2,
 'GetCurrentProcessId':0,'OpenFileMappingA':3,'GetUserNameA':2,'RegDeleteKeyA':2,'RegDeleteValueA':2,
 'RegFlushKey':1,'RegEnumValueA':8,'RegQueryInfoKeyA':12,'RegConnectRegistryA':3,
 'CoInitialize':1,'CoUninitialize':0,'CoCreateInstance':5,'CoTaskMemAlloc':1,'CoTaskMemFree':1,
 'SysAllocString':1,'SysFreeString':1,'VariantInit':1,'VariantClear':1,'OleInitialize':1,
 'GetEnvironmentStringsW':0,'FreeEnvironmentStringsW':1,'GetEnvironmentStringsA':0,
 'GetStartupInfoA':1,'SetHandleCount':1,'GetFileType':1,'GetStdHandle':1,'HeapDestroy':1,
 'GetModuleHandleExW':3,'GetProcessHeap':0,'InitializeCriticalSectionEx':3,
 'LCMapStringW':6,'CompareStringW':6,'GetLocaleInfoW':4,'GetStringTypeExA':5,
 'GetCPInfoExA':3,'EnumSystemCodePagesA':2,'GetUserDefaultUILanguage':0,'SetThreadUILanguage':1,
 'FlsAlloc':1,'FlsGetValue':1,'FlsSetValue':2,'FlsFree':1,'GetSystemWindowsDirectoryA':2,
 'GetVersionExW':1,'IsWow64Process':2,'GetNativeSystemInfo':1,'GetLogicalDriveStringsA':2,
 'InitializeSecurityDescriptor':2,'SetSecurityDescriptorDacl':4,'GetSecurityDescriptorLength':1,
 'InitializeAcl':3,'AddAccessAllowedAce':4,'GetCurrentProcessId':0,'OpenProcessToken':3,
 'CreateFileMappingW':6,'OpenFileMappingW':3,'MapViewOfFileEx':6,'GetExitCodeProcess':2,
 'WaitForInputIdle':2,'GetEnvironmentStrings':0,'SetEnvironmentVariableA':2,
 # service control manager (secdrv service queries)
 'OpenSCManagerA':3,'OpenSCManagerW':3,'OpenServiceA':3,'OpenServiceW':3,'CloseServiceHandle':1,
 'QueryServiceConfigA':5,'QueryServiceConfigW':5,'QueryServiceStatus':2,'StartServiceA':3,
 'ControlService':3,'CreateServiceA':13,'DeleteService':1,'QueryServiceStatusEx':6,
 'EnumServicesStatusA':8,'GetServiceKeyNameA':4,'ChangeServiceConfigA':11,
}

# APIs whose output buffer must be filled with a plausible value for the loader to proceed.
import os as _os

class Loader:
    def __init__(self, exe, verbose=True):
        self.v = verbose
        self.uc = Uc(UC_ARCH_X86, UC_MODE_32)
        self.md = Cs(CS_ARCH_X86, CS_MODE_32)
        self.pe = pefile.PE(exe, fast_load=True)
        self.IB = self.pe.OPTIONAL_HEADER.ImageBase
        self.EP = self.IB + self.pe.OPTIONAL_HEADER.AddressOfEntryPoint
        self.file = open(exe, 'rb').read()
        self._mapped = []
        self._map_image()
        self._stubs = {}          # name -> stub addr
        self._stub_name = {}      # stub addr -> name
        self._stub_next = STUB
        self._scratch = SCRATCH
        self.apilog = []
        self.handles = {}
        self.dll_base = {}        # 'kernel32.dll' -> base
        self.exp = {}             # (dll, name) -> export VA (real, in mapped DLL)
        self.api_at = {}          # export VA -> (dll, name)   (entries we intercept)
        self._map_dlls()
        self._resolve_iat()
        self._env()
        # scope the API hook to the SysWOW64 DLL range + the stub arena -> near-native speed
        self.uc.hook_add(UC_HOOK_CODE, self._code, None, 0x5F000000, 0x7F200000)
        self.uc.hook_add(UC_HOOK_MEM_READ_UNMAPPED | UC_HOOK_MEM_WRITE_UNMAPPED |
                         UC_HOOK_MEM_FETCH_UNMAPPED, self._unmapped)
        self.fault = None
        self.last_eip = 0

    def _map(self, base, size):
        # Map [a,e) in maximal contiguous runs not already mapped. O(pages) via a page
        # set, not O(n^2) interval scan (mapping 64MB page-by-page was the real hang).
        a = base & ~0xFFF; e = (base + size + 0xFFF) & ~0xFFF
        if not hasattr(self, '_pages'): self._pages = set()
        pg = a
        while pg < e:
            if pg in self._pages: pg += 0x1000; continue
            q = pg
            while q < e and q not in self._pages: q += 0x1000
            try:
                self.uc.mem_map(pg, q - pg)
                for p in range(pg, q, 0x1000): self._pages.add(p)
                self._mapped.append((pg, q))
            except UcError:
                for p in range(pg, q, 0x1000):
                    try: self.uc.mem_map(p, 0x1000); self._pages.add(p); self._mapped.append((p, p+0x1000))
                    except UcError: pass
            pg = q
    def _w(self, va, b):
        self._map(va, len(b))
        try: self.uc.mem_write(va, bytes(b))
        except UcError: pass

    def _map_image(self):
        # whole image region
        self._map(self.IB, self.pe.OPTIONAL_HEADER.SizeOfImage)
        self.uc.mem_write(self.IB, self.file[:self.pe.OPTIONAL_HEADER.SizeOfHeaders])
        for s in self.pe.sections:
            raw = s.PointerToRawData; rsz = s.SizeOfRawData
            if rsz: self.uc.mem_write(self.IB + s.VirtualAddress, self.file[raw:raw + rsz])

    # Map real SysWOW64 DLLs at their preferred base + parse exports, so the loader's
    # manual export walks / pointer math on resolved addresses use GENUINE addresses.
    SYSDLLS = ['kernel32.dll', 'ntdll.dll', 'user32.dll', 'gdi32.dll', 'advapi32.dll',
               'comctl32.dll', 'shell32.dll', 'ole32.dll', 'version.dll', 'winmm.dll']
    def _map_dlls(self):
        import os
        nb = 0x60000000   # assign each DLL a distinct base (preferred bases all collide at
                          # 0x10000000); exports are RVA-based and we intercept at entry, so
                          # no relocation is needed.
        for nm in self.SYSDLLS:
            p = 'C:/Windows/SysWOW64/' + nm
            if os.path.exists(p):
                try: self._map_pe(p, nm, nb); nb += 0x1000000
                except Exception as e:
                    if self.v: print("  [dll map fail %s: %s]" % (nm, e))
        if self.v: print("[*] mapped %d DLLs, %d exports" % (len(self.dll_base), len(self.exp)))
    def _map_pe(self, path, nm, base):
        f = open(path, 'rb').read()
        pe = struct.unpack_from('<I', f, 0x3c)[0]
        sizeimg = struct.unpack_from('<I', f, pe + 0x50)[0]
        hdrsz = struct.unpack_from('<I', f, pe + 0x54)[0]
        self.dll_base[nm.lower()] = base
        self._map(base, sizeimg); self.uc.mem_write(base, f[:hdrsz])
        ns = struct.unpack_from('<H', f, pe + 6)[0]; opt = struct.unpack_from('<H', f, pe + 20)[0]
        st = pe + 24 + opt; secs = []
        for i in range(ns):
            vsz, va, rsz, raw = struct.unpack_from('<IIII', f, st + i * 0x28 + 8)
            secs.append((va, vsz, raw, rsz))
            if raw and rsz: self.uc.mem_write(base + va, f[raw:raw + rsz])
        def r2o(rva):
            for va, vsz, raw, rsz in secs:
                if va <= rva < va + max(vsz, rsz): return raw + (rva - va)
            return None
        ed_rva = struct.unpack_from('<I', f, pe + 0x78)[0]
        if not ed_rva: return
        eo = r2o(ed_rva)
        nname = struct.unpack_from('<I', f, eo + 0x18)[0]
        af, anm, aord = struct.unpack_from('<III', f, eo + 0x1c)
        afo, anmo, aordo = r2o(af), r2o(anm), r2o(aord)
        for i in range(nname):
            no = struct.unpack_from('<I', f, anmo + i * 4)[0]
            name = f[r2o(no):r2o(no) + 200].split(b'\0')[0].decode('latin1')
            oi = struct.unpack_from('<H', f, aordo + i * 2)[0]
            frva = struct.unpack_from('<I', f, afo + oi * 4)[0]
            va = base + frva
            self.exp[(nm.lower(), name)] = va; self.api_at[va] = (nm.lower(), name)
            # Backstop: patch the entry to `ret` so a forwarder `jmp [thunk]` (thunk points
            # at the DLL's preferred base, which we relocated) can never execute real code if
            # the hook's EIP-redirect is bypassed. The hook intercepts at this VA regardless.
            try: self.uc.mem_write(va, b'\xc3')
            except UcError: pass

    _dll_next_base = 0x20000000
    def _load_dll_image(self, data, dllname):
        """Map an EXTRACTED PE (the file-derived ~df394b.tmp decryptor), relocate it,
        resolve its imports, register its exports, and run DllMain so it self-decrypts.
        Returns the load base. The DLL's own code runs natively (outside the API-hook
        range), so its self-decryption + cipher execute for real."""
        base = self._dll_next_base; self._dll_next_base += 0x2000000
        pe = struct.unpack_from('<I', data, 0x3c)[0]
        pref = struct.unpack_from('<I', data, pe + 0x34)[0]
        sizeimg = struct.unpack_from('<I', data, pe + 0x50)[0]
        hdrsz = struct.unpack_from('<I', data, pe + 0x54)[0]
        self._map(base, sizeimg); self.uc.mem_write(base, data[:hdrsz])
        ns = struct.unpack_from('<H', data, pe + 6)[0]; opt = struct.unpack_from('<H', data, pe + 20)[0]
        st = pe + 24 + opt; secs = []
        for i in range(ns):
            vsz, va, rsz, raw = struct.unpack_from('<IIII', data, st + i * 0x28 + 8)
            secs.append((va, vsz, raw, rsz))
            if raw and rsz: self.uc.mem_write(base + va, data[raw:raw + rsz])
        def r2o(rva):
            for va, vsz, raw, rsz in secs:
                if va <= rva < va + max(vsz, rsz): return raw + (rva - va)
            return None
        delta = base - pref
        # base relocations
        rel_rva, rel_sz = struct.unpack_from('<II', data, pe + 0xA0)
        if rel_rva and delta:
            ro = r2o(rel_rva); end = ro + rel_sz
            while ro < end:
                page, blk = struct.unpack_from('<II', data, ro)
                if blk < 8: break
                for j in range(ro + 8, ro + blk, 2):
                    e = struct.unpack_from('<H', data, j)[0]
                    if e >> 12 == 3:  # HIGHLOW
                        a = base + page + (e & 0xFFF)
                        v = struct.unpack('<I', self.uc.mem_read(a, 4))[0]
                        self.uc.mem_write(a, struct.pack('<I', (v + delta) & 0xFFFFFFFF))
                ro += blk
        # imports -> real exports / stubs
        imp_rva = struct.unpack_from('<I', data, pe + 0x80)[0]
        if imp_rva:
            io = r2o(imp_rva)
            while True:
                oft, tstamp, fwd, namerva, fthunk = struct.unpack_from('<IIIII', data, io)
                if namerva == 0: break
                dn = data[r2o(namerva):r2o(namerva) + 64].split(b'\0')[0].decode('latin1').lower()
                thunk = base + fthunk; lookup = base + (oft or fthunk)
                k = 0
                while True:
                    ent = struct.unpack('<I', self.uc.mem_read(lookup + k * 4, 4))[0]
                    if ent == 0: break
                    if ent & 0x80000000:
                        fn = 'ord_%d' % (ent & 0xFFFF)
                    else:
                        fn = data[r2o(ent) + 2: r2o(ent) + 2 + 64].split(b'\0')[0].decode('latin1')
                    va = self.exp.get((dn, fn)) or self._find_exp(fn) or self._alloc_stub(fn)
                    self.uc.mem_write(thunk + k * 4, struct.pack('<I', va))
                    k += 1
                io += 0x14
        # exports (for the parent's GetProcAddress on this DLL) -- NOT intercepted; real code runs
        if not hasattr(self, 'dll_exp'): self.dll_exp = {}
        ed_rva = struct.unpack_from('<I', data, pe + 0x78)[0]
        if ed_rva:
            eo = r2o(ed_rva)
            nname = struct.unpack_from('<I', data, eo + 0x18)[0]
            af, anm, aordt = struct.unpack_from('<III', data, eo + 0x1c)
            afo, anmo, aordo = r2o(af), r2o(anm), r2o(aordt)
            for i in range(nname):
                no = struct.unpack_from('<I', data, anmo + i * 4)[0]
                fn = data[r2o(no):r2o(no) + 200].split(b'\0')[0].decode('latin1')
                oi = struct.unpack_from('<H', data, aordo + i * 2)[0]
                frva = struct.unpack_from('<I', data, afo + oi * 4)[0]
                self.dll_exp[(base, fn)] = base + frva
        self.dll_base[dllname.lower()] = base
        # run DllMain(base, DLL_PROCESS_ATTACH=1, 0) so it self-decrypts
        eprva = struct.unpack_from('<I', data, pe + 0x28)[0]
        if eprva:
            sp = self.uc.reg_read(UC_X86_REG_ESP)
            save = [self.uc.reg_read(r) for r in range(UC_X86_REG_EAX, UC_X86_REG_EDI + 1)]
            sp2 = 0x40000000 + 0x180000
            self.uc.mem_write(sp2, struct.pack('<IIII', 0x0BADF00D, base, 1, 0))
            self.uc.reg_write(UC_X86_REG_ESP, sp2); self.uc.reg_write(UC_X86_REG_EBP, sp2)
            try:
                self.uc.emu_start(base + eprva, 0x0BADF00D, 0, 30_000_000)
            except UcError as e:
                if self.v: print("  [dll DllMain emu stopped: %s @0x%x]" % (e, self.uc.reg_read(UC_X86_REG_EIP)))
            self.uc.reg_write(UC_X86_REG_ESP, sp)
        if self.v: print("[*] loaded extracted DLL %s at 0x%x (DllMain ran)" % (dllname, base))
        return base

    def _alloc_stub(self, name):
        if name not in self._stubs:
            a = self._stub_next; self._stub_next += 0x10
            self._map(a, 0x10); self.uc.mem_write(a, b'\xc3')  # ret (never executed; hook intercepts)
            self._stubs[name] = a; self._stub_name[a] = name
        return self._stubs[name]

    def _resolve_iat(self):
        try: self.pe.parse_data_directories(directories=[pefile.DIRECTORY_ENTRY['IMAGE_DIRECTORY_ENTRY_IMPORT']])
        except Exception: return
        n = 0
        for d in getattr(self.pe, 'DIRECTORY_ENTRY_IMPORT', []):
            dll = (d.dll or b'').decode('latin1').lower()
            for imp in d.imports:
                if imp.name:
                    nm = imp.name.decode('latin1')
                    va = self.exp.get((dll, nm)) or self._find_exp(nm) or self._alloc_stub(nm)
                    self._w(imp.address, struct.pack('<I', va))
                    n += 1
        if self.v: print("[*] IAT: resolved %d imports to stubs" % n)

    def _env(self):
        self._map(STK, STK_SZ)
        self._map(SCRATCH, 0x4000000)
        self._map(STUB, 0x100000)
        # PEB/TEB/GDT
        self._map(TEB_BASE, 0x3000); self._map(PEB_BASE, 0x2000); self._map(GDT_ADDR, 0x10000)
        def gdt(base, limit, acc, fl):
            v = (limit & 0xffff) | ((base & 0xffffff) << 16) | ((acc & 0xff) << 40) \
                | (((limit >> 16) & 0xf) << 48) | ((fl & 0xf) << 52) | (((base >> 24) & 0xff) << 56)
            return struct.pack('<Q', v)
        self.uc.mem_write(GDT_ADDR + 8, gdt(0, 0xfffff, 0x9a, 0xc))
        self.uc.mem_write(GDT_ADDR + 16, gdt(0, 0xfffff, 0x92, 0xc))
        self.uc.mem_write(GDT_ADDR + 24, gdt(TEB_BASE, 0xfffff, 0x92, 0xc))
        self.uc.reg_write(UC_X86_REG_GDTR, (0, GDT_ADDR, 0xffff, 0))
        self.uc.reg_write(UC_X86_REG_CS, 8); self.uc.reg_write(UC_X86_REG_DS, 16)
        self.uc.reg_write(UC_X86_REG_ES, 16); self.uc.reg_write(UC_X86_REG_SS, 16)
        self.uc.reg_write(UC_X86_REG_FS, 24)
        # TEB
        self.uc.mem_write(TEB_BASE + 0x00, struct.pack('<I', 0xffffffff))  # SEH end
        self.uc.mem_write(TEB_BASE + 0x18, struct.pack('<I', TEB_BASE))    # self
        self.uc.mem_write(TEB_BASE + 0x30, struct.pack('<I', PEB_BASE))    # PEB
        # PEB (BeingDebugged=0, NtGlobalFlag=0, ImageBase)
        self.uc.mem_write(PEB_BASE + 0x02, b'\x00')
        self.uc.mem_write(PEB_BASE + 0x08, struct.pack('<I', self.IB))
        self.uc.mem_write(PEB_BASE + 0x68, struct.pack('<I', 0))
        # NB: do NOT pre-populate KUSER_SHARED_DATA (0x7FFE0000) — the loader reads system
        # time there and nonzero values send it down a different (broken) path. Leaving it
        # lazy-mapped to zero keeps the IOCTL tick (read from 0x7FFE0320) consistent at 0.

    def _scratch_alloc(self, n):
        a = self._scratch; self._scratch = (self._scratch + ((n + 0xFFF) & ~0xFFF) + 0x1000)
        self._map(a, n + 0x1000); return a

    def _find_exp(self, nm):
        for (d, n), va in self.exp.items():
            if n == nm: return va
        return None

    def _code(self, uc, addr, size, u):
        self.last_eip = addr
        if addr in self.api_at:
            name = self.api_at[addr][1]
        elif STUB <= addr < STUB + 0x100000:
            name = self._stub_name.get(addr, '?%x' % addr)
        else:
            return
        esp = uc.reg_read(UC_X86_REG_ESP)
        ret = struct.unpack('<I', uc.mem_read(esp, 4))[0]
        args = [struct.unpack('<I', uc.mem_read(esp + 4 + i*4, 4))[0] for i in range(8)]
        rv = self._handle_api(name, args)
        self.apilog.append((name, rv))
        if name not in ARGS:
            if not hasattr(self, 'unknown'): self.unknown = {}
            self.unknown[name] = self.unknown.get(name, 0) + 1
        nargs = ARGS.get(name, 0)
        if nargs < 0: nargs = 0  # varargs: caller cleans
        uc.reg_write(UC_X86_REG_EAX, rv & 0xFFFFFFFF)
        uc.reg_write(UC_X86_REG_ESP, esp + 4 + nargs * 4)
        uc.reg_write(UC_X86_REG_EIP, ret)

    def _secdrv_fill(self, inbuf, outbuf, outlen):
        """SafeDiscShim secdrv IOCTL 0xEF002407 response (from secdrv_shim_blob.rs.txt).
        Returns True on success after writing version + cmd reply + verification LCG."""
        def w32(o, v): self._w(outbuf + o, struct.pack('<I', v & 0xFFFFFFFF))
        def ri(o):
            try: return struct.unpack('<I', self.uc.mem_read(inbuf + o, 4))[0]
            except UcError: return 0
        def ro(o):
            try: return struct.unpack('<I', self.uc.mem_read(outbuf + o, 4))[0]
            except UcError: return 0
        w32(0, 4); w32(4, 3); w32(8, 86)                     # version 4.3.86
        cmd = ri(0xC); ok = False
        if cmd == 0x3C: w32(0x40C, 4); w32(0x410, 0x400); ok = True
        elif cmd == 0x3D: w32(0x40C, 4); w32(0x410, 0x2C8); ok = True
        elif cmd == 0x3E: w32(0x40C, 4); w32(0x410, 0x5278D11B); ok = True
        elif cmd == 0x3F:
            if outlen != 0xC18 or ri(0x414) > 0x60: ok = False
            else: w32(0x40C, 4); w32(0x410, 0); ok = True
        elif cmd == 0x40:
            e0, e1 = ri(0x414), ri(0x418)
            if outlen != 0xC18 or e0 == 0 or e1 == 0: ok = False
            else: w32(0x40C, 4); w32(0x410, 0x56791283 if e1 <= 0x80 else 0x587C1284); ok = True
        elif cmd == 0x41:
            if outlen != 0xC18 or (ri(0x414) & 0xFF) == 0: ok = False
            else: w32(0x40C, 4); ok = True
        elif cmd == 0x43:
            e0, e1 = ri(0x414), ri(0x418)
            if e0 != 0x98A64100 or e1 > 7 or e1 == 4: ok = False
            else: w32(0x40C, 4); w32(0x410, 0); ok = True
        if not ok: return False
        w32(0xC, 0x12345678)                                 # tick (nonce)
        cur = 0xF367AC7F
        for i in (3, 2, 1):
            cur = (0x361962E9 - 0x0D5ACB1B * cur) & 0xFFFFFFFF
            w32(0xC + 4 * i, cur)
            w32(0xC, ro(0xC) ^ cur)
        return True

    def _handle_api(self, name, args):
        if name in ('VirtualAlloc',):
            sz = args[1] or 0x1000; return self._scratch_alloc(sz)
        if name in ('HeapAlloc', 'RtlAllocateHeap'):
            sz = args[2] if name == 'HeapAlloc' else args[2]; return self._scratch_alloc(max(sz, 0x1000))
        if name in ('HeapReAlloc', 'RtlReAllocateHeap'): return self._scratch_alloc(max(args[3], 0x1000))
        if name in ('HeapCreate', 'GetProcessHeap'): return 0x12340000
        if name in ('GlobalAlloc', 'LocalAlloc'):
            return self._scratch_alloc(max(args[1], 0x1000))
        if name in ('GlobalReAlloc', 'LocalReAlloc'): return self._scratch_alloc(max(args[1], 0x1000))
        if name in ('GlobalLock', 'LocalLock', 'GlobalHandle'): return args[0]  # identity
        if name in ('GlobalUnlock', 'LocalUnlock', 'GlobalFree', 'LocalFree', 'GlobalSize'): return 1
        if name in ('CreateFileMappingA', 'MapViewOfFile'):
            return self._scratch_alloc(0x10000)
        if name == 'GetStdHandle': return 0x10
        if name in ('GetModuleHandleA', 'GetModuleHandleW', 'LoadLibraryA', 'LoadLibraryW', 'LoadLibraryExA'):
            lp = args[0]
            if lp == 0: return self.IB
            full = self._cstr(lp) if name.endswith('A') else self._wstr(lp)
            # Loading an EXTRACTED file-derived SafeDisc stage (the ~df394b.tmp decryptor and
            # any further ~-named nested stages)? Only those self-decrypt; load+run them.
            if name.startswith('LoadLibrary') and '~' in full and getattr(self, 'extracted', None):
                for exnm, buf in self.extracted.items():
                    if exnm.lower() == full.lower() and bytes(buf[:2]) == b'MZ':
                        if exnm.lower() not in self.dll_base:
                            return self._load_dll_image(bytes(buf), exnm)
                        return self.dll_base[exnm.lower()]
            # drvmgt.dll = the secdrv user-mode interface (SafeDiscShim's). LOAD THE REAL ONE
            # so its Setup() actually runs: it calls our secdrv IOCTL and processes its arg0
            # (key material) — which a stub can't reproduce. Real exports run (not intercepted).
            if 'drvmgt' in full.lower():
                if 'drvmgt.dll' not in self.dll_base:
                    import os
                    for p in ('drvmgt.dll', 'C:/Windows/SysWOW64/drvmgt.dll'):
                        if os.path.exists(p):
                            return self._load_dll_image(open(p, 'rb').read(), 'drvmgt.dll')
                return self.dll_base.get('drvmgt.dll', self.IB)
            dll = full.lower().rsplit('\\', 1)[-1]
            if not dll.endswith('.dll'): dll += '.dll'
            return self.dll_base.get(dll) or self.dll_base.get(full.lower()) or self.IB
        if name == 'GetProcAddress':
            hmod, p = args[0], args[1]
            nm = self._cstr(p) if p > 0x10000 else 'ord_%d' % p
            # extracted-DLL export (real decryptor code) -> return its real entry
            if getattr(self, 'dll_exp', None) and (hmod, nm) in self.dll_exp:
                return self.dll_exp[(hmod, nm)]
            if hmod == getattr(self, '_drvmgt', -1):
                return self._alloc_stub('drvmgt!' + nm)
            dll = None
            for d, b in self.dll_base.items():
                if b == hmod: dll = d; break
            va = (self.exp.get((dll, nm)) if dll else None) or self._find_exp(nm) or self._alloc_stub(nm)
            return va
        # drvmgt!Setup returns 0x64 (success) after verifying secdrv cmd-0x3E -> 0x5278D11B
        # (which our IOCTL produces). The decryptor gates the cipher on Setup()==0x64.
        if name in ('drvmgt!Setup', 'drvmgt!Remove'):
            return 0x64  # SafeDisc "secdrv OK" magic; decryptor gates the cipher on this
        if name == 'VirtualProtect':
            if args[3]: self._w(args[3], struct.pack('<I', 0x40))
            return 1
        if name == 'VirtualProtectEx':
            if args[4]: self._w(args[4], struct.pack('<I', 0x40))
            return 1
        # The decryptor reads/patches .text via Read/WriteProcessMemory on its own process.
        # Treat any process handle as the current emulated address space (intra-emu copy).
        if name == 'ReadProcessMemory':
            h, addr, buf, n, pread = args[0], args[1], args[2], args[3], args[4]
            try:
                data = bytes(self.uc.mem_read(addr, n)); self._w(buf, data)
                if pread: self._w(pread, struct.pack('<I', n))
                return 1
            except UcError: return 0
        if name == 'WriteProcessMemory':
            h, addr, buf, n, pwr = args[0], args[1], args[2], args[3], args[4]
            try:
                data = bytes(self.uc.mem_read(buf, n)); self._w(addr, data)
                if pwr: self._w(pwr, struct.pack('<I', n))
                return 1
            except UcError: return 0
        if name in ('GetCurrentProcess',): return 0xFFFFFFFF
        if name in ('GetTickCount',): return 0x1000
        # Decision-critical return values (wrong values make the loader take the
        # "another instance / error -> skip decrypt -> jmp encrypted OEP" branch).
        if name in ('WaitForSingleObject', 'WaitForSingleObjectEx', 'WaitForMultipleObjects'):
            return 0  # WAIT_OBJECT_0 (we own the mutex -> proceed)
        if name == 'GetLastError': return 0  # ERROR_SUCCESS (mutex not already-exists)
        if name in ('CreateMutexA', 'CreateMutexW', 'OpenMutexA', 'CreateEventA',
                    'CreateSemaphoreA', 'OpenEventA'):
            h = 0x0000E000 + len(self.handles) * 4; self.handles[h] = name; return h
        if name == 'GetVersion': return 0x0A280105  # NT, major 5 minor 1 (XP), build 0xA28
        if name in ('GetVersionExA', 'GetVersionExW'):
            # fill OSVERSIONINFO: dwMajor=5, dwMinor=1, build=2600, platform=2 (NT)
            p = args[0]
            if p:
                self._w(p + 4, struct.pack('<IIIII', 5, 1, 2600, 2, 0))
            return 1
        if name in ('ResumeThread', 'SuspendThread'): return 0
        if name == 'IsDebuggerPresent': return 0
        # path/string buffer fillers (loader uses its own path + temp for secdrv/disc/file work)
        if name in ('GetModuleFileNameA',):
            s = b'C:\\BW\\runblack.exe\x00'; self._w(args[1], s); return len(s) - 1
        if name in ('GetModuleFileNameW',):
            s = 'C:\\BW\\runblack.exe\x00'.encode('utf-16le'); self._w(args[1], s); return len(s)//2 - 1
        if name in ('GetTempPathA',):
            s = b'C:\\Temp\\\x00'; self._w(args[1], s); return len(s) - 1
        if name in ('GetSystemDirectoryA',):
            s = b'C:\\Windows\\System32\x00'; self._w(args[0], s); return len(s) - 1
        if name in ('GetWindowsDirectoryA',):
            s = b'C:\\Windows\x00'; self._w(args[0], s); return len(s) - 1
        if name == 'GetCommandLineA':
            if not hasattr(self, '_cmdline'):
                self._cmdline = self._scratch_alloc(0x40); self._w(self._cmdline, b'runblack.exe\x00')
            return self._cmdline
        if name == 'GetCommandLineW':
            if not hasattr(self, '_cmdlinew'):
                self._cmdlinew = self._scratch_alloc(0x40); self._w(self._cmdlinew, 'runblack.exe\x00'.encode('utf-16le'))
            return self._cmdlinew
        if name in ('IsDBCSLeadByte', 'IsDBCSLeadByteEx'): return 0
        if name in ('GetFileAttributesA', 'GetFileAttributesW'):
            p = (self._cstr(args[0]) if name.endswith('A') else self._wstr(args[0])) if args[0] > 0x10000 else ''
            # '~' candidates (SafeDisc cleanup-child temp names) must look FREE so the loader's
            # unique-name search succeeds immediately; real dirs (e.g. C:\Temp) "exist".
            return 0xFFFFFFFF if '~' in p else 0x10
        if name in ('CreateDirectoryA', 'CreateDirectoryW', 'SetCurrentDirectoryA'): return 1
        if name in ('GetDriveTypeA', 'GetDriveTypeW'): return 3  # DRIVE_FIXED
        if name == 'GetTempFileNameA':
            s = b'C:\\Temp\\sd0.tmp\x00'; self._w(args[3], s); return 1
        if name in ('GetACP',): return 1252
        if name in ('GetOEMCP',): return 437
        # file-backed handles: the loader may re-open + read its own .text from disk.
        if name in ('CreateFileA', 'CreateFileW'):
            nm = (self._cstr(args[0]) if name.endswith('A') else self._wstr(args[0])) if args[0] > 0x10000 else ''
            h = 0x0000C000 + len(self.handles) * 4
            low = nm.lower()
            # Files the loader EXTRACTS (~df394b/~e5d141/~ef*.tmp) get a growable write buffer
            # we capture; reopening one returns its captured bytes (file-derived children).
            if not hasattr(self, 'extracted'): self.extracted = {}
            if 'runblack' in low:
                buf = bytearray(self.file)
            elif nm in self.extracted:
                buf = self.extracted[nm]
            else:
                buf = bytearray(); self.extracted[nm] = buf
            self.handles[h] = {'name': nm, 'off': 0, 'file': buf}
            return h
        if name == 'SetFilePointer':
            h = args[0]
            if h in self.handles and isinstance(self.handles[h], dict):
                meth = args[3]
                self.handles[h]['off'] = args[1] if meth == 0 else (
                    (len(self.handles[h].get('file') or b'') + args[1]) if meth == 2 else self.handles[h]['off'] + args[1])
                return self.handles[h]['off']
            return 0
        if name == 'GetFileSize':
            h = args[0]
            if h in self.handles and isinstance(self.handles[h], dict) and self.handles[h].get('file'):
                return len(self.handles[h]['file'])
            return len(self.file)
        if name == 'ReadFile':
            h, buf, n, pbytes = args[0], args[1], args[2], args[3]
            data = b'\x00' * n
            if h in self.handles and isinstance(self.handles[h], dict) and self.handles[h].get('file') is not None:
                f = self.handles[h]['file']; o = self.handles[h]['off']
                data = bytes(f[o:o + n]).ljust(n, b'\x00'); self.handles[h]['off'] = o + n
            self._w(buf, data)
            if pbytes: self._w(pbytes, struct.pack('<I', n))
            return 1
        if name == 'WriteFile':
            h, buf, n, pbytes = args[0], args[1], args[2], args[3]
            if h in self.handles and isinstance(self.handles[h], dict) and self.handles[h].get('file') is not None:
                f = self.handles[h]['file']; o = self.handles[h]['off']
                data = bytes(self.uc.mem_read(buf, n))
                if len(f) < o + n: f.extend(b'\x00' * (o + n - len(f)))
                f[o:o + n] = data; self.handles[h]['off'] = o + n
            if pbytes: self._w(pbytes, struct.pack('<I', n))
            return 1
        if name == 'CreateFileA':
            nm = self._cstr(args[0]) if args[0] > 0x10000 else ''
            h = 0x0000C000 + len(self.handles) * 4
            self.handles[h] = nm; return h
        if name == 'NtDeviceIoControlFile':
            # ntdll-level secdrv hook (the SafeDiscShim blob hooks HERE, not DeviceIoControl).
            # args: file,event,apc,apcctx,iosb,code,inbuf,inlen,outbuf,outlen
            iosb, code, inbuf, inlen, outbuf, outlen = args[4], args[5], args[6], args[7], args[8], args[9]
            if code == 0xEF002407:
                ok = self._secdrv_fill(inbuf, outbuf, outlen)
                if iosb:
                    self._w(iosb, struct.pack('<II', 0 if ok else 0xC0000001, outlen if ok else 0))
                return 0 if ok else 0xC0000001
            # pass-through: report success
            if iosb: self._w(iosb, struct.pack('<II', 0, outlen))
            return 0
        if name == 'DeviceIoControl':
            h, code, inbuf, inlen, outbuf, outlen, pret = (args + [0]*8)[:7]
            if code == 0xEF002407:
                ok = self._secdrv_fill(inbuf, outbuf, outlen)
                if pret: self._w(pret, struct.pack('<I', outlen if ok else 0))
                return 1 if ok else 0
            if pret: self._w(pret, struct.pack('<I', outlen))
            return 1
        # secdrv service queries -> report it as an installed kernel driver
        if name in ('OpenSCManagerA', 'OpenSCManagerW'): return 0x5C000001
        if name in ('OpenServiceA', 'OpenServiceW'): return 0x5C000002
        if name == 'CloseServiceHandle': return 1
        if name in ('StartServiceA', 'ControlService', 'CreateServiceA'): return 1
        if name in ('QueryServiceConfigA', 'QueryServiceConfigW'):
            cfg, cb, pneed = args[1], args[2], args[3]
            # QUERY_SERVICE_CONFIGA: type=1(KERNEL_DRIVER) start=1(SYSTEM) err=1; ptrs->empty str
            if cfg and cb >= 0x24:
                empty = self._scratch_alloc(0x40); self._w(empty, b'\x00')
                pathp = self._scratch_alloc(0x40); self._w(pathp, b'System32\\drivers\\secdrv.sys\x00')
                self._w(cfg, struct.pack('<IIIIIIIII', 1, 1, 1, pathp, empty, 0, empty, empty, empty))
            if pneed: self._w(pneed, struct.pack('<I', 0x24))
            return 1
        if name == 'QueryServiceStatus':
            st = args[1]
            if st: self._w(st, struct.pack('<IIIIIII', 1, 4, 0, 0, 0, 0, 0))  # SERVICE_RUNNING
            return 1
        if name in ('ReadFile', 'WriteFile'): return 1
        if name == 'SetFilePointer': return 0
        # default: nonzero success / scratch ptr
        return 1

    def _wstr(self, va, mx=200):
        out = []
        for i in range(mx):
            try: c = self.uc.mem_read(va + i*2, 2)
            except UcError: break
            if c == b'\x00\x00': break
            out.append(c)
        return b''.join(out).decode('utf-16le', 'replace')

    def _cstr(self, va, mx=200):
        out = b''
        for i in range(mx):
            try: c = self.uc.mem_read(va + i, 1)
            except UcError: break
            if c == b'\x00': break
            out += c
        return out.decode('latin1', 'replace')

    _lazy = 0
    def _unmapped(self, uc, access, addr, size, value, u):
        # Lazily map a FEW zero pages; if it storms (wild jump into zeros after a bad
        # stub return), stop fast and record the spin so emulation fails loud not hung.
        self._lazy += 1
        if self._lazy > 256:
            self.fault = ('lazy-storm', access, addr, uc.reg_read(UC_X86_REG_EIP)); uc.emu_stop(); return False
        try:
            self.uc.mem_map(addr & ~0xFFF, 0x1000); self._mapped.append((addr & ~0xFFF, (addr & ~0xFFF)+0x1000))
            return True
        except UcError:
            self.fault = ('unmapped', access, addr, uc.reg_read(UC_X86_REG_EIP)); return False

    def run(self, maxinsn=20_000_000):
        sp = STK + STK_SZ - 0x2000
        # push a fake return addr + an arg (DllMain-style) so the EP's `[ebp+8]` reads are sane
        self.uc.mem_write(sp, struct.pack('<IIII', 0x0BADF00D, self.IB, 1, 0))
        self.uc.reg_write(UC_X86_REG_ESP, sp); self.uc.reg_write(UC_X86_REG_EBP, sp)
        try:
            self.uc.emu_start(self.EP, 0, 0, maxinsn)
        except UcError as e:
            return ('ucerr', str(e), self.uc.reg_read(UC_X86_REG_EIP), self.fault)
        return ('stopped', self.uc.reg_read(UC_X86_REG_EIP), self.fault)

if __name__ == '__main__':
    exe = sys.argv[1]; maxn = int(sys.argv[2]) if len(sys.argv) > 2 else 20_000_000
    L = Loader(exe)
    print("[*] EP=0x%x ImageBase=0x%x" % (L.EP, L.IB))
    res = L.run(maxn)
    print("[*] result:", res)
    print("[*] last EIP: 0x%x" % L.last_eip)
    print("[*] API calls: %d total, %d unique" % (len(L.apilog), len(set(n for n,_ in L.apilog))))
    from collections import Counter
    c = Counter(n for n, _ in L.apilog)
    print("[*] API histogram:", c.most_common(25))
    if getattr(L, 'unknown', None):
        print("[*] UNKNOWN APIs (no arg-count -> may imbalance stack):", L.unknown)
