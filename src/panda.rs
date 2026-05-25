#![cfg(windows)]
//! PANDA hypercall markers.
//!
//! Emits a `cpuid` instruction with a magic eax value plus a tag in ecx so that
//! a PANDA replay plugin can detect cleaner lifecycle events at exact replay
//! instruction counts.  No effect when not running under PANDA -- cpuid returns
//! normally and the cleaner proceeds.
//!
//! Convention: eax = 0xDEADBEEF, ecx = tag, ebx = payload1, esi = payload2.
//! Plugin matches eax magic, reads ecx/ebx/esi for the event data.
//!
//! Markers are always emitted (no runtime gate) -- cpuid is ~50 cycles, ~30
//! markers per cleaner run = ~1.5us total overhead.  Side-effect free outside
//! of a PANDA plugin's hypercall handler.

/// PANDA hypercall tag table.  Keep stable; plugins reference these values.
///
/// Range: 0x1000-0x10FF reserved for safedisc2cleaner.
#[repr(u32)]
#[allow(dead_code)]
pub enum Tag {
    CleanerStart        = 0x1000,
    ArgsParsed          = 0x1001,
    CleanerExit         = 0x1002,
    PanicHook           = 0x1003,

    UnwrapBegin         = 0x1010,
    TargetFileOpened    = 0x1011,
    PeHeaderParsed      = 0x1012,
    VersionScanned      = 0x1013,
    DispatchChosen      = 0x1014,

    SpawnTarget         = 0x1020,
    TargetSpawned       = 0x1021,
    SdBaseTrapArmed     = 0x1022,
    SdBaseKnown         = 0x1023,
    KeysVaTrapArmed     = 0x1024,
    KeysVaKnown         = 0x1025,
    KeysReadyTrapArmed  = 0x1026,
    KeysReady           = 0x1027,
    TargetResumed       = 0x1028,

    KeysRead            = 0x1030,
    KeyBlockDecrypted   = 0x1031,

    CipherWindowBegin   = 0x1040,
    CipherWindowEnd     = 0x1041,
    ProcEpReached       = 0x1042,
    /// Tight bracket-pair for taint analysis: arms IMMEDIATELY before BP3
    /// release (no log/status overhead in between), disarms right after a
    /// short-window suspend.  Yields a minimal recording (~5-50 MB) suitable
    /// for LLVM+taint mode where the full 2.6 GB cipher window OOMs.
    TaintWindowBegin    = 0x1043,
    TaintWindowEnd      = 0x1044,
    /// Pragmatic path: cleaner captured the live bulk-decrypt TEA key from
    /// target memory.  Payload1 = target VA, Payload2 = byte count (16).
    TeaKeyCaptured      = 0x1045,

    TextDecryptStart    = 0x1050,
    TextDecryptEnd      = 0x1051,
    RdataDecryptStart   = 0x1052,
    RdataDecryptEnd     = 0x1053,

    DumpSdLoader        = 0x1060,
    DumpDecryptedText   = 0x1061,
    DumpRdata           = 0x1062,
    DumpMod30           = 0x1063,
    DumpTablesPre       = 0x1064,
    DumpTablesPost      = 0x1065,

    TraceVfsBegin       = 0x1070,
    TraceVfsEnd         = 0x1071,
    TraceLeafBegin      = 0x1072,
    TraceLeafEnd        = 0x1073,
    TraceCipherBegin    = 0x1074,
    TraceCipherEnd      = 0x1075,

    ReadProcSections    = 0x1080,
    ApiDecryptBegin     = 0x1081,
    ApiDecryptEnd       = 0x1082,

    RebuildBegin        = 0x1090,
    FixCallsBegin       = 0x1091,
    FixCallsEnd         = 0x1092,
    FixJumpTblBegin     = 0x1093,
    FixJumpTblEnd       = 0x1094,
    RemoveObsoData      = 0x1095,
    SetOutputSize       = 0x1096,
    WriteOutputBegin    = 0x1097,
    WriteOutputEnd      = 0x1098,

    UnwrapEnd           = 0x10A0,
    UnwrapFailed        = 0x10A1,
    UnwrapReset         = 0x10A2,
}

/// Emit a PANDA-detectable marker.  No-op (just a normal cpuid) outside of
/// PANDA instrumentation.  Inline-asm; transient regs only (caller-saved).
#[inline(always)]
pub fn mark(tag: Tag) {
    mark_raw(tag as u32, 0, 0);
}

/// Marker with extra payload words (e.g., addresses, sizes).
#[inline(always)]
pub fn mark_with(tag: Tag, payload1: u32, payload2: u32) {
    mark_raw(tag as u32, payload1, payload2);
}

#[inline(always)]
fn mark_raw(tag: u32, payload1: u32, payload2: u32) {
    // Explicit register binds: compiler must place tag in ECX, p1 in EBX,
    // p2 in ESI BEFORE the asm body runs.  Then cpuid sees the values in
    // the right registers.  EAX gets the magic via `in("eax")`.
    // ECX = tag (explicit bind).  EBX (p1) and ESI (p2) are LLVM-reserved on
    // i386 so cannot appear in `in()` constraints -- save manually + write via
    // a free register.
    unsafe {
        std::arch::asm!(
            "push ebx",
            "push esi",
            "mov ebx, {p1:e}",
            "mov esi, {p2:e}",
            "cpuid",
            "pop esi",
            "pop ebx",
            p1 = in(reg) payload1,
            p2 = in(reg) payload2,
            in("eax") 0xDEADBEEFu32,
            in("ecx") tag,
            lateout("eax") _,
            lateout("ecx") _,
            lateout("edx") _,
            options(nostack, preserves_flags),
        );
    }
}
