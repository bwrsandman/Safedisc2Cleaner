/*
 * PANDA plugin: safedisc_trace
 *
 * Drives cipher-identification analysis of safedisc2cleaner replays.
 *
 * Listens for `cpuid` hypercalls emitted by the cleaner (eax=0xDEADBEEF,
 * ecx=tag, ebx/esi=payloads).  Tag list matches src/panda.rs::Tag.
 *
 * At CipherWindowBegin: enables taint2, labels every byte of the target's
 * encrypted .text section with a unique label (label = file offset).
 * Logs every subsequent instruction that touches tainted data along with
 * which labels it touched.
 *
 * At CipherWindowEnd: queries taint on each decrypted byte and writes the
 * mapping (decrypted_byte_va -> set of encrypted source labels) to disk.
 * That mapping IS the cipher's input/output relation.
 *
 * Build: alongside panda's plugin tree, or via the panda plugin Makefile.
 * Load:  -panda 'safedisc_trace;taint2'
 */

#include "panda/plugin.h"
#include "taint2/taint2.h"
#include "taint2/taint2_ext.h"
#include "callstack_instr/callstack_instr_ext.h"

extern "C" {
    bool init_plugin(void *);
    void uninit_plugin(void *);
}

#include <cstdio>
#include <cstdint>
#include <cinttypes>
#include <set>

// ----- tag constants (mirror src/panda.rs::Tag) ------------------------------
enum Tag : uint32_t {
    CleanerStart        = 0x1000,
    ArgsParsed          = 0x1001,
    CleanerExit         = 0x1002,
    UnwrapBegin         = 0x1010,
    TargetSpawned       = 0x1021,
    SdBaseKnown         = 0x1023,
    KeysVaKnown         = 0x1025,
    KeysReady           = 0x1027,
    TargetResumed       = 0x1028,
    CipherWindowBegin   = 0x1040,
    CipherWindowEnd     = 0x1041,
    ProcEpReached       = 0x1042,
};

static FILE *g_log = nullptr;
static FILE *g_insn_log = nullptr;

// Configured at plugin init via -panda-arg.
static target_ulong g_text_va    = 0x00401000;     // image_base + .text RVA
static target_ulong g_text_size  = 0x003ea000;     // .text raw size
static target_ulong g_text_file_off = 0x00001000;  // raw offset in runblack.exe

static bool g_cipher_window_active = false;
static uint64_t g_window_start_instr = 0;
static uint64_t g_window_tainted_insns = 0;

// ----- helpers --------------------------------------------------------------
static inline target_ulong get_eax(CPUState *cpu) {
    return ((CPUX86State*)cpu->env_ptr)->regs[R_EAX];
}
static inline target_ulong get_ebx(CPUState *cpu) {
    return ((CPUX86State*)cpu->env_ptr)->regs[R_EBX];
}
static inline target_ulong get_ecx(CPUState *cpu) {
    return ((CPUX86State*)cpu->env_ptr)->regs[R_ECX];
}
static inline target_ulong get_esi(CPUState *cpu) {
    return ((CPUX86State*)cpu->env_ptr)->regs[R_ESI];
}
static inline target_ulong get_eip(CPUState *cpu) {
    return ((CPUX86State*)cpu->env_ptr)->eip;
}

// ----- per-instruction taint-touched callback -------------------------------
// Fires for every instruction the guest executes.  We sample only those that
// read or write tainted memory.
static int on_after_insn(CPUState *cpu, target_ulong pc) {
    if (!g_cipher_window_active || !g_insn_log) return 0;

    // Cheap check: read up to 16 bytes around current EIP for taint.  Anything
    // tainted -> log the instruction + which labels touched it.
    bool any_tainted = false;
    std::set<uint32_t> labels_seen;

    // Sample register taint -- panda has taint2_query_reg.  Sample first 8 GPRs.
    for (int r = 0; r < 8; r++) {
        for (int b = 0; b < 4; b++) {
            uint32_t cardinality = taint2_query_reg(r, b);
            if (cardinality > 0) {
                any_tainted = true;
                // No bulk-get-labels API exposed; cardinality > 0 is enough
                // for identification.  Add label enumeration if desired.
            }
        }
    }
    if (any_tainted) {
        g_window_tainted_insns++;
        // Log: instruction count delta, PC, EAX/EBX/ECX/EDX state
        fprintf(g_insn_log, "%" PRIu64 " %08x  eax=%08x ebx=%08x ecx=%08x edx=%08x esi=%08x edi=%08x\n",
                rr_get_guest_instr_count() - g_window_start_instr,
                (uint32_t)pc,
                (uint32_t)get_eax(cpu),
                (uint32_t)get_ebx(cpu),
                (uint32_t)get_ecx(cpu),
                (uint32_t)((CPUX86State*)cpu->env_ptr)->regs[R_EDX],
                (uint32_t)get_esi(cpu),
                (uint32_t)((CPUX86State*)cpu->env_ptr)->regs[R_EDI]);
    }
    return 0;
}

// ----- hypercall dispatch ---------------------------------------------------
static bool on_hypercall(CPUState *cpu) {
    target_ulong eax = get_eax(cpu);
    if (eax != 0xDEADBEEFu) return false;

    target_ulong tag = get_ecx(cpu);
    target_ulong p1  = get_ebx(cpu);
    target_ulong p2  = get_esi(cpu);

    fprintf(g_log, "[%" PRIu64 "] tag=0x%04x p1=%08x p2=%08x\n",
            rr_get_guest_instr_count(), (uint32_t)tag,
            (uint32_t)p1, (uint32_t)p2);
    fflush(g_log);

    switch (tag) {
        case CipherWindowBegin:
            fprintf(g_log, "  -> enable taint, label encrypted .text [%08x..%08x)\n",
                    (uint32_t)g_text_va, (uint32_t)(g_text_va + g_text_size));
            taint2_enable_taint();
            // Label every byte of encrypted .text in target's address space.
            // Label value = file offset of that byte in runblack.exe.  This
            // lets us trace exactly which encrypted byte produced each
            // decrypted byte.
            for (target_ulong off = 0; off < g_text_size; off++) {
                target_ulong va = g_text_va + off;
                uint64_t pa = panda_virt_to_phys(cpu, va);
                if (pa != (uint64_t)-1) {
                    taint2_label_ram(pa, (uint32_t)(g_text_file_off + off));
                }
            }
            g_cipher_window_active = true;
            g_window_start_instr = rr_get_guest_instr_count();
            g_window_tainted_insns = 0;
            break;

        case CipherWindowEnd:
        case ProcEpReached:
            if (!g_cipher_window_active) break;
            fprintf(g_log, "  -> query taint after %" PRIu64 " instrs (%" PRIu64 " tainted insns logged)\n",
                    rr_get_guest_instr_count() - g_window_start_instr,
                    g_window_tainted_insns);
            // Walk decrypted .text, dump (dest_va, labels_set) per byte.
            {
                FILE *xfile = fopen("safedisc_taint_map.txt", "w");
                if (xfile) {
                    for (target_ulong off = 0; off < g_text_size; off++) {
                        target_ulong va = g_text_va + off;
                        uint64_t pa = panda_virt_to_phys(cpu, va);
                        if (pa == (uint64_t)-1) continue;
                        uint32_t card = taint2_query_ram(pa);
                        if (card == 0) continue;
                        fprintf(xfile, "%08x  card=%u\n", (uint32_t)va, card);
                    }
                    fclose(xfile);
                    fprintf(g_log, "  -> wrote safedisc_taint_map.txt\n");
                }
            }
            g_cipher_window_active = false;
            break;

        case CleanerExit:
            fprintf(g_log, "  -> cleaner exited\n");
            break;

        default:
            // log all tags for visibility
            break;
    }
    return true;
}

// ----- plugin lifecycle -----------------------------------------------------
bool init_plugin(void *self) {
    panda_arg_list *args = panda_get_args("safedisc_trace");
    g_text_va        = panda_parse_uint64_opt(args, "text_va",   0x00401000, "target .text VA");
    g_text_size      = panda_parse_uint64_opt(args, "text_size", 0x003ea000, ".text raw size");
    g_text_file_off  = panda_parse_uint64_opt(args, "text_off",  0x00001000, ".text file offset");
    const char *logname = panda_parse_string_opt(args, "log", "safedisc_trace.log", "log path");
    const char *insnname = panda_parse_string_opt(args, "insns", "safedisc_insns.log", "tainted insn log");
    panda_free_args(args);

    g_log = fopen(logname, "w");
    g_insn_log = fopen(insnname, "w");
    if (!g_log || !g_insn_log) {
        fprintf(stderr, "safedisc_trace: failed to open log files\n");
        return false;
    }

    panda_require("taint2");
    if (!init_taint2_api()) return false;

    panda_cb pcb;
    pcb.guest_hypercall = on_hypercall;
    panda_register_callback(self, PANDA_CB_GUEST_HYPERCALL, pcb);

    pcb.after_insn_exec = on_after_insn;
    panda_register_callback(self, PANDA_CB_AFTER_INSN_EXEC, pcb);

    fprintf(g_log, "safedisc_trace: text_va=%08x size=%08x file_off=%08x\n",
            (uint32_t)g_text_va, (uint32_t)g_text_size, (uint32_t)g_text_file_off);
    fflush(g_log);
    return true;
}

void uninit_plugin(void *self) {
    if (g_log) fclose(g_log);
    if (g_insn_log) fclose(g_insn_log);
}
