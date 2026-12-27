/// Copyright (C) 2026  Vitaly Chipounov
/// Copyrights of all contributions belong to their respective owners.
///
/// This library is free software; you can redistribute it and/or
/// modify it under the terms of the GNU Library General Public
/// License as published by the Free Software Foundation; either
/// version 2 of the License, or (at your option) any later version.
///
/// This library is distributed in the hope that it will be useful,
/// but WITHOUT ANY WARRANTY; without even the implied warranty of
/// MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the GNU
/// Library General Public License for more details.
///
/// You should have received a copy of the GNU Library General Public
/// License along with this library; if not, see <http://www.gnu.org/licenses/>.

/// @file
/// The x86 helpers that S2E adds to upstream's, or that it replaces.
///
/// Like the files in target-i386/tcg/, this file is compiled twice, natively and
/// as LLVM bitcode for KLEE.

#include "s2e/target-deps.h"

#include "tcg/helper-tcg.h"
#include "tcg/seg_helper.h"
#include "tcg/tcg-cpu.h"

#if !defined(CONFIG_SYMBEX) && defined(CONFIG_SYMBEX_OPCODES)
#include <s2e/opcodes.h>
#endif

/* The CPU, for the functions that do not take it as an argument. */
CPUX86State *env;

/*
 * Port I/O. Upstream's helpers access QEMU's I/O address space. These call the
 * KVM client through cpu_inb() and the similar functions of ioport.c.
 */

#if defined(SYMBEX_LLVM_LIB)

/* Reports a write to the plugins before the device sees it. A write to a symbolic
   port does not reach the device, so that its data stays symbolic. */
#define SE_DEFINE_OUT(suffix, bits, type)                                     \
    void helper_out##suffix(CPUX86State *env, uint32_t port, uint32_t data) { \
        if (*g_sqi.mode.concretize_io_addresses) {                            \
            port = tcg_llvm_get_value(port, false);                           \
        }                                                                     \
        if (tcg_llvm_trace_port_access(port, data, bits, 1)) {                \
            if (*g_sqi.mode.concretize_io_writes) {                           \
                data = tcg_llvm_get_value((type) data, false);                \
            }                                                                 \
            cpu_out##suffix(port, (type) data);                               \
        }                                                                     \
    }

#define SE_DEFINE_IN(suffix, bits, type)                              \
    target_ulong helper_in##suffix(CPUX86State *env, uint32_t port) { \
        if (*g_sqi.mode.concretize_io_addresses) {                    \
            port = tcg_llvm_get_value(port, false);                   \
        }                                                             \
        target_ulong res = cpu_in##suffix(port);                      \
        return tcg_llvm_trace_port_access(port, res, bits, 0);        \
    }

#else

/* Accesses to symbolic ports run in KLEE. */
static inline void se_check_symbolic_port(uint32_t port, uintptr_t ra) {
#if defined(CONFIG_SYMBEX)
    if (g_sqi.mem.is_port_symbolic(port)) {
        g_sqi.exec.switch_to_symbolic((void *) ra);
    }
#endif
}

static inline void se_trace_port(uint32_t port, uint64_t data, unsigned bits, int is_write, uintptr_t ra) {
#if defined(CONFIG_SYMBEX)
    if (*g_sqi.events.on_port_access_signals_count) {
        g_sqi.events.trace_port_access(port, data, bits, is_write, (void *) ra);
    }
#endif
}

#define SE_DEFINE_OUT(suffix, bits, type)                                     \
    void helper_out##suffix(CPUX86State *env, uint32_t port, uint32_t data) { \
        se_check_symbolic_port(port, GETPC());                                \
        se_trace_port(port, data, bits, 1, GETPC());                          \
        cpu_out##suffix(port, (type) data);                                   \
    }

#define SE_DEFINE_IN(suffix, bits, type)                              \
    target_ulong helper_in##suffix(CPUX86State *env, uint32_t port) { \
        se_check_symbolic_port(port, GETPC());                        \
        target_ulong res = cpu_in##suffix(port);                      \
        se_trace_port(port, res, bits, 0, GETPC());                   \
        return res;                                                   \
    }

#endif

// clang-format off
SE_DEFINE_OUT(b, 8, uint8_t)
SE_DEFINE_OUT(w, 16, uint16_t)
SE_DEFINE_OUT(l, 32, uint32_t)
SE_DEFINE_IN(b, 8, uint8_t)
SE_DEFINE_IN(w, 16, uint16_t)
SE_DEFINE_IN(l, 32, uint32_t)
// clang-format on

/*
 * The FERR# output of the FPU, which upstream connects to an interrupt line of the
 * PC chipset. libcpu has no such line, so FPU errors are only reported to
 * guests that set CR0.NE.
 */

void fpu_check_raise_ferr_irq(CPUX86State *env) {
}

void cpu_clear_ignne(void) {
    env->hflags2 &= ~HF2_IGNNE_MASK;
}

/*
 * The hooks that the softmmu (accel/cputlb.c) calls through TCGCPUOps. The
 * native softmmu reaches them through cpu->cc->tcg_ops. The bitcode softmmu
 * calls the bitcode copies by name, because the address it passes can be
 * symbolic and a native function would force KLEE to fork on every possible value.
 */

/* Fills the TLB for one page, or raises the guest exception if the access
   faults. A retaddr of 0 means that the caller is not generated code. The
   page table walk is in se_x86_tlb_fill() (excp_helper.c), which is native
   code. */
bool x86_cpu_tlb_fill(CPUState *cs, vaddr addr, int size, MMUAccessType access_type, int mmu_idx, bool probe,
                      uintptr_t retaddr) {
    CPUX86State *env = cpu_env(cs);
    int excp;

#if defined(CONFIG_SYMBEX)
    /* The page table walk fills the entries of MMU_PHYS_IDX and
       MMU_NESTED_IDX, whose addresses are physical. Plugins expect the virtual
       addresses of guest accesses, so these misses are not reported. */
    if (unlikely(*g_sqi.events.on_tlb_miss_signals_count) && mmu_idx < MMU_PHYS_IDX) {
        g_sqi.events.on_tlb_miss(addr, access_type, (void *) retaddr);
    }
#endif

#if defined(CONFIG_SYMBEX) && defined(CONFIG_SYMBEX_MP)
    /* The offset inside the page can be symbolic when this runs in KLEE, and
       the page table walk is native code. Only the page address, which is
       always concrete, is passed to it. */
    excp = se_x86_tlb_fill(env, addr & TARGET_PAGE_MASK, access_type, mmu_idx, probe, retaddr);
#else
    excp = se_x86_tlb_fill(env, addr, access_type, mmu_idx, probe, retaddr);
#endif

    if (excp < 0) {
        return true;
    }

    if (probe) {
        return false;
    }

#if defined(CONFIG_SYMBEX) && defined(CONFIG_SYMBEX_MP)
    /* The page table walk recorded the page address as the fault address.
       Replace it with the address of the access. */
    if (excp == EXCP0E_PAGE) {
        if (env->intercept_exceptions & (1 << EXCP0E_PAGE)) {
            x86_stq_phys(cs, env->vm_vmcb + offsetof(struct vmcb, control.exit_info_2), addr);
        } else {
            env->cr[2] = addr;
        }
    }
#endif

#if defined(CONFIG_SYMBEX)
    if (unlikely(*g_sqi.events.on_page_fault_signals_count)) {
        g_sqi.events.on_page_fault(addr, access_type, (void *) retaddr);
    }
#endif
    raise_exception_err_ra(env, excp, env->error_code, retaddr);
}

/* Raises the exception for an access that violates the alignment its
   instruction requires. */
void x86_cpu_do_unaligned_access(CPUState *cs, vaddr addr, MMUAccessType access_type, int mmu_idx, uintptr_t retaddr) {
    raise_exception_err_ra(cpu_env(cs), EXCP0D_GPF, 0, retaddr);
}

/* Returns the address of the second page of an access that crosses a page
   boundary. Outside of 64-bit code, addresses wrap around at 4GB. */
vaddr x86_cpu_pointer_wrap(CPUState *cs, int mmu_idx, vaddr result, vaddr base) {
    return (cpu_env(cs)->hflags & HF_CS64_MASK) ? result : (uint32_t) result;
}

/*
 * The local APIC (cpu/apic.h). It belongs to libs2e, which libcpu reaches through
 * ioport.c. The apic_state pointer of a CPU points to its ArchCPU.
 */

static inline CPUX86State *apic_env(APICCommonState *s) {
    return &((ArchCPU *) s)->env;
}

/* The two functions below use the format of CR8, which has bits 7:4 of the TPR. */
void cpu_set_apic_tpr(APICCommonState *s, uint8_t val) {
    cpu_apic_set_tpr(apic_env(s), (val & 0xf) << 4);
}

uint8_t cpu_get_apic_tpr(APICCommonState *s) {
    return cpu_apic_get_tpr(apic_env(s)) >> 4;
}

int cpu_set_apic_base(APICCommonState *s, uint64_t val) {
    cpu_apic_set_base(apic_env(s), val);
    return 0;
}

uint64_t cpu_get_apic_base(APICCommonState *s) {
    return cpu_apic_get_base(apic_env(s));
}

/* Handles CPU_INTERRUPT_POLL, which libs2e does not use. */
void apic_poll_irq(APICCommonState *s) {
}

/* The MSRs of the x2APIC mode, which the local APIC does not have. The access
   raises #GP. */
int apic_msr_read(APICCommonState *s, int index, uint64_t *val) {
    return -1;
}

int apic_msr_write(APICCommonState *s, int index, uint64_t val) {
    return -1;
}

/*
 * The XSAVE state components.
 */

#define SE_XSAVE_AREA(bit, type, field, ...) \
    [bit] = {.size = sizeof(type), .offset = offsetof(X86XSaveArea, field), .features = {__VA_ARGS__}}
#define SE_XSAVE_LEGACY_SIZE (sizeof(X86LegacyXSaveArea) + sizeof(X86XSaveHeader))

/* The table of upstream's cpu.c, without the components that libcpu does not
   implement. The offsets are static initializers, because the bitcode has its own
   copy of the table. */
ExtSaveArea x86_ext_save_areas[XSAVE_STATE_AREA_COUNT] = {
    [XSTATE_FP_BIT] = {.size = SE_XSAVE_LEGACY_SIZE,
                       .offset = offsetof(X86XSaveArea, legacy),
                       .features = {{FEAT_1_ECX, CPUID_EXT_XSAVE}}},
    [XSTATE_SSE_BIT] = {.size = SE_XSAVE_LEGACY_SIZE,
                        .offset = offsetof(X86XSaveArea, legacy),
                        .features = {{FEAT_1_ECX, CPUID_EXT_XSAVE}}},
    SE_XSAVE_AREA(XSTATE_YMM_BIT, XSaveAVX, avx_state, {FEAT_1_ECX, CPUID_EXT_AVX}),
    SE_XSAVE_AREA(XSTATE_BNDREGS_BIT, XSaveBNDREG, bndreg_state, {FEAT_7_0_EBX, CPUID_7_0_EBX_MPX}),
    SE_XSAVE_AREA(XSTATE_BNDCSR_BIT, XSaveBNDCSR, bndcsr_state, {FEAT_7_0_EBX, CPUID_7_0_EBX_MPX}),
    SE_XSAVE_AREA(XSTATE_OPMASK_BIT, XSaveOpmask, opmask_state, {FEAT_7_0_EBX, CPUID_7_0_EBX_AVX512F},
                  {FEAT_7_1_EDX, CPUID_7_1_EDX_AVX10}),
    SE_XSAVE_AREA(XSTATE_ZMM_Hi256_BIT, XSaveZMM_Hi256, zmm_hi256_state, {FEAT_7_0_EBX, CPUID_7_0_EBX_AVX512F},
                  {FEAT_7_1_EDX, CPUID_7_1_EDX_AVX10}),
    SE_XSAVE_AREA(XSTATE_Hi16_ZMM_BIT, XSaveHi16_ZMM, hi16_zmm_state, {FEAT_7_0_EBX, CPUID_7_0_EBX_AVX512F},
                  {FEAT_7_1_EDX, CPUID_7_1_EDX_AVX10}),
    SE_XSAVE_AREA(XSTATE_PKRU_BIT, XSavePKRU, pkru_state, {FEAT_7_0_ECX, CPUID_7_0_ECX_PKU}),
};

uint32_t xsave_area_size(uint64_t mask, bool compacted) {
    uint64_t ret = x86_ext_save_areas[0].size;
    const ExtSaveArea *esa;
    uint32_t offset = 0;
    int i;

    for (i = 2; i < ARRAY_SIZE(x86_ext_save_areas); i++) {
        esa = &x86_ext_save_areas[i];
        if ((mask >> i) & 1) {
            offset = compacted ? ret : esa->offset;
            ret = MAX(ret, offset + esa->size);
        }
    }
    return ret;
}

/*
 * CPU state.
 */

uint64_t cpu_x86_get_msr_core_thread_count(X86CPU *cpu) {
    CPUX86State *env = &cpu->env;
    uint64_t val;

    val = x86_threads_per_pkg(&env->topo_info);      /* thread count, bits 15..0 */
    val |= x86_cores_per_pkg(&env->topo_info) << 16; /* core count, bits 31..16 */

    return val;
}

#ifdef SYMBEX_LLVM_LIB
/* The version of cpu_x86_cpuid() that runs in KLEE. The callers pass pointers to
   local variables, which native code cannot access when the caller runs in KLEE,
   so the native code returns the registers by value. */
void cpu_x86_cpuid(CPUX86State *env, uint32_t index, uint32_t count, uint32_t *eax, uint32_t *ebx, uint32_t *ecx,
                   uint32_t *edx) {
    uint64_t eax_ebx = se_cpuid_eax_ebx(env, index, count);
    uint64_t ecx_edx = se_cpuid_ecx_edx(env, index, count);

    *eax = eax_ebx;
    *ebx = eax_ebx >> 32;
    *ecx = ecx_edx;
    *edx = ecx_edx >> 32;
}
#endif

uint32_t cpu_x86_virtual_addr_width(CPUX86State *env) {
    if (env->features[FEAT_7_0_ECX] & CPUID_7_0_ECX_LA57) {
        return 57; /* 57 bits virtual */
    } else {
        return 48; /* 48 bits virtual */
    }
}

void cpu_set_eflags(CPUX86State *env, target_ulong eflags) {
    WR_cpu(env, cc_op, CC_OP_EFLAGS);
    WR_cpu(env, cc_src, eflags & CFLAGS_MASK);
    env->df = (eflags & DF_MASK) ? -1 : 1;
    env->eflags = (eflags & MFLAGS_MASK) | 0x2;
}

/* Computes the arithmetic flags into cc_src. libs2ecore runs this function by name,
   natively or in KLEE. */
uint64_t helper_set_cc_op_eflags(void) {
    env->cc_src = cpu_cc_compute_all(env);
    env->cc_op = CC_OP_EFLAGS;
    return 0;
}

/*
 * Instrumentation.
 */

#if defined(CONFIG_SYMBEX)

#if defined(SYMBEX_LLVM_LIB)
void se_ensure_symbolic(void) {
}
#else
void helper_register_symbols(void) {
    g_sqi.exec.helper_register_symbol("helper_load_seg", helper_load_seg);
    g_sqi.exec.helper_register_symbol("helper_iret_protected", helper_iret_protected);
}
#endif

/* Plugins replace these functions. */
__attribute__((weak)) void helper_se_call(target_ulong pc) {
}

__attribute__((weak)) void helper_se_ret(target_ulong pc, int retim_value) {
}

#else

void helper_se_opcode(uint64_t opcode) {
#if defined(CONFIG_SYMBEX_OPCODES)
    uint8_t opc = (opcode >> 8) & 0xFF;

    if (opc == BASE_S2E_KILL_STATE) { /* s2e_kill_state */
        char buf[512];
        target_ulong status = env->regs[R_EAX];
        target_ulong message = env->regs[R_EBX];

        memset(buf, 0, sizeof(buf));
        for (int count = 0; count < sizeof(buf) - 1; ++count, ++message) {
            buf[count] = cpu_ldub_mmuidx_ra(env, message, cpu_mmu_index_kernel(env), 0);
            if (buf[count] == 0) {
                break;
            }
        }

        printf("Got terminate request from guest: %s\n", buf);
        exit(status);
    }
#endif
}

#endif
