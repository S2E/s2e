/// Copyright (C) 2003  Fabrice Bellard
/// Copyright (C) 2010  Dependable Systems Laboratory, EPFL
/// Copyright (C) 2016  Cyberhaven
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

#ifndef CPU_I386_H
#define CPU_I386_H

#include <assert.h>
#include <cpu/common.h>
#include <cpu/interrupt.h>
#include <cpu/tb.h>
#include <cpu/types.h>
#include <tcg/utils/log.h>

#include "cpu-defs.h"

#ifdef CONFIG_SYMBEX
#include <cpu/se_libcpu.h>
#endif

#include <cpu/i386/cpu.h>

#if defined(CONFIG_SYMBEX) && !defined(SYMBEX_LLVM_LIB)

/*
 * Native access to the registers that can be symbolic, which are the fields of
 * CPUX86State before eip. Native code must use RR_cpu() and WR_cpu() for them if
 * it can run while a register is symbolic or while KLEE runs the state. In
 * that case, the values are in a KLEE object and not in CPUX86State. Helpers that
 * only generated code calls can access the fields directly, because native
 * generated code only runs when all registers are concrete.
 */
static inline target_ulong __RR_env_raw(CPUX86State *cpuState, unsigned offset, unsigned size) {
    if (likely(*g_sqi.mode.fast_concrete_invocation)) {
        switch (size) {
            case 1:
                return *((uint8_t *) cpuState + offset);
            case 2:
                return *(uint16_t *) ((uint8_t *) cpuState + offset);
            case 4:
                return *(uint32_t *) ((uint8_t *) cpuState + offset);
            case 8:
                return *(uint64_t *) ((uint8_t *) cpuState + offset);
            default:
                assert(false);
                return 0;
        }
    } else {
        target_ulong result = 0;
        g_sqi.regs.read_concrete(offset, (uint8_t *) &result, size);
        return result;
    }
}
static inline void __WR_env_raw(CPUX86State *cpuState, unsigned offset, target_ulong value, unsigned size) {
    if (likely(*g_sqi.mode.fast_concrete_invocation)) {
        switch (size) {
            case 1:
                *((uint8_t *) cpuState + offset) = value;
                break;
            case 2:
                *(uint16_t *) ((uint8_t *) cpuState + offset) = value;
                break;
            case 4:
                *(uint32_t *) ((uint8_t *) cpuState + offset) = value;
                break;
            case 8:
                *(uint64_t *) ((uint8_t *) cpuState + offset) = value;
                break;
            default:
                assert(false);
        }
    } else {
        g_sqi.regs.write_concrete(offset, (uint8_t *) &value, size);
    }
}

#define RR_cpu(cpu, reg) ((__typeof__((cpu)->reg)) __RR_env_raw(cpu, offsetof(CPUX86State, reg), sizeof((cpu)->reg)))

#define WR_cpu(cpu, reg, value) \
    __WR_env_raw(cpu, offsetof(CPUX86State, reg), (target_ulong) (value), sizeof((cpu)->reg))

#else

#define RR_cpu(cpu, reg)        ((cpu)->reg)
#define WR_cpu(cpu, reg, value) ((cpu)->reg = (value))

#endif

typedef struct {
    uint64_t from;
    uint64_t to;
    uint64_t info;
} LBREntry;

#define ARCH_LBR_NR_ENTRIES 32

#define EGPR_NUM 16

typedef struct X86LegacyXSaveArea {
    uint16_t fcw;
    uint16_t fsw;
    uint8_t ftw;
    uint8_t reserved;
    uint16_t fpop;
    union {
        struct {
            uint64_t fpip;
            uint64_t fpdp;
        };
        struct {
            uint32_t fip;
            uint32_t fcs;
            uint32_t foo;
            uint32_t fos;
        };
    };
    uint32_t mxcsr;
    uint32_t mxcsr_mask;
    FPReg fpregs[8];
    uint8_t xmm_regs[16][16];
    uint32_t hw_reserved[12];
    uint32_t sw_reserved[12];
} X86LegacyXSaveArea;

QEMU_BUILD_BUG_ON(sizeof(X86LegacyXSaveArea) != 512);

typedef struct X86XSaveHeader {
    uint64_t xstate_bv;
    uint64_t xcomp_bv;
    uint64_t reserve0;
    uint8_t reserved[40];
} X86XSaveHeader;

/* Ext. save area 2: AVX State */
typedef struct XSaveAVX {
    uint8_t ymmh[16][16];
} XSaveAVX;

/* Ext. save area 3: BNDREG */
typedef struct XSaveBNDREG {
    BNDReg bnd_regs[4];
} XSaveBNDREG;

/* Ext. save area 4: BNDCSR */
typedef union XSaveBNDCSR {
    BNDCSReg bndcsr;
    uint8_t data[64];
} XSaveBNDCSR;

/* Ext. save area 5: Opmask */
typedef struct XSaveOpmask {
    uint64_t opmask_regs[NB_OPMASK_REGS];
} XSaveOpmask;

/* Ext. save area 6: ZMM_Hi256 */
typedef struct XSaveZMM_Hi256 {
    uint8_t zmm_hi256[16][32];
} XSaveZMM_Hi256;

/* Ext. save area 7: Hi16_ZMM */
typedef struct XSaveHi16_ZMM {
    uint8_t hi16_zmm[16][64];
} XSaveHi16_ZMM;

/* Ext. save area 9: PKRU state */
typedef struct XSavePKRU {
    uint32_t pkru;
    uint32_t padding;
} XSavePKRU;

/* Ext. save area 11: CET_U state */
typedef struct XSaveCETU {
    uint64_t u_cet;
    uint64_t pl3_ssp;
} XSaveCETU;

/* Ext. save area 12: CET_S state */
typedef struct XSaveCETS {
    uint64_t pl0_ssp;
    uint64_t pl1_ssp;
    uint64_t pl2_ssp;
} XSaveCETS;

/* Ext. save area 15: Arch LBR state */
typedef struct XSaveArchLBR {
    uint64_t lbr_ctl;
    uint64_t lbr_depth;
    uint64_t ler_from;
    uint64_t ler_to;
    uint64_t ler_info;
    LBREntry lbr_records[ARCH_LBR_NR_ENTRIES];
} XSaveArchLBR;

/* Ext. save area 17: AMX XTILECFG state */
typedef struct XSaveXTILECFG {
    uint8_t xtilecfg[64];
} XSaveXTILECFG;

/* Ext. save area 18: AMX XTILEDATA state */
typedef struct XSaveXTILEDATA {
    uint8_t xtiledata[8][1024];
} XSaveXTILEDATA;

/* Ext. save area 19: APX state */
typedef struct XSaveAPX {
    uint64_t egprs[EGPR_NUM];
} XSaveAPX;

QEMU_BUILD_BUG_ON(sizeof(XSaveAVX) != 0x100);
QEMU_BUILD_BUG_ON(sizeof(XSaveBNDREG) != 0x40);
QEMU_BUILD_BUG_ON(sizeof(XSaveBNDCSR) != 0x40);
QEMU_BUILD_BUG_ON(sizeof(XSaveOpmask) != 0x40);
QEMU_BUILD_BUG_ON(sizeof(XSaveZMM_Hi256) != 0x200);
QEMU_BUILD_BUG_ON(sizeof(XSaveHi16_ZMM) != 0x400);
QEMU_BUILD_BUG_ON(sizeof(XSavePKRU) != 0x8);
QEMU_BUILD_BUG_ON(sizeof(XSaveCETU) != 0x10);
QEMU_BUILD_BUG_ON(sizeof(XSaveCETS) != 0x18);
QEMU_BUILD_BUG_ON(sizeof(XSaveArchLBR) != 0x328);
QEMU_BUILD_BUG_ON(sizeof(XSaveXTILECFG) != 0x40);
QEMU_BUILD_BUG_ON(sizeof(XSaveXTILEDATA) != 0x2000);
QEMU_BUILD_BUG_ON(sizeof(XSaveAPX) != 0x80);

typedef struct ExtSaveArea {
    uint32_t offset, size;
    uint32_t ecx;
    /*
     * The dependencies in the array work as OR relationships, which
     * means having just one of those features is enough.
     *
     * At most two features are sharing the same xsave area.
     * Number of features can be adjusted if necessary.
     */
    const FeatureMask features[2];
} ExtSaveArea;

#define XSAVE_STATE_AREA_COUNT (XSTATE_APX_BIT + 1)

extern ExtSaveArea x86_ext_save_areas[XSAVE_STATE_AREA_COUNT];

/* mpx_helper.c */
void cpu_sync_bndcs_hflags(CPUX86State *env);

/* this function must always be used to load data in the segment
   cache: it synchronizes the hflags with the segment cache values */
static inline void cpu_x86_load_seg_cache(CPUX86State *env, X86Seg seg_reg, unsigned int selector, target_ulong base,
                                          unsigned int limit, unsigned int flags) {
    SegmentCache *sc;
    unsigned int new_hflags;

    if (seg_reg == R_LDTR) {
        sc = &env->ldt;
    } else if (seg_reg == R_TR) {
        sc = &env->tr;
    } else {
        sc = &env->segs[seg_reg];
    }

    sc->selector = selector;
    sc->base = base;
    sc->limit = limit;
    sc->flags = flags;

    /* update the hidden flags */
    {
        if (seg_reg == R_CS) {
#ifdef TARGET_X86_64
            if ((env->hflags & HF_LMA_MASK) && (flags & DESC_L_MASK)) {
                /* long mode */
                env->hflags |= HF_CS32_MASK | HF_SS32_MASK | HF_CS64_MASK;
                env->hflags &= ~(HF_ADDSEG_MASK);
            } else
#endif
            {
                /* legacy / compatibility case */
                new_hflags = (env->segs[R_CS].flags & DESC_B_MASK) >> (DESC_B_SHIFT - HF_CS32_SHIFT);
                env->hflags = (env->hflags & ~(HF_CS32_MASK | HF_CS64_MASK)) | new_hflags;
            }
        }
        if (seg_reg == R_SS) {
            int cpl = (flags >> DESC_DPL_SHIFT) & 3;
#if HF_CPL_MASK != 3
#error HF_CPL_MASK is hardcoded
#endif
            env->hflags = (env->hflags & ~HF_CPL_MASK) | cpl;
            /* Possibly switch between BNDCFGS and BNDCFGU */
            cpu_sync_bndcs_hflags(env);
        }
        new_hflags = (env->segs[R_SS].flags & DESC_B_MASK) >> (DESC_B_SHIFT - HF_SS32_SHIFT);
        if (env->hflags & HF_CS64_MASK) {
            /* zero base assumed for DS, ES and SS in long mode */
        } else if (!(env->cr[0] & CR0_PE_MASK) || (env->eflags & VM_MASK) || !(env->hflags & HF_CS32_MASK)) {
            /* XXX: try to avoid this test. The problem comes from the
               fact that is real mode or vm86 mode we only modify the
               'base' and 'selector' fields of the segment cache to go
               faster. A solution may be to force addseg to one in
               translate-i386.c. */
            new_hflags |= HF_ADDSEG_MASK;
        } else {
            new_hflags |= ((env->segs[R_DS].base | env->segs[R_ES].base | env->segs[R_SS].base) != 0)
                          << HF_ADDSEG_SHIFT;
        }
        env->hflags = (env->hflags & ~(HF_SS32_MASK | HF_ADDSEG_MASK)) | new_hflags;
    }
}

static inline void cpu_x86_load_seg_cache_sipi(X86CPU *cpu, uint8_t sipi_vector) {
    CPUState *cs = CPU(cpu);
    CPUX86State *env = &cpu->env;

    env->eip = 0;
    cpu_x86_load_seg_cache(env, R_CS, sipi_vector << 8, sipi_vector << 12, env->segs[R_CS].limit,
                           env->segs[R_CS].flags);
    cs->halted = 0;
}

uint64_t cpu_x86_get_msr_core_thread_count(X86CPU *cpu);

static inline bool x86_has_cpuid_0x1f(X86CPU *cpu) {
    return cpu->force_cpuid_0x1f || x86_has_extended_topo(cpu->env.avail_cpu_topo);
}

int cpu_x86_get_descr_debug(CPUX86State *env, unsigned int selector, target_ulong *base, unsigned int *limit,
                            unsigned int *flags);

int x86_cpu_pending_interrupt(CPUState *cs, int interrupt_request);

uint32_t cpu_x86_virtual_addr_width(CPUX86State *env);
uint32_t xsave_area_size(uint64_t mask, bool compacted);

/* used to debug */
#define X86_DUMP_GPREGS   0x1
#define X86_DUMP_SEGREGS  0x2
#define X86_DUMP_SYSREGS  0x4
#define X86_DUMP_FPU      0x8  /* dump FPU state too */
#define X86_DUMP_CCOP     0x10 /* dump qemu flag cache */
#define X86_DUMP_SYSENTER 0x20

#define X86_DUMP_ALL 0xff

#ifdef TARGET_X86_64
#define TARGET_PHYS_ADDR_SPACE_BITS 52
/* ??? This is really 48 bits, sign-extended, but the only thing
   accessible to userland with bit 48 set is the VSYSCALL, and that
   is handled via other mechanisms.  */
#define TARGET_VIRT_ADDR_SPACE_BITS 47
#else
#define TARGET_PHYS_ADDR_SPACE_BITS 36
#define TARGET_VIRT_ADDR_SPACE_BITS 32
#endif

#define CC_DST  (env->cc_dst)
#define CC_SRC  (env->cc_src)
#define CC_SRC2 (env->cc_src2)
#define CC_OP   (env->cc_op)

#include "cpu-all.h"
#include "svm.h"

#include <cpu/apic.h>

#include "exec-all.h"

#ifdef TARGET_X86_64
#define TCG_PHYS_ADDR_BITS 40
#else
#define TCG_PHYS_ADDR_BITS 36
#endif

/* The hooks of TCGCPUOps that the bitcode softmmu also calls. */
bool x86_cpu_tlb_fill(CPUState *cs, vaddr addr, int size, MMUAccessType access_type, int mmu_idx, bool probe,
                      uintptr_t retaddr);
G_NORETURN void x86_cpu_do_unaligned_access(CPUState *cs, vaddr addr, MMUAccessType access_type, int mmu_idx,
                                            uintptr_t retaddr);
vaddr x86_cpu_pointer_wrap(CPUState *cs, int mmu_idx, vaddr result, vaddr base);

/* TCG is the only accelerator of libcpu. */
#define tcg_enabled() true

uint32_t cpu_cc_compute_all(CPUX86State *env1);

static inline uint32_t cpu_compute_eflags(CPUX86State *env) {
    uint32_t eflags = env->eflags;
    if (tcg_enabled()) {
        eflags |= cpu_cc_compute_all(env) | (env->df & DF_MASK);
    }
    return eflags;
}

/* seg_helper.c */
int get_pg_mode(CPUX86State *env);

/* fpu_helper.c */

/* Set all non-runtime-variable float_status fields to x86 handling */
void cpu_init_fp_statuses(CPUX86State *env);
void update_fp_status(CPUX86State *env);
void update_mxcsr_status(CPUX86State *env);
void update_mxcsr_from_sse_status(CPUX86State *env);

static inline void cpu_set_mxcsr(CPUX86State *env, uint32_t mxcsr) {
    env->mxcsr = mxcsr;
    if (tcg_enabled()) {
        update_mxcsr_status(env);
    }
}

static inline void cpu_set_fpuc(CPUX86State *env, uint16_t fpuc) {
    env->fpuc = fpuc;
    if (tcg_enabled()) {
        update_fp_status(env);
    }
}

/* svm_helper.c */
void cpu_svm_check_intercept_param(CPUX86State *env1, uint32_t type, uint64_t param, uintptr_t retaddr);
bool cpu_svm_has_intercept(CPUX86State *env, uint32_t type);

/* apic.c */
void cpu_report_tpr_access(CPUX86State *env, TPRAccess access);

static inline uint64_t cr4_reserved_bits(CPUX86State *env) {
    uint64_t reserved_bits = CR4_RESERVED_MASK;
    if (!env->features[FEAT_XSAVE]) {
        reserved_bits |= CR4_OSXSAVE_MASK;
    }
    if (!(env->features[FEAT_7_0_EBX] & CPUID_7_0_EBX_SMEP)) {
        reserved_bits |= CR4_SMEP_MASK;
    }
    if (!(env->features[FEAT_7_0_EBX] & CPUID_7_0_EBX_SMAP)) {
        reserved_bits |= CR4_SMAP_MASK;
    }
    if (!(env->features[FEAT_7_0_EBX] & CPUID_7_0_EBX_FSGSBASE)) {
        reserved_bits |= CR4_FSGSBASE_MASK;
    }
    if (!(env->features[FEAT_7_0_ECX] & CPUID_7_0_ECX_PKU)) {
        reserved_bits |= CR4_PKE_MASK;
    }
    if (!(env->features[FEAT_7_0_ECX] & CPUID_7_0_ECX_LA57)) {
        reserved_bits |= CR4_LA57_MASK;
    }
    if (!(env->features[FEAT_7_0_ECX] & CPUID_7_0_ECX_UMIP)) {
        reserved_bits |= CR4_UMIP_MASK;
    }
    if (!(env->features[FEAT_7_0_ECX] & CPUID_7_0_ECX_PKS)) {
        reserved_bits |= CR4_PKS_MASK;
    }
    if (!(env->features[FEAT_7_1_EAX] & CPUID_7_1_EAX_LAM)) {
        reserved_bits |= CR4_LAM_SUP_MASK;
    }
    if (!(env->features[FEAT_7_1_EAX] & CPUID_7_1_EAX_FRED)) {
        reserved_bits |= CR4_FRED_MASK;
    }
    if (!(env->features[FEAT_7_0_ECX] & CPUID_7_0_ECX_CET_SHSTK) &&
        !(env->features[FEAT_7_0_EDX] & CPUID_7_0_EDX_CET_IBT)) {
        reserved_bits |= CR4_CET_MASK;
    }
    return reserved_bits;
}

static inline bool ctl_has_irq(CPUX86State *env) {
    uint32_t int_prio;
    uint32_t tpr;

    int_prio = (env->int_ctl & V_INTR_PRIO_MASK) >> V_INTR_PRIO_SHIFT;
    tpr = env->int_ctl & V_TPR_MASK;

    if (env->int_ctl & V_IGN_TPR_MASK) {
        return (env->int_ctl & V_IRQ_MASK);
    }

    return (env->int_ctl & V_IRQ_MASK) && (int_prio >= tpr);
}

static inline bool x86_cpu_interrupts_enabled(CPUX86State *env) {
    return ((env->eflags & IF_MASK) && !(env->hflags & HF_INHIBIT_IRQ_MASK)) || (env->hflags2 & HF2_HYPERV_HLT_MASK);
}

/* majority(NOT a, b, c) = (a ^ b) ? b : c */
#define MAJ_INV1(a, b, c) ((((a) ^ (b)) & ((b) ^ (c))) ^ (c))

/*
 * ADD_COUT_VEC(x, y) = majority((x + y) ^ x ^ y, x, y)
 *
 * If two corresponding bits in x and y are the same, that's the carry
 * independent of the value (x+y)^x^y.  Hence x^y can be replaced with
 * 1 in (x+y)^x^y, resulting in majority(NOT (x+y), x, y)
 */
#define ADD_COUT_VEC(op1, op2, result) MAJ_INV1(result, op1, op2)

/*
 * SUB_COUT_VEC(x, y) = NOT majority(x, NOT y, (x - y) ^ x ^ NOT y)
 *                    = majority(NOT x, y, (x - y) ^ x ^ y)
 *
 * Note that the carry out is actually a borrow, i.e. it is inverted.
 * If two corresponding bits in x and y are different, the value of the
 * bit in (x-y)^x^y likewise does not matter.  Hence, x^y can be replaced
 * with 0 in (x-y)^x^y, resulting in majority(NOT x, y, x-y)
 */
#define SUB_COUT_VEC(op1, op2, result) MAJ_INV1(op1, op2, result)

/* tcg-cpu.c */
extern const CPUClass g_x86_cpu_class;
void x86_cpu_delay_debug_excp(CPUState *cs);

typedef struct PropValue {
    const char *prop, *value;
} PropValue;

/* Special values for X86CPUVersion: */

/* Resolve to latest CPU version */
#define CPU_VERSION_LATEST -1

/*
 * Resolve to version defined by current machine type.
 * See x86_cpu_set_default_version()
 */
#define CPU_VERSION_AUTO -2

/* Don't resolve to any versioned CPU models, like old QEMU versions */
#define CPU_VERSION_LEGACY 0

typedef int X86CPUVersion;

#endif /* CPU_I386_H */
