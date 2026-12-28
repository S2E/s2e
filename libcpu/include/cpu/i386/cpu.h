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

#ifndef __LIBCPU_I386_CPU_H__

#define __LIBCPU_I386_CPU_H__

#ifndef CPUArchState
#define CPUArchState struct CPUX86State
#endif

#include <cpu/common.h>
#include <cpu/hw/i386/topology.h>
#include <cpu/interrupt.h>
#include <cpu/types.h>
#include <fpu/softfloat.h>
#include <stdbool.h>
#include <utils/bitmap.h>
#include "defs.h"

#include <cpu/i386/regs.h>

#ifdef __cplusplus
extern "C" {
#endif

/* S2E: from include/hw/core/cpu.h */
enum CacheType { DATA_CACHE, INSTRUCTION_CACHE, UNIFIED_CACHE };

/* Cache information data structures: */

typedef struct CPUCacheInfo {
    enum CacheType type;
    uint8_t level;
    /* Size in bytes */
    uint32_t size;
    /* Line size, in bytes */
    uint16_t line_size;
    /*
     * Associativity.
     * Note: representation of fully-associative caches is not implemented
     */
    uint8_t associativity;
    /* Physical line partitions. CPUID[0x8000001D].EBX, CPUID[4].EBX */
    uint8_t partitions;
    /* Number of sets. CPUID[0x8000001D].ECX, CPUID[4].ECX */
    uint32_t sets;
    /*
     * Lines per tag.
     * AMD-specific: CPUID[0x80000005], CPUID[0x80000006].
     * (Is this synonym to @partitions?)
     */
    uint8_t lines_per_tag;

    /* Self-initializing cache */
    bool self_init;
    /*
     * WBINVD/INVD is not guaranteed to act upon lower level caches of
     * non-originating threads sharing this cache.
     * CPUID[4].EDX[bit 0], CPUID[0x8000001D].EDX[bit 0]
     */
    bool no_invd_sharing;
    /*
     * Cache is inclusive of lower cache levels.
     * CPUID[4].EDX[bit 1], CPUID[0x8000001D].EDX[bit 1].
     */
    bool inclusive;
    /*
     * A complex function is used to index the cache, potentially using all
     * address bits.  CPUID[4].EDX[bit 2].
     */
    bool complex_indexing;

    /*
     * Cache Topology. The level that cache is shared in.
     * Used to encode CPUID[4].EAX[bits 25:14] or
     * CPUID[0x8000001D].EAX[bits 25:14].
     */
    CpuTopologyLevel share_level;
} CPUCacheInfo;

typedef struct CPUCaches {
    CPUCacheInfo *l1d_cache;
    CPUCacheInfo *l1i_cache;
    CPUCacheInfo *l2_cache;
    CPUCacheInfo *l3_cache;
} CPUCaches;

typedef struct SegmentCache {
    uint32_t selector;
    target_ulong base;
    uint32_t limit;
    uint32_t flags;
} SegmentCache;

typedef struct BNDReg {
    uint64_t lb;
    uint64_t ub;
} BNDReg;

typedef struct BNDCSReg {
    uint64_t cfgu;
    uint64_t sts;
} BNDCSReg;

#define BNDCFG_ENABLE      1ULL
#define BNDCFG_BNDPRESERVE 2ULL
#define BNDCFG_BDIR_MASK   TARGET_PAGE_MASK

typedef union {
    floatx80 d __attribute__((aligned(16)));
    MMXReg mmx;
} FPReg;

typedef struct {
    uint64_t base;
    uint64_t mask;
} MTRRVar;

#ifdef TARGET_X86_64
#define CPU_NB_EREGS CPU_NB_EREGS64
#define CPU_NB_REGS  CPU_NB_REGS64
#else
#define CPU_NB_EREGS CPU_NB_REGS32
#define CPU_NB_REGS  CPU_NB_REGS32
#endif

#define NB_OPMASK_REGS 8

typedef enum TPRAccess {
    TPR_ACCESS_READ,
    TPR_ACCESS_WRITE,
} TPRAccess;

typedef struct CPUX86State {
    /* standard registers */
    target_ulong regs[CPU_NB_EREGS];

    /* emulator internal eflags handling */
    uint32_t cc_op;
    target_ulong cc_src;
    target_ulong cc_dst;
    target_ulong cc_src2; /* temporary for rcr/rcl */

    /* FPU state */
    unsigned int fpstt; /* top of stack index */
    uint16_t fpus;
    uint16_t fpuc;
    uint8_t fptags[8]; /* 0 = valid, 1 = empty */
    FPReg fpregs[8];

    /* emulator internal variables */
    float_status fp_status;
    floatx80 ft0;

    float_status mmx_status; /* for 3DNow! float ops */
    float_status sse_status;
    uint32_t mxcsr;
    ZMMReg xmm_regs[CPU_NB_EREGS] QEMU_ALIGNED(16);
    ZMMReg xmm_t0 QEMU_ALIGNED(16);
    MMXReg mmx_t0;

    uint64_t opmask_regs[NB_OPMASK_REGS];

    /* S2E: the MPX bound registers must be in the symbolic part. The upstream
       decoder keeps them in TCG globals, which instructions such as bndmov
       load from guest memory. */
    BNDReg bnd_regs[4];

    /* symbex note: the contents of the structure from this point
       can never be symbolic. */
    target_ulong eip;

    int32_t df;          /* D flag : 1 if D = 0, -1 if D = 1 */
    target_ulong eflags; /* EFLAGS without the bits of CFLAGS_MASK and DF */

    uint32_t hflags;  /* TB flags, see HF_xxx constants. These flags
                         are known at translation time. */
    uint32_t hflags2; /* various other flags, see HF2_xxx constants. */

    target_ulong return_address; /* Return address on call */

    /* segments */
    SegmentCache segs[6]; /* selector values */
    SegmentCache ldt;
    SegmentCache tr;
    SegmentCache gdt; /* only base and limit are used */
    SegmentCache idt; /* only base and limit are used */

    target_ulong cr[5]; /* NOTE: cr1 is unused */
    int32_t a20_mask;

    BNDCSReg bndcs_regs;
    uint64_t msr_bndcfgs;

    /* KVM-only so far */
    uint16_t fpop;
    uint16_t fpcs;
    uint16_t fpds;
    uint64_t fpip;
    uint64_t fpdp;

    /* sysenter registers */
    uint32_t sysenter_cs;
    target_ulong sysenter_esp;
    target_ulong sysenter_eip;
    uint64_t efer;
    uint64_t star;

    uint64_t vm_hsave;
    uint64_t vm_vmcb;
    uint64_t tsc_offset;
    uint64_t intercept;
    uint16_t intercept_cr_read;
    uint16_t intercept_cr_write;
    uint16_t intercept_dr_read;
    uint16_t intercept_dr_write;
    uint32_t intercept_exceptions;
    uint64_t nested_cr3;
    uint32_t nested_pg_mode;
    uint32_t int_ctl;

#ifdef TARGET_X86_64
    target_ulong lstar;
    target_ulong cstar;
    target_ulong fmask;
    target_ulong kernelgsbase;
#endif
    uint64_t system_time_msr;
    uint64_t wall_clock_msr;
    uint64_t async_pf_en_msr;

    uint64_t tsc;
    uint64_t tsc_deadline;

    uint64_t mcg_status;
    uint64_t msr_ia32_misc_enable;

    /* exception/interrupt handling */
    int error_code;
    int exception_is_int;
    target_ulong exception_next_eip;
    target_ulong dr[8]; /* debug registers */
    union {
        CPUBreakpoint *cpu_breakpoint[4];
        CPUWatchpoint *cpu_watchpoint[4];
    }; /* break/watchpoints for dr[0..3] */
    uint32_t smbase;
    uint64_t msr_smi_count;

    uint32_t pkru;
    uint32_t pkrs;
    int old_exception; /* exception in flight */
    /* S2E: the DR6 bits B0-B3 of a #DB that waits for the next instruction to
       complete, because mov ss or pop ss hit a data breakpoint and set
       HF_INHIBIT_IRQ_MASK. 0 when no #DB waits, see breakpoint_handler(). */
    int delayed_db;

    /* KVM states, automatically cleared on reset */
    uint8_t nmi_injected;
    uint8_t nmi_pending;

    /* cpu_state_reset() clears everything before this point; size and the
       fields after it survive a reset. The execution fields are in
       CPUState, see cpu/state.h. */
    unsigned size; /* sizeof(CPUX86State), checked by libs2ecore against its own build */

    uint64_t pat;

    /* processor features (e.g. for CPUID insn) */
    /* Minimum cpuid leaf 7 value */
    uint32_t cpuid_level_func7;
    /* Actual cpuid leaf 7 value */
    uint32_t cpuid_min_level_func7;
    /* Minimum level/xlevel/xlevel2, based on CPU model + features */
    uint32_t cpuid_min_level, cpuid_min_xlevel, cpuid_min_xlevel2;
    /* Actual level/xlevel/xlevel2 value: */
    uint32_t cpuid_level, cpuid_xlevel, cpuid_xlevel2;
    uint32_t cpuid_vendor1;
    uint32_t cpuid_vendor2;
    uint32_t cpuid_vendor3;
    uint32_t cpuid_version;
    FeatureWordArray features;
    uint32_t cpuid_model[12];

    /*
     * Cache information for CPUID.  When legacy-cache=on, the cache data
     * on each CPUID leaf will be different, because we keep compatibility
     * with old QEMU versions.
     */
    CPUCaches cache_info;
    bool enable_legacy_cpuid2_cache;
    bool enable_legacy_vendor_cache;

    /* MTRRs */
    uint64_t mtrr_fixed[11];
    uint64_t mtrr_deftype;
    MTRRVar mtrr_var[8];

    /* For KVM */
    int kvm_request_interrupt_window;
    int kvm_irq;
    int64_t tsc_khz;

    uint64_t mcg_cap;
    uint64_t mcg_ctl;
    uint64_t mce_banks[MCE_BANKS_DEF * 4];

    uint64_t tsc_aux;

    /* vmstate */
    uint16_t fpus_vmstate;
    uint16_t fptag_vmstate;
    uint16_t fpregs_format_vmstate;

    uint64_t xcr0;

    TPRAccess tpr_access_type;

    X86CPUTopoInfo topo_info;

    /* Bitmap of available CPU topology levels for this CPU. */
    DECLARE_BITMAP(avail_cpu_topo, CPU_TOPOLOGY_LEVEL__MAX);
} CPUX86State;

/* Requires the complete CPUX86State: defines ArchCPU and the CPU caches. */
#include <cpu/state.h>

typedef ArchCPU X86CPU;

/* S2E: libcpu has no QOM, so these are plain conversions. */
#define X86_CPU(cs) ((X86CPU *) (cs))
#define CPU(cpu)    (&(cpu)->parent_obj)

static inline MemTxAttrs cpu_get_mem_attrs(CPUX86State *env) {
    /* S2E: no compound literal, which C++ does not have. */
    MemTxAttrs attrs = {};
    attrs.secure = (env->hflags & HF_SMM_MASK) != 0;
    return attrs;
}

static inline int32_t x86_get_a20_mask(CPUX86State *env) {
    if (env->hflags & HF_SMM_MASK) {
        return -1;
    } else {
        return env->a20_mask;
    }
}

uint8_t x86_ldub_phys(CPUState *cs, hwaddr addr);
uint32_t x86_lduw_phys(CPUState *cs, hwaddr addr);
uint32_t x86_ldl_phys(CPUState *cs, hwaddr addr);
uint64_t x86_ldq_phys(CPUState *cs, hwaddr addr);
void x86_stb_phys(CPUState *cs, hwaddr addr, uint8_t val);
void x86_stw_phys(CPUState *cs, hwaddr addr, uint32_t val);
void x86_stl_phys(CPUState *cs, hwaddr addr, uint32_t val);
void x86_stq_phys(CPUState *cs, hwaddr addr, uint64_t val);

void do_cpu_init(CPUX86State *env);

/// Creates the CPU and loads a CPU model into it.
/// @param cpu_model the name of a built-in model of target-i386/cpu.c
/// @return the CPU, or NULL if @p cpu_model is unknown
CPUX86State *cpu_x86_init(const char *cpu_model);

/// Loads the CPUID data of a CPU model into @p cpu.
/// @param cpu a zero-initialized CPU
/// @param cpu_model the name of a built-in model of target-i386/cpu.c
/// @return 0, or -1 if @p cpu_model is unknown
int cpu_x86_register(X86CPU *cpu, const char *cpu_model);

/// Same as cpu_x86_register(), but adds all the CPUID features that libcpu implements.
int cpu_x86_register_all_features(X86CPU *cpu, const char *cpu_model);

struct kvm_cpuid2;

/// Replaces the vendor, the model and the features of @p cpu with those of @p cpuid.
/// The features that libcpu does not implement are ignored. The guest must not have run yet.
void cpu_x86_set_cpuid(X86CPU *cpu, const struct kvm_cpuid2 *cpuid);

/// Initializes the machine check registers according to the features of the CPU.
void cpu_x86_init_mce(CPUX86State *env);

void cpu_x86_cpuid(CPUX86State *env, uint32_t index, uint32_t count, uint32_t *eax, uint32_t *ebx, uint32_t *ecx,
                   uint32_t *edx);

/// Run cpu_x86_cpuid() and return two of the registers, the first one in the low
/// 32 bits. KLEE calls them, see cpu_x86_cpuid() in s2e/x86-helpers.c.
uint64_t se_cpuid_eax_ebx(CPUX86State *env, uint32_t index, uint32_t count);
uint64_t se_cpuid_ecx_edx(CPUX86State *env, uint32_t index, uint32_t count);

int cpu_x86_exec(CPUX86State *s);

static inline bool cpu_has_work(CPUX86State *env) {
    return ((env_cpu(env)->interrupt_request & CPU_INTERRUPT_HARD) && (env->eflags & IF_MASK)) ||
           (env_cpu(env)->interrupt_request &
            (CPU_INTERRUPT_NMI | CPU_INTERRUPT_INIT | CPU_INTERRUPT_SIPI | CPU_INTERRUPT_MCE));
}

/// Returns EFLAGS. The arithmetic flags must already be in cc_src (CC_OP_EFLAGS).
target_ulong cpu_get_eflags(CPUX86State *env);

/// Returns EFLAGS for any value of cc_op, and does not change cc_op, cc_src and
/// cc_dst. This makes it safe in the middle of a translation block, whose
/// remaining code may compute the flags from these fields.
target_ulong cpu_read_eflags(CPUX86State *env);

/* MMU modes definitions */
#define MMU_KSMAP64_IDX   0
#define MMU_KSMAP32_IDX   1
#define MMU_USER64_IDX    2
#define MMU_USER32_IDX    3
#define MMU_KNOSMAP64_IDX 4
#define MMU_KNOSMAP32_IDX 5
#define MMU_PHYS_IDX      6
#define MMU_NESTED_IDX    7

static inline bool is_mmu_index_smap(int mmu_index) {
    return (mmu_index & ~1) == MMU_KSMAP64_IDX;
}

static inline bool is_mmu_index_user(int mmu_index) {
    return (mmu_index & ~1) == MMU_USER64_IDX;
}

static inline bool is_mmu_index_32(int mmu_index) {
    assert(mmu_index < MMU_PHYS_IDX);
    return mmu_index & 1;
}

/* S2E: defined here rather than in tcg-cpu.c, which is not part of the
   bitcode that KLEE runs. The helpers in that bitcode compute the index with
   cpu_mmu_index(), which calls this function. */
static inline int x86_mmu_index_pl(CPUX86State *env, unsigned pl) {
    int mmu_index_32 = (env->hflags & HF_CS64_MASK) ? 0 : 1;
    int mmu_index_base = pl == 3                         ? MMU_USER64_IDX
                         : !(env->hflags & HF_SMAP_MASK) ? MMU_KNOSMAP64_IDX
                         : (env->eflags & AC_MASK)       ? MMU_KNOSMAP64_IDX
                                                         : MMU_KSMAP64_IDX;

    return mmu_index_base + mmu_index_32;
}

void cpu_x86_free_hw_breakpoints(CPUX86State *env);
void cpu_x86_arm_hw_breakpoints(CPUX86State *env);

/* Arms the breakpoint of a debug register. Returns HF_IOBPT_MASK if it is an I/O
   breakpoint, 0 otherwise. */
int hw_breakpoint_insert(CPUX86State *env, int index);
void hw_breakpoint_remove(CPUX86State *env, int index);
bool check_hw_breakpoints(CPUX86State *env, bool force_dr6_update);

/* will be suppressed */
void cpu_x86_update_cr0(CPUX86State *env, uint32_t new_cr0);
void cpu_x86_update_cr3(CPUX86State *env, target_ulong new_cr3);
void cpu_x86_update_cr4(CPUX86State *env, uint32_t new_cr4);
void cpu_x86_update_dr7(CPUX86State *env, uint32_t new_dr7);

int se_x86_tlb_fill(CPUX86State *env, vaddr addr, MMUAccessType access_type, int mmu_idx, bool probe,
                    uintptr_t retaddr);

void cpu_set_eflags(CPUX86State *env, target_ulong eflags);

/// Sets the rounding mode and the rounding precision of @p fp_status from the
/// FPU control word, as FLDCW does.
void cpu_x86_fpuc_to_float_status(uint32_t fpuc, float_status *fp_status);

/// Sets the rounding mode, the exception flags and the denormal settings of
/// @p sse_status from @p mxcsr, as LDMXCSR does.
void cpu_x86_mxcsr_to_float_status(uint32_t mxcsr, float_status *sse_status);

/// Adds the exception flags of @p sse_status to @p mxcsr, as STMXCSR does. The
/// helpers record the exceptions of SSE instructions only in @p sse_status.
/// @return the new value of MXCSR
uint32_t cpu_x86_mxcsr_from_float_status(uint32_t mxcsr, const float_status *sse_status);

/* Update the bits of hflags that depend on XCR0. */
void cpu_sync_avx_hflag(CPUX86State *env);
void cpu_sync_bndcs_hflags(CPUX86State *env);

uint32_t cpu_compute_hflags(const CPUX86State *env);

/* Writes the EFER register and updates the hflags that depend on it. */
void cpu_load_efer(CPUX86State *env, uint64_t val);

/* Returns the vector of the pending hardware interrupt and clears the bit
   of its source in interrupt_request (CPU_INTERRUPT_HARD_EXT or
   CPU_INTERRUPT_HARD_APIC). */
int cpu_get_pic_interrupt(CPUX86State *env);

#ifdef __cplusplus
}
#endif

#endif
