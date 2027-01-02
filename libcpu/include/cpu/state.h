/// Copyright (C) 2003  Fabrice Bellard
/// Copyright (C) 2012  SUSE LINUX Products GmbH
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

#ifndef S2E_CPU_STATE_H
#define S2E_CPU_STATE_H

/*
 * Hand-written replacement for upstream's include/hw/core/cpu.h. It carries
 * upstream's layout contract: neg is the last member of CPUState, and
 * CPUArchState immediately follows CPUState inside ArchCPU, so that cpu_env() /
 * env_cpu() are pointer arithmetic and generated code reaches the TLB at a fixed
 * negative offset from env.
 *
 * CPUState holds the execution fields that upstream keeps there
 * (exception_index, interrupt_request, halted, jmp_env, the breakpoint and
 * watchpoint lists, ...), the S2E additions that go with them (the current
 * TB, the abort flag, generate_llvm), and the CPU caches: the TLB and the RAM
 * TLB. QEMU 1.0 kept all of these inside CPUX86State (CPU_COMMON). The TB jump
 * cache is on the heap, as in upstream, because the bitcode never reads it.
 *
 * libs2ecore registers the structure as two KLEE objects, split at neg:
 *
 *  - [0, offsetof(CPUState, neg)) holds the execution fields. They are
 *    per-state, so libs2ecore snapshots them on every state switch together
 *    with the concrete registers. jmp_env is the exception: it belongs to the
 *    host call stack performing the switch, and doStateSwitch() carries it
 *    across the restore.
 *  - [offsetof(CPUState, neg), sizeof(CPUState)) holds the caches. Only the
 *    active state has a TLB; the region is never snapshotted and is flushed
 *    on every switch.
 *
 * Both objects are shared-concrete so that helpers and the softmmu fast path
 * can reach the fields as bitcode inside KLEE. Generated code addresses the
 * execution fields through tcg_env at a negative offset, computed as
 * offsetof(ArchCPU, parent_obj.field) - offsetof(ArchCPU, env).
 *
 * The TLB structures are upstream's (accel/tcg/cputlb.c), with two
 * differences. The tables of each MMU mode are static arrays inside neg
 * instead of heap allocations, so that the KLEE object registered over neg
 * covers them and the softmmu can read them as bitcode. Their size is
 * therefore pinned (src/accel/tlb-bounds.h). MemoryRegionSection is a small
 * libcpu structure over MemoryDesc (cpu/memory.h), not upstream's.
 *
 * This header is included at the end of cpu/i386/cpu.h: ArchCPU embeds
 * CPUArchState by value, so the complete CPUX86State must be visible first.
 */

#include <setjmp.h>
#include <signal.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include <utils/compiler.h>

#include <cpu/common.h>
#include <cpu/exec/memattrs.h>
#include <cpu/exec/mmu-access-type.h>
#include <cpu/i386/defs.h>
#include <cpu/memory.h>
#include <cpu/tb.h>
#include <cpu/tlb.h>
#include <cpu/types.h>
#include <tcg/exec/vaddr.h>
#include <utils/thread.h>

#ifdef __cplusplus
extern "C" {
#endif

#ifndef CPUArchState
#define CPUArchState struct CPUX86State
#endif

struct TCGCPUOps;
struct TranslationBlock;

/* The part of upstream's CPUClass that accel/tcg reads. */
typedef struct CPUClass {
    const struct TCGCPUOps *tcg_ops;
    void (*set_pc)(CPUState *cpu, vaddr value);
    vaddr (*get_pc)(CPUState *cpu);
} CPUClass;

typedef uint32_t MMUIdxMap;

/* Size of the victim TLB. The victim TLB is disabled (src/accel/cputlb.c),
   the arrays only exist so that the upstream code compiles unchanged. */
#define CPU_VTLB_SIZE 8

/*
 * The full TLB entry, which is not accessed by generated TCG code,
 * so the layout is not as critical as that of CPUTLBEntry. This is
 * also why we don't want to combine the two structs.
 */
typedef struct CPUTLBEntryFull {
    /*
     * @xlat_offset: TARGET_PAGE_BITS aligned offset which must be added to
     * the virtual address to obtain:
     *   + the ram_addr_t of the target RAM (if the section is RAM)
     *   + the guest physical address of the MMIO access (otherwise)
     */
    hwaddr xlat_offset;

    /* @section contains physical section. */
    MemoryRegionSection *section;

    /* @phys_addr contains the physical address of the page. */
    hwaddr phys_addr;

    /* @attrs contains the memory transaction attributes for the page. */
    MemTxAttrs attrs;

    /* @prot contains the complete protections for the page. */
    uint8_t prot;

    /* @lg_page_size contains the log2 of the page size. */
    uint8_t lg_page_size;

    /* Additional tlb flags requested by tlb_fill. */
    uint8_t tlb_fill_flags;

    /*
     * Additional tlb flags for use by the slow path. If non-zero,
     * the corresponding CPUTLBEntry comparator must have TLB_FORCE_SLOW.
     */
    uint8_t slow_flags[MMU_ACCESS_COUNT];

    /* Target-specific and S2E additions. */
    struct {
        /* The KLEE ObjectState that backs the page in the current state, or
           NULL. libs2ecore owns the field (S2EExecutionStateTlb). */
        void *object_state;
    } extra;
} CPUTLBEntryFull;

/*
 * Data elements that are per MMU mode, minus the bits accessed by
 * the TCG fast path.
 */
typedef struct CPUTLBDesc {
    /*
     * Describe a region covering all of the large pages allocated
     * into the tlb.  When any page within this region is flushed,
     * we must flush the entire tlb.  The region is matched if
     * (addr & large_page_mask) == large_page_addr.
     */
    vaddr large_page_addr;
    vaddr large_page_mask;
    /* host time (in ns) at the beginning of the time window */
    int64_t window_begin_ns;
    /* maximum number of entries observed in the window */
    size_t window_max_entries;
    size_t n_used_entries;
    /* The next index to use in the tlb victim table.  */
    size_t vindex;
    /* The tlb victim table, in two parts.  */
    CPUTLBEntry vtable[CPU_VTLB_SIZE];
    CPUTLBEntryFull vfulltlb[CPU_VTLB_SIZE];
    /* Points at se_fulltlb below. */
    CPUTLBEntryFull *fulltlb;

    /* Backing store of f[i].table and of fulltlb (S2E). */
    CPUTLBEntry se_table[CPU_TLB_SIZE];
    CPUTLBEntryFull se_fulltlb[CPU_TLB_SIZE];
} CPUTLBDesc;

/*
 * Data elements that are shared between all MMU modes.
 */
typedef struct CPUTLBCommon {
    /*
     * @lock serializes changes to the TLB. The bitcode build does not take it,
     * see src/s2e/accel-deps.h.
     */
    QemuSpin lock;
    /*
     * Within dirty, for each bit N, modifications have been made to
     * mmu_idx N since the last time that mmu_idx was flushed.
     */
    MMUIdxMap dirty;
    /* Statistics. */
    size_t full_flush_count;
    size_t part_flush_count;
    size_t elide_flush_count;
} CPUTLBCommon;

/* The entire softmmu tlb, for all MMU modes. */
typedef struct CPUTLB {
    CPUTLBCommon c;
    CPUTLBDesc d[NB_MMU_MODES];
    CPUTLBDescFast f[NB_MMU_MODES];
} CPUTLB;

/*
 * Low 16 bits: number of cycles left, used only in icount mode.
 * High 16 bits: Set to -1 to force TCG to stop executing linked TBs
 * for this CPU and return to its top level loop (even in non-icount mode).
 * This allows a single read-compare-cbranch-write sequence to test
 * for both decrementer underflow and exceptions.
 *
 * S2E: libcpu has no icount mode, so the low half stays 0. Every TB without
 * CF_NOIRQ starts by testing u32 and exits if it is negative. cpu_exit() sets
 * the high half, and the CPU loop clears it before it checks for interrupts
 * and exit requests.
 */
typedef union IcountDecr {
    uint32_t u32;
    struct {
#if HOST_BIG_ENDIAN
        uint16_t high;
        uint16_t low;
#else
        uint16_t low;
        uint16_t high;
#endif
    } u16;
} IcountDecr;

/*
 * Elements of CPUState accessed from CPUArchState via negative offsets.
 * The most frequently used members should be last, closest to env.
 */
typedef struct CPUNegativeOffsetState {
#if defined(SE_ENABLE_PHYSRAM_TLB)
    /*
     * The RAM TLB has no CPUTLBDescFast and keeps its own pinned size.
     * It must come before tlb, see MAX_TLB_FAST_DISTANCE.
     */
    CPUTLBRAMEntry se_ram_tlb[CPU_TLB_SIZE];
#endif

    CPUTLB tlb;

    IcountDecr icount_decr;

    /* Always true: libcpu has no icount mode. */
    bool can_do_io;
} CPUNegativeOffsetState;

/*
 * Common state of one CPU core or thread. Slim version of upstream's
 * CPUState: no QOM, no threading, no work queues, one address space.
 *
 * Everything before neg is snapshotted per execution state by libs2ecore.
 * cpu_common_reset() clears the fields a CPU reset discards; the others
 * (the breakpoint and watchpoint lists, single-step mode, jmp_env,
 * exception_index, generate_llvm) survive a reset.
 */
typedef struct CPUState {
    /* Gives the accel/tcg code its cpu->cc->tcg_ops. Bitcode must not follow
       the pointer: the class is not registered with KLEE. */
    const CPUClass *cc;

    /* Fields that the accel/tcg code reads and that libcpu never changes. */
    bool created;
    bool ignore_memory_transaction_failures;

    int cpu_index;
    /* Upstream fields that libcpu never sets: cpu_exec_step_atomic() and the icount
       path of the CPU loop read them, and neither runs in libcpu. */
    bool running;
    int64_t icount_budget;
    int64_t icount_extra;

    /* Longjmp target of the CPU loop. See the note on state switches above. */
    sigjmp_buf jmp_env;

    /* Nonzero if the CPU is in suspend state. */
    uint32_t halted;
    uint32_t interrupt_request;
    /* Set by cpu_exit() to leave the CPU loop, which tests it. */
    volatile sig_atomic_t exit_request;
    int exception_index;
    int singlestep_enabled;
    unsigned singlestep_flags;

    /* The cflags of the next TB, or -1 for the default. */
    uint32_t cflags_next_tb;
    /* The cflags of every TB. S2E builds set CF_NO_GOTO_PTR. */
    uint32_t tcg_cflags;

    /* Allocated once by tcg_exec_cpu_init(), and no state changes the pointer.
       The cache itself is not snapshotted. */
    struct CPUJumpCache *tb_jmp_cache;

    /* TB being executed, stored by the TB itself so that a regenerated LLVM
       function still names the original TB (S2E). */
    struct TranslationBlock *se_current_tb;

    /* The return address into generated code of the MMIO access being handled.
       io_prepare() stores it and nothing reads it. */
    uintptr_t mem_io_pc;

    /* Set when the LLVM interpreter must exit the current TB, e.g., after
       self-modifying code invalidated it (S2E). */
    uint32_t se_tb_abort;
    /* Generate LLVM code during translation (S2E). */
    int generate_llvm;

    QTAILQ_HEAD(breakpoints_head, CPUBreakpoint) breakpoints;
    QTAILQ_HEAD(watchpoints_head, CPUWatchpoint) watchpoints;
    CPUWatchpoint *watchpoint_hit;

    /* MUST BE LAST, to minimize the displacement to CPUArchState. */
    char neg_align[-sizeof(CPUNegativeOffsetState) % 16] QEMU_ALIGNED(16);
    CPUNegativeOffsetState neg;
} CPUState;

/* Validate placement of CPUNegativeOffsetState. */
QEMU_BUILD_BUG_ON(offsetof(CPUState, neg) != sizeof(CPUState) - sizeof(CPUNegativeOffsetState));

/*
 * Validate CPUTLBDescFast placement. The generated code reads it at a negative
 * offset from env. The aarch64 backend uses LDP, whose smallest offset is -512.
 *
 * S2E: upstream has this check in tcg.c, but libtcg does not see CPUState.
 */
#define MAX_TLB_FAST_DISTANCE 512
QEMU_BUILD_BUG_ON(sizeof(CPUNegativeOffsetState) - offsetof(CPUNegativeOffsetState, tlb.f[0]) > MAX_TLB_FAST_DISTANCE);

typedef struct ArchCPU {
    CPUState parent_obj;

    /* Must immediately follow parent_obj: cpu_env() and env_cpu() depend on it. */
    CPUArchState env;

    /* The fields below are set when the CPU is created and never change.
       libs2ecore registers them as one read-only KLEE object, because helpers
       read them as bitcode. */
    uint32_t phys_bits;
    /* CPUID[0x80000008].EAX bits 16-23, 0 if it is the same as phys_bits */
    uint32_t guest_phys_bits;
    uint64_t ucode_rev;
    uint32_t apic_id;
    int32_t core_id;

    /* CPUID leaf 5 */
    struct {
        uint32_t eax;
        uint32_t ebx;
        uint32_t ecx;
        uint32_t edx;
    } mwait;

    /* The upstream CPU properties that cpu_x86_cpuid() reads.
       x86_cpu_init_properties() sets them to upstream's defaults. */
    bool expose_tcg;
    bool enable_pmu;
    bool enable_l3_cache;
    bool l1_cache_per_core;
    bool legacy_cache;
    bool consistent_cache;
    bool legacy_multi_node;
    bool enable_cpuid_0xb;
    bool force_cpuid_0x1f;
    bool vendor_cpuid_only;
    bool vendor_cpuid_only_v2;
    bool amd_topoext_features_only;
    bool pdcm_on_even_without_pmu;

    /* S2E: libcpu has no local APIC. The pointer identifies the CPU to the
       functions of cpu/apic.h, which forward to the client. */
    struct APICCommonState *apic_state;
} ArchCPU;

QEMU_BUILD_BUG_ON(offsetof(ArchCPU, parent_obj) != 0);
QEMU_BUILD_BUG_ON(offsetof(ArchCPU, env) != sizeof(CPUState));

static inline CPUArchState *cpu_env(CPUState *cpu) {
    return (CPUArchState *) (cpu + 1);
}

static inline const CPUState *env_cpu_const(const CPUArchState *env) {
    return (const CPUState *) ((const char *) env - sizeof(CPUState));
}

static inline CPUState *env_cpu(CPUArchState *env) {
    return (CPUState *) env_cpu_const(env);
}

static inline ArchCPU *env_archcpu(CPUArchState *env) {
    return (ArchCPU *) env_cpu(env);
}

static inline CPUTLB *env_tlb(CPUArchState *env) {
    return &env_cpu(env)->neg.tlb;
}

/* f[] is indexed directly, without upstream's mmuidx_to_fast_index()
   inversion; libtcg's tlb_mask_table_ofs() does the same. */
static inline CPUTLBDescFast *cpu_tlb_fast(CPUState *cpu, int mmu_idx) {
    return &cpu->neg.tlb.f[mmu_idx];
}

/* Clears the execution fields that a CPU reset discards; defined in exec.c. */
void cpu_common_reset(CPUState *cpu);

#ifdef __cplusplus
}
#endif

#endif
