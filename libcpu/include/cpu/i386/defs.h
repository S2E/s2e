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

/// @file
/// The constants of the x86 CPU: registers, flags, control registers, MSRs,
/// feature words, exceptions, and the lazy condition code operations.

#ifndef __CPU_I386_DEFS__

#define __CPU_I386_DEFS__

#include <assert.h>
#include <stdint.h>

#include <cpu/types.h>
#include <tcg/tcg-memop.h>
#include <utils/compiler.h>

#ifdef __cplusplus
extern "C" {
#endif

/* S2E: upstream sizes the TLB for every target (22 modes). libcpu's TLB
   tables are static arrays of CPU_TLB_SIZE entries per mode, so it has only
   the 8 modes that x86 uses (MMU_KSMAP64_IDX to MMU_NESTED_IDX). */
#define NB_MMU_MODES     8
#define TARGET_PAGE_BITS 12

/* From upstream's exec/target_long.h. */
#ifdef TARGET_X86_64
#define MO_TL MO_64
#else
#define MO_TL MO_32
#endif

#define CPU_NB_EREGS64 32
#define CPU_NB_REGS64  16
#define CPU_NB_REGS32  8

/* CFLAGS_MASK: the arithmetic flags.
   MFLAGS_MASK: the bits of EFLAGS that env->eflags holds. */
#define CFLAGS_MASK (CC_O | CC_S | CC_Z | CC_A | CC_P | CC_C)
#define MFLAGS_MASK ~(CC_O | CC_S | CC_Z | CC_A | CC_P | CC_C | DF_MASK)

/* S2E: the rest of this file is the part of upstream's target/i386/cpu.h
   between the register numbers and the CPU state. */

enum {
    R_EAX = 0,
    R_ECX = 1,
    R_EDX = 2,
    R_EBX = 3,
    R_ESP = 4,
    R_EBP = 5,
    R_ESI = 6,
    R_EDI = 7,
    R_R8 = 8,
    R_R9 = 9,
    R_R10 = 10,
    R_R11 = 11,
    R_R12 = 12,
    R_R13 = 13,
    R_R14 = 14,
    R_R15 = 15,
    R_R16 = 16,
    R_R17 = 17,
    R_R18 = 18,
    R_R19 = 19,
    R_R20 = 20,
    R_R21 = 21,
    R_R22 = 22,
    R_R23 = 23,
    R_R24 = 24,
    R_R25 = 25,
    R_R26 = 26,
    R_R27 = 27,
    R_R28 = 28,
    R_R29 = 29,
    R_R30 = 30,
    R_R31 = 31,

    R_AL = 0,
    R_CL = 1,
    R_DL = 2,
    R_BL = 3,
    R_AH = 4,
    R_CH = 5,
    R_DH = 6,
    R_BH = 7,
};

typedef enum X86Seg {
    R_ES = 0,
    R_CS = 1,
    R_SS = 2,
    R_DS = 3,
    R_FS = 4,
    R_GS = 5,
    R_LDTR = 6,
    R_TR = 7,
} X86Seg;

/* segment descriptor fields */
#define DESC_G_SHIFT    23
#define DESC_G_MASK     (1 << DESC_G_SHIFT)
#define DESC_B_SHIFT    22
#define DESC_B_MASK     (1 << DESC_B_SHIFT)
#define DESC_L_SHIFT    21 /* x86_64 only : 64 bit code segment */
#define DESC_L_MASK     (1 << DESC_L_SHIFT)
#define DESC_AVL_SHIFT  20
#define DESC_AVL_MASK   (1 << DESC_AVL_SHIFT)
#define DESC_P_SHIFT    15
#define DESC_P_MASK     (1 << DESC_P_SHIFT)
#define DESC_DPL_SHIFT  13
#define DESC_DPL_MASK   (3 << DESC_DPL_SHIFT)
#define DESC_S_SHIFT    12
#define DESC_S_MASK     (1 << DESC_S_SHIFT)
#define DESC_TYPE_SHIFT 8
#define DESC_TYPE_MASK  (15 << DESC_TYPE_SHIFT)
#define DESC_A_MASK     (1 << 8)

#define DESC_CS_MASK (1 << 11) /* 1=code segment 0=data segment */
#define DESC_C_MASK  (1 << 10) /* code: conforming */
#define DESC_R_MASK  (1 << 9)  /* code: readable */

#define DESC_E_MASK (1 << 10) /* data: expansion direction */
#define DESC_W_MASK (1 << 9)  /* data: writable */

#define DESC_TSS_BUSY_MASK (1 << 9)

/* eflags masks */
#define CC_C 0x0001
#define CC_P 0x0004
#define CC_A 0x0010
#define CC_Z 0x0040
#define CC_S 0x0080
#define CC_O 0x0800

#define TF_SHIFT   8
#define IOPL_SHIFT 12
#define VM_SHIFT   17

#define TF_MASK   0x00000100
#define IF_MASK   0x00000200
#define DF_MASK   0x00000400
#define IOPL_MASK 0x00003000
#define NT_MASK   0x00004000
#define RF_MASK   0x00010000
#define VM_MASK   0x00020000
#define AC_MASK   0x00040000
#define VIF_MASK  0x00080000
#define VIP_MASK  0x00100000
#define ID_MASK   0x00200000

/* hidden flags - used internally by qemu to represent additional cpu
   states. Only the INHIBIT_IRQ, SMM and SVMI are not redundant. We
   avoid using the IOPL_MASK, TF_MASK, VM_MASK and AC_MASK bit
   positions to ease oring with eflags. */
/* current cpl */
#define HF_CPL_SHIFT 0
/* true if hardware interrupts must be disabled for next instruction */
#define HF_INHIBIT_IRQ_SHIFT 3
/* 16 or 32 segments */
#define HF_CS32_SHIFT 4
#define HF_SS32_SHIFT 5
/* zero base for DS, ES and SS : can be '0' only in 32 bit CS segment */
#define HF_ADDSEG_SHIFT 6
/* copy of CR0.PE (protected mode) */
#define HF_PE_SHIFT     7
#define HF_TF_SHIFT     8 /* must be same as eflags */
#define HF_MP_SHIFT     9 /* the order must be MP, EM, TS */
#define HF_EM_SHIFT     10
#define HF_TS_SHIFT     11
#define HF_IOPL_SHIFT   12 /* must be same as eflags */
#define HF_LMA_SHIFT    14 /* only used on x86_64: long mode active */
#define HF_CS64_SHIFT   15 /* only used on x86_64: 64 bit code segment  */
#define HF_RF_SHIFT     16 /* must be same as eflags */
#define HF_VM_SHIFT     17 /* must be same as eflags */
#define HF_AC_SHIFT     18 /* must be same as eflags */
#define HF_SMM_SHIFT    19 /* CPU in SMM mode */
#define HF_SVME_SHIFT   20 /* SVME enabled (copy of EFER.SVME) */
#define HF_GUEST_SHIFT  21 /* SVM intercepts are active */
#define HF_OSFXSR_SHIFT 22 /* CR4.OSFXSR */
#define HF_SMAP_SHIFT   23 /* CR4.SMAP */
#define HF_IOBPT_SHIFT  24 /* an io breakpoint enabled */
#define HF_MPX_EN_SHIFT 25 /* MPX Enabled (CR4+XCR0+BNDCFGx) */
#define HF_MPX_IU_SHIFT 26 /* BND registers in-use */
#define HF_UMIP_SHIFT   27 /* CR4.UMIP */
#define HF_AVX_EN_SHIFT 28 /* AVX Enabled (CR4+XCR0) */

#define HF_CPL_MASK         (3 << HF_CPL_SHIFT)
#define HF_INHIBIT_IRQ_MASK (1 << HF_INHIBIT_IRQ_SHIFT)
#define HF_CS32_MASK        (1 << HF_CS32_SHIFT)
#define HF_SS32_MASK        (1 << HF_SS32_SHIFT)
#define HF_ADDSEG_MASK      (1 << HF_ADDSEG_SHIFT)
#define HF_PE_MASK          (1 << HF_PE_SHIFT)
#define HF_TF_MASK          (1 << HF_TF_SHIFT)
#define HF_MP_MASK          (1 << HF_MP_SHIFT)
#define HF_EM_MASK          (1 << HF_EM_SHIFT)
#define HF_TS_MASK          (1 << HF_TS_SHIFT)
#define HF_IOPL_MASK        (3 << HF_IOPL_SHIFT)
#define HF_LMA_MASK         (1 << HF_LMA_SHIFT)
#define HF_CS64_MASK        (1 << HF_CS64_SHIFT)
#define HF_RF_MASK          (1 << HF_RF_SHIFT)
#define HF_VM_MASK          (1 << HF_VM_SHIFT)
#define HF_AC_MASK          (1 << HF_AC_SHIFT)
#define HF_SMM_MASK         (1 << HF_SMM_SHIFT)
#define HF_SVME_MASK        (1 << HF_SVME_SHIFT)
#define HF_GUEST_MASK       (1 << HF_GUEST_SHIFT)
#define HF_OSFXSR_MASK      (1 << HF_OSFXSR_SHIFT)
#define HF_SMAP_MASK        (1 << HF_SMAP_SHIFT)
#define HF_IOBPT_MASK       (1 << HF_IOBPT_SHIFT)
#define HF_MPX_EN_MASK      (1 << HF_MPX_EN_SHIFT)
#define HF_MPX_IU_MASK      (1 << HF_MPX_IU_SHIFT)
#define HF_UMIP_MASK        (1 << HF_UMIP_SHIFT)
#define HF_AVX_EN_MASK      (1 << HF_AVX_EN_SHIFT)

/* hflags2 */

#define HF2_GIF_SHIFT            0 /* if set CPU takes interrupts */
#define HF2_HIF_SHIFT            1 /* value of IF_MASK when entering SVM */
#define HF2_NMI_SHIFT            2 /* CPU serving NMI */
#define HF2_VINTR_SHIFT          3 /* value of V_INTR_MASKING bit */
#define HF2_SMM_INSIDE_NMI_SHIFT 4 /* CPU serving SMI nested inside NMI */
#define HF2_MPX_PR_SHIFT         5 /* BNDCFGx.BNDPRESERVE */
#define HF2_NPT_SHIFT            6 /* Nested Paging enabled */
#define HF2_IGNNE_SHIFT          7 /* Ignore CR0.NE=0 */
#define HF2_VGIF_SHIFT           8 /* Can take VIRQ*/
#define HF2_HYPERV_HLT_SHIFT     9 /* Hyper-V HV_X64_MSR_GUEST_IDLE */

#define HF2_GIF_MASK            (1 << HF2_GIF_SHIFT)
#define HF2_HIF_MASK            (1 << HF2_HIF_SHIFT)
#define HF2_NMI_MASK            (1 << HF2_NMI_SHIFT)
#define HF2_VINTR_MASK          (1 << HF2_VINTR_SHIFT)
#define HF2_SMM_INSIDE_NMI_MASK (1 << HF2_SMM_INSIDE_NMI_SHIFT)
#define HF2_MPX_PR_MASK         (1 << HF2_MPX_PR_SHIFT)
#define HF2_NPT_MASK            (1 << HF2_NPT_SHIFT)
#define HF2_IGNNE_MASK          (1 << HF2_IGNNE_SHIFT)
#define HF2_VGIF_MASK           (1 << HF2_VGIF_SHIFT)
#define HF2_HYPERV_HLT_MASK     (1 << HF2_HYPERV_HLT_SHIFT)

#define CR0_PE_SHIFT 0
#define CR0_MP_SHIFT 1

#define CR0_PE_MASK (1U << 0)
#define CR0_MP_MASK (1U << 1)
#define CR0_EM_MASK (1U << 2)
#define CR0_TS_MASK (1U << 3)
#define CR0_ET_MASK (1U << 4)
#define CR0_NE_MASK (1U << 5)
#define CR0_WP_MASK (1U << 16)
#define CR0_AM_MASK (1U << 18)
#define CR0_NW_MASK (1U << 29)
#define CR0_CD_MASK (1U << 30)
#define CR0_PG_MASK (1U << 31)

#define CR4_VME_MASK        (1U << 0)
#define CR4_PVI_MASK        (1U << 1)
#define CR4_TSD_MASK        (1U << 2)
#define CR4_DE_MASK         (1U << 3)
#define CR4_PSE_MASK        (1U << 4)
#define CR4_PAE_MASK        (1U << 5)
#define CR4_MCE_MASK        (1U << 6)
#define CR4_PGE_MASK        (1U << 7)
#define CR4_PCE_MASK        (1U << 8)
#define CR4_OSFXSR_SHIFT    9
#define CR4_OSFXSR_MASK     (1U << CR4_OSFXSR_SHIFT)
#define CR4_OSXMMEXCPT_MASK (1U << 10)
#define CR4_UMIP_MASK       (1U << 11)
#define CR4_LA57_MASK       (1U << 12)
#define CR4_VMXE_MASK       (1U << 13)
#define CR4_SMXE_MASK       (1U << 14)
#define CR4_FSGSBASE_MASK   (1U << 16)
#define CR4_PCIDE_MASK      (1U << 17)
#define CR4_OSXSAVE_MASK    (1U << 18)
#define CR4_SMEP_MASK       (1U << 20)
#define CR4_SMAP_MASK       (1U << 21)
#define CR4_PKE_MASK        (1U << 22)
#define CR4_CET_MASK        (1U << 23)
#define CR4_PKS_MASK        (1U << 24)
#define CR4_LAM_SUP_MASK    (1U << 28)

#ifdef TARGET_X86_64
#define CR4_FRED_MASK (1ULL << 32)
#else
#define CR4_FRED_MASK 0
#endif

#define CR4_RESERVED_MASK                                                                                             \
    (~(target_ulong) (CR4_VME_MASK | CR4_PVI_MASK | CR4_TSD_MASK | CR4_DE_MASK | CR4_PSE_MASK | CR4_PAE_MASK |        \
                      CR4_MCE_MASK | CR4_PGE_MASK | CR4_PCE_MASK | CR4_OSFXSR_MASK | CR4_OSXMMEXCPT_MASK |            \
                      CR4_UMIP_MASK | CR4_LA57_MASK | CR4_FSGSBASE_MASK | CR4_PCIDE_MASK | CR4_OSXSAVE_MASK |         \
                      CR4_SMEP_MASK | CR4_SMAP_MASK | CR4_PKE_MASK | CR4_CET_MASK | CR4_PKS_MASK | CR4_LAM_SUP_MASK | \
                      CR4_FRED_MASK))

#define DR6_BD      (1 << 13)
#define DR6_BS      (1 << 14)
#define DR6_BT      (1 << 15)
#define DR6_FIXED_1 0xffff0ff0

#define DR7_GD             (1 << 13)
#define DR7_TYPE_SHIFT     16
#define DR7_LEN_SHIFT      18
#define DR7_FIXED_1        0x00000400
#define DR7_GLOBAL_BP_MASK 0xaa
#define DR7_LOCAL_BP_MASK  0x55
#define DR7_MAX_BP         4
#define DR7_TYPE_BP_INST   0x0
#define DR7_TYPE_DATA_WR   0x1
#define DR7_TYPE_IO_RW     0x2
#define DR7_TYPE_DATA_RW   0x3

#define DR_RESERVED_MASK 0xffffffff00000000ULL

#define PG_PRESENT_BIT  0
#define PG_RW_BIT       1
#define PG_USER_BIT     2
#define PG_PWT_BIT      3
#define PG_PCD_BIT      4
#define PG_ACCESSED_BIT 5
#define PG_DIRTY_BIT    6
#define PG_PSE_BIT      7
#define PG_GLOBAL_BIT   8
#define PG_PSE_PAT_BIT  12
#define PG_PKRU_BIT     59
#define PG_NX_BIT       63

#define PG_PRESENT_MASK  (1 << PG_PRESENT_BIT)
#define PG_RW_MASK       (1 << PG_RW_BIT)
#define PG_USER_MASK     (1 << PG_USER_BIT)
#define PG_PWT_MASK      (1 << PG_PWT_BIT)
#define PG_PCD_MASK      (1 << PG_PCD_BIT)
#define PG_ACCESSED_MASK (1 << PG_ACCESSED_BIT)
#define PG_DIRTY_MASK    (1 << PG_DIRTY_BIT)
#define PG_PSE_MASK      (1 << PG_PSE_BIT)
#define PG_GLOBAL_MASK   (1 << PG_GLOBAL_BIT)
#define PG_PSE_PAT_MASK  (1 << PG_PSE_PAT_BIT)
#define PG_ADDRESS_MASK  0x000ffffffffff000LL
#define PG_HI_USER_MASK  0x7ff0000000000000LL
#define PG_PKRU_MASK     (15ULL << PG_PKRU_BIT)
#define PG_NX_MASK       (1ULL << PG_NX_BIT)

#define PG_ERROR_W_BIT 1

#define PG_ERROR_P_MASK    0x01
#define PG_ERROR_W_MASK    (1 << PG_ERROR_W_BIT)
#define PG_ERROR_U_MASK    0x04
#define PG_ERROR_RSVD_MASK 0x08
#define PG_ERROR_I_D_MASK  0x10
#define PG_ERROR_PK_MASK   0x20

#define PG_MODE_PAE      (1 << 0)
#define PG_MODE_LMA      (1 << 1)
#define PG_MODE_NXE      (1 << 2)
#define PG_MODE_PSE      (1 << 3)
#define PG_MODE_LA57     (1 << 4)
#define PG_MODE_SVM_MASK MAKE_64BIT_MASK(0, 15)

/* Bits of CR4 that do not affect the NPT page format.  */
#define PG_MODE_WP   (1 << 16)
#define PG_MODE_PKE  (1 << 17)
#define PG_MODE_PKS  (1 << 18)
#define PG_MODE_SMEP (1 << 19)
#define PG_MODE_PG   (1 << 20)

#define MCG_CTL_P  (1ULL << 8)  /* MCG_CAP register available */
#define MCG_SER_P  (1ULL << 24) /* MCA recovery/new status bits */
#define MCG_LMCE_P (1ULL << 27) /* Local Machine Check Supported */

#define MCE_CAP_DEF   (MCG_CTL_P | MCG_SER_P)
#define MCE_BANKS_DEF 10

#define MCG_CAP_BANKS_MASK 0xff

#define MCG_STATUS_RIPV (1ULL << 0) /* restart ip valid */
#define MCG_STATUS_EIPV (1ULL << 1) /* ip points to correct instruction */
#define MCG_STATUS_MCIP (1ULL << 2) /* machine check in progress */
#define MCG_STATUS_LMCE (1ULL << 3) /* Local MCE signaled */

#define MCG_EXT_CTL_LMCE_EN (1ULL << 0) /* Local MCE enabled */

#define MCI_STATUS_VAL      (1ULL << 63) /* valid error */
#define MCI_STATUS_OVER     (1ULL << 62) /* previous errors lost */
#define MCI_STATUS_UC       (1ULL << 61) /* uncorrected error */
#define MCI_STATUS_EN       (1ULL << 60) /* error enabled */
#define MCI_STATUS_MISCV    (1ULL << 59) /* misc error reg. valid */
#define MCI_STATUS_ADDRV    (1ULL << 58) /* addr reg. valid */
#define MCI_STATUS_PCC      (1ULL << 57) /* processor context corrupt */
#define MCI_STATUS_S        (1ULL << 56) /* Signaled machine check */
#define MCI_STATUS_AR       (1ULL << 55) /* Action required */
#define MCI_STATUS_DEFERRED (1ULL << 44) /* Deferred error */
#define MCI_STATUS_POISON   (1ULL << 43) /* Poisoned data consumed */

/* MISC register defines */
#define MCM_ADDR_SEGOFF  0 /* segment offset */
#define MCM_ADDR_LINEAR  1 /* linear address */
#define MCM_ADDR_PHYS    2 /* physical address */
#define MCM_ADDR_MEM     3 /* memory address */
#define MCM_ADDR_GENERIC 7 /* generic */

#define MSR_IA32_TSC             0x10
#define MSR_IA32_APICBASE        0x1b
#define MSR_IA32_APICBASE_BSP    (1 << 8)
#define MSR_IA32_APICBASE_ENABLE (1 << 11)
#define MSR_IA32_APICBASE_EXTD   (1 << 10)
#define MSR_IA32_APICBASE_BASE   (0xfffffU << 12)
#define MSR_IA32_APICBASE_RESERVED \
    (~(uint64_t) (MSR_IA32_APICBASE_BSP | MSR_IA32_APICBASE_ENABLE | MSR_IA32_APICBASE_EXTD | MSR_IA32_APICBASE_BASE))

#define MSR_IA32_FEATURE_CONTROL 0x0000003a
#define MSR_TSC_ADJUST           0x0000003b
#define MSR_IA32_SPEC_CTRL       0x48
#define MSR_VIRT_SSBD            0xc001011f
#define MSR_IA32_PRED_CMD        0x49
#define MSR_IA32_UCODE_REV       0x8b
#define MSR_IA32_CORE_CAPABILITY 0xcf

#define MSR_IA32_ARCH_CAPABILITIES 0x10a
#define ARCH_CAP_TSX_CTRL_MSR      (1 << 7)

#define MSR_IA32_PERF_CAPABILITIES 0x345
#define PERF_CAP_LBR_FMT           0x3f

#define MSR_IA32_TSX_CTRL     0x122
#define MSR_IA32_TSCDEADLINE  0x6e0
#define MSR_IA32_PKRS         0x6e1
#define MSR_RAPL_POWER_UNIT   0x00000606
#define MSR_PKG_POWER_LIMIT   0x00000610
#define MSR_PKG_ENERGY_STATUS 0x00000611
#define MSR_PKG_POWER_INFO    0x00000614
#define MSR_ARCH_LBR_CTL      0x000014ce
#define MSR_ARCH_LBR_DEPTH    0x000014cf
#define MSR_ARCH_LBR_FROM_0   0x00001500
#define MSR_ARCH_LBR_TO_0     0x00001600
#define MSR_ARCH_LBR_INFO_0   0x00001200

#define FEATURE_CONTROL_LOCKED                    (1 << 0)
#define FEATURE_CONTROL_VMXON_ENABLED_INSIDE_SMX  (1ULL << 1)
#define FEATURE_CONTROL_VMXON_ENABLED_OUTSIDE_SMX (1 << 2)
#define FEATURE_CONTROL_SGX_LC                    (1ULL << 17)
#define FEATURE_CONTROL_SGX                       (1ULL << 18)
#define FEATURE_CONTROL_LMCE                      (1 << 20)

#define MSR_IA32_SGXLEPUBKEYHASH0 0x8c
#define MSR_IA32_SGXLEPUBKEYHASH1 0x8d
#define MSR_IA32_SGXLEPUBKEYHASH2 0x8e
#define MSR_IA32_SGXLEPUBKEYHASH3 0x8f

#define MSR_P6_PERFCTR0 0xc1

#define MSR_IA32_SMBASE              0x9e
#define MSR_SMI_COUNT                0x34
#define MSR_CORE_THREAD_COUNT        0x35
#define MSR_MTRRcap                  0xfe
#define MSR_MTRR_MEM_TYPE_WB         0x06
#define MSR_MTRRcap_VCNT             8
#define MSR_MTRRcap_FIXRANGE_SUPPORT (1 << 8)
#define MSR_MTRRcap_WC_SUPPORTED     (1 << 10)
#define MSR_MTRR_ENABLE              (1 << 11)

#define MSR_IA32_SYSENTER_CS  0x174
#define MSR_IA32_SYSENTER_ESP 0x175
#define MSR_IA32_SYSENTER_EIP 0x176

#define MSR_MCG_CAP     0x179
#define MSR_MCG_STATUS  0x17a
#define MSR_MCG_CTL     0x17b
#define MSR_MCG_EXT_CTL 0x4d0

#define MSR_P6_EVNTSEL0 0x186

#define MSR_IA32_PERF_STATUS 0x198

#define MSR_IA32_MISC_ENABLE 0x1a0
/* Indicates good rep/movs microcode on some processors: */
#define MSR_IA32_MISC_ENABLE_DEFAULT 1
#define MSR_IA32_MISC_ENABLE_MWAIT   (1ULL << 18)

#define MSR_MTRRphysBase(reg) (0x200 + 2 * (reg))
#define MSR_MTRRphysMask(reg) (0x200 + 2 * (reg) + 1)

#define MSR_MTRRphysIndex(addr) ((((addr) & ~1u) - 0x200) / 2)

#define MSR_MTRRfix64K_00000 0x250
#define MSR_MTRRfix16K_80000 0x258
#define MSR_MTRRfix16K_A0000 0x259
#define MSR_MTRRfix4K_C0000  0x268
#define MSR_MTRRfix4K_C8000  0x269
#define MSR_MTRRfix4K_D0000  0x26a
#define MSR_MTRRfix4K_D8000  0x26b
#define MSR_MTRRfix4K_E0000  0x26c
#define MSR_MTRRfix4K_E8000  0x26d
#define MSR_MTRRfix4K_F0000  0x26e
#define MSR_MTRRfix4K_F8000  0x26f

#define MSR_PAT 0x277

#define MSR_MTRRdefType 0x2ff

#define MSR_CORE_PERF_FIXED_CTR0      0x309
#define MSR_CORE_PERF_FIXED_CTR1      0x30a
#define MSR_CORE_PERF_FIXED_CTR2      0x30b
#define MSR_CORE_PERF_FIXED_CTR_CTRL  0x38d
#define MSR_CORE_PERF_GLOBAL_STATUS   0x38e
#define MSR_CORE_PERF_GLOBAL_CTRL     0x38f
#define MSR_CORE_PERF_GLOBAL_OVF_CTRL 0x390

#define MSR_AMD64_PERF_CNTR_GLOBAL_STATUS     0xc0000300
#define MSR_AMD64_PERF_CNTR_GLOBAL_CTL        0xc0000301
#define MSR_AMD64_PERF_CNTR_GLOBAL_STATUS_CLR 0xc0000302

#define MSR_K7_EVNTSEL0    0xc0010000
#define MSR_K7_PERFCTR0    0xc0010004
#define MSR_F15H_PERF_CTL0 0xc0010200
#define MSR_F15H_PERF_CTR0 0xc0010201

#define AMD64_NUM_COUNTERS      4
#define AMD64_NUM_COUNTERS_CORE 6

#define MSR_MC0_CTL    0x400
#define MSR_MC0_STATUS 0x401
#define MSR_MC0_ADDR   0x402
#define MSR_MC0_MISC   0x403

#define MSR_IA32_RTIT_OUTPUT_BASE 0x560
#define MSR_IA32_RTIT_OUTPUT_MASK 0x561
#define MSR_IA32_RTIT_CTL         0x570
#define MSR_IA32_RTIT_STATUS      0x571
#define MSR_IA32_RTIT_CR3_MATCH   0x572
#define MSR_IA32_RTIT_ADDR0_A     0x580
#define MSR_IA32_RTIT_ADDR0_B     0x581
#define MSR_IA32_RTIT_ADDR1_A     0x582
#define MSR_IA32_RTIT_ADDR1_B     0x583
#define MSR_IA32_RTIT_ADDR2_A     0x584
#define MSR_IA32_RTIT_ADDR2_B     0x585
#define MSR_IA32_RTIT_ADDR3_A     0x586
#define MSR_IA32_RTIT_ADDR3_B     0x587
#define MAX_RTIT_ADDRS            8

#define MSR_EFER 0xc0000080

#define MSR_EFER_SCE   (1 << 0)
#define MSR_EFER_LME   (1 << 8)
#define MSR_EFER_LMA   (1 << 10)
#define MSR_EFER_NXE   (1 << 11)
#define MSR_EFER_SVME  (1 << 12)
#define MSR_EFER_FFXSR (1 << 14)

#define MSR_EFER_RESERVED \
    (~(target_ulong) (MSR_EFER_SCE | MSR_EFER_LME | MSR_EFER_LMA | MSR_EFER_NXE | MSR_EFER_SVME | MSR_EFER_FFXSR))

#define MSR_STAR            0xc0000081
#define MSR_LSTAR           0xc0000082
#define MSR_CSTAR           0xc0000083
#define MSR_FMASK           0xc0000084
#define MSR_FSBASE          0xc0000100
#define MSR_GSBASE          0xc0000101
#define MSR_KERNELGSBASE    0xc0000102
#define MSR_TSC_AUX         0xc0000103
#define MSR_AMD64_TSC_RATIO 0xc0000104

#define MSR_AMD64_TSC_RATIO_DEFAULT 0x100000000ULL

#define MSR_K7_HWCR 0xc0010015

#define MSR_VM_HSAVE_PA 0xc0010117

#define MSR_IA32_XFD     0x000001c4
#define MSR_IA32_XFD_ERR 0x000001c5

/* FRED MSRs (MSR_IA32_FRED_SSP0 is defined as MSR_IA32_PL0_SSP in CET MSRs) */
#define MSR_IA32_FRED_RSP0    0x000001cc /* Stack level 0 regular stack pointer */
#define MSR_IA32_FRED_RSP1    0x000001cd /* Stack level 1 regular stack pointer */
#define MSR_IA32_FRED_RSP2    0x000001ce /* Stack level 2 regular stack pointer */
#define MSR_IA32_FRED_RSP3    0x000001cf /* Stack level 3 regular stack pointer */
#define MSR_IA32_FRED_STKLVLS 0x000001d0 /* FRED exception stack levels */
#define MSR_IA32_FRED_SSP1    0x000001d1 /* Stack level 1 shadow stack pointer in ring 0 */
#define MSR_IA32_FRED_SSP2    0x000001d2 /* Stack level 2 shadow stack pointer in ring 0 */
#define MSR_IA32_FRED_SSP3    0x000001d3 /* Stack level 3 shadow stack pointer in ring 0 */
#define MSR_IA32_FRED_CONFIG  0x000001d4 /* FRED Entrypoint and interrupt stack level */

#define MSR_IA32_BNDCFGS        0x00000d90
#define MSR_IA32_XSS            0x00000da0
#define MSR_IA32_UMWAIT_CONTROL 0xe1

#define MSR_IA32_VMX_BASIC               0x00000480
#define MSR_IA32_VMX_PINBASED_CTLS       0x00000481
#define MSR_IA32_VMX_PROCBASED_CTLS      0x00000482
#define MSR_IA32_VMX_EXIT_CTLS           0x00000483
#define MSR_IA32_VMX_ENTRY_CTLS          0x00000484
#define MSR_IA32_VMX_MISC                0x00000485
#define MSR_IA32_VMX_CR0_FIXED0          0x00000486
#define MSR_IA32_VMX_CR0_FIXED1          0x00000487
#define MSR_IA32_VMX_CR4_FIXED0          0x00000488
#define MSR_IA32_VMX_CR4_FIXED1          0x00000489
#define MSR_IA32_VMX_VMCS_ENUM           0x0000048a
#define MSR_IA32_VMX_PROCBASED_CTLS2     0x0000048b
#define MSR_IA32_VMX_EPT_VPID_CAP        0x0000048c
#define MSR_IA32_VMX_TRUE_PINBASED_CTLS  0x0000048d
#define MSR_IA32_VMX_TRUE_PROCBASED_CTLS 0x0000048e
#define MSR_IA32_VMX_TRUE_EXIT_CTLS      0x0000048f
#define MSR_IA32_VMX_TRUE_ENTRY_CTLS     0x00000490
#define MSR_IA32_VMX_VMFUNC              0x00000491

#define MSR_APIC_START 0x00000800
#define MSR_APIC_END   0x000008ff

/* CET MSRs */
#define MSR_IA32_U_CET       0x000006a0 /* user mode cet */
#define MSR_IA32_S_CET       0x000006a2 /* kernel mode cet */
#define MSR_IA32_PL0_SSP     0x000006a4 /* ring-0 shadow stack pointer */
#define MSR_IA32_PL1_SSP     0x000006a5 /* ring-1 shadow stack pointer */
#define MSR_IA32_PL2_SSP     0x000006a6 /* ring-2 shadow stack pointer */
#define MSR_IA32_PL3_SSP     0x000006a7 /* ring-3 shadow stack pointer */
#define MSR_IA32_INT_SSP_TAB 0x000006a8 /* exception shadow stack table */

#define XSTATE_FP_BIT         0
#define XSTATE_SSE_BIT        1
#define XSTATE_YMM_BIT        2
#define XSTATE_BNDREGS_BIT    3
#define XSTATE_BNDCSR_BIT     4
#define XSTATE_OPMASK_BIT     5
#define XSTATE_ZMM_Hi256_BIT  6
#define XSTATE_Hi16_ZMM_BIT   7
#define XSTATE_PT_BIT         8
#define XSTATE_PKRU_BIT       9
#define XSTATE_CET_U_BIT      11
#define XSTATE_CET_S_BIT      12
#define XSTATE_ARCH_LBR_BIT   15
#define XSTATE_XTILE_CFG_BIT  17
#define XSTATE_XTILE_DATA_BIT 18
#define XSTATE_APX_BIT        19

#define XSTATE_FP_MASK         (1ULL << XSTATE_FP_BIT)
#define XSTATE_SSE_MASK        (1ULL << XSTATE_SSE_BIT)
#define XSTATE_YMM_MASK        (1ULL << XSTATE_YMM_BIT)
#define XSTATE_BNDREGS_MASK    (1ULL << XSTATE_BNDREGS_BIT)
#define XSTATE_BNDCSR_MASK     (1ULL << XSTATE_BNDCSR_BIT)
#define XSTATE_OPMASK_MASK     (1ULL << XSTATE_OPMASK_BIT)
#define XSTATE_ZMM_Hi256_MASK  (1ULL << XSTATE_ZMM_Hi256_BIT)
#define XSTATE_Hi16_ZMM_MASK   (1ULL << XSTATE_Hi16_ZMM_BIT)
#define XSTATE_PT_MASK         (1ULL << XSTATE_PT_BIT)
#define XSTATE_PKRU_MASK       (1ULL << XSTATE_PKRU_BIT)
#define XSTATE_CET_U_MASK      (1ULL << XSTATE_CET_U_BIT)
#define XSTATE_CET_S_MASK      (1ULL << XSTATE_CET_S_BIT)
#define XSTATE_ARCH_LBR_MASK   (1ULL << XSTATE_ARCH_LBR_BIT)
#define XSTATE_XTILE_CFG_MASK  (1ULL << XSTATE_XTILE_CFG_BIT)
#define XSTATE_XTILE_DATA_MASK (1ULL << XSTATE_XTILE_DATA_BIT)
#define XSTATE_APX_MASK        (1ULL << XSTATE_APX_BIT)

#define XSTATE_DYNAMIC_MASK (XSTATE_XTILE_DATA_MASK)

#define ESA_FEATURE_ALIGN64_BIT 1
#define ESA_FEATURE_XFD_BIT     2

#define ESA_FEATURE_ALIGN64_MASK (1U << ESA_FEATURE_ALIGN64_BIT)
#define ESA_FEATURE_XFD_MASK     (1U << ESA_FEATURE_XFD_BIT)

/* CPUID feature bits available in XCR0 */
#define CPUID_XSTATE_XCR0_MASK                                                                                      \
    (XSTATE_FP_MASK | XSTATE_SSE_MASK | XSTATE_YMM_MASK | XSTATE_BNDREGS_MASK | XSTATE_BNDCSR_MASK |                \
     XSTATE_OPMASK_MASK | XSTATE_ZMM_Hi256_MASK | XSTATE_Hi16_ZMM_MASK | XSTATE_PKRU_MASK | XSTATE_XTILE_CFG_MASK | \
     XSTATE_XTILE_DATA_MASK | XSTATE_APX_MASK)

/* CPUID feature bits available in XSS */
#define CPUID_XSTATE_XSS_MASK (XSTATE_ARCH_LBR_MASK | XSTATE_CET_U_MASK | XSTATE_CET_S_MASK)

#define CPUID_XSTATE_MASK (CPUID_XSTATE_XCR0_MASK | CPUID_XSTATE_XSS_MASK)

/* CPUID feature words */
typedef enum FeatureWord {
    FEAT_1_EDX,         /* CPUID[1].EDX */
    FEAT_1_ECX,         /* CPUID[1].ECX */
    FEAT_7_0_EBX,       /* CPUID[EAX=7,ECX=0].EBX */
    FEAT_7_0_ECX,       /* CPUID[EAX=7,ECX=0].ECX */
    FEAT_7_0_EDX,       /* CPUID[EAX=7,ECX=0].EDX */
    FEAT_7_1_EAX,       /* CPUID[EAX=7,ECX=1].EAX */
    FEAT_8000_0001_EDX, /* CPUID[8000_0001].EDX */
    FEAT_8000_0001_ECX, /* CPUID[8000_0001].ECX */
    FEAT_8000_0007_EBX, /* CPUID[8000_0007].EBX */
    FEAT_8000_0007_EDX, /* CPUID[8000_0007].EDX */
    FEAT_8000_0008_EBX, /* CPUID[8000_0008].EBX */
    FEAT_8000_0021_EAX, /* CPUID[8000_0021].EAX */
    FEAT_8000_0021_EBX, /* CPUID[8000_0021].EBX */
    FEAT_8000_0021_ECX, /* CPUID[8000_0021].ECX */
    FEAT_8000_0022_EAX, /* CPUID[8000_0022].EAX */
    FEAT_C000_0001_EDX, /* CPUID[C000_0001].EDX */
    FEAT_KVM,           /* CPUID[4000_0001].EAX (KVM_CPUID_FEATURES) */
    FEAT_KVM_HINTS,     /* CPUID[4000_0001].EDX */
    FEAT_SVM,           /* CPUID[8000_000A].EDX */
    FEAT_XSAVE,         /* CPUID[EAX=0xd,ECX=1].EAX */
    FEAT_6_EAX,         /* CPUID[6].EAX */
    FEAT_XSAVE_XCR0_LO, /* CPUID[EAX=0xd,ECX=0].EAX */
    FEAT_XSAVE_XCR0_HI, /* CPUID[EAX=0xd,ECX=0].EDX */
    FEAT_ARCH_CAPABILITIES,
    FEAT_CORE_CAPABILITY,
    FEAT_PERF_CAPABILITIES,
    FEAT_VMX_PROCBASED_CTLS,
    FEAT_VMX_SECONDARY_CTLS,
    FEAT_VMX_PINBASED_CTLS,
    FEAT_VMX_EXIT_CTLS,
    FEAT_VMX_ENTRY_CTLS,
    FEAT_VMX_MISC,
    FEAT_VMX_EPT_VPID_CAPS,
    FEAT_VMX_BASIC,
    FEAT_VMX_VMFUNC,
    FEAT_14_0_ECX,
    FEAT_SGX_12_0_EAX, /* CPUID[EAX=0x12,ECX=0].EAX (SGX) */
    FEAT_SGX_12_0_EBX, /* CPUID[EAX=0x12,ECX=0].EBX (SGX MISCSELECT[31:0]) */
    FEAT_SGX_12_1_EAX, /* CPUID[EAX=0x12,ECX=1].EAX (SGX ATTRIBUTES[31:0]) */
    FEAT_XSAVE_XSS_LO, /* CPUID[EAX=0xd,ECX=1].ECX */
    FEAT_XSAVE_XSS_HI, /* CPUID[EAX=0xd,ECX=1].EDX */
    FEAT_7_1_ECX,      /* CPUID[EAX=7,ECX=1].ECX */
    FEAT_7_1_EDX,      /* CPUID[EAX=7,ECX=1].EDX */
    FEAT_7_2_EDX,      /* CPUID[EAX=7,ECX=2].EDX */
    FEAT_24_0_EBX,     /* CPUID[EAX=0x24,ECX=0].EBX */
    FEAT_29_0_EBX,     /* CPUID[EAX=0x29,ECX=0].EBX */
    FEAT_1E_1_EAX,     /* CPUID[EAX=0x1E,ECX=1].EAX */
    FEAT_24_1_ECX,     /* CPUID[EAX=0x24,ECX=0].ECX */
    FEATURE_WORDS,
} FeatureWord;

typedef struct FeatureMask {
    FeatureWord index;
    uint64_t mask;
} FeatureMask;

typedef struct FeatureDep {
    FeatureMask from, to;
} FeatureDep;

typedef uint64_t FeatureWordArray[FEATURE_WORDS];

/* cpuid_features bits */
#define CPUID_FP87    (1U << 0)
#define CPUID_VME     (1U << 1)
#define CPUID_DE      (1U << 2)
#define CPUID_PSE     (1U << 3)
#define CPUID_TSC     (1U << 4)
#define CPUID_MSR     (1U << 5)
#define CPUID_PAE     (1U << 6)
#define CPUID_MCE     (1U << 7)
#define CPUID_CX8     (1U << 8)
#define CPUID_APIC    (1U << 9)
#define CPUID_SEP     (1U << 11) /* sysenter/sysexit */
#define CPUID_MTRR    (1U << 12)
#define CPUID_PGE     (1U << 13)
#define CPUID_MCA     (1U << 14)
#define CPUID_CMOV    (1U << 15)
#define CPUID_PAT     (1U << 16)
#define CPUID_PSE36   (1U << 17)
#define CPUID_PN      (1U << 18)
#define CPUID_CLFLUSH (1U << 19)
#define CPUID_DTS     (1U << 21)
#define CPUID_ACPI    (1U << 22)
#define CPUID_MMX     (1U << 23)
#define CPUID_FXSR    (1U << 24)
#define CPUID_SSE     (1U << 25)
#define CPUID_SSE2    (1U << 26)
#define CPUID_SS      (1U << 27)
#define CPUID_HT      (1U << 28)
#define CPUID_TM      (1U << 29)
#define CPUID_IA64    (1U << 30)
#define CPUID_PBE     (1U << 31)

#define CPUID_EXT_SSE3               (1U << 0)
#define CPUID_EXT_PCLMULQDQ          (1U << 1)
#define CPUID_EXT_DTES64             (1U << 2)
#define CPUID_EXT_MONITOR            (1U << 3)
#define CPUID_EXT_DSCPL              (1U << 4)
#define CPUID_EXT_VMX                (1U << 5)
#define CPUID_EXT_SMX                (1U << 6)
#define CPUID_EXT_EST                (1U << 7)
#define CPUID_EXT_TM2                (1U << 8)
#define CPUID_EXT_SSSE3              (1U << 9)
#define CPUID_EXT_CID                (1U << 10)
#define CPUID_EXT_FMA                (1U << 12)
#define CPUID_EXT_CX16               (1U << 13)
#define CPUID_EXT_XTPR               (1U << 14)
#define CPUID_EXT_PDCM               (1U << 15)
#define CPUID_EXT_PCID               (1U << 17)
#define CPUID_EXT_DCA                (1U << 18)
#define CPUID_EXT_SSE41              (1U << 19)
#define CPUID_EXT_SSE42              (1U << 20)
#define CPUID_EXT_X2APIC             (1U << 21)
#define CPUID_EXT_MOVBE              (1U << 22)
#define CPUID_EXT_POPCNT             (1U << 23)
#define CPUID_EXT_TSC_DEADLINE_TIMER (1U << 24)
#define CPUID_EXT_AES                (1U << 25)
#define CPUID_EXT_XSAVE              (1U << 26)
#define CPUID_EXT_OSXSAVE            (1U << 27)
#define CPUID_EXT_AVX                (1U << 28)
#define CPUID_EXT_F16C               (1U << 29)
#define CPUID_EXT_RDRAND             (1U << 30)
#define CPUID_EXT_HYPERVISOR         (1U << 31)
/* S2E: tells the guest that it runs in S2E. The bit is reserved. */
#define CPUID_EXT_S2E (1U << 16)

#define CPUID_EXT2_FPU      (1U << 0)
#define CPUID_EXT2_VME      (1U << 1)
#define CPUID_EXT2_DE       (1U << 2)
#define CPUID_EXT2_PSE      (1U << 3)
#define CPUID_EXT2_TSC      (1U << 4)
#define CPUID_EXT2_MSR      (1U << 5)
#define CPUID_EXT2_PAE      (1U << 6)
#define CPUID_EXT2_MCE      (1U << 7)
#define CPUID_EXT2_CX8      (1U << 8)
#define CPUID_EXT2_APIC     (1U << 9)
#define CPUID_EXT2_SYSCALL  (1U << 11)
#define CPUID_EXT2_MTRR     (1U << 12)
#define CPUID_EXT2_PGE      (1U << 13)
#define CPUID_EXT2_MCA      (1U << 14)
#define CPUID_EXT2_CMOV     (1U << 15)
#define CPUID_EXT2_PAT      (1U << 16)
#define CPUID_EXT2_PSE36    (1U << 17)
#define CPUID_EXT2_MP       (1U << 19)
#define CPUID_EXT2_NX       (1U << 20)
#define CPUID_EXT2_MMXEXT   (1U << 22)
#define CPUID_EXT2_MMX      (1U << 23)
#define CPUID_EXT2_FXSR     (1U << 24)
#define CPUID_EXT2_FFXSR    (1U << 25)
#define CPUID_EXT2_PDPE1GB  (1U << 26)
#define CPUID_EXT2_RDTSCP   (1U << 27)
#define CPUID_EXT2_LM       (1U << 29)
#define CPUID_EXT2_3DNOWEXT (1U << 30)
#define CPUID_EXT2_3DNOW    (1U << 31)

/* CPUID[8000_0001].EDX bits that are aliases of CPUID[1].EDX bits on AMD CPUs */
#define CPUID_EXT2_AMD_ALIASES                                                                               \
    (CPUID_EXT2_FPU | CPUID_EXT2_VME | CPUID_EXT2_DE | CPUID_EXT2_PSE | CPUID_EXT2_TSC | CPUID_EXT2_MSR |    \
     CPUID_EXT2_PAE | CPUID_EXT2_MCE | CPUID_EXT2_CX8 | CPUID_EXT2_APIC | CPUID_EXT2_MTRR | CPUID_EXT2_PGE | \
     CPUID_EXT2_MCA | CPUID_EXT2_CMOV | CPUID_EXT2_PAT | CPUID_EXT2_PSE36 | CPUID_EXT2_MMX | CPUID_EXT2_FXSR)

#define CPUID_EXT3_LAHF_LM       (1U << 0)
#define CPUID_EXT3_CMP_LEG       (1U << 1)
#define CPUID_EXT3_SVM           (1U << 2)
#define CPUID_EXT3_EXTAPIC       (1U << 3)
#define CPUID_EXT3_CR8LEG        (1U << 4)
#define CPUID_EXT3_ABM           (1U << 5)
#define CPUID_EXT3_SSE4A         (1U << 6)
#define CPUID_EXT3_MISALIGNSSE   (1U << 7)
#define CPUID_EXT3_3DNOWPREFETCH (1U << 8)
#define CPUID_EXT3_OSVW          (1U << 9)
#define CPUID_EXT3_IBS           (1U << 10)
#define CPUID_EXT3_XOP           (1U << 11)
#define CPUID_EXT3_SKINIT        (1U << 12)
#define CPUID_EXT3_WDT           (1U << 13)
#define CPUID_EXT3_LWP           (1U << 15)
#define CPUID_EXT3_FMA4          (1U << 16)
#define CPUID_EXT3_TCE           (1U << 17)
#define CPUID_EXT3_NODEID        (1U << 19)
#define CPUID_EXT3_TBM           (1U << 21)
#define CPUID_EXT3_TOPOEXT       (1U << 22)
#define CPUID_EXT3_PERFCORE      (1U << 23)
#define CPUID_EXT3_PERFNB        (1U << 24)

#define CPUID_SVM_NPT             (1U << 0)
#define CPUID_SVM_LBRV            (1U << 1)
#define CPUID_SVM_SVMLOCK         (1U << 2)
#define CPUID_SVM_NRIPSAVE        (1U << 3)
#define CPUID_SVM_TSCSCALE        (1U << 4)
#define CPUID_SVM_VMCBCLEAN       (1U << 5)
#define CPUID_SVM_FLUSHASID       (1U << 6)
#define CPUID_SVM_DECODEASSIST    (1U << 7)
#define CPUID_SVM_PAUSEFILTER     (1U << 10)
#define CPUID_SVM_PFTHRESHOLD     (1U << 12)
#define CPUID_SVM_AVIC            (1U << 13)
#define CPUID_SVM_V_VMSAVE_VMLOAD (1U << 15)
#define CPUID_SVM_VGIF            (1U << 16)
#define CPUID_SVM_GMET            (1U << 17)
#define CPUID_SVM_VNMI            (1U << 25)
#define CPUID_SVM_SVME_ADDR_CHK   (1U << 28)

/* Support RDFSBASE/RDGSBASE/WRFSBASE/WRGSBASE */
#define CPUID_7_0_EBX_FSGSBASE (1U << 0)
/* Support TSC adjust MSR */
#define CPUID_7_0_EBX_TSC_ADJUST (1U << 1)
/* Support SGX */
#define CPUID_7_0_EBX_SGX (1U << 2)
/* 1st Group of Advanced Bit Manipulation Extensions */
#define CPUID_7_0_EBX_BMI1 (1U << 3)
/* Hardware Lock Elision */
#define CPUID_7_0_EBX_HLE (1U << 4)
/* Intel Advanced Vector Extensions 2 */
#define CPUID_7_0_EBX_AVX2 (1U << 5)
/* FPU data pointer updated only on x87 exceptions */
#define CPUID_7_0_EBX_FDP_EXCPTN_ONLY (1u << 6)
/* Supervisor-mode Execution Prevention */
#define CPUID_7_0_EBX_SMEP (1U << 7)
/* 2nd Group of Advanced Bit Manipulation Extensions */
#define CPUID_7_0_EBX_BMI2 (1U << 8)
/* Enhanced REP MOVSB/STOSB */
#define CPUID_7_0_EBX_ERMS (1U << 9)
/* Invalidate Process-Context Identifier */
#define CPUID_7_0_EBX_INVPCID (1U << 10)
/* Restricted Transactional Memory */
#define CPUID_7_0_EBX_RTM (1U << 11)
/* Zero out FPU CS and FPU DS */
#define CPUID_7_0_EBX_ZERO_FCS_FDS (1U << 13)
/* Memory Protection Extension */
#define CPUID_7_0_EBX_MPX (1U << 14)
/* AVX-512 Foundation */
#define CPUID_7_0_EBX_AVX512F (1U << 16)
/* AVX-512 Doubleword & Quadword Instruction */
#define CPUID_7_0_EBX_AVX512DQ (1U << 17)
/* Read Random SEED */
#define CPUID_7_0_EBX_RDSEED (1U << 18)
/* ADCX and ADOX instructions */
#define CPUID_7_0_EBX_ADX (1U << 19)
/* Supervisor Mode Access Prevention */
#define CPUID_7_0_EBX_SMAP (1U << 20)
/* AVX-512 Integer Fused Multiply Add */
#define CPUID_7_0_EBX_AVX512IFMA (1U << 21)
/* Flush a Cache Line Optimized */
#define CPUID_7_0_EBX_CLFLUSHOPT (1U << 23)
/* Cache Line Write Back */
#define CPUID_7_0_EBX_CLWB (1U << 24)
/* Intel Processor Trace */
#define CPUID_7_0_EBX_INTEL_PT (1U << 25)
/* AVX-512 Prefetch */
#define CPUID_7_0_EBX_AVX512PF (1U << 26)
/* AVX-512 Exponential and Reciprocal */
#define CPUID_7_0_EBX_AVX512ER (1U << 27)
/* AVX-512 Conflict Detection */
#define CPUID_7_0_EBX_AVX512CD (1U << 28)
/* SHA1/SHA256 Instruction Extensions */
#define CPUID_7_0_EBX_SHA_NI (1U << 29)
/* AVX-512 Byte and Word Instructions */
#define CPUID_7_0_EBX_AVX512BW (1U << 30)
/* AVX-512 Vector Length Extensions */
#define CPUID_7_0_EBX_AVX512VL (1U << 31)

/* AVX-512 Vector Byte Manipulation Instruction */
#define CPUID_7_0_ECX_AVX512_VBMI (1U << 1)
/* User-Mode Instruction Prevention */
#define CPUID_7_0_ECX_UMIP (1U << 2)
/* Protection Keys for User-mode Pages */
#define CPUID_7_0_ECX_PKU (1U << 3)
/* OS Enable Protection Keys */
#define CPUID_7_0_ECX_OSPKE (1U << 4)
/* UMONITOR/UMWAIT/TPAUSE Instructions */
#define CPUID_7_0_ECX_WAITPKG (1U << 5)
/* Additional AVX-512 Vector Byte Manipulation Instruction */
#define CPUID_7_0_ECX_AVX512_VBMI2 (1U << 6)
/* Control-flow enforcement technology: shadow stack */
#define CPUID_7_0_ECX_CET_SHSTK (1U << 7)
/* Galois Field New Instructions */
#define CPUID_7_0_ECX_GFNI (1U << 8)
/* Vector AES Instructions */
#define CPUID_7_0_ECX_VAES (1U << 9)
/* Carry-Less Multiplication Quadword */
#define CPUID_7_0_ECX_VPCLMULQDQ (1U << 10)
/* Vector Neural Network Instructions */
#define CPUID_7_0_ECX_AVX512VNNI (1U << 11)
/* Support for VPOPCNT[B,W] and VPSHUFBITQMB */
#define CPUID_7_0_ECX_AVX512BITALG (1U << 12)
/* POPCNT for vectors of DW/QW */
#define CPUID_7_0_ECX_AVX512_VPOPCNTDQ (1U << 14)
/* 5-level Page Tables */
#define CPUID_7_0_ECX_LA57 (1U << 16)
/* Read Processor ID */
#define CPUID_7_0_ECX_RDPID (1U << 22)
/* KeyLocker */
#define CPUID_7_0_ECX_KeyLocker (1U << 23)
/* Bus Lock Debug Exception */
#define CPUID_7_0_ECX_BUS_LOCK_DETECT (1U << 24)
/* Cache Line Demote Instruction */
#define CPUID_7_0_ECX_CLDEMOTE (1U << 25)
/* Move Doubleword as Direct Store Instruction */
#define CPUID_7_0_ECX_MOVDIRI (1U << 27)
/* Move 64 Bytes as Direct Store Instruction */
#define CPUID_7_0_ECX_MOVDIR64B (1U << 28)
/* Support SGX Launch Control */
#define CPUID_7_0_ECX_SGX_LC (1U << 30)
/* Protection Keys for Supervisor-mode Pages */
#define CPUID_7_0_ECX_PKS (1U << 31)

/* AVX512 Neural Network Instructions */
#define CPUID_7_0_EDX_AVX512_4VNNIW (1U << 2)
/* AVX512 Multiply Accumulation Single Precision */
#define CPUID_7_0_EDX_AVX512_4FMAPS (1U << 3)
/* Fast Short Rep Mov */
#define CPUID_7_0_EDX_FSRM (1U << 4)
/* AVX512 Vector Pair Intersection to a Pair of Mask Registers */
#define CPUID_7_0_EDX_AVX512_VP2INTERSECT (1U << 8)
/* "md_clear" VERW clears CPU buffers */
#define CPUID_7_0_EDX_MD_CLEAR (1U << 10)
/* SERIALIZE instruction */
#define CPUID_7_0_EDX_SERIALIZE (1U << 14)
/* TSX Suspend Load Address Tracking instruction */
#define CPUID_7_0_EDX_TSX_LDTRK (1U << 16)
/* Architectural LBRs */
#define CPUID_7_0_EDX_ARCH_LBR (1U << 19)
/* Control-flow enforcement technology: indirect branch tracking */
#define CPUID_7_0_EDX_CET_IBT (1U << 20)
/* AMX_BF16 instruction */
#define CPUID_7_0_EDX_AMX_BF16 (1U << 22)
/* AVX512_FP16 instruction */
#define CPUID_7_0_EDX_AVX512_FP16 (1U << 23)
/* AMX tile (two-dimensional register) */
#define CPUID_7_0_EDX_AMX_TILE (1U << 24)
/* AMX_INT8 instruction */
#define CPUID_7_0_EDX_AMX_INT8 (1U << 25)
/* Speculation Control */
#define CPUID_7_0_EDX_SPEC_CTRL (1U << 26)
/* Single Thread Indirect Branch Predictors */
#define CPUID_7_0_EDX_STIBP (1U << 27)
/* Flush L1D cache */
#define CPUID_7_0_EDX_FLUSH_L1D (1U << 28)
/* Arch Capabilities */
#define CPUID_7_0_EDX_ARCH_CAPABILITIES (1U << 29)
/* Core Capability */
#define CPUID_7_0_EDX_CORE_CAPABILITY (1U << 30)
/* Speculative Store Bypass Disable */
#define CPUID_7_0_EDX_SPEC_CTRL_SSBD (1U << 31)

/* SHA512 Instruction */
#define CPUID_7_1_EAX_SHA512 (1U << 0)
/* SM3 Instruction */
#define CPUID_7_1_EAX_SM3 (1U << 1)
/* SM4 Instruction */
#define CPUID_7_1_EAX_SM4 (1U << 2)
/* AVX VNNI Instruction */
#define CPUID_7_1_EAX_AVX_VNNI (1U << 4)
/* AVX512 BFloat16 Instruction */
#define CPUID_7_1_EAX_AVX512_BF16 (1U << 5)
/* Linear address space separation */
#define CPUID_7_1_EAX_LASS (1U << 6)
/* CMPCCXADD Instructions */
#define CPUID_7_1_EAX_CMPCCXADD (1U << 7)
/* Fast Zero REP MOVS */
#define CPUID_7_1_EAX_FZRM (1U << 10)
/* Fast Short REP STOS */
#define CPUID_7_1_EAX_FSRS (1U << 11)
/* Fast Short REP CMPS/SCAS */
#define CPUID_7_1_EAX_FSRC (1U << 12)
/* Flexible return and event delivery (FRED) */
#define CPUID_7_1_EAX_FRED (1U << 17)
/* Load into IA32_KERNEL_GS_BASE (LKGS) */
#define CPUID_7_1_EAX_LKGS (1U << 18)
/* Non-Serializing Write to Model Specific Register (WRMSRNS) */
#define CPUID_7_1_EAX_WRMSRNS (1U << 19)
/* Support Tile Computational Operations on FP16 Numbers */
#define CPUID_7_1_EAX_AMX_FP16 (1U << 21)
/* Support for VPMADD52[H,L]UQ */
#define CPUID_7_1_EAX_AVX_IFMA (1U << 23)
/* Linear Address Masking */
#define CPUID_7_1_EAX_LAM (1U << 26)
/* MOVRS Instructions */
#define CPUID_7_1_EAX_MOVRS (1U << 31)

/* The immediate form of MSR access instructions */
#define CPUID_7_1_ECX_MSR_IMM (1U << 5)

/* Support for VPDPB[SU,UU,SS]D[,S] */
#define CPUID_7_1_EDX_AVX_VNNI_INT8 (1U << 4)
/* AVX NE CONVERT Instructions */
#define CPUID_7_1_EDX_AVX_NE_CONVERT (1U << 5)
/* AMX COMPLEX Instructions */
#define CPUID_7_1_EDX_AMX_COMPLEX (1U << 8)
/* AVX-VNNI-INT16 Instructions */
#define CPUID_7_1_EDX_AVX_VNNI_INT16 (1U << 10)
/* PREFETCHIT0/1 Instructions */
#define CPUID_7_1_EDX_PREFETCHITI (1U << 14)
/* Support for Advanced Vector Extensions 10 */
#define CPUID_7_1_EDX_AVX10 (1U << 19)
/* Support for Advanced Performance Extensions  */
#define CPUID_7_1_EDX_APXF (1U << 21)

/* Indicate bit 7 of the IA32_SPEC_CTRL MSR is supported */
#define CPUID_7_2_EDX_PSFD (1U << 0)
/* Indicate bits 3 and 4 of the IA32_SPEC_CTRL MSR are supported */
#define CPUID_7_2_EDX_IPRED_CTRL (1U << 1)
/* Indicate bits 5 and 6 of the IA32_SPEC_CTRL MSR are supported */
#define CPUID_7_2_EDX_RRSBA_CTRL (1U << 2)
/* Indicate bit 8 of the IA32_SPEC_CTRL MSR is supported */
#define CPUID_7_2_EDX_DDPD_U (1U << 3)
/* Indicate bit 10 of the IA32_SPEC_CTRL MSR is supported */
#define CPUID_7_2_EDX_BHI_CTRL (1U << 4)

/* Do not exhibit MXCSR Configuration Dependent Timing (MCDT) behavior */
#define CPUID_7_2_EDX_MCDT_NO (1U << 5)

/* XFD Extend Feature Disabled */
#define CPUID_D_1_EAX_XFD (1U << 4)

/* Packets which contain IP payload have LIP values */
#define CPUID_14_0_ECX_LIP (1U << 31)

/* AMX_INT8 instruction (alias of CPUID_7_0_EDX_AMX_INT8) */
#define CPUID_1E_1_EAX_AMX_INT8_ALIAS (1U << 0)
/* AMX_BF16 instruction (alias of CPUID_7_0_EDX_AMX_BF16) */
#define CPUID_1E_1_EAX_AMX_BF16_ALIAS (1U << 1)
/* AMX_COMPLEX instruction (alias of CPUID_7_1_EDX_AMX_COMPLEX) */
#define CPUID_1E_1_EAX_AMX_COMPLEX_ALIAS (1U << 2)
/* AMX_FP16 instruction (alias of CPUID_7_1_EAX_AMX_FP16) */
#define CPUID_1E_1_EAX_AMX_FP16_ALIAS (1U << 3)
/* AMX_FP8 instruction */
#define CPUID_1E_1_EAX_AMX_FP8 (1U << 4)
/* AMX_TF32 instruction */
#define CPUID_1E_1_EAX_AMX_TF32 (1U << 6)
/* AMX_AVX512 instruction */
#define CPUID_1E_1_EAX_AMX_AVX512 (1U << 7)
/* AMX_MOVRS instruction */
#define CPUID_1E_1_EAX_AMX_MOVRS (1U << 8)

/* AVX10 128-bit vector support is present */
#define CPUID_24_0_EBX_AVX10_128 (1U << 16)
/* AVX10 256-bit vector support is present */
#define CPUID_24_0_EBX_AVX10_256 (1U << 17)
/* AVX10 512-bit vector support is present */
#define CPUID_24_0_EBX_AVX10_512 (1U << 18)
/* AVX10 vector length support mask */
#define CPUID_24_0_EBX_AVX10_VL_MASK (CPUID_24_0_EBX_AVX10_128 | CPUID_24_0_EBX_AVX10_256 | CPUID_24_0_EBX_AVX10_512)

/* AVX10_VNNI_INT instruction */
#define CPUID_24_1_ECX_AVX10_VNNI_INT (1U << 2)

/*
 * New Conditional Instructions (NCIs), explicit New Data Destination (NDD)
 * controls, and explicit Flags Suppression (NF) controls for select sets of
 * EVEX-encoded Intel APX instructions
 */
#define CPUID_29_0_EBX_APX_NCI_NDD_NF (1U << 0)

/* RAS Features */
#define CPUID_8000_0007_EBX_OVERFLOW_RECOV (1U << 0)
#define CPUID_8000_0007_EBX_SUCCOR         (1U << 1)

/* (Old) KVM paravirtualized clocksource */
#define CPUID_KVM_CLOCK (1U << KVM_FEATURE_CLOCKSOURCE)
/* (New) KVM specific paravirtualized clocksource */
#define CPUID_KVM_CLOCK2 (1U << KVM_FEATURE_CLOCKSOURCE2)
/* KVM asynchronous page fault */
#define CPUID_KVM_ASYNCPF (1U << KVM_FEATURE_ASYNC_PF)
/* KVM stolen (when guest vCPU is not running) time accounting */
#define CPUID_KVM_STEAL_TIME (1U << KVM_FEATURE_STEAL_TIME)
/* KVM paravirtualized end-of-interrupt signaling */
#define CPUID_KVM_PV_EOI (1U << KVM_FEATURE_PV_EOI)
/* KVM paravirtualized spinlocks support */
#define CPUID_KVM_PV_UNHALT (1U << KVM_FEATURE_PV_UNHALT)
/* KVM host-side polling on HLT control from the guest */
#define CPUID_KVM_POLL_CONTROL (1U << KVM_FEATURE_POLL_CONTROL)
/* KVM interrupt based asynchronous page fault*/
#define CPUID_KVM_ASYNCPF_INT (1U << KVM_FEATURE_ASYNC_PF_INT)
/* KVM 'Extended Destination ID' support for external interrupts */
#define CPUID_KVM_MSI_EXT_DEST_ID (1U << KVM_FEATURE_MSI_EXT_DEST_ID)

/* Hint to KVM that vCPUs expect never preempted for an unlimited time */
#define CPUID_KVM_HINTS_REALTIME (1U << KVM_HINTS_REALTIME)

/* CLZERO instruction */
#define CPUID_8000_0008_EBX_CLZERO (1U << 0)
/* Always save/restore FP error pointers */
#define CPUID_8000_0008_EBX_XSAVEERPTR (1U << 2)
/* Write back and do not invalidate cache */
#define CPUID_8000_0008_EBX_WBNOINVD (1U << 9)
/* Indirect Branch Prediction Barrier */
#define CPUID_8000_0008_EBX_IBPB (1U << 12)
/* Indirect Branch Restricted Speculation */
#define CPUID_8000_0008_EBX_IBRS (1U << 14)
/* Single Thread Indirect Branch Predictors */
#define CPUID_8000_0008_EBX_STIBP (1U << 15)
/* STIBP mode has enhanced performance and may be left always on */
#define CPUID_8000_0008_EBX_STIBP_ALWAYS_ON (1U << 17)
/* Speculative Store Bypass Disable */
#define CPUID_8000_0008_EBX_AMD_SSBD (1U << 24)
/* Paravirtualized Speculative Store Bypass Disable MSR */
#define CPUID_8000_0008_EBX_VIRT_SSBD (1U << 25)
/* Predictive Store Forwarding Disable */
#define CPUID_8000_0008_EBX_AMD_PSFD (1U << 28)

/* Processor ignores nested data breakpoints */
#define CPUID_8000_0021_EAX_NO_NESTED_DATA_BP (1U << 0)
/* WRMSR to FS_BASE, GS_BASE, or KERNEL_GS_BASE is non-serializing */
#define CPUID_8000_0021_EAX_FS_GS_BASE_NS (1U << 1)
/* LFENCE is always serializing */
#define CPUID_8000_0021_EAX_LFENCE_ALWAYS_SERIALIZING (1U << 2)
/* Memory form of VERW mitigates TSA */
#define CPUID_8000_0021_EAX_VERW_CLEAR (1U << 5)
/* Null Selector Clears Base */
#define CPUID_8000_0021_EAX_NULL_SEL_CLR_BASE (1U << 6)
/* Automatic IBRS */
#define CPUID_8000_0021_EAX_AUTO_IBRS (1U << 8)
/* Indicates support for IC prefetch */
#define CPUID_8000_0021_EAX_PREFETCHI (1U << 20)
/* Enhanced Return Address Predictor Scurity */
#define CPUID_8000_0021_EAX_ERAPS (1U << 24)
/* Selective Branch Predictor Barrier */
#define CPUID_8000_0021_EAX_SBPB (1U << 27)
/* IBPB includes branch type prediction flushing */
#define CPUID_8000_0021_EAX_IBPB_BRTYPE (1U << 28)
/* Not vulnerable to Speculative Return Stack Overflow */
#define CPUID_8000_0021_EAX_SRSO_NO (1U << 29)
/* Not vulnerable to SRSO at the user-kernel boundary */
#define CPUID_8000_0021_EAX_SRSO_USER_KERNEL_NO (1U << 30)

/*
 * Return Address Predictor size. RapSize x 8 is the minimum number of
 * CALL instructions software needs to execute to flush the RAP.
 */
#define CPUID_8000_0021_EBX_RAPSIZE (8U << 16)

/* CPU is not vulnerable TSA SA-SQ attack */
#define CPUID_8000_0021_ECX_TSA_SQ_NO (1U << 1)
/* CPU is not vulnerable TSA SA-L1 attack */
#define CPUID_8000_0021_ECX_TSA_L1_NO (1U << 2)

/* Performance Monitoring Version 2 */
#define CPUID_8000_0022_EAX_PERFMON_V2 (1U << 0)

#define CPUID_XSAVE_XSAVEOPT (1U << 0)
#define CPUID_XSAVE_XSAVEC   (1U << 1)
#define CPUID_XSAVE_XGETBV1  (1U << 2)
#define CPUID_XSAVE_XSAVES   (1U << 3)
#define CPUID_XSAVE_XFD      (1U << 4)

#define CPUID_6_EAX_ARAT (1U << 2)

/* CPUID[0x80000007].EDX flags: */
#define CPUID_APM_INVTSC (1U << 8)

/* "rng" RNG present (xstore) */
#define CPUID_C000_0001_EDX_XSTORE (1U << 2)
/* "rng_en" RNG enabled */
#define CPUID_C000_0001_EDX_XSTORE_EN (1U << 3)
/* "ace" on-CPU crypto (xcrypt) */
#define CPUID_C000_0001_EDX_XCRYPT (1U << 6)
/* "ace_en" on-CPU crypto enabled */
#define CPUID_C000_0001_EDX_XCRYPT_EN (1U << 7)
/* Advanced Cryptography Engine v2 */
#define CPUID_C000_0001_EDX_ACE2 (1U << 8)
/* ACE v2 enabled */
#define CPUID_C000_0001_EDX_ACE2_EN (1U << 9)
/* PadLock Hash Engine */
#define CPUID_C000_0001_EDX_PHE (1U << 10)
/* PHE enabled */
#define CPUID_C000_0001_EDX_PHE_EN (1U << 11)
/* PadLock Montgomery Multiplier */
#define CPUID_C000_0001_EDX_PMM (1U << 12)
/* PMM enabled */
#define CPUID_C000_0001_EDX_PMM_EN (1U << 13)

#define CPUID_VENDOR_SZ   12
#define CPUID_MODEL_ID_SZ 48

#define CPUID_VENDOR_INTEL_1 0x756e6547 /* "Genu" */
#define CPUID_VENDOR_INTEL_2 0x49656e69 /* "ineI" */
#define CPUID_VENDOR_INTEL_3 0x6c65746e /* "ntel" */
#define CPUID_VENDOR_INTEL   "GenuineIntel"

#define CPUID_VENDOR_AMD_1 0x68747541 /* "Auth" */
#define CPUID_VENDOR_AMD_2 0x69746e65 /* "enti" */
#define CPUID_VENDOR_AMD_3 0x444d4163 /* "cAMD" */
#define CPUID_VENDOR_AMD   "AuthenticAMD"

#define CPUID_VENDOR_ZHAOXIN1_1 0x746E6543 /* "Cent" */
#define CPUID_VENDOR_ZHAOXIN1_2 0x48727561 /* "aurH" */
#define CPUID_VENDOR_ZHAOXIN1_3 0x736C7561 /* "auls" */

#define CPUID_VENDOR_ZHAOXIN2_1 0x68532020 /* "  Sh" */
#define CPUID_VENDOR_ZHAOXIN2_2 0x68676E61 /* "angh" */
#define CPUID_VENDOR_ZHAOXIN2_3 0x20206961 /* "ai  " */

#define CPUID_VENDOR_ZHAOXIN1 "CentaurHauls"
#define CPUID_VENDOR_ZHAOXIN2 "  Shanghai  "

#define CPUID_VENDOR_HYGON "HygonGenuine"

#define IS_INTEL_CPU(env)                                                                            \
    ((env)->cpuid_vendor1 == CPUID_VENDOR_INTEL_1 && (env)->cpuid_vendor2 == CPUID_VENDOR_INTEL_2 && \
     (env)->cpuid_vendor3 == CPUID_VENDOR_INTEL_3)
#define IS_AMD_CPU(env)                                                                          \
    ((env)->cpuid_vendor1 == CPUID_VENDOR_AMD_1 && (env)->cpuid_vendor2 == CPUID_VENDOR_AMD_2 && \
     (env)->cpuid_vendor3 == CPUID_VENDOR_AMD_3)
#define IS_ZHAOXIN1_CPU(env)                                                                               \
    ((env)->cpuid_vendor1 == CPUID_VENDOR_ZHAOXIN1_1 && (env)->cpuid_vendor2 == CPUID_VENDOR_ZHAOXIN1_2 && \
     (env)->cpuid_vendor3 == CPUID_VENDOR_ZHAOXIN1_3)
#define IS_ZHAOXIN2_CPU(env)                                                                               \
    ((env)->cpuid_vendor1 == CPUID_VENDOR_ZHAOXIN2_1 && (env)->cpuid_vendor2 == CPUID_VENDOR_ZHAOXIN2_2 && \
     (env)->cpuid_vendor3 == CPUID_VENDOR_ZHAOXIN2_3)
#define IS_ZHAOXIN_CPU(env) (IS_ZHAOXIN1_CPU(env) || IS_ZHAOXIN2_CPU(env))

#define CPUID_MWAIT_IBE (1U << 1) /* Interrupts can exit capability */
#define CPUID_MWAIT_EMX (1U << 0) /* enumeration supported */

/* CPUID[0xB].ECX level types */
#define CPUID_B_ECX_TOPO_LEVEL_INVALID 0
#define CPUID_B_ECX_TOPO_LEVEL_SMT     1
#define CPUID_B_ECX_TOPO_LEVEL_CORE    2

/* COUID[0x1F].ECX level types */
#define CPUID_1F_ECX_TOPO_LEVEL_INVALID CPUID_B_ECX_TOPO_LEVEL_INVALID
#define CPUID_1F_ECX_TOPO_LEVEL_SMT     CPUID_B_ECX_TOPO_LEVEL_SMT
#define CPUID_1F_ECX_TOPO_LEVEL_CORE    CPUID_B_ECX_TOPO_LEVEL_CORE
#define CPUID_1F_ECX_TOPO_LEVEL_MODULE  3
#define CPUID_1F_ECX_TOPO_LEVEL_DIE     5

/* MSR Feature Bits */
#define MSR_ARCH_CAP_RDCL_NO            (1U << 0)
#define MSR_ARCH_CAP_IBRS_ALL           (1U << 1)
#define MSR_ARCH_CAP_RSBA               (1U << 2)
#define MSR_ARCH_CAP_SKIP_L1DFL_VMENTRY (1U << 3)
#define MSR_ARCH_CAP_SSB_NO             (1U << 4)
#define MSR_ARCH_CAP_MDS_NO             (1U << 5)
#define MSR_ARCH_CAP_PSCHANGE_MC_NO     (1U << 6)
#define MSR_ARCH_CAP_TSX_CTRL_MSR       (1U << 7)
#define MSR_ARCH_CAP_TAA_NO             (1U << 8)
#define MSR_ARCH_CAP_SBDR_SSDP_NO       (1U << 13)
#define MSR_ARCH_CAP_FBSDP_NO           (1U << 14)
#define MSR_ARCH_CAP_PSDP_NO            (1U << 15)
#define MSR_ARCH_CAP_FB_CLEAR           (1U << 17)
#define MSR_ARCH_CAP_BHI_NO             (1U << 20)
#define MSR_ARCH_CAP_PBRSB_NO           (1U << 24)
#define MSR_ARCH_CAP_GDS_NO             (1U << 26)
#define MSR_ARCH_CAP_RFDS_NO            (1U << 27)
#define MSR_ARCH_CAP_ITS_NO             (1U << 62)

#define MSR_CORE_CAP_SPLIT_LOCK_DETECT (1U << 5)

/* VMX MSR features */
#define MSR_VMX_BASIC_VMCS_REVISION_MASK     0x7FFFFFFFull
#define MSR_VMX_BASIC_VMXON_REGION_SIZE_MASK (0x00001FFFull << 32)
#define MSR_VMX_BASIC_VMCS_MEM_TYPE_MASK     (0x003C0000ull << 32)
#define MSR_VMX_BASIC_DUAL_MONITOR           (1ULL << 49)
#define MSR_VMX_BASIC_INS_OUTS               (1ULL << 54)
#define MSR_VMX_BASIC_TRUE_CTLS              (1ULL << 55)
#define MSR_VMX_BASIC_ANY_ERRCODE            (1ULL << 56)
#define MSR_VMX_BASIC_NESTED_EXCEPTION       (1ULL << 58)

#define MSR_VMX_MISC_PREEMPTION_TIMER_SHIFT_MASK 0x1Full
#define MSR_VMX_MISC_STORE_LMA                   (1ULL << 5)
#define MSR_VMX_MISC_ACTIVITY_HLT                (1ULL << 6)
#define MSR_VMX_MISC_ACTIVITY_SHUTDOWN           (1ULL << 7)
#define MSR_VMX_MISC_ACTIVITY_WAIT_SIPI          (1ULL << 8)
#define MSR_VMX_MISC_MAX_MSR_LIST_SIZE_MASK      0x0E000000ull
#define MSR_VMX_MISC_VMWRITE_VMEXIT              (1ULL << 29)
#define MSR_VMX_MISC_ZERO_LEN_INJECT             (1ULL << 30)

#define MSR_VMX_EPT_EXECONLY                         (1ULL << 0)
#define MSR_VMX_EPT_PAGE_WALK_LENGTH_4               (1ULL << 6)
#define MSR_VMX_EPT_PAGE_WALK_LENGTH_5               (1ULL << 7)
#define MSR_VMX_EPT_UC                               (1ULL << 8)
#define MSR_VMX_EPT_WB                               (1ULL << 14)
#define MSR_VMX_EPT_2MB                              (1ULL << 16)
#define MSR_VMX_EPT_1GB                              (1ULL << 17)
#define MSR_VMX_EPT_INVEPT                           (1ULL << 20)
#define MSR_VMX_EPT_AD_BITS                          (1ULL << 21)
#define MSR_VMX_EPT_ADVANCED_VMEXIT_INFO             (1ULL << 22)
#define MSR_VMX_EPT_INVEPT_SINGLE_CONTEXT            (1ULL << 25)
#define MSR_VMX_EPT_INVEPT_ALL_CONTEXT               (1ULL << 26)
#define MSR_VMX_EPT_INVVPID                          (1ULL << 32)
#define MSR_VMX_EPT_INVVPID_SINGLE_ADDR              (1ULL << 40)
#define MSR_VMX_EPT_INVVPID_SINGLE_CONTEXT           (1ULL << 41)
#define MSR_VMX_EPT_INVVPID_ALL_CONTEXT              (1ULL << 42)
#define MSR_VMX_EPT_INVVPID_SINGLE_CONTEXT_NOGLOBALS (1ULL << 43)

#define MSR_VMX_VMFUNC_EPT_SWITCHING (1ULL << 0)

/* VMX controls */
#define VMX_CPU_BASED_VIRTUAL_INTR_PENDING        0x00000004
#define VMX_CPU_BASED_USE_TSC_OFFSETING           0x00000008
#define VMX_CPU_BASED_HLT_EXITING                 0x00000080
#define VMX_CPU_BASED_INVLPG_EXITING              0x00000200
#define VMX_CPU_BASED_MWAIT_EXITING               0x00000400
#define VMX_CPU_BASED_RDPMC_EXITING               0x00000800
#define VMX_CPU_BASED_RDTSC_EXITING               0x00001000
#define VMX_CPU_BASED_CR3_LOAD_EXITING            0x00008000
#define VMX_CPU_BASED_CR3_STORE_EXITING           0x00010000
#define VMX_CPU_BASED_CR8_LOAD_EXITING            0x00080000
#define VMX_CPU_BASED_CR8_STORE_EXITING           0x00100000
#define VMX_CPU_BASED_TPR_SHADOW                  0x00200000
#define VMX_CPU_BASED_VIRTUAL_NMI_PENDING         0x00400000
#define VMX_CPU_BASED_MOV_DR_EXITING              0x00800000
#define VMX_CPU_BASED_UNCOND_IO_EXITING           0x01000000
#define VMX_CPU_BASED_USE_IO_BITMAPS              0x02000000
#define VMX_CPU_BASED_MONITOR_TRAP_FLAG           0x08000000
#define VMX_CPU_BASED_USE_MSR_BITMAPS             0x10000000
#define VMX_CPU_BASED_MONITOR_EXITING             0x20000000
#define VMX_CPU_BASED_PAUSE_EXITING               0x40000000
#define VMX_CPU_BASED_ACTIVATE_SECONDARY_CONTROLS 0x80000000

#define VMX_SECONDARY_EXEC_VIRTUALIZE_APIC_ACCESSES 0x00000001
#define VMX_SECONDARY_EXEC_ENABLE_EPT               0x00000002
#define VMX_SECONDARY_EXEC_DESC                     0x00000004
#define VMX_SECONDARY_EXEC_RDTSCP                   0x00000008
#define VMX_SECONDARY_EXEC_VIRTUALIZE_X2APIC_MODE   0x00000010
#define VMX_SECONDARY_EXEC_ENABLE_VPID              0x00000020
#define VMX_SECONDARY_EXEC_WBINVD_EXITING           0x00000040
#define VMX_SECONDARY_EXEC_UNRESTRICTED_GUEST       0x00000080
#define VMX_SECONDARY_EXEC_APIC_REGISTER_VIRT       0x00000100
#define VMX_SECONDARY_EXEC_VIRTUAL_INTR_DELIVERY    0x00000200
#define VMX_SECONDARY_EXEC_PAUSE_LOOP_EXITING       0x00000400
#define VMX_SECONDARY_EXEC_RDRAND_EXITING           0x00000800
#define VMX_SECONDARY_EXEC_ENABLE_INVPCID           0x00001000
#define VMX_SECONDARY_EXEC_ENABLE_VMFUNC            0x00002000
#define VMX_SECONDARY_EXEC_SHADOW_VMCS              0x00004000
#define VMX_SECONDARY_EXEC_ENCLS_EXITING            0x00008000
#define VMX_SECONDARY_EXEC_RDSEED_EXITING           0x00010000
#define VMX_SECONDARY_EXEC_ENABLE_PML               0x00020000
#define VMX_SECONDARY_EXEC_XSAVES                   0x00100000
#define VMX_SECONDARY_EXEC_MODE_BASED_EPT_EXEC      0x00400000
#define VMX_SECONDARY_EXEC_TSC_SCALING              0x02000000
#define VMX_SECONDARY_EXEC_ENABLE_USER_WAIT_PAUSE   0x04000000

#define VMX_PIN_BASED_EXT_INTR_MASK        0x00000001
#define VMX_PIN_BASED_NMI_EXITING          0x00000008
#define VMX_PIN_BASED_VIRTUAL_NMIS         0x00000020
#define VMX_PIN_BASED_VMX_PREEMPTION_TIMER 0x00000040
#define VMX_PIN_BASED_POSTED_INTR          0x00000080

#define VMX_VM_EXIT_SAVE_DEBUG_CONTROLS         0x00000004
#define VMX_VM_EXIT_HOST_ADDR_SPACE_SIZE        0x00000200
#define VMX_VM_EXIT_LOAD_IA32_PERF_GLOBAL_CTRL  0x00001000
#define VMX_VM_EXIT_ACK_INTR_ON_EXIT            0x00008000
#define VMX_VM_EXIT_SAVE_IA32_PAT               0x00040000
#define VMX_VM_EXIT_LOAD_IA32_PAT               0x00080000
#define VMX_VM_EXIT_SAVE_IA32_EFER              0x00100000
#define VMX_VM_EXIT_LOAD_IA32_EFER              0x00200000
#define VMX_VM_EXIT_SAVE_VMX_PREEMPTION_TIMER   0x00400000
#define VMX_VM_EXIT_CLEAR_BNDCFGS               0x00800000
#define VMX_VM_EXIT_PT_CONCEAL_PIP              0x01000000
#define VMX_VM_EXIT_CLEAR_IA32_RTIT_CTL         0x02000000
#define VMX_VM_EXIT_SAVE_CET                    0x10000000
#define VMX_VM_EXIT_LOAD_IA32_PKRS              0x20000000
#define VMX_VM_EXIT_ACTIVATE_SECONDARY_CONTROLS 0x80000000

#define VMX_VM_ENTRY_LOAD_DEBUG_CONTROLS        0x00000004
#define VMX_VM_ENTRY_IA32E_MODE                 0x00000200
#define VMX_VM_ENTRY_SMM                        0x00000400
#define VMX_VM_ENTRY_DEACT_DUAL_MONITOR         0x00000800
#define VMX_VM_ENTRY_LOAD_IA32_PERF_GLOBAL_CTRL 0x00002000
#define VMX_VM_ENTRY_LOAD_IA32_PAT              0x00004000
#define VMX_VM_ENTRY_LOAD_IA32_EFER             0x00008000
#define VMX_VM_ENTRY_LOAD_BNDCFGS               0x00010000
#define VMX_VM_ENTRY_PT_CONCEAL_PIP             0x00020000
#define VMX_VM_ENTRY_LOAD_IA32_RTIT_CTL         0x00040000
#define VMX_VM_ENTRY_LOAD_CET                   0x00100000
#define VMX_VM_ENTRY_LOAD_IA32_PKRS             0x00400000
#define VMX_VM_ENTRY_LOAD_IA32_FRED             0x00800000

/* Supported Hyper-V Enlightenments */
#define HYPERV_FEAT_RELAXED         0
#define HYPERV_FEAT_VAPIC           1
#define HYPERV_FEAT_TIME            2
#define HYPERV_FEAT_CRASH           3
#define HYPERV_FEAT_RESET           4
#define HYPERV_FEAT_VPINDEX         5
#define HYPERV_FEAT_RUNTIME         6
#define HYPERV_FEAT_SYNIC           7
#define HYPERV_FEAT_STIMER          8
#define HYPERV_FEAT_FREQUENCIES     9
#define HYPERV_FEAT_REENLIGHTENMENT 10
#define HYPERV_FEAT_TLBFLUSH        11
#define HYPERV_FEAT_EVMCS           12
#define HYPERV_FEAT_IPI             13
#define HYPERV_FEAT_STIMER_DIRECT   14
#define HYPERV_FEAT_AVIC            15
#define HYPERV_FEAT_SYNDBG          16
#define HYPERV_FEAT_MSR_BITMAP      17
#define HYPERV_FEAT_XMM_INPUT       18
#define HYPERV_FEAT_TLBFLUSH_EXT    19
#define HYPERV_FEAT_TLBFLUSH_DIRECT 20

#ifndef HYPERV_SPINLOCK_NEVER_NOTIFY
#define HYPERV_SPINLOCK_NEVER_NOTIFY 0xFFFFFFFF
#endif

#define EXCP00_DIVZ  0
#define EXCP01_DB    1
#define EXCP02_NMI   2
#define EXCP03_INT3  3
#define EXCP04_INTO  4
#define EXCP05_BOUND 5
#define EXCP06_ILLOP 6
#define EXCP07_PREX  7
#define EXCP08_DBLE  8
#define EXCP09_XERR  9
#define EXCP0A_TSS   10
#define EXCP0B_NOSEG 11
#define EXCP0C_STACK 12
#define EXCP0D_GPF   13
#define EXCP0E_PAGE  14
#define EXCP10_COPR  16
#define EXCP11_ALGN  17
#define EXCP12_MCHK  18

#define EXCP_VMEXIT   0x100 /* only for system emulation */
#define EXCP_SYSCALL  0x101 /* only for user emulation */
#define EXCP_VSYSCALL 0x102 /* only for user emulation */

/* i386-specific interrupt pending bits.  */
#define CPU_INTERRUPT_POLL CPU_INTERRUPT_TGT_EXT_1
#define CPU_INTERRUPT_SMI  CPU_INTERRUPT_TGT_EXT_2
#define CPU_INTERRUPT_NMI  CPU_INTERRUPT_TGT_EXT_3
#define CPU_INTERRUPT_MCE  CPU_INTERRUPT_TGT_EXT_4
#define CPU_INTERRUPT_VIRQ CPU_INTERRUPT_TGT_INT_0
#define CPU_INTERRUPT_SIPI CPU_INTERRUPT_TGT_INT_1
#define CPU_INTERRUPT_TPR  CPU_INTERRUPT_TGT_INT_2

/* Use a clearer name for this.  */
#define CPU_INTERRUPT_INIT CPU_INTERRUPT_RESET

#define CC_OP_HAS_EFLAGS(op) ((op) >= CC_OP_EFLAGS && (op) <= CC_OP_ADCOX)

/* Instead of computing the condition codes after each x86 instruction,
 * QEMU just stores one operand (called CC_SRC), the result
 * (called CC_DST) and the type of operation (called CC_OP). When the
 * condition codes are needed, the condition codes can be calculated
 * using this information. Condition codes are not generated if they
 * are only needed for conditional branches.
 */
typedef enum {
    CC_OP_EFLAGS = 0, /* all cc are explicitly computed, CC_SRC = flags */
    CC_OP_ADCX = 1,   /* CC_DST = C, CC_SRC = rest.  */
    CC_OP_ADOX = 2,   /* CC_SRC2 = O, CC_SRC = rest.  */
    CC_OP_ADCOX = 3,  /* CC_DST = C, CC_SRC2 = O, CC_SRC = rest.  */

/* Low 2 bits = MemOp constant for the size */
#define CC_OP_FIRST_BWLQ CC_OP_MULB
    CC_OP_MULB = 4, /* modify all flags, C, O = (CC_SRC != 0) */
    CC_OP_MULW,
    CC_OP_MULL,
    CC_OP_MULQ,

    CC_OP_ADDB, /* modify all flags, CC_DST = res, CC_SRC = src1 */
    CC_OP_ADDW,
    CC_OP_ADDL,
    CC_OP_ADDQ,

    CC_OP_ADCB, /* modify all flags, CC_DST = res, CC_SRC = src1 */
    CC_OP_ADCW,
    CC_OP_ADCL,
    CC_OP_ADCQ,

    CC_OP_SUBB, /* modify all flags, CC_DST = res, CC_SRC = src1 */
    CC_OP_SUBW,
    CC_OP_SUBL,
    CC_OP_SUBQ,

    CC_OP_SBBB, /* modify all flags, CC_DST = res, CC_SRC = src1 */
    CC_OP_SBBW,
    CC_OP_SBBL,
    CC_OP_SBBQ,

    CC_OP_LOGICB, /* modify all flags, CC_DST = res */
    CC_OP_LOGICW,
    CC_OP_LOGICL,
    CC_OP_LOGICQ,

    CC_OP_INCB, /* modify all flags except, CC_DST = res, CC_SRC = C */
    CC_OP_INCW,
    CC_OP_INCL,
    CC_OP_INCQ,

    CC_OP_DECB, /* modify all flags except, CC_DST = res, CC_SRC = C  */
    CC_OP_DECW,
    CC_OP_DECL,
    CC_OP_DECQ,

    CC_OP_SHLB, /* modify all flags, CC_DST = res, CC_SRC.msb = C */
    CC_OP_SHLW,
    CC_OP_SHLL,
    CC_OP_SHLQ,

    CC_OP_SARB, /* modify all flags, CC_DST = res, CC_SRC.lsb = C */
    CC_OP_SARW,
    CC_OP_SARL,
    CC_OP_SARQ,

    CC_OP_BMILGB, /* P,Z,S via CC_DST, C = SRC==0; A=O=0 */
    CC_OP_BMILGW,
    CC_OP_BMILGL,
    CC_OP_BMILGQ,

    CC_OP_BLSIB, /* P,Z,S via CC_DST, C = SRC!=0; A=O=0 */
    CC_OP_BLSIW,
    CC_OP_BLSIL,
    CC_OP_BLSIQ,

    /*
     * Note that only CC_OP_POPCNT (i.e. the one with MO_TL size)
     * is used or implemented, because the translation needs
     * to zero-extend CC_DST anyway.
     */
    CC_OP_POPCNTB__, /* Z via CC_DST, all other flags clear.  */
    CC_OP_POPCNTW__,
    CC_OP_POPCNTL__,
    CC_OP_POPCNTQ__,
    CC_OP_POPCNT = sizeof(target_ulong) == 8 ? CC_OP_POPCNTQ__ : CC_OP_POPCNTL__,

    /*
     * Note that only CC_OP_SBB_SELF (i.e. the one with MO_TL size)
     * is used or implemented, because the translator sign-extends
     * the -1 or 0 value that is written in CC_DST.
     */
    CC_OP_SBB_SELFB__, /* S/Z/C/A via CC_DST, O clear, P set.  */
    CC_OP_SBB_SELFW__,
    CC_OP_SBB_SELFL__,
    CC_OP_SBB_SELFQ__,
    CC_OP_SBB_SELF = sizeof(target_ulong) == 8 ? CC_OP_SBB_SELFQ__ : CC_OP_SBB_SELFL__,
#define CC_OP_LAST_BWLQ CC_OP_SBB_SELFQ__

    CC_OP_DYNAMIC, /* must use dynamic code to get cc_op */
} CCOp;

/* See X86DecodedInsn.cc_op, using int8_t. */
QEMU_BUILD_BUG_ON(CC_OP_DYNAMIC > INT8_MAX);

static inline MemOp cc_op_size(CCOp op) {
    MemOp size = (MemOp) (op & 3); /* S2E: C++ needs the cast */

    QEMU_BUILD_BUG_ON(CC_OP_FIRST_BWLQ & 3);
    assert(op >= CC_OP_FIRST_BWLQ && op <= CC_OP_LAST_BWLQ);
    assert(size <= MO_TL);

    return size;
}

#ifdef __cplusplus
}
#endif

#endif
