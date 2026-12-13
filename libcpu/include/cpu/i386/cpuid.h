/// Copyright (C) 2019  Cyberhaven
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
/// The feature words of CPUX86State, the CPUID feature bits, and the list of
/// built-in CPU models.

#ifndef LIBCPU_i386_CPUID
#define LIBCPU_i386_CPUID

#include <inttypes.h>
#include <stdio.h>
#include <tcg/utils/log.h>

#ifdef __cplusplus
extern "C" {
#endif

// clang-format off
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
    FEAT_SGX_12_0_EAX,  /* CPUID[EAX=0x12,ECX=0].EAX (SGX) */
    FEAT_SGX_12_0_EBX,  /* CPUID[EAX=0x12,ECX=0].EBX (SGX MISCSELECT[31:0]) */
    FEAT_SGX_12_1_EAX,  /* CPUID[EAX=0x12,ECX=1].EAX (SGX ATTRIBUTES[31:0]) */
    FEAT_XSAVE_XSS_LO,     /* CPUID[EAX=0xd,ECX=1].ECX */
    FEAT_XSAVE_XSS_HI,     /* CPUID[EAX=0xd,ECX=1].EDX */
    FEAT_7_1_ECX,       /* CPUID[EAX=7,ECX=1].ECX */
    FEAT_7_1_EDX,       /* CPUID[EAX=7,ECX=1].EDX */
    FEAT_7_2_EDX,       /* CPUID[EAX=7,ECX=2].EDX */
    FEAT_24_0_EBX,      /* CPUID[EAX=0x24,ECX=0].EBX */
    FEAT_29_0_EBX,      /* CPUID[EAX=0x29,ECX=0].EBX */
    FEAT_1E_1_EAX,      /* CPUID[EAX=0x1E,ECX=1].EAX */
    FEAT_24_1_ECX,      /* CPUID[EAX=0x24,ECX=0].ECX */
    FEATURE_WORDS,
} FeatureWord;
// clang-format on

typedef uint64_t FeatureWordArray[FEATURE_WORDS];

/// Links the built-in CPU models of cpuid.c into the list that
/// cpu_x86_register() searches. Call it once before cpu_x86_register().
void x86_cpudef_setup(void);

void x86_cpu_list(FILE *f, fprintf_function cpu_fprintf, const char *optarg);

/* cpuid_features bits */
static const uint32_t CPUID_FP87 = (1 << 0);
static const uint32_t CPUID_VME = (1 << 1);
static const uint32_t CPUID_DE = (1 << 2);
static const uint32_t CPUID_PSE = (1 << 3);
static const uint32_t CPUID_TSC = (1 << 4);
static const uint32_t CPUID_MSR = (1 << 5);
static const uint32_t CPUID_PAE = (1 << 6);
static const uint32_t CPUID_MCE = (1 << 7);
static const uint32_t CPUID_CX8 = (1 << 8);
static const uint32_t CPUID_APIC = (1 << 9);
static const uint32_t CPUID_SEP = (1 << 11); /* sysenter/sysexit */
static const uint32_t CPUID_MTRR = (1 << 12);
static const uint32_t CPUID_PGE = (1 << 13);
static const uint32_t CPUID_MCA = (1 << 14);
static const uint32_t CPUID_CMOV = (1 << 15);
static const uint32_t CPUID_PAT = (1 << 16);
static const uint32_t CPUID_PSE36 = (1 << 17);
static const uint32_t CPUID_PN = (1 << 18);
static const uint32_t CPUID_CLFLUSH = (1 << 19);
static const uint32_t CPUID_DTS = (1 << 21);
static const uint32_t CPUID_ACPI = (1 << 22);
static const uint32_t CPUID_MMX = (1 << 23);
static const uint32_t CPUID_FXSR = (1 << 24);
static const uint32_t CPUID_SSE = (1 << 25);
static const uint32_t CPUID_SSE2 = (1 << 26);
static const uint32_t CPUID_SS = (1 << 27);
static const uint32_t CPUID_HT = (1 << 28);
static const uint32_t CPUID_TM = (1 << 29);
static const uint32_t CPUID_IA64 = (1 << 30);
static const uint32_t CPUID_PBE = (1 << 31);

static const uint32_t CPUID_EXT_SSE3 = (1 << 0);
static const uint32_t CPUID_EXT_DTES64 = (1 << 2);
static const uint32_t CPUID_EXT_MONITOR = (1 << 3);
static const uint32_t CPUID_EXT_DSCPL = (1 << 4);
static const uint32_t CPUID_EXT_VMX = (1 << 5);
static const uint32_t CPUID_EXT_SMX = (1 << 6);
static const uint32_t CPUID_EXT_EST = (1 << 7);
static const uint32_t CPUID_EXT_TM2 = (1 << 8);
static const uint32_t CPUID_EXT_SSSE3 = (1 << 9);
static const uint32_t CPUID_EXT_CID = (1 << 10);
static const uint32_t CPUID_EXT_CX16 = (1 << 13);
static const uint32_t CPUID_EXT_XTPR = (1 << 14);
static const uint32_t CPUID_EXT_PDCM = (1 << 15);
static const uint32_t CPUID_EXT_S2E = (1 << 16);
static const uint32_t CPUID_EXT_DCA = (1 << 18);
static const uint32_t CPUID_EXT_SSE41 = (1 << 19);
static const uint32_t CPUID_EXT_SSE42 = (1 << 20);
static const uint32_t CPUID_EXT_X2APIC = (1 << 21);
static const uint32_t CPUID_EXT_MOVBE = (1 << 22);
static const uint32_t CPUID_EXT_POPCNT = (1 << 23);
static const uint32_t CPUID_EXT_XSAVE = (1 << 26);
static const uint32_t CPUID_EXT_OSXSAVE = (1 << 27);
static const uint32_t CPUID_EXT_HYPERVISOR = (1 << 31);

static const uint32_t CPUID_EXT2_SYSCALL = (1 << 11);
static const uint32_t CPUID_EXT2_MP = (1 << 19);
static const uint32_t CPUID_EXT2_NX = (1 << 20);
static const uint32_t CPUID_EXT2_MMXEXT = (1 << 22);
static const uint32_t CPUID_EXT2_FFXSR = (1 << 25);
static const uint32_t CPUID_EXT2_PDPE1GB = (1 << 26);
static const uint32_t CPUID_EXT2_RDTSCP = (1 << 27);
static const uint32_t CPUID_EXT2_LM = (1 << 29);
static const uint32_t CPUID_EXT2_3DNOWEXT = (1 << 30);
static const uint32_t CPUID_EXT2_3DNOW = (1 << 31);

static const uint32_t CPUID_EXT3_LAHF_LM = (1 << 0);
static const uint32_t CPUID_EXT3_CMP_LEG = (1 << 1);
static const uint32_t CPUID_EXT3_SVM = (1 << 2);
static const uint32_t CPUID_EXT3_EXTAPIC = (1 << 3);
static const uint32_t CPUID_EXT3_CR8LEG = (1 << 4);
static const uint32_t CPUID_EXT3_ABM = (1 << 5);
static const uint32_t CPUID_EXT3_SSE4A = (1 << 6);
static const uint32_t CPUID_EXT3_MISALIGNSSE = (1 << 7);
static const uint32_t CPUID_EXT3_3DNOWPREFETCH = (1 << 8);
static const uint32_t CPUID_EXT3_OSVW = (1 << 9);
static const uint32_t CPUID_EXT3_IBS = (1 << 10);
static const uint32_t CPUID_EXT3_SKINIT = (1 << 12);

static const uint32_t CPUID_SVM_NPT = (1 << 0);
static const uint32_t CPUID_SVM_LBRV = (1 << 1);
static const uint32_t CPUID_SVM_SVMLOCK = (1 << 2);
static const uint32_t CPUID_SVM_NRIPSAVE = (1 << 3);
static const uint32_t CPUID_SVM_TSCSCALE = (1 << 4);
static const uint32_t CPUID_SVM_VMCBCLEAN = (1 << 5);
static const uint32_t CPUID_SVM_FLUSHASID = (1 << 6);
static const uint32_t CPUID_SVM_DECODEASSIST = (1 << 7);
static const uint32_t CPUID_SVM_PAUSEFILTER = (1 << 10);
static const uint32_t CPUID_SVM_PFTHRESHOLD = (1 << 12);

static const uint32_t CPUID_VENDOR_INTEL_1 = 0x756e6547; /* "Genu" */
static const uint32_t CPUID_VENDOR_INTEL_2 = 0x49656e69; /* "ineI" */
static const uint32_t CPUID_VENDOR_INTEL_3 = 0x6c65746e; /* "ntel" */

static const uint32_t CPUID_VENDOR_AMD_1 = 0x68747541; /* "Auth" */
static const uint32_t CPUID_VENDOR_AMD_2 = 0x69746e65; /* "enti" */
static const uint32_t CPUID_VENDOR_AMD_3 = 0x444d4163; /* "cAMD" */

static const uint32_t CPUID_VENDOR_VIA_1 = 0x746e6543; /* "Cent" */
static const uint32_t CPUID_VENDOR_VIA_2 = 0x48727561; /* "aurH" */
static const uint32_t CPUID_VENDOR_VIA_3 = 0x736c7561; /* "auls" */

static const uint32_t CPUID_MWAIT_IBE = (1 << 1); /* Interrupts can exit capability */
static const uint32_t CPUID_MWAIT_EMX = (1 << 0); /* enumeration supported */

#ifdef __cplusplus
}
#endif

#endif
