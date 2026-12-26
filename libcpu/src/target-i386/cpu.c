/*
 *  i386 CPUID, CPU class, definitions, models
 *
 *  Copyright (c) 2003 Fabrice Bellard
 *
 * This library is free software; you can redistribute it and/or
 * modify it under the terms of the GNU Lesser General Public
 * License as published by the Free Software Foundation; either
 * version 2.1 of the License, or (at your option) any later version.
 *
 * This library is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the GNU
 * Lesser General Public License for more details.
 *
 * You should have received a copy of the GNU Lesser General Public
 * License along with this library; if not, see <http://www.gnu.org/licenses/>.
 */

#include "cpu.h"
#include "exec/translation-block.h"
#include "exec/watchpoint.h"
#include "hvf/hvf-i386.h"
#include "hw/core/qdev-properties.h"
#include "hw/i386/topology.h"
#include "kvm/kvm_i386.h"
#include "kvm/tdx.h"
#include "qapi/error.h"
#include "qapi/qapi-visit-machine.h"
#include "qemu/cutils.h"
#include "qemu/error-report.h"
#include "qemu/hw-version.h"
#include "qemu/osdep.h"
#include "qemu/qemu-print.h"
#include "qemu/units.h"
#include "sev.h"
#include "standard-headers/asm-x86/kvm_para.h"
#include "system/hvf.h"
#include "system/mshv.h"
#include "system/whpx.h"
#include "tcg/helper-tcg.h"
#include "whpx/whpx-i386.h"
#ifndef CONFIG_USER_ONLY
#include "confidential-guest.h"
#include "hw/core/boards.h"
#include "hw/i386/sgx-epc.h"
#include "monitor/hmp.h"
#include "qapi/qapi-commands-machine.h"
#include "system/address-spaces.h"
#include "system/reset.h"
#endif
#include "system/qtest.h"
#include "tcg/tcg-cpu.h"

#include "cpu-internal.h"
#include "disas/capstone.h"

static void x86_cpu_realizefn(DeviceState *dev, Error **errp);
static void x86_cpu_get_supported_cpuid(uint32_t func, uint32_t index, uint32_t *eax, uint32_t *ebx, uint32_t *ecx,
                                        uint32_t *edx);

/* Helpers for building CPUID[2] descriptors: */

struct CPUID2CacheDescriptorInfo {
    enum CacheType type;
    int level;
    int size;
    int line_size;
    int associativity;
};

/*
 * Known CPUID 2 cache descriptors.
 * TLB, prefetch and sectored cache related descriptors are not included.
 * From Intel SDM Volume 2A, CPUID instruction
 */
struct CPUID2CacheDescriptorInfo cpuid2_cache_descriptors[] =
    {
        [0x06] =
            {
                .level = 1,
                .type = INSTRUCTION_CACHE,
                .size = 8 * KiB,
                .associativity = 4,
                .line_size = 32,
            },
        [0x08] =
            {
                .level = 1,
                .type = INSTRUCTION_CACHE,
                .size = 16 * KiB,
                .associativity = 4,
                .line_size = 32,
            },
        [0x09] =
            {
                .level = 1,
                .type = INSTRUCTION_CACHE,
                .size = 32 * KiB,
                .associativity = 4,
                .line_size = 64,
            },
        [0x0A] =
            {
                .level = 1,
                .type = DATA_CACHE,
                .size = 8 * KiB,
                .associativity = 2,
                .line_size = 32,
            },
        [0x0C] =
            {
                .level = 1,
                .type = DATA_CACHE,
                .size = 16 * KiB,
                .associativity = 4,
                .line_size = 32,
            },
        [0x0D] =
            {
                .level = 1,
                .type = DATA_CACHE,
                .size = 16 * KiB,
                .associativity = 4,
                .line_size = 64,
            },
        [0x0E] =
            {
                .level = 1,
                .type = DATA_CACHE,
                .size = 24 * KiB,
                .associativity = 6,
                .line_size = 64,
            },
        [0x1D] =
            {
                .level = 2,
                .type = UNIFIED_CACHE,
                .size = 128 * KiB,
                .associativity = 2,
                .line_size = 64,
            },
        [0x21] =
            {
                .level = 2,
                .type = UNIFIED_CACHE,
                .size = 256 * KiB,
                .associativity = 8,
                .line_size = 64,
            },
        /*
         * lines per sector is not supported cpuid2_cache_descriptor(),
         * so descriptors 0x22, 0x23 are not included
         */
        [0x24] =
            {
                .level = 2,
                .type = UNIFIED_CACHE,
                .size = 1 * MiB,
                .associativity = 16,
                .line_size = 64,
            },
        /*
         * lines per sector is not supported cpuid2_cache_descriptor(),
         * so descriptors 0x25, 0x29 are not included
         */
        [0x2C] =
            {
                .level = 1,
                .type = DATA_CACHE,
                .size = 32 * KiB,
                .associativity = 8,
                .line_size = 64,
            },
        [0x30] =
            {
                .level = 1,
                .type = INSTRUCTION_CACHE,
                .size = 32 * KiB,
                .associativity = 8,
                .line_size = 64,
            },
        /*
         * Newer Intel CPUs (having the cores without L3, e.g., Intel MTL, ARL)
         * use CPUID 0x4 leaf to describe cache topology, by encoding CPUID 0x2
         * leaf with 0xFF. For older CPUs (without 0x4 leaf), it's also valid
         * to just ignore L3's code if there's no L3.
         *
         * This already covers all the cases in QEMU, so code 0x40 is not
         * included.
         */
        [0x41] =
            {
                .level = 2,
                .type = UNIFIED_CACHE,
                .size = 128 * KiB,
                .associativity = 4,
                .line_size = 32,
            },
        [0x42] =
            {
                .level = 2,
                .type = UNIFIED_CACHE,
                .size = 256 * KiB,
                .associativity = 4,
                .line_size = 32,
            },
        [0x43] =
            {
                .level = 2,
                .type = UNIFIED_CACHE,
                .size = 512 * KiB,
                .associativity = 4,
                .line_size = 32,
            },
        [0x44] =
            {
                .level = 2,
                .type = UNIFIED_CACHE,
                .size = 1 * MiB,
                .associativity = 4,
                .line_size = 32,
            },
        [0x45] =
            {
                .level = 2,
                .type = UNIFIED_CACHE,
                .size = 2 * MiB,
                .associativity = 4,
                .line_size = 32,
            },
        [0x46] =
            {
                .level = 3,
                .type = UNIFIED_CACHE,
                .size = 4 * MiB,
                .associativity = 4,
                .line_size = 64,
            },
        [0x47] =
            {
                .level = 3,
                .type = UNIFIED_CACHE,
                .size = 8 * MiB,
                .associativity = 8,
                .line_size = 64,
            },
        [0x48] =
            {
                .level = 2,
                .type = UNIFIED_CACHE,
                .size = 3 * MiB,
                .associativity = 12,
                .line_size = 64,
            },
        /*
         * Descriptor 0x49 has 2 cases:
         *  - 2nd-level cache: 4 MByte, 16-way set associative, 64 byte line size.
         *  - 3rd-level cache: 4MB, 16-way set associative, 64-byte line size
         *    (Intel Xeon processor MP, Family 0FH, Model 06H).
         *
         * When it represents L3, then it depends on CPU family/model. Fortunately,
         * the legacy cache/CPU models don't have such special L3. So, just add it
         * to represent the general L2 case.
         */
        [0x49] =
            {
                .level = 2,
                .type = UNIFIED_CACHE,
                .size = 4 * MiB,
                .associativity = 16,
                .line_size = 64,
            },
        [0x4A] =
            {
                .level = 3,
                .type = UNIFIED_CACHE,
                .size = 6 * MiB,
                .associativity = 12,
                .line_size = 64,
            },
        [0x4B] =
            {
                .level = 3,
                .type = UNIFIED_CACHE,
                .size = 8 * MiB,
                .associativity = 16,
                .line_size = 64,
            },
        [0x4C] =
            {
                .level = 3,
                .type = UNIFIED_CACHE,
                .size = 12 * MiB,
                .associativity = 12,
                .line_size = 64,
            },
        [0x4D] =
            {
                .level = 3,
                .type = UNIFIED_CACHE,
                .size = 16 * MiB,
                .associativity = 16,
                .line_size = 64,
            },
        [0x4E] =
            {
                .level = 2,
                .type = UNIFIED_CACHE,
                .size = 6 * MiB,
                .associativity = 24,
                .line_size = 64,
            },
        [0x60] =
            {
                .level = 1,
                .type = DATA_CACHE,
                .size = 16 * KiB,
                .associativity = 8,
                .line_size = 64,
            },
        [0x66] =
            {
                .level = 1,
                .type = DATA_CACHE,
                .size = 8 * KiB,
                .associativity = 4,
                .line_size = 64,
            },
        [0x67] =
            {
                .level = 1,
                .type = DATA_CACHE,
                .size = 16 * KiB,
                .associativity = 4,
                .line_size = 64,
            },
        [0x68] =
            {
                .level = 1,
                .type = DATA_CACHE,
                .size = 32 * KiB,
                .associativity = 4,
                .line_size = 64,
            },
        [0x78] =
            {
                .level = 2,
                .type = UNIFIED_CACHE,
                .size = 1 * MiB,
                .associativity = 4,
                .line_size = 64,
            },
        /*
         * lines per sector is not supported cpuid2_cache_descriptor(),
         * so descriptors 0x79, 0x7A, 0x7B, 0x7C are not included.
         */
        [0x7D] =
            {
                .level = 2,
                .type = UNIFIED_CACHE,
                .size = 2 * MiB,
                .associativity = 8,
                .line_size = 64,
            },
        [0x7F] =
            {
                .level = 2,
                .type = UNIFIED_CACHE,
                .size = 512 * KiB,
                .associativity = 2,
                .line_size = 64,
            },
        [0x80] =
            {
                .level = 2,
                .type = UNIFIED_CACHE,
                .size = 512 * KiB,
                .associativity = 8,
                .line_size = 64,
            },
        [0x82] =
            {
                .level = 2,
                .type = UNIFIED_CACHE,
                .size = 256 * KiB,
                .associativity = 8,
                .line_size = 32,
            },
        [0x83] =
            {
                .level = 2,
                .type = UNIFIED_CACHE,
                .size = 512 * KiB,
                .associativity = 8,
                .line_size = 32,
            },
        [0x84] =
            {
                .level = 2,
                .type = UNIFIED_CACHE,
                .size = 1 * MiB,
                .associativity = 8,
                .line_size = 32,
            },
        [0x85] =
            {
                .level = 2,
                .type = UNIFIED_CACHE,
                .size = 2 * MiB,
                .associativity = 8,
                .line_size = 32,
            },
        [0x86] =
            {
                .level = 2,
                .type = UNIFIED_CACHE,
                .size = 512 * KiB,
                .associativity = 4,
                .line_size = 64,
            },
        [0x87] =
            {
                .level = 2,
                .type = UNIFIED_CACHE,
                .size = 1 * MiB,
                .associativity = 8,
                .line_size = 64,
            },
        [0xD0] =
            {
                .level = 3,
                .type = UNIFIED_CACHE,
                .size = 512 * KiB,
                .associativity = 4,
                .line_size = 64,
            },
        [0xD1] =
            {
                .level = 3,
                .type = UNIFIED_CACHE,
                .size = 1 * MiB,
                .associativity = 4,
                .line_size = 64,
            },
        [0xD2] =
            {
                .level = 3,
                .type = UNIFIED_CACHE,
                .size = 2 * MiB,
                .associativity = 4,
                .line_size = 64,
            },
        [0xD6] =
            {
                .level = 3,
                .type = UNIFIED_CACHE,
                .size = 1 * MiB,
                .associativity = 8,
                .line_size = 64,
            },
        [0xD7] =
            {
                .level = 3,
                .type = UNIFIED_CACHE,
                .size = 2 * MiB,
                .associativity = 8,
                .line_size = 64,
            },
        [0xD8] =
            {
                .level = 3,
                .type = UNIFIED_CACHE,
                .size = 4 * MiB,
                .associativity = 8,
                .line_size = 64,
            },
        [0xDC] =
            {
                .level = 3,
                .type = UNIFIED_CACHE,
                .size = 1.5 * MiB,
                .associativity = 12,
                .line_size = 64,
            },
        [0xDD] =
            {
                .level = 3,
                .type = UNIFIED_CACHE,
                .size = 3 * MiB,
                .associativity = 12,
                .line_size = 64,
            },
        [0xDE] =
            {
                .level = 3,
                .type = UNIFIED_CACHE,
                .size = 6 * MiB,
                .associativity = 12,
                .line_size = 64,
            },
        [0xE2] =
            {
                .level = 3,
                .type = UNIFIED_CACHE,
                .size = 2 * MiB,
                .associativity = 16,
                .line_size = 64,
            },
        [0xE3] =
            {
                .level = 3,
                .type = UNIFIED_CACHE,
                .size = 4 * MiB,
                .associativity = 16,
                .line_size = 64,
            },
        [0xE4] =
            {
                .level = 3,
                .type = UNIFIED_CACHE,
                .size = 8 * MiB,
                .associativity = 16,
                .line_size = 64,
            },
        [0xEA] =
            {
                .level = 3,
                .type = UNIFIED_CACHE,
                .size = 12 * MiB,
                .associativity = 24,
                .line_size = 64,
            },
        [0xEB] =
            {
                .level = 3,
                .type = UNIFIED_CACHE,
                .size = 18 * MiB,
                .associativity = 24,
                .line_size = 64,
            },
        [0xEC] =
            {
                .level = 3,
                .type = UNIFIED_CACHE,
                .size = 24 * MiB,
                .associativity = 24,
                .line_size = 64,
            },
};

/*
 * "CPUID leaf 2 does not report cache descriptor information,
 * use CPUID leaf 4 to query cache parameters"
 */
#define CACHE_DESCRIPTOR_UNAVAILABLE 0xFF

/*
 * Return a CPUID 2 cache descriptor for a given cache.
 * If no known descriptor is found, return CACHE_DESCRIPTOR_UNAVAILABLE
 */
static uint8_t cpuid2_cache_descriptor(CPUCacheInfo *cache, bool *unmacthed) {
    int i;

    assert(cache->size > 0);
    assert(cache->level > 0);
    assert(cache->line_size > 0);
    assert(cache->associativity > 0);
    for (i = 0; i < ARRAY_SIZE(cpuid2_cache_descriptors); i++) {
        struct CPUID2CacheDescriptorInfo *d = &cpuid2_cache_descriptors[i];
        if (d->level == cache->level && d->type == cache->type && d->size == cache->size &&
            d->line_size == cache->line_size && d->associativity == cache->associativity) {
            return i;
        }
    }

    *unmacthed |= true;
    return CACHE_DESCRIPTOR_UNAVAILABLE;
}

static const CPUCaches legacy_intel_cpuid2_cache_info;

/* Encode cache info for CPUID[2] */
static void encode_cache_cpuid2(X86CPU *cpu, const CPUCaches *caches, uint32_t *eax, uint32_t *ebx, uint32_t *ecx,
                                uint32_t *edx) {
    CPUX86State *env = &cpu->env;
    int l1d, l1i, l2, l3;
    bool unmatched = false;

    *eax = 1; /* Number of CPUID[EAX=2] calls required */
    *ebx = *ecx = *edx = 0;

    l1d = cpuid2_cache_descriptor(caches->l1d_cache, &unmatched);
    l1i = cpuid2_cache_descriptor(caches->l1i_cache, &unmatched);
    l2 = cpuid2_cache_descriptor(caches->l2_cache, &unmatched);
    l3 = cpuid2_cache_descriptor(caches->l3_cache, &unmatched);

    if (!cpu->consistent_cache || (env->cpuid_min_level < 0x4 && !unmatched)) {
        /*
         * Though SDM defines code 0x40 for cases with no L2 or L3. It's
         * also valid to just ignore l3's code if there's no l2.
         */
        if (cpu->enable_l3_cache) {
            *ecx = l3;
        }
        *edx = (l1d << 16) | (l1i << 8) | l2;
    } else {
        *ecx = 0;
        *edx = CACHE_DESCRIPTOR_UNAVAILABLE;
    }
}

/* CPUID Leaf 4 constants: */

/* EAX: */
#define CACHE_TYPE_D       1
#define CACHE_TYPE_I       2
#define CACHE_TYPE_UNIFIED 3

#define CACHE_LEVEL(l) (l << 5)

#define CACHE_SELF_INIT_LEVEL (1 << 8)

/* EDX: */
#define CACHE_NO_INVD_SHARING (1 << 0)
#define CACHE_INCLUSIVE       (1 << 1)
#define CACHE_COMPLEX_IDX     (1 << 2)

/* Encode CacheType for CPUID[4].EAX */
#define CACHE_TYPE(t)                                  \
    (((t) == DATA_CACHE)          ? CACHE_TYPE_D       \
     : ((t) == INSTRUCTION_CACHE) ? CACHE_TYPE_I       \
     : ((t) == UNIFIED_CACHE)     ? CACHE_TYPE_UNIFIED \
                                  : 0 /* Invalid value */)

static uint32_t apicid_offset_by_topo_level(X86CPUTopoInfo *topo_info, enum CpuTopologyLevel topo_level) {
    switch (topo_level) {
        case CPU_TOPOLOGY_LEVEL_THREAD:
            return 0;
        case CPU_TOPOLOGY_LEVEL_CORE:
            return apicid_core_offset(topo_info);
        case CPU_TOPOLOGY_LEVEL_MODULE:
            return apicid_module_offset(topo_info);
        case CPU_TOPOLOGY_LEVEL_DIE:
            return apicid_die_offset(topo_info);
        case CPU_TOPOLOGY_LEVEL_SOCKET:
            return apicid_pkg_offset(topo_info);
        default:
            g_assert_not_reached();
    }
    return 0;
}

static uint32_t max_thread_ids_for_cache(X86CPUTopoInfo *topo_info, enum CpuTopologyLevel share_level) {
    return (1 << apicid_offset_by_topo_level(topo_info, share_level)) - 1;
}

static uint32_t max_core_ids_in_package(X86CPUTopoInfo *topo_info) {
    uint32_t num_cores = 1 << (apicid_pkg_offset(topo_info) - apicid_core_offset(topo_info));
    return num_cores - 1;
}

/* Encode cache info for CPUID[4] */
static void encode_cache_cpuid4(CPUCacheInfo *cache, X86CPUTopoInfo *topo_info, uint32_t *eax, uint32_t *ebx,
                                uint32_t *ecx, uint32_t *edx) {
    assert(cache->size == cache->line_size * cache->associativity * cache->partitions * cache->sets);

    /*
     * The following fields have bit-width limitations, so consider the
     * maximum values to avoid overflow:
     * Bits 25-14: maximum 4095.
     * Bits 31-26: maximum 63.
     */
    *eax = CACHE_TYPE(cache->type) | CACHE_LEVEL(cache->level) | (cache->self_init ? CACHE_SELF_INIT_LEVEL : 0) |
           (MIN(max_core_ids_in_package(topo_info), 63) << 26) |
           (MIN(max_thread_ids_for_cache(topo_info, cache->share_level), 4095) << 14);

    assert(cache->line_size > 0);
    assert(cache->partitions > 0);
    assert(cache->associativity > 0);
    /* We don't implement fully-associative caches */
    assert(cache->associativity < cache->sets);
    *ebx = (cache->line_size - 1) | ((cache->partitions - 1) << 12) | ((cache->associativity - 1) << 22);

    assert(cache->sets > 0);
    *ecx = cache->sets - 1;

    *edx = (cache->no_invd_sharing ? CACHE_NO_INVD_SHARING : 0) | (cache->inclusive ? CACHE_INCLUSIVE : 0) |
           (cache->complex_indexing ? CACHE_COMPLEX_IDX : 0);
}

static uint32_t num_threads_by_topo_level(X86CPUTopoInfo *topo_info, enum CpuTopologyLevel topo_level) {
    switch (topo_level) {
        case CPU_TOPOLOGY_LEVEL_THREAD:
            return 1;
        case CPU_TOPOLOGY_LEVEL_CORE:
            return topo_info->threads_per_core;
        case CPU_TOPOLOGY_LEVEL_MODULE:
            return x86_threads_per_module(topo_info);
        case CPU_TOPOLOGY_LEVEL_DIE:
            return x86_threads_per_die(topo_info);
        case CPU_TOPOLOGY_LEVEL_SOCKET:
            return x86_threads_per_pkg(topo_info);
        default:
            g_assert_not_reached();
    }
    return 0;
}

static uint32_t cpuid1f_topo_type(enum CpuTopologyLevel topo_level) {
    switch (topo_level) {
        case CPU_TOPOLOGY_LEVEL_INVALID:
            return CPUID_1F_ECX_TOPO_LEVEL_INVALID;
        case CPU_TOPOLOGY_LEVEL_THREAD:
            return CPUID_1F_ECX_TOPO_LEVEL_SMT;
        case CPU_TOPOLOGY_LEVEL_CORE:
            return CPUID_1F_ECX_TOPO_LEVEL_CORE;
        case CPU_TOPOLOGY_LEVEL_MODULE:
            return CPUID_1F_ECX_TOPO_LEVEL_MODULE;
        case CPU_TOPOLOGY_LEVEL_DIE:
            return CPUID_1F_ECX_TOPO_LEVEL_DIE;
        default:
            /* Other types are not supported in QEMU. */
            g_assert_not_reached();
    }
    return 0;
}

static void encode_topo_cpuid1f(CPUX86State *env, uint32_t count, X86CPUTopoInfo *topo_info, uint32_t *eax,
                                uint32_t *ebx, uint32_t *ecx, uint32_t *edx) {
    X86CPU *cpu = env_archcpu(env);
    unsigned long level, base_level, next_level;
    uint32_t num_threads_next_level, offset_next_level;

    assert(count <= CPU_TOPOLOGY_LEVEL_SOCKET);

    /*
     * Find the No.(count + 1) topology level in avail_cpu_topo bitmap.
     * The search starts from bit 0 (CPU_TOPOLOGY_LEVEL_THREAD).
     */
    level = CPU_TOPOLOGY_LEVEL_THREAD;
    base_level = level;
    for (int i = 0; i <= count; i++) {
        level = find_next_bit(env->avail_cpu_topo, CPU_TOPOLOGY_LEVEL_SOCKET, base_level);

        /*
         * CPUID[0x1f] doesn't explicitly encode the package level,
         * and it just encodes the invalid level (all fields are 0)
         * into the last subleaf of 0x1f.
         */
        if (level == CPU_TOPOLOGY_LEVEL_SOCKET) {
            level = CPU_TOPOLOGY_LEVEL_INVALID;
            break;
        }
        /* Search the next level. */
        base_level = level + 1;
    }

    if (level == CPU_TOPOLOGY_LEVEL_INVALID) {
        num_threads_next_level = 0;
        offset_next_level = 0;
    } else {
        next_level = find_next_bit(env->avail_cpu_topo, CPU_TOPOLOGY_LEVEL_SOCKET, level + 1);
        num_threads_next_level = num_threads_by_topo_level(topo_info, next_level);
        offset_next_level = apicid_offset_by_topo_level(topo_info, next_level);
    }

    *eax = offset_next_level;
    /* The count (bits 15-00) doesn't need to be reliable. */
    *ebx = num_threads_next_level & 0xffff;
    *ecx = (count & 0xff) | (cpuid1f_topo_type(level) << 8);
    *edx = cpu->apic_id;

    assert(!(*eax & ~0x1f));
}

/* Encode cache info for CPUID[0x80000005].ECX or CPUID[0x80000005].EDX */
static uint32_t encode_cache_cpuid80000005(CPUCacheInfo *cache) {
    assert(cache->size % 1024 == 0);
    assert(cache->associativity > 0);
    assert(cache->line_size > 0);
    return ((cache->size / 1024) << 24) | (cache->associativity << 16) | (cache->lines_per_tag << 8) |
           (cache->line_size);
}

#define ASSOC_FULL 0xFF

/* x86 associativity encoding used on CPUID Leaf 0x80000006: */
#define X86_ENC_ASSOC(a)     \
    (a <= 1            ? a   \
     : a == 2          ? 0x2 \
     : a == 4          ? 0x4 \
     : a == 8          ? 0x6 \
     : a == 16         ? 0x8 \
     : a == 32         ? 0xA \
     : a == 48         ? 0xB \
     : a == 64         ? 0xC \
     : a == 96         ? 0xD \
     : a == 128        ? 0xE \
     : a == ASSOC_FULL ? 0xF \
                       : 0 /* invalid value */)

/*
 * Encode cache info for CPUID[0x80000006].ECX and CPUID[0x80000006].EDX
 * @l3 can be NULL.
 */
static void encode_cache_cpuid80000006(CPUCacheInfo *l2, CPUCacheInfo *l3, uint32_t *ecx, uint32_t *edx) {
    assert(l2->size % 1024 == 0);
    assert(l2->associativity > 0);
    assert(l2->line_size > 0);
    *ecx = ((l2->size / 1024) << 16) | (X86_ENC_ASSOC(l2->associativity) << 12) | (l2->lines_per_tag << 8) |
           (l2->line_size);

    /* For Intel, EDX is reserved. */
    if (l3) {
        assert(l3->size % (512 * 1024) == 0);
        assert(l3->associativity > 0);
        assert(l3->line_size > 0);
        *edx = ((l3->size / (512 * 1024)) << 18) | (X86_ENC_ASSOC(l3->associativity) << 12) | (l3->lines_per_tag << 8) |
               (l3->line_size);
    } else {
        *edx = 0;
    }
}

/* Encode cache info for CPUID[8000001D] */
static void encode_cache_cpuid8000001d(CPUCacheInfo *cache, X86CPUTopoInfo *topo_info, uint32_t *eax, uint32_t *ebx,
                                       uint32_t *ecx, uint32_t *edx) {
    assert(cache->size == cache->line_size * cache->associativity * cache->partitions * cache->sets);

    *eax = CACHE_TYPE(cache->type) | CACHE_LEVEL(cache->level) | (cache->self_init ? CACHE_SELF_INIT_LEVEL : 0);
    /* Bits 25:14 - NumSharingCache: maximum 4095. */
    *eax |= MIN(max_thread_ids_for_cache(topo_info, cache->share_level), 4095) << 14;

    assert(cache->line_size > 0);
    assert(cache->partitions > 0);
    assert(cache->associativity > 0);
    /* We don't implement fully-associative caches */
    assert(cache->associativity < cache->sets);
    *ebx = (cache->line_size - 1) | ((cache->partitions - 1) << 12) | ((cache->associativity - 1) << 22);

    assert(cache->sets > 0);
    *ecx = cache->sets - 1;

    *edx = (cache->no_invd_sharing ? CACHE_NO_INVD_SHARING : 0) | (cache->inclusive ? CACHE_INCLUSIVE : 0) |
           (cache->complex_indexing ? CACHE_COMPLEX_IDX : 0);
}

/* Encode cache info for CPUID[8000001E] */
static void encode_topo_cpuid8000001e(X86CPU *cpu, X86CPUTopoInfo *topo_info, uint32_t *eax, uint32_t *ebx,
                                      uint32_t *ecx, uint32_t *edx) {
    X86CPUTopoIDs topo_ids;

    x86_topo_ids_from_apicid(cpu->apic_id, topo_info, &topo_ids);

    *eax = cpu->apic_id;

    /*
     * CPUID_Fn8000001E_EBX [Core Identifiers] (CoreId)
     * Read-only. Reset: 0000_XXXXh.
     * See Core::X86::Cpuid::ExtApicId.
     * Core::X86::Cpuid::CoreId_lthree[1:0]_core[3:0]_thread[1:0];
     * Bits Description
     * 31:16 Reserved.
     * 15:8 ThreadsPerCore: threads per core. Read-only. Reset: XXh.
     *      The number of threads per core is ThreadsPerCore+1.
     *  7:0 CoreId: core ID. Read-only. Reset: XXh.
     *
     *  NOTE: CoreId is already part of apic_id. Just use it. We can
     *  use all the 8 bits to represent the core_id here.
     */
    *ebx = ((topo_info->threads_per_core - 1) << 8) | (topo_ids.core_id & 0xFF);

    /*
     * CPUID_Fn8000001E_ECX [Node Identifiers] (NodeId)
     * Read-only. Reset: 0000_0XXXh.
     * Core::X86::Cpuid::NodeId_lthree[1:0]_core[3:0]_thread[1:0];
     * Bits Description
     * 31:11 Reserved.
     * 10:8 NodesPerProcessor: Node per processor. Read-only. Reset: XXXb.
     *      ValidValues:
     *      Value   Description
     *      0h      1 node per processor.
     *      7h-1h   Reserved.
     *  7:0 NodeId: Node ID. Read-only. Reset: XXh.
     *
     * NOTE: Hardware reserves 3 bits for number of nodes per processor.
     * But users can create more nodes than the actual hardware can
     * support. To genaralize we can use all the upper 8 bits for nodes.
     * NodeId is combination of node and socket_id which is already decoded
     * in apic_id. Just use it by shifting.
     */
    if (cpu->legacy_multi_node) {
        *ecx = ((topo_info->dies_per_pkg - 1) << 8) | ((cpu->apic_id >> apicid_die_offset(topo_info)) & 0xFF);
    } else {
        *ecx = (cpu->apic_id >> apicid_pkg_offset(topo_info)) & 0xFF;
    }

    *edx = 0;
}

/*
 * Definitions of the hardcoded cache entries we expose:
 * These are legacy cache values. If there is a need to change any
 * of these values please use builtin_x86_defs
 */
static const CPUCaches legacy_amd_cache_info = {
    .l1d_cache =
        &(CPUCacheInfo) {
            .type = DATA_CACHE,
            .level = 1,
            .size = 64 * KiB,
            .self_init = 1,
            .line_size = 64,
            .associativity = 2,
            .sets = 512,
            .partitions = 1,
            .lines_per_tag = 1,
            .no_invd_sharing = true,
            .share_level = CPU_TOPOLOGY_LEVEL_CORE,
        },
    .l1i_cache =
        &(CPUCacheInfo) {
            .type = INSTRUCTION_CACHE,
            .level = 1,
            .size = 64 * KiB,
            .self_init = 1,
            .line_size = 64,
            .associativity = 2,
            .sets = 512,
            .partitions = 1,
            .lines_per_tag = 1,
            .no_invd_sharing = true,
            .share_level = CPU_TOPOLOGY_LEVEL_CORE,
        },
    .l2_cache =
        &(CPUCacheInfo) {
            .type = UNIFIED_CACHE,
            .level = 2,
            .size = 512 * KiB,
            .line_size = 64,
            .lines_per_tag = 1,
            .associativity = 16,
            .sets = 512,
            .partitions = 1,
            .share_level = CPU_TOPOLOGY_LEVEL_CORE,
        },
    .l3_cache =
        &(CPUCacheInfo) {
            .type = UNIFIED_CACHE,
            .level = 3,
            .size = 16 * MiB,
            .line_size = 64,
            .associativity = 16,
            .sets = 16384,
            .partitions = 1,
            .lines_per_tag = 1,
            .self_init = true,
            .inclusive = true,
            .complex_indexing = true,
            .share_level = CPU_TOPOLOGY_LEVEL_DIE,
        },
};

/*
 * Only used for the CPU models with CPUID level < 4.
 * These CPUs (CPUID level < 4) only use CPUID leaf 2 to present
 * cache information.
 *
 * Note: This cache model is just a default one, and is not
 *       guaranteed to match real hardwares.
 */
static const CPUCaches legacy_intel_cpuid2_cache_info = {
    .l1d_cache =
        &(CPUCacheInfo) {
            .type = DATA_CACHE,
            .level = 1,
            .size = 32 * KiB,
            .self_init = 1,
            .line_size = 64,
            .associativity = 8,
            .sets = 64,
            .partitions = 1,
            .no_invd_sharing = true,
            .share_level = CPU_TOPOLOGY_LEVEL_CORE,
        },
    .l1i_cache =
        &(CPUCacheInfo) {
            .type = INSTRUCTION_CACHE,
            .level = 1,
            .size = 32 * KiB,
            .self_init = 1,
            .line_size = 64,
            .associativity = 8,
            .sets = 64,
            .partitions = 1,
            .no_invd_sharing = true,
            .share_level = CPU_TOPOLOGY_LEVEL_CORE,
        },
    .l2_cache =
        &(CPUCacheInfo) {
            .type = UNIFIED_CACHE,
            .level = 2,
            .size = 2 * MiB,
            .self_init = 1,
            .line_size = 64,
            .associativity = 8,
            .sets = 4096,
            .partitions = 1,
            .no_invd_sharing = true,
            .share_level = CPU_TOPOLOGY_LEVEL_CORE,
        },
    .l3_cache =
        &(CPUCacheInfo) {
            .type = UNIFIED_CACHE,
            .level = 3,
            .size = 16 * MiB,
            .line_size = 64,
            .associativity = 16,
            .sets = 16384,
            .partitions = 1,
            .lines_per_tag = 1,
            .self_init = true,
            .inclusive = true,
            .complex_indexing = true,
            .share_level = CPU_TOPOLOGY_LEVEL_DIE,
        },
};

static const CPUCaches legacy_intel_cache_info = {
    .l1d_cache =
        &(CPUCacheInfo) {
            .type = DATA_CACHE,
            .level = 1,
            .size = 32 * KiB,
            .self_init = 1,
            .line_size = 64,
            .associativity = 8,
            .sets = 64,
            .partitions = 1,
            .no_invd_sharing = true,
            .share_level = CPU_TOPOLOGY_LEVEL_CORE,
        },
    .l1i_cache =
        &(CPUCacheInfo) {
            .type = INSTRUCTION_CACHE,
            .level = 1,
            .size = 32 * KiB,
            .self_init = 1,
            .line_size = 64,
            .associativity = 8,
            .sets = 64,
            .partitions = 1,
            .no_invd_sharing = true,
            .share_level = CPU_TOPOLOGY_LEVEL_CORE,
        },
    .l2_cache =
        &(CPUCacheInfo) {
            .type = UNIFIED_CACHE,
            .level = 2,
            .size = 4 * MiB,
            .self_init = 1,
            .line_size = 64,
            .associativity = 16,
            .sets = 4096,
            .partitions = 1,
            .no_invd_sharing = true,
            .share_level = CPU_TOPOLOGY_LEVEL_CORE,
        },
    .l3_cache =
        &(CPUCacheInfo) {
            .type = UNIFIED_CACHE,
            .level = 3,
            .size = 16 * MiB,
            .line_size = 64,
            .associativity = 16,
            .sets = 16384,
            .partitions = 1,
            .lines_per_tag = 1,
            .self_init = true,
            .inclusive = true,
            .complex_indexing = true,
            .share_level = CPU_TOPOLOGY_LEVEL_DIE,
        },
};

/* TLB definitions: */

#define L1_DTLB_2M_ASSOC   1
#define L1_DTLB_2M_ENTRIES 255
#define L1_DTLB_4K_ASSOC   1
#define L1_DTLB_4K_ENTRIES 255

#define L1_ITLB_2M_ASSOC   1
#define L1_ITLB_2M_ENTRIES 255
#define L1_ITLB_4K_ASSOC   1
#define L1_ITLB_4K_ENTRIES 255

#define L2_DTLB_2M_ASSOC   0 /* disabled */
#define L2_DTLB_2M_ENTRIES 0 /* disabled */
#define L2_DTLB_4K_ASSOC   4
#define L2_DTLB_4K_ENTRIES 512

#define L2_ITLB_2M_ASSOC   0 /* disabled */
#define L2_ITLB_2M_ENTRIES 0 /* disabled */
#define L2_ITLB_4K_ASSOC   4
#define L2_ITLB_4K_ENTRIES 512

/* CPUID Leaf 0x14 constants: */
#define INTEL_PT_MAX_SUBLEAF 0x1
/*
 * bit[00]: IA32_RTIT_CTL.CR3 filter can be set to 1 and IA32_RTIT_CR3_MATCH
 *          MSR can be accessed;
 * bit[01]: Support Configurable PSB and Cycle-Accurate Mode;
 * bit[02]: Support IP Filtering, TraceStop filtering, and preservation
 *          of Intel PT MSRs across warm reset;
 * bit[03]: Support MTC timing packet and suppression of COFI-based packets;
 */
#define INTEL_PT_MINIMAL_EBX 0xf
/*
 * bit[00]: Tracing can be enabled with IA32_RTIT_CTL.ToPA = 1 and
 *          IA32_RTIT_OUTPUT_BASE and IA32_RTIT_OUTPUT_MASK_PTRS MSRs can be
 *          accessed;
 * bit[01]: ToPA tables can hold any number of output entries, up to the
 *          maximum allowed by the MaskOrTableOffset field of
 *          IA32_RTIT_OUTPUT_MASK_PTRS;
 * bit[02]: Support Single-Range Output scheme;
 */
#define INTEL_PT_MINIMAL_ECX 0x7
/* generated packets which contain IP payloads have LIP values */
#define INTEL_PT_IP_LIP               (1 << 31)
#define INTEL_PT_ADDR_RANGES_NUM      0x2 /* Number of configurable address ranges */
#define INTEL_PT_ADDR_RANGES_NUM_MASK 0x3
#define INTEL_PT_MTC_BITMAP           (0x0249 << 16) /* Support ART(0,3,6,9) */
#define INTEL_PT_CYCLE_BITMAP         0x1fff         /* Support 0,2^(0~11) */
#define INTEL_PT_PSB_BITMAP           (0x003f << 16) /* Support 2K,4K,8K,16K,32K,64K */

/* CPUID Leaf 0x1D constants: */
#define INTEL_AMX_TILE_MAX_SUBLEAF 0x1
#define INTEL_AMX_TOTAL_TILE_BYTES 0x2000
#define INTEL_AMX_BYTES_PER_TILE   0x400
#define INTEL_AMX_BYTES_PER_ROW    0x40
#define INTEL_AMX_TILE_MAX_NAMES   0x8
#define INTEL_AMX_TILE_MAX_ROWS    0x10

/* CPUID Leaf 0x1E constants: */
#define INTEL_AMX_TMUL_MAX_K 0x10
#define INTEL_AMX_TMUL_MAX_N 0x40

#define I486_FEATURES (CPUID_FP87 | CPUID_VME | CPUID_PSE)
#define PENTIUM_FEATURES \
    (I486_FEATURES | CPUID_DE | CPUID_TSC | CPUID_MSR | CPUID_MCE | CPUID_CX8 | CPUID_MMX | CPUID_APIC)
#define PENTIUM2_FEATURES                                                                                     \
    (PENTIUM_FEATURES | CPUID_PAE | CPUID_SEP | CPUID_MTRR | CPUID_PGE | CPUID_MCA | CPUID_CMOV | CPUID_PAT | \
     CPUID_PSE36 | CPUID_FXSR)
#define PENTIUM3_FEATURES (PENTIUM2_FEATURES | CPUID_SSE)
#define PPRO_FEATURES                                                                                             \
    (CPUID_FP87 | CPUID_DE | CPUID_PSE | CPUID_TSC | CPUID_MSR | CPUID_MCE | CPUID_CX8 | CPUID_PGE | CPUID_CMOV | \
     CPUID_PAT | CPUID_FXSR | CPUID_MMX | CPUID_SSE | CPUID_SSE2 | CPUID_PAE | CPUID_SEP | CPUID_APIC)

#define TCG_FEATURES                                                                                               \
    (CPUID_FP87 | CPUID_PSE | CPUID_TSC | CPUID_MSR | CPUID_PAE | CPUID_MCE | CPUID_CX8 | CPUID_APIC | CPUID_SEP | \
     CPUID_MTRR | CPUID_PGE | CPUID_MCA | CPUID_CMOV | CPUID_PAT | CPUID_PSE36 | CPUID_CLFLUSH | CPUID_ACPI |      \
     CPUID_MMX | CPUID_FXSR | CPUID_SSE | CPUID_SSE2 | CPUID_SS | CPUID_DE | CPUID_HT)
/* partly implemented:
CPUID_MTRR, CPUID_MCA, CPUID_CLFLUSH (needed for Win64) */
/* missing:
CPUID_VME, CPUID_DTS, CPUID_SS, CPUID_TM, CPUID_PBE */

/*
 * Kernel-only features that can be shown to usermode programs even if
 * they aren't actually supported by TCG, because qemu-user only runs
 * in CPL=3; remove them if they are ever implemented for system emulation.
 */
#if defined CONFIG_USER_ONLY
#define CPUID_EXT_KERNEL_FEATURES (CPUID_EXT_PCID | CPUID_EXT_TSC_DEADLINE_TIMER)
#else
#define CPUID_EXT_KERNEL_FEATURES 0
#endif
#define TCG_EXT_FEATURES                                                                                             \
    (CPUID_EXT_SSE3 | CPUID_EXT_PCLMULQDQ | CPUID_EXT_MONITOR | CPUID_EXT_SSSE3 | CPUID_EXT_CX16 | CPUID_EXT_SSE41 | \
     CPUID_EXT_SSE42 | CPUID_EXT_POPCNT | CPUID_EXT_XSAVE | /* CPUID_EXT_OSXSAVE is dynamic */                       \
     CPUID_EXT_MOVBE | CPUID_EXT_AES | CPUID_EXT_HYPERVISOR | CPUID_EXT_RDRAND | CPUID_EXT_AVX | CPUID_EXT_F16C |    \
     CPUID_EXT_FMA | CPUID_EXT_X2APIC | CPUID_EXT_KERNEL_FEATURES)
/* missing:
CPUID_EXT_DTES64, CPUID_EXT_DSCPL, CPUID_EXT_VMX, CPUID_EXT_SMX,
CPUID_EXT_EST, CPUID_EXT_TM2, CPUID_EXT_CID,
CPUID_EXT_XTPR, CPUID_EXT_PDCM, CPUID_EXT_PCID, CPUID_EXT_DCA,
CPUID_EXT_TSC_DEADLINE_TIMER
*/

#ifdef TARGET_X86_64
#define TCG_EXT2_X86_64_FEATURES CPUID_EXT2_LM
#else
#define TCG_EXT2_X86_64_FEATURES 0
#endif

/*
 * CPUID_*_KERNEL_FEATURES denotes bits and features that are not usable
 * in usermode or by 32-bit programs.  Those are added to supported
 * TCG features unconditionally in user-mode emulation mode.  This may
 * indeed seem strange or incorrect, but it works because code running
 * under usermode emulation cannot access them.
 *
 * Even for long mode, qemu-i386 is not running "a userspace program on a
 * 32-bit CPU"; it's running "a userspace program with a 32-bit code segment"
 * and therefore using the 32-bit ABI; the CPU itself might be 64-bit
 * but again the difference is only visible in kernel mode.
 */
#if defined CONFIG_LINUX_USER
#define CPUID_EXT2_KERNEL_FEATURES (CPUID_EXT2_LM | CPUID_EXT2_FFXSR)
#elif defined CONFIG_USER_ONLY
/* FIXME: Long mode not yet supported for i386 bsd-user */
#define CPUID_EXT2_KERNEL_FEATURES CPUID_EXT2_FFXSR
#else
#define CPUID_EXT2_KERNEL_FEATURES 0
#endif

#define TCG_EXT2_FEATURES                                                                                          \
    ((TCG_FEATURES & CPUID_EXT2_AMD_ALIASES) | CPUID_EXT2_NX | CPUID_EXT2_MMXEXT | CPUID_EXT2_RDTSCP |             \
     CPUID_EXT2_3DNOW | CPUID_EXT2_3DNOWEXT | CPUID_EXT2_PDPE1GB | CPUID_EXT2_SYSCALL | TCG_EXT2_X86_64_FEATURES | \
     CPUID_EXT2_KERNEL_FEATURES)

#if defined CONFIG_USER_ONLY
#define CPUID_EXT3_KERNEL_FEATURES CPUID_EXT3_OSVW
#else
#define CPUID_EXT3_KERNEL_FEATURES 0
#endif

#define TCG_EXT3_FEATURES                                                                          \
    (CPUID_EXT3_LAHF_LM | CPUID_EXT3_SVM | CPUID_EXT3_CR8LEG | CPUID_EXT3_ABM | CPUID_EXT3_SSE4A | \
     CPUID_EXT3_3DNOWPREFETCH | CPUID_EXT3_KERNEL_FEATURES | CPUID_EXT3_CMP_LEG)

#define TCG_EXT4_FEATURES 0

#if defined CONFIG_USER_ONLY
#define CPUID_SVM_KERNEL_FEATURES (CPUID_SVM_NRIPSAVE | CPUID_SVM_VNMI)
#else
#define CPUID_SVM_KERNEL_FEATURES 0
#endif
#define TCG_SVM_FEATURES (CPUID_SVM_NPT | CPUID_SVM_VGIF | CPUID_SVM_SVME_ADDR_CHK | CPUID_SVM_KERNEL_FEATURES)

#define TCG_KVM_FEATURES 0

#if defined CONFIG_USER_ONLY
#define CPUID_7_0_EBX_KERNEL_FEATURES CPUID_7_0_EBX_INVPCID
#else
#define CPUID_7_0_EBX_KERNEL_FEATURES 0
#endif
#define TCG_7_0_EBX_FEATURES                                                                                           \
    (CPUID_7_0_EBX_SMEP | CPUID_7_0_EBX_SMAP | CPUID_7_0_EBX_BMI1 | CPUID_7_0_EBX_BMI2 | CPUID_7_0_EBX_ADX |           \
     CPUID_7_0_EBX_CLFLUSHOPT | CPUID_7_0_EBX_CLWB | CPUID_7_0_EBX_MPX | CPUID_7_0_EBX_FSGSBASE | CPUID_7_0_EBX_ERMS | \
     CPUID_7_0_EBX_AVX2 | CPUID_7_0_EBX_RDSEED | CPUID_7_0_EBX_SHA_NI | CPUID_7_0_EBX_KERNEL_FEATURES)
/* missing:
CPUID_7_0_EBX_HLE
CPUID_7_0_EBX_INVPCID, CPUID_7_0_EBX_RTM */

#if !defined CONFIG_USER_ONLY || defined CONFIG_LINUX
#define TCG_7_0_ECX_RDPID CPUID_7_0_ECX_RDPID
#else
#define TCG_7_0_ECX_RDPID 0
#endif
#define TCG_7_0_ECX_FEATURES                                                       \
    (CPUID_7_0_ECX_UMIP | CPUID_7_0_ECX_PKU | /* CPUID_7_0_ECX_OSPKE is dynamic */ \
     CPUID_7_0_ECX_LA57 | CPUID_7_0_ECX_PKS | CPUID_7_0_ECX_VAES | TCG_7_0_ECX_RDPID)

#if defined CONFIG_USER_ONLY
#define CPUID_7_0_EDX_KERNEL_FEATURES \
    (CPUID_7_0_EDX_SPEC_CTRL | CPUID_7_0_EDX_ARCH_CAPABILITIES | CPUID_7_0_EDX_SPEC_CTRL_SSBD)
#else
#define CPUID_7_0_EDX_KERNEL_FEATURES 0
#endif
#define TCG_7_0_EDX_FEATURES (CPUID_7_0_EDX_FSRM | CPUID_7_0_EDX_KERNEL_FEATURES)

#define TCG_7_1_EAX_FEATURES (CPUID_7_1_EAX_FZRM | CPUID_7_1_EAX_FSRS | CPUID_7_1_EAX_FSRC | CPUID_7_1_EAX_CMPCCXADD)
#define TCG_7_1_ECX_FEATURES 0
#define TCG_7_1_EDX_FEATURES 0
#define TCG_7_2_EDX_FEATURES 0
#define TCG_APM_FEATURES     0
#define TCG_6_EAX_FEATURES   CPUID_6_EAX_ARAT
#define TCG_XSAVE_FEATURES   (CPUID_XSAVE_XSAVEOPT | CPUID_XSAVE_XGETBV1)
/* missing:
CPUID_XSAVE_XSAVEC, CPUID_XSAVE_XSAVES */
#define TCG_14_0_ECX_FEATURES     0
#define TCG_SGX_12_0_EAX_FEATURES 0
#define TCG_SGX_12_0_EBX_FEATURES 0
#define TCG_SGX_12_1_EAX_FEATURES 0
#define TCG_24_0_EBX_FEATURES     0
#define TCG_29_0_EBX_FEATURES     0
#define TCG_1E_1_EAX_FEATURES     0
#define TCG_24_1_ECX_FEATURES     0

#if defined CONFIG_USER_ONLY
#define CPUID_8000_0008_EBX_KERNEL_FEATURES                                            \
    (CPUID_8000_0008_EBX_IBPB | CPUID_8000_0008_EBX_IBRS | CPUID_8000_0008_EBX_STIBP | \
     CPUID_8000_0008_EBX_STIBP_ALWAYS_ON | CPUID_8000_0008_EBX_AMD_SSBD | CPUID_8000_0008_EBX_AMD_PSFD)
#else
#define CPUID_8000_0008_EBX_KERNEL_FEATURES 0
#endif

#define TCG_8000_0008_EBX \
    (CPUID_8000_0008_EBX_XSAVEERPTR | CPUID_8000_0008_EBX_WBNOINVD | CPUID_8000_0008_EBX_KERNEL_FEATURES)

#if defined CONFIG_USER_ONLY
#define CPUID_8000_0021_EAX_KERNEL_FEATURES CPUID_8000_0021_EAX_AUTO_IBRS
#else
#define CPUID_8000_0021_EAX_KERNEL_FEATURES 0
#endif

#define TCG_8000_0021_EAX_FEATURES                                                   \
    (CPUID_8000_0021_EAX_NO_NESTED_DATA_BP | CPUID_8000_0021_EAX_NULL_SEL_CLR_BASE | \
     CPUID_8000_0021_EAX_KERNEL_FEATURES)

FeatureWordInfo feature_word_info[FEATURE_WORDS] = {
    [FEAT_1_EDX] =
        {
            .type = CPUID_FEATURE_WORD,
            .feat_names =
                {
                    "fpu",
                    "vme",
                    "de",
                    "pse",
                    "tsc",
                    "msr",
                    "pae",
                    "mce",
                    "cx8",
                    "apic",
                    NULL,
                    "sep",
                    "mtrr",
                    "pge",
                    "mca",
                    "cmov",
                    "pat",
                    "pse36",
                    "pn" /* Intel psn */,
                    "clflush" /* Intel clfsh */,
                    NULL,
                    "ds" /* Intel dts */,
                    "acpi",
                    "mmx",
                    "fxsr",
                    "sse",
                    "sse2",
                    "ss",
                    "ht" /* Intel htt */,
                    "tm",
                    "ia64",
                    "pbe",
                },
            .cpuid =
                {
                    .eax = 1,
                    .reg = R_EDX,
                },
            .tcg_features = TCG_FEATURES,
            .no_autoenable_flags = CPUID_HT,
        },
    [FEAT_1_ECX] =
        {
            .type = CPUID_FEATURE_WORD,
            .feat_names =
                {
                    "pni" /* Intel,AMD sse3 */,
                    "pclmulqdq",
                    "dtes64",
                    "monitor",
                    "ds-cpl",
                    "vmx",
                    "smx",
                    "est",
                    "tm2",
                    "ssse3",
                    "cid",
                    NULL,
                    "fma",
                    "cx16",
                    "xtpr",
                    "pdcm",
                    NULL,
                    "pcid",
                    "dca",
                    "sse4.1",
                    "sse4.2",
                    "x2apic",
                    "movbe",
                    "popcnt",
                    "tsc-deadline",
                    "aes",
                    "xsave",
                    NULL /* osxsave */,
                    "avx",
                    "f16c",
                    "rdrand",
                    "hypervisor",
                },
            .cpuid =
                {
                    .eax = 1,
                    .reg = R_ECX,
                },
            .tcg_features = TCG_EXT_FEATURES,
        },
    /* Feature names that are already defined on feature_name[] but
     * are set on CPUID[8000_0001].EDX on AMD CPUs don't have their
     * names on feat_names below. They are copied automatically
     * to features[FEAT_8000_0001_EDX] if and only if CPU vendor is AMD.
     */
    [FEAT_8000_0001_EDX] =
        {
            .type = CPUID_FEATURE_WORD,
            .feat_names =
                {
                    NULL /* fpu */,
                    NULL /* vme */,
                    NULL /* de */,
                    NULL /* pse */,
                    NULL /* tsc */,
                    NULL /* msr */,
                    NULL /* pae */,
                    NULL /* mce */,
                    NULL /* cx8 */,
                    NULL /* apic */,
                    NULL,
                    "syscall",
                    NULL /* mtrr */,
                    NULL /* pge */,
                    NULL /* mca */,
                    NULL /* cmov */,
                    NULL /* pat */,
                    NULL /* pse36 */,
                    NULL,
                    NULL /* Linux mp */,
                    "nx",
                    NULL,
                    "mmxext",
                    NULL /* mmx */,
                    NULL /* fxsr */,
                    "fxsr-opt",
                    "pdpe1gb",
                    "rdtscp",
                    NULL,
                    "lm",
                    "3dnowext",
                    "3dnow",
                },
            .cpuid =
                {
                    .eax = 0x80000001,
                    .reg = R_EDX,
                },
            .tcg_features = TCG_EXT2_FEATURES,
        },
    [FEAT_8000_0001_ECX] =
        {
            .type = CPUID_FEATURE_WORD,
            .feat_names =
                {
                    "lahf-lm",       "cmp-legacy", "svm", "extapic",    "cr8legacy", "abm", "sse4a",   "misalignsse",
                    "3dnowprefetch", "osvw",       "ibs", "xop",        "skinit",    "wdt", NULL,      "lwp",
                    "fma4",          "tce",        NULL,  "nodeid-msr", NULL,        "tbm", "topoext", "perfctr-core",
                    "perfctr-nb",    NULL,         NULL,  NULL,         NULL,        NULL,  NULL,      NULL,
                },
            .cpuid =
                {
                    .eax = 0x80000001,
                    .reg = R_ECX,
                },
            .tcg_features = TCG_EXT3_FEATURES,
            /*
             * TOPOEXT is always allowed but can't be enabled blindly by
             * "-cpu host", as it requires consistent cache topology info
             * to be provided so it doesn't confuse guests.
             */
            .no_autoenable_flags = CPUID_EXT3_TOPOEXT,
        },
    [FEAT_C000_0001_EDX] =
        {
            .type = CPUID_FEATURE_WORD,
            .feat_names =
                {
                    NULL,     NULL,  "xstore", "xstore-en", NULL, NULL, "xcrypt", "xcrypt-en", "ace2", "ace2-en", "phe",
                    "phe-en", "pmm", "pmm-en", NULL,        NULL, NULL, NULL,     NULL,        NULL,   NULL,      NULL,
                    NULL,     NULL,  NULL,     NULL,        NULL, NULL, NULL,     NULL,        NULL,   NULL,
                },
            .cpuid =
                {
                    .eax = 0xC0000001,
                    .reg = R_EDX,
                },
            .tcg_features = TCG_EXT4_FEATURES,
        },
    [FEAT_KVM] =
        {
            .type = CPUID_FEATURE_WORD,
            .feat_names =
                {
                    "kvmclock",
                    "kvm-nopiodelay",
                    "kvm-mmu",
                    "kvmclock",
                    "kvm-asyncpf",
                    "kvm-steal-time",
                    "kvm-pv-eoi",
                    "kvm-pv-unhalt",
                    NULL,
                    "kvm-pv-tlb-flush",
                    "kvm-asyncpf-vmexit",
                    "kvm-pv-ipi",
                    "kvm-poll-control",
                    "kvm-pv-sched-yield",
                    "kvm-asyncpf-int",
                    "kvm-msi-ext-dest-id",
                    NULL,
                    NULL,
                    NULL,
                    NULL,
                    NULL,
                    NULL,
                    NULL,
                    NULL,
                    "kvmclock-stable-bit",
                    NULL,
                    NULL,
                    NULL,
                    NULL,
                    NULL,
                    NULL,
                    NULL,
                },
            .cpuid =
                {
                    .eax = KVM_CPUID_FEATURES,
                    .reg = R_EAX,
                },
            .tcg_features = TCG_KVM_FEATURES,
        },
    [FEAT_KVM_HINTS] =
        {
            .type = CPUID_FEATURE_WORD,
            .feat_names =
                {
                    "kvm-hint-dedicated",
                    NULL,
                    NULL,
                    NULL,
                    NULL,
                    NULL,
                    NULL,
                    NULL,
                    NULL,
                    NULL,
                    NULL,
                    NULL,
                    NULL,
                    NULL,
                    NULL,
                    NULL,
                    NULL,
                    NULL,
                    NULL,
                    NULL,
                    NULL,
                    NULL,
                    NULL,
                    NULL,
                    NULL,
                    NULL,
                    NULL,
                    NULL,
                    NULL,
                    NULL,
                    NULL,
                    NULL,
                },
            .cpuid =
                {
                    .eax = KVM_CPUID_FEATURES,
                    .reg = R_EDX,
                },
            .tcg_features = TCG_KVM_FEATURES,
            /*
             * KVM hints aren't auto-enabled by -cpu host, they need to be
             * explicitly enabled in the command-line.
             */
            .no_autoenable_flags = ~0U,
        },
    [FEAT_SVM] =
        {
            .type = CPUID_FEATURE_WORD,
            .feat_names =
                {
                    "npt",
                    "lbrv",
                    "svm-lock",
                    "nrip-save",
                    "tsc-scale",
                    "vmcb-clean",
                    "flushbyasid",
                    "decodeassists",
                    NULL,
                    NULL,
                    "pause-filter",
                    NULL,
                    "pfthreshold",
                    "avic",
                    NULL,
                    "v-vmsave-vmload",
                    "vgif",
                    "gmet",
                    NULL,
                    NULL,
                    NULL,
                    NULL,
                    NULL,
                    NULL,
                    NULL,
                    "vnmi",
                    NULL,
                    NULL,
                    "svme-addr-chk",
                    NULL,
                    NULL,
                    NULL,
                },
            .cpuid =
                {
                    .eax = 0x8000000A,
                    .reg = R_EDX,
                },
            .tcg_features = TCG_SVM_FEATURES,
        },
    [FEAT_7_0_EBX] =
        {
            .type = CPUID_FEATURE_WORD,
            .feat_names =
                {
                    "fsgsbase",   "tsc-adjust", "sgx",        "bmi1",     "hle",      "avx2",     "fdp-excptn-only",
                    "smep",       "bmi2",       "erms",       "invpcid",  "rtm",      NULL,       "zero-fcs-fds",
                    "mpx",        NULL,         "avx512f",    "avx512dq", "rdseed",   "adx",      "smap",
                    "avx512ifma", "pcommit",    "clflushopt", "clwb",     "intel-pt", "avx512pf", "avx512er",
                    "avx512cd",   "sha-ni",     "avx512bw",   "avx512vl",
                },
            .cpuid =
                {
                    .eax = 7,
                    .needs_ecx = true,
                    .ecx = 0,
                    .reg = R_EBX,
                },
            .tcg_features = TCG_7_0_EBX_FEATURES,
        },
    [FEAT_7_0_ECX] =
        {
            .type = CPUID_FEATURE_WORD,
            .feat_names =
                {
                    NULL,         "avx512vbmi",  "umip",         "pku",       NULL /* ospke */,
                    "waitpkg",    "avx512vbmi2", "cet-ss",       "gfni",      "vaes",
                    "vpclmulqdq", "avx512vnni",  "avx512bitalg", NULL,        "avx512-vpopcntdq",
                    NULL,         "la57",        NULL,           NULL,        NULL,
                    NULL,         NULL,          "rdpid",        NULL,        "bus-lock-detect",
                    "cldemote",   NULL,          "movdiri",      "movdir64b", NULL,
                    "sgxlc",      "pks",
                },
            .cpuid =
                {
                    .eax = 7,
                    .needs_ecx = true,
                    .ecx = 0,
                    .reg = R_ECX,
                },
            .tcg_features = TCG_7_0_ECX_FEATURES,
        },
    [FEAT_7_0_EDX] =
        {
            .type = CPUID_FEATURE_WORD,
            .feat_names =
                {
                    NULL,
                    NULL,
                    "avx512-4vnniw",
                    "avx512-4fmaps",
                    "fsrm",
                    NULL,
                    NULL,
                    NULL,
                    "avx512-vp2intersect",
                    NULL,
                    "md-clear",
                    NULL,
                    NULL,
                    NULL,
                    "serialize",
                    NULL,
                    "tsx-ldtrk",
                    NULL,
                    NULL /* pconfig */,
                    "arch-lbr",
                    "cet-ibt",
                    NULL,
                    "amx-bf16",
                    "avx512-fp16",
                    "amx-tile",
                    "amx-int8",
                    "spec-ctrl",
                    "stibp",
                    "flush-l1d",
                    "arch-capabilities",
                    "core-capability",
                    "ssbd",
                },
            .cpuid =
                {
                    .eax = 7,
                    .needs_ecx = true,
                    .ecx = 0,
                    .reg = R_EDX,
                },
            .tcg_features = TCG_7_0_EDX_FEATURES,
        },
    [FEAT_7_1_EAX] =
        {
            .type = CPUID_FEATURE_WORD,
            .feat_names =
                {
                    "sha512", "sm3",  "sm4",  NULL,      "avx-vnni", "avx512-bf16", NULL, "cmpccxadd",
                    NULL,     NULL,   "fzrm", "fsrs",    "fsrc",     NULL,          NULL, NULL,
                    NULL,     "fred", "lkgs", "wrmsrns", NULL,       "amx-fp16",    NULL, "avx-ifma",
                    NULL,     NULL,   "lam",  NULL,      NULL,       NULL,          NULL, "movrs",
                },
            .cpuid =
                {
                    .eax = 7,
                    .needs_ecx = true,
                    .ecx = 1,
                    .reg = R_EAX,
                },
            .tcg_features = TCG_7_1_EAX_FEATURES,
        },
    [FEAT_7_1_ECX] =
        {
            .type = CPUID_FEATURE_WORD,
            .feat_names =
                {
                    NULL, NULL, NULL, NULL, NULL, "msr-imm", NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL,
                    NULL, NULL, NULL, NULL, NULL, NULL,      NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL,
                },
            .cpuid =
                {
                    .eax = 7,
                    .needs_ecx = true,
                    .ecx = 1,
                    .reg = R_ECX,
                },
            .tcg_features = TCG_7_1_ECX_FEATURES,
        },
    [FEAT_7_1_EDX] =
        {
            .type = CPUID_FEATURE_WORD,
            .feat_names =
                {
                    NULL,
                    NULL,
                    NULL,
                    NULL,
                    "avx-vnni-int8",
                    "avx-ne-convert",
                    NULL,
                    NULL,
                    "amx-complex",
                    NULL,
                    "avx-vnni-int16",
                    NULL,
                    NULL,
                    NULL,
                    "prefetchiti",
                    NULL,
                    NULL,
                    NULL,
                    NULL,
                    "avx10",
                    NULL,
                    "apxf",
                    NULL,
                    NULL,
                    NULL,
                    NULL,
                    NULL,
                    NULL,
                    NULL,
                    NULL,
                    NULL,
                    NULL,
                },
            .cpuid =
                {
                    .eax = 7,
                    .needs_ecx = true,
                    .ecx = 1,
                    .reg = R_EDX,
                },
            .tcg_features = TCG_7_1_EDX_FEATURES,
        },
    [FEAT_7_2_EDX] =
        {
            .type = CPUID_FEATURE_WORD,
            .feat_names =
                {
                    "intel-psfd", "ipred-ctrl", "rrsba-ctrl", "ddpd-u", "bhi-ctrl", "mcdt-no", NULL, NULL,
                    NULL,         NULL,         NULL,         NULL,     NULL,       NULL,      NULL, NULL,
                    NULL,         NULL,         NULL,         NULL,     NULL,       NULL,      NULL, NULL,
                    NULL,         NULL,         NULL,         NULL,     NULL,       NULL,      NULL, NULL,
                },
            .cpuid =
                {
                    .eax = 7,
                    .needs_ecx = true,
                    .ecx = 2,
                    .reg = R_EDX,
                },
            .tcg_features = TCG_7_2_EDX_FEATURES,
        },
    [FEAT_1E_1_EAX] =
        {
            .type = CPUID_FEATURE_WORD,
            .feat_names =
                {
                    "amx-int8-alias",
                    "amx-bf16-alias",
                    "amx-complex-alias",
                    "amx-fp16-alias",
                    "amx-fp8",
                    NULL,
                    "amx-tf32",
                    "amx-avx512",
                    "amx-movrs",
                    NULL,
                    NULL,
                    NULL,
                    NULL,
                    NULL,
                    NULL,
                    NULL,
                    NULL,
                    NULL,
                    NULL,
                    NULL,
                    NULL,
                    NULL,
                    NULL,
                    NULL,
                    NULL,
                    NULL,
                    NULL,
                    NULL,
                    NULL,
                    NULL,
                    NULL,
                    NULL,
                },
            .cpuid =
                {
                    .eax = 0x1e,
                    .needs_ecx = true,
                    .ecx = 1,
                    .reg = R_EAX,
                },
            .tcg_features = TCG_1E_1_EAX_FEATURES,
        },
    [FEAT_24_0_EBX] =
        {
            .type = CPUID_FEATURE_WORD,
            .feat_names =
                {
                    [16] = "avx10-128",
                    [17] = "avx10-256",
                    [18] = "avx10-512",
                },
            .cpuid =
                {
                    .eax = 0x24,
                    .needs_ecx = true,
                    .ecx = 0,
                    .reg = R_EBX,
                },
            .tcg_features = TCG_24_0_EBX_FEATURES,
        },
    [FEAT_29_0_EBX] =
        {
            .type = CPUID_FEATURE_WORD,
            .feat_names =
                {
                    "apx-nci-ndd-nf",
                    NULL,
                    NULL,
                    NULL,
                    NULL,
                    NULL,
                    NULL,
                    NULL,
                    NULL,
                    NULL,
                    NULL,
                    NULL,
                    NULL,
                    NULL,
                    NULL,
                    NULL,
                    NULL,
                    NULL,
                    NULL,
                    NULL,
                    NULL,
                    NULL,
                    NULL,
                    NULL,
                    NULL,
                    NULL,
                    NULL,
                    NULL,
                    NULL,
                    NULL,
                    NULL,
                    NULL,
                },
            .cpuid =
                {
                    .eax = 0x29,
                    .needs_ecx = true,
                    .ecx = 0,
                    .reg = R_EBX,
                },
            .tcg_features = TCG_29_0_EBX_FEATURES,
        },
    [FEAT_24_1_ECX] =
        {
            .type = CPUID_FEATURE_WORD,
            .feat_names =
                {
                    [2] = "avx10-vnni-int",
                },
            .cpuid =
                {
                    .eax = 0x24,
                    .needs_ecx = true,
                    .ecx = 1,
                    .reg = R_ECX,
                },
            .tcg_features = TCG_24_1_ECX_FEATURES,
        },
    [FEAT_8000_0007_EDX] =
        {
            .type = CPUID_FEATURE_WORD,
            .feat_names =
                {
                    NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, "invtsc", NULL, NULL, NULL, NULL, NULL, NULL, NULL,
                    NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL,     NULL, NULL, NULL, NULL, NULL, NULL, NULL,
                },
            .cpuid =
                {
                    .eax = 0x80000007,
                    .reg = R_EDX,
                },
            .tcg_features = TCG_APM_FEATURES,
            .unmigratable_flags = CPUID_APM_INVTSC,
        },
    [FEAT_8000_0007_EBX] =
        {
            .type = CPUID_FEATURE_WORD,
            .feat_names =
                {
                    "overflow-recov",
                    "succor",
                    NULL,
                    NULL,
                    NULL,
                    NULL,
                    NULL,
                    NULL,
                    NULL,
                    NULL,
                    NULL,
                    NULL,
                    NULL,
                    NULL,
                    NULL,
                    NULL,
                    NULL,
                    NULL,
                    NULL,
                    NULL,
                    NULL,
                    NULL,
                    NULL,
                    NULL,
                    NULL,
                    NULL,
                    NULL,
                    NULL,
                    NULL,
                    NULL,
                    NULL,
                    NULL,
                },
            .cpuid =
                {
                    .eax = 0x80000007,
                    .reg = R_EBX,
                },
            .tcg_features = 0,
            .unmigratable_flags = 0,
        },
    [FEAT_8000_0008_EBX] =
        {
            .type = CPUID_FEATURE_WORD,
            .feat_names =
                {
                    "clzero",   NULL,        "xsaveerptr", NULL,        NULL,       NULL,
                    NULL,       NULL,        NULL,         "wbnoinvd",  NULL,       NULL,
                    "ibpb",     NULL,        "ibrs",       "amd-stibp", NULL,       "stibp-always-on",
                    NULL,       NULL,        NULL,         NULL,        NULL,       NULL,
                    "amd-ssbd", "virt-ssbd", "amd-no-ssb", NULL,        "amd-psfd", NULL,
                    NULL,       NULL,
                },
            .cpuid =
                {
                    .eax = 0x80000008,
                    .reg = R_EBX,
                },
            .tcg_features = TCG_8000_0008_EBX,
            .unmigratable_flags = 0,
        },
    [FEAT_8000_0021_EAX] =
        {
            .type = CPUID_FEATURE_WORD,
            .feat_names =
                {
                    "no-nested-data-bp",
                    "fs-gs-base-ns",
                    "lfence-always-serializing",
                    NULL,
                    NULL,
                    "verw-clear",
                    "null-sel-clr-base",
                    NULL,
                    "auto-ibrs",
                    NULL,
                    NULL,
                    NULL,
                    NULL,
                    NULL,
                    NULL,
                    NULL,
                    NULL,
                    NULL,
                    NULL,
                    NULL,
                    "prefetchi",
                    NULL,
                    NULL,
                    NULL,
                    "eraps",
                    NULL,
                    NULL,
                    "sbpb",
                    "ibpb-brtype",
                    "srso-no",
                    "srso-user-kernel-no",
                    NULL,
                },
            .cpuid =
                {
                    .eax = 0x80000021,
                    .reg = R_EAX,
                },
            .tcg_features = TCG_8000_0021_EAX_FEATURES,
            .unmigratable_flags = 0,
        },
    [FEAT_8000_0021_EBX] =
        {
            .type = CPUID_FEATURE_WORD,
            .cpuid =
                {
                    .eax = 0x80000021,
                    .reg = R_EBX,
                },
            .tcg_features = 0,
            .unmigratable_flags = 0,
        },
    [FEAT_8000_0021_ECX] =
        {
            .type = CPUID_FEATURE_WORD,
            .feat_names =
                {
                    NULL, "tsa-sq-no", "tsa-l1-no", NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL,
                    NULL, NULL,        NULL,        NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL,
                    NULL, NULL,        NULL,        NULL, NULL, NULL, NULL, NULL, NULL, NULL,
                },
            .cpuid =
                {
                    .eax = 0x80000021,
                    .reg = R_ECX,
                },
            .tcg_features = 0,
            .unmigratable_flags = 0,
        },
    [FEAT_8000_0022_EAX] =
        {
            .type = CPUID_FEATURE_WORD,
            .feat_names =
                {
                    "perfmon-v2", NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL,
                    NULL,         NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL,
                    NULL,         NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL,
                },
            .cpuid =
                {
                    .eax = 0x80000022,
                    .reg = R_EAX,
                },
            .tcg_features = 0,
            .unmigratable_flags = 0,
        },
    [FEAT_XSAVE] =
        {
            .type = CPUID_FEATURE_WORD,
            .feat_names =
                {
                    "xsaveopt", "xsavec", "xgetbv1", "xsaves", "xfd", NULL, NULL, NULL, NULL, NULL, NULL,
                    NULL,       NULL,     NULL,      NULL,     NULL,  NULL, NULL, NULL, NULL, NULL, NULL,
                    NULL,       NULL,     NULL,      NULL,     NULL,  NULL, NULL, NULL, NULL, NULL,
                },
            .cpuid =
                {
                    .eax = 0xd,
                    .needs_ecx = true,
                    .ecx = 1,
                    .reg = R_EAX,
                },
            .tcg_features = TCG_XSAVE_FEATURES,
        },
    [FEAT_XSAVE_XSS_LO] =
        {
            .type = CPUID_FEATURE_WORD,
            .feat_names =
                {
                    NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL,
                    NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL,
                },
            .cpuid =
                {
                    .eax = 0xD,
                    .needs_ecx = true,
                    .ecx = 1,
                    .reg = R_ECX,
                },
            .migratable_flags = XSTATE_CET_U_MASK | XSTATE_CET_S_MASK | XSTATE_ARCH_LBR_MASK,
        },
    [FEAT_XSAVE_XSS_HI] =
        {
            .type = CPUID_FEATURE_WORD,
            .cpuid = {.eax = 0xD, .needs_ecx = true, .ecx = 1, .reg = R_EDX},
        },
    [FEAT_6_EAX] =
        {
            .type = CPUID_FEATURE_WORD,
            .feat_names =
                {
                    NULL, NULL, "arat", NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL,
                    NULL, NULL, NULL,   NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL,
                },
            .cpuid =
                {
                    .eax = 6,
                    .reg = R_EAX,
                },
            .tcg_features = TCG_6_EAX_FEATURES,
        },
    [FEAT_XSAVE_XCR0_LO] =
        {
            .type = CPUID_FEATURE_WORD,
            .cpuid =
                {
                    .eax = 0xD,
                    .needs_ecx = true,
                    .ecx = 0,
                    .reg = R_EAX,
                },
            .tcg_features = XSTATE_FP_MASK | XSTATE_SSE_MASK | XSTATE_YMM_MASK | XSTATE_BNDREGS_MASK |
                            XSTATE_BNDCSR_MASK | XSTATE_PKRU_MASK,
            .migratable_flags = XSTATE_FP_MASK | XSTATE_SSE_MASK | XSTATE_YMM_MASK | XSTATE_BNDREGS_MASK |
                                XSTATE_BNDCSR_MASK | XSTATE_OPMASK_MASK | XSTATE_ZMM_Hi256_MASK | XSTATE_Hi16_ZMM_MASK |
                                XSTATE_PKRU_MASK | XSTATE_XTILE_CFG_MASK | XSTATE_XTILE_DATA_MASK | XSTATE_APX_MASK,
        },
    [FEAT_XSAVE_XCR0_HI] =
        {
            .type = CPUID_FEATURE_WORD,
            .cpuid =
                {
                    .eax = 0xD,
                    .needs_ecx = true,
                    .ecx = 0,
                    .reg = R_EDX,
                },
            .tcg_features = 0U,
        },
    /*Below are MSR exposed features*/
    [FEAT_ARCH_CAPABILITIES] =
        {
            .type = MSR_FEATURE_WORD,
            .feat_names =
                {
                    "rdctl-no",
                    "ibrs-all",
                    "rsba",
                    "skip-l1dfl-vmentry",
                    "ssb-no",
                    "mds-no",
                    "pschange-mc-no",
                    "tsx-ctrl",
                    "taa-no",
                    NULL,
                    NULL,
                    NULL,
                    NULL,
                    "sbdr-ssdp-no",
                    "fbsdp-no",
                    "psdp-no",
                    NULL,
                    "fb-clear",
                    NULL,
                    NULL,
                    "bhi-no",
                    NULL,
                    NULL,
                    NULL,
                    "pbrsb-no",
                    NULL,
                    "gds-no",
                    "rfds-no",
                    "rfds-clear",
                    NULL,
                    NULL,
                    NULL,
                    NULL,
                    NULL,
                    NULL,
                    NULL,
                    NULL,
                    NULL,
                    NULL,
                    NULL,
                    NULL,
                    NULL,
                    NULL,
                    NULL,
                    NULL,
                    NULL,
                    NULL,
                    NULL,
                    NULL,
                    NULL,
                    NULL,
                    NULL,
                    NULL,
                    NULL,
                    NULL,
                    NULL,
                    NULL,
                    NULL,
                    NULL,
                    NULL,
                    NULL,
                    NULL,
                    "its-no",
                    NULL,
                },
            .msr =
                {
                    .index = MSR_IA32_ARCH_CAPABILITIES,
                },
            /*
             * FEAT_ARCH_CAPABILITIES only affects a read-only MSR, which
             * cannot be read from user mode.  Therefore, it has no impact
             > on any user-mode operation, and warnings about unsupported
             * features do not matter.
             */
            .tcg_features = ~0U,
        },
    [FEAT_CORE_CAPABILITY] =
        {
            .type = MSR_FEATURE_WORD,
            .feat_names =
                {
                    NULL, NULL, NULL, NULL, NULL, "split-lock-detect",
                    NULL, NULL, NULL, NULL, NULL, NULL,
                    NULL, NULL, NULL, NULL, NULL, NULL,
                    NULL, NULL, NULL, NULL, NULL, NULL,
                    NULL, NULL, NULL, NULL, NULL, NULL,
                    NULL, NULL,
                },
            .msr =
                {
                    .index = MSR_IA32_CORE_CAPABILITY,
                },
        },
    [FEAT_PERF_CAPABILITIES] =
        {
            .type = MSR_FEATURE_WORD,
            .feat_names =
                {
                    NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, "full-width-write",
                    NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL,
                    NULL, NULL, NULL, NULL,
                },
            .msr =
                {
                    .index = MSR_IA32_PERF_CAPABILITIES,
                },
        },

    [FEAT_VMX_PROCBASED_CTLS] = {.type = MSR_FEATURE_WORD,
                                 .feat_names =
                                     {
                                         NULL,
                                         NULL,
                                         "vmx-vintr-pending",
                                         "vmx-tsc-offset",
                                         NULL,
                                         NULL,
                                         NULL,
                                         "vmx-hlt-exit",
                                         NULL,
                                         "vmx-invlpg-exit",
                                         "vmx-mwait-exit",
                                         "vmx-rdpmc-exit",
                                         "vmx-rdtsc-exit",
                                         NULL,
                                         NULL,
                                         "vmx-cr3-load-noexit",
                                         "vmx-cr3-store-noexit",
                                         NULL,
                                         NULL,
                                         "vmx-cr8-load-exit",
                                         "vmx-cr8-store-exit",
                                         "vmx-flexpriority",
                                         "vmx-vnmi-pending",
                                         "vmx-movdr-exit",
                                         "vmx-io-exit",
                                         "vmx-io-bitmap",
                                         NULL,
                                         "vmx-mtf",
                                         "vmx-msr-bitmap",
                                         "vmx-monitor-exit",
                                         "vmx-pause-exit",
                                         "vmx-secondary-ctls",
                                     },
                                 .msr =
                                     {
                                         .index = MSR_IA32_VMX_TRUE_PROCBASED_CTLS,
                                     }},

    [FEAT_VMX_SECONDARY_CTLS] = {.type = MSR_FEATURE_WORD,
                                 .feat_names =
                                     {
                                         "vmx-apicv-xapic",
                                         "vmx-ept",
                                         "vmx-desc-exit",
                                         "vmx-rdtscp-exit",
                                         "vmx-apicv-x2apic",
                                         "vmx-vpid",
                                         "vmx-wbinvd-exit",
                                         "vmx-unrestricted-guest",
                                         "vmx-apicv-register",
                                         "vmx-apicv-vid",
                                         "vmx-ple",
                                         "vmx-rdrand-exit",
                                         "vmx-invpcid-exit",
                                         "vmx-vmfunc",
                                         "vmx-shadow-vmcs",
                                         "vmx-encls-exit",
                                         "vmx-rdseed-exit",
                                         "vmx-pml",
                                         NULL,
                                         NULL,
                                         "vmx-xsaves",
                                         NULL,
                                         "vmx-mbec",
                                         NULL,
                                         NULL,
                                         "vmx-tsc-scaling",
                                         "vmx-enable-user-wait-pause",
                                         NULL,
                                         NULL,
                                         NULL,
                                         NULL,
                                         NULL,
                                     },
                                 .msr =
                                     {
                                         .index = MSR_IA32_VMX_PROCBASED_CTLS2,
                                     }},

    [FEAT_VMX_PINBASED_CTLS] = {.type = MSR_FEATURE_WORD,
                                .feat_names =
                                    {
                                        "vmx-intr-exit",
                                        NULL,
                                        NULL,
                                        "vmx-nmi-exit",
                                        NULL,
                                        "vmx-vnmi",
                                        "vmx-preemption-timer",
                                        "vmx-posted-intr",
                                        NULL,
                                        NULL,
                                        NULL,
                                        NULL,
                                        NULL,
                                        NULL,
                                        NULL,
                                        NULL,
                                        NULL,
                                        NULL,
                                        NULL,
                                        NULL,
                                        NULL,
                                        NULL,
                                        NULL,
                                        NULL,
                                        NULL,
                                        NULL,
                                        NULL,
                                        NULL,
                                        NULL,
                                        NULL,
                                        NULL,
                                        NULL,
                                    },
                                .msr =
                                    {
                                        .index = MSR_IA32_VMX_TRUE_PINBASED_CTLS,
                                    }},

    [FEAT_VMX_EXIT_CTLS] = {.type = MSR_FEATURE_WORD,
                            /*
                             * VMX_VM_EXIT_HOST_ADDR_SPACE_SIZE is copied from
                             * the LM CPUID bit.
                             */
                            .feat_names =
                                {
                                    NULL,
                                    NULL,
                                    "vmx-exit-nosave-debugctl",
                                    NULL,
                                    NULL,
                                    NULL,
                                    NULL,
                                    NULL,
                                    NULL,
                                    NULL /* vmx-exit-host-addr-space-size */,
                                    NULL,
                                    NULL,
                                    "vmx-exit-load-perf-global-ctrl",
                                    NULL,
                                    NULL,
                                    "vmx-exit-ack-intr",
                                    NULL,
                                    NULL,
                                    "vmx-exit-save-pat",
                                    "vmx-exit-load-pat",
                                    "vmx-exit-save-efer",
                                    "vmx-exit-load-efer",
                                    "vmx-exit-save-preemption-timer",
                                    "vmx-exit-clear-bndcfgs",
                                    NULL,
                                    "vmx-exit-clear-rtit-ctl",
                                    NULL,
                                    NULL,
                                    "vmx-exit-save-cet",
                                    "vmx-exit-load-pkrs",
                                    NULL,
                                    "vmx-exit-secondary-ctls",
                                },
                            .msr =
                                {
                                    .index = MSR_IA32_VMX_TRUE_EXIT_CTLS,
                                }},

    [FEAT_VMX_ENTRY_CTLS] = {.type = MSR_FEATURE_WORD,
                             .feat_names =
                                 {
                                     NULL,
                                     NULL,
                                     "vmx-entry-noload-debugctl",
                                     NULL,
                                     NULL,
                                     NULL,
                                     NULL,
                                     NULL,
                                     NULL,
                                     "vmx-entry-ia32e-mode",
                                     NULL,
                                     NULL,
                                     NULL,
                                     "vmx-entry-load-perf-global-ctrl",
                                     "vmx-entry-load-pat",
                                     "vmx-entry-load-efer",
                                     "vmx-entry-load-bndcfgs",
                                     NULL,
                                     "vmx-entry-load-rtit-ctl",
                                     NULL,
                                     "vmx-entry-load-cet",
                                     NULL,
                                     "vmx-entry-load-pkrs",
                                     "vmx-entry-load-fred",
                                     NULL,
                                     NULL,
                                     NULL,
                                     NULL,
                                     NULL,
                                     NULL,
                                     NULL,
                                     NULL,
                                 },
                             .msr =
                                 {
                                     .index = MSR_IA32_VMX_TRUE_ENTRY_CTLS,
                                 }},

    [FEAT_VMX_MISC] = {.type = MSR_FEATURE_WORD,
                       .feat_names =
                           {
                               NULL,
                               NULL,
                               NULL,
                               NULL,
                               NULL,
                               "vmx-store-lma",
                               "vmx-activity-hlt",
                               "vmx-activity-shutdown",
                               "vmx-activity-wait-sipi",
                               NULL,
                               NULL,
                               NULL,
                               NULL,
                               NULL,
                               NULL,
                               NULL,
                               NULL,
                               NULL,
                               NULL,
                               NULL,
                               NULL,
                               NULL,
                               NULL,
                               NULL,
                               NULL,
                               NULL,
                               NULL,
                               NULL,
                               NULL,
                               "vmx-vmwrite-vmexit-fields",
                               "vmx-zero-len-inject",
                               NULL,
                           },
                       .msr =
                           {
                               .index = MSR_IA32_VMX_MISC,
                           }},

    [FEAT_VMX_EPT_VPID_CAPS] = {.type = MSR_FEATURE_WORD,
                                .feat_names =
                                    {
                                        "vmx-ept-execonly",
                                        NULL,
                                        NULL,
                                        NULL,
                                        NULL,
                                        NULL,
                                        "vmx-page-walk-4",
                                        "vmx-page-walk-5",
                                        NULL,
                                        NULL,
                                        NULL,
                                        NULL,
                                        NULL,
                                        NULL,
                                        NULL,
                                        NULL,
                                        "vmx-ept-2mb",
                                        "vmx-ept-1gb",
                                        NULL,
                                        NULL,
                                        "vmx-invept",
                                        "vmx-eptad",
                                        "vmx-ept-advanced-exitinfo",
                                        NULL,
                                        NULL,
                                        "vmx-invept-single-context",
                                        "vmx-invept-all-context",
                                        NULL,
                                        NULL,
                                        NULL,
                                        NULL,
                                        NULL,
                                        "vmx-invvpid",
                                        NULL,
                                        NULL,
                                        NULL,
                                        NULL,
                                        NULL,
                                        NULL,
                                        NULL,
                                        "vmx-invvpid-single-addr",
                                        "vmx-invept-single-context",
                                        "vmx-invvpid-all-context",
                                        "vmx-invept-single-context-noglobals",
                                        NULL,
                                        NULL,
                                        NULL,
                                        NULL,
                                        NULL,
                                        NULL,
                                        NULL,
                                        NULL,
                                        NULL,
                                        NULL,
                                        NULL,
                                        NULL,
                                        NULL,
                                        NULL,
                                        NULL,
                                        NULL,
                                        NULL,
                                        NULL,
                                        NULL,
                                        NULL,
                                    },
                                .msr =
                                    {
                                        .index = MSR_IA32_VMX_EPT_VPID_CAP,
                                    }},

    [FEAT_VMX_BASIC] =
        {
            .type = MSR_FEATURE_WORD,
            .feat_names =
                {
                    [54] = "vmx-ins-outs",
                    [55] = "vmx-true-ctls",
                    [56] = "vmx-any-errcode",
                    [58] = "vmx-nested-exception",
                },
            .msr =
                {
                    .index = MSR_IA32_VMX_BASIC,
                },
            /* Just to be safe - we don't support setting the MSEG version field.  */
            .no_autoenable_flags = MSR_VMX_BASIC_DUAL_MONITOR,
        },

    [FEAT_VMX_VMFUNC] = {.type = MSR_FEATURE_WORD,
                         .feat_names =
                             {
                                 [0] = "vmx-eptp-switching",
                             },
                         .msr =
                             {
                                 .index = MSR_IA32_VMX_VMFUNC,
                             }},

    [FEAT_14_0_ECX] =
        {
            .type = CPUID_FEATURE_WORD,
            .feat_names =
                {
                    NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL,           NULL,
                    NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL,           NULL,
                    NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, "intel-pt-lip",
                },
            .cpuid =
                {
                    .eax = 0x14,
                    .needs_ecx = true,
                    .ecx = 0,
                    .reg = R_ECX,
                },
            .tcg_features = TCG_14_0_ECX_FEATURES,
        },

    [FEAT_SGX_12_0_EAX] =
        {
            .type = CPUID_FEATURE_WORD,
            .feat_names =
                {
                    "sgx1",         "sgx2", NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL,
                    "sgx-edeccssa", NULL,   NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL,
                    NULL,           NULL,   NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL,
                },
            .cpuid =
                {
                    .eax = 0x12,
                    .needs_ecx = true,
                    .ecx = 0,
                    .reg = R_EAX,
                },
            .tcg_features = TCG_SGX_12_0_EAX_FEATURES,
        },

    [FEAT_SGX_12_0_EBX] =
        {
            .type = CPUID_FEATURE_WORD,
            .feat_names =
                {
                    "sgx-exinfo", NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL,
                    NULL,         NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL,
                    NULL,         NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL,
                },
            .cpuid =
                {
                    .eax = 0x12,
                    .needs_ecx = true,
                    .ecx = 0,
                    .reg = R_EBX,
                },
            .tcg_features = TCG_SGX_12_0_EBX_FEATURES,
        },

    [FEAT_SGX_12_1_EAX] =
        {
            .type = CPUID_FEATURE_WORD,
            .feat_names =
                {
                    NULL,
                    "sgx-debug",
                    "sgx-mode64",
                    NULL,
                    "sgx-provisionkey",
                    "sgx-tokenkey",
                    NULL,
                    "sgx-kss",
                    NULL,
                    NULL,
                    "sgx-aex-notify",
                    NULL,
                    NULL,
                    NULL,
                    NULL,
                    NULL,
                    NULL,
                    NULL,
                    NULL,
                    NULL,
                    NULL,
                    NULL,
                    NULL,
                    NULL,
                    NULL,
                    NULL,
                    NULL,
                    NULL,
                    NULL,
                    NULL,
                    NULL,
                    NULL,
                },
            .cpuid =
                {
                    .eax = 0x12,
                    .needs_ecx = true,
                    .ecx = 1,
                    .reg = R_EAX,
                },
            .tcg_features = TCG_SGX_12_1_EAX_FEATURES,
        },
};

static FeatureDep feature_dependencies[] = {
    {
        .from = {FEAT_7_0_EDX, CPUID_7_0_EDX_ARCH_CAPABILITIES},
        .to = {FEAT_ARCH_CAPABILITIES, ~0ull},
    },
    {
        .from = {FEAT_7_0_EDX, CPUID_7_0_EDX_CORE_CAPABILITY},
        .to = {FEAT_CORE_CAPABILITY, ~0ull},
    },
    {
        .from = {FEAT_1_ECX, CPUID_EXT_PDCM},
        .to = {FEAT_PERF_CAPABILITIES, ~0ull},
    },
    {
        .from = {FEAT_1_ECX, CPUID_EXT_VMX},
        .to = {FEAT_VMX_PROCBASED_CTLS, ~0ull},
    },
    {
        .from = {FEAT_1_ECX, CPUID_EXT_VMX},
        .to = {FEAT_VMX_PINBASED_CTLS, ~0ull},
    },
    {
        .from = {FEAT_1_ECX, CPUID_EXT_VMX},
        .to = {FEAT_VMX_EXIT_CTLS, ~0ull},
    },
    {
        .from = {FEAT_1_ECX, CPUID_EXT_VMX},
        .to = {FEAT_VMX_ENTRY_CTLS, ~0ull},
    },
    {
        .from = {FEAT_1_ECX, CPUID_EXT_VMX},
        .to = {FEAT_VMX_MISC, ~0ull},
    },
    {
        .from = {FEAT_1_ECX, CPUID_EXT_VMX},
        .to = {FEAT_VMX_BASIC, ~0ull},
    },
    {
        .from = {FEAT_8000_0001_EDX, CPUID_EXT2_LM},
        .to = {FEAT_VMX_ENTRY_CTLS, VMX_VM_ENTRY_IA32E_MODE},
    },
    {
        .from = {FEAT_VMX_PROCBASED_CTLS, VMX_CPU_BASED_ACTIVATE_SECONDARY_CONTROLS},
        .to = {FEAT_VMX_SECONDARY_CTLS, ~0ull},
    },
    {
        .from = {FEAT_XSAVE, CPUID_XSAVE_XSAVES},
        .to = {FEAT_VMX_SECONDARY_CTLS, VMX_SECONDARY_EXEC_XSAVES},
    },
    {
        .from = {FEAT_1_ECX, CPUID_EXT_RDRAND},
        .to = {FEAT_VMX_SECONDARY_CTLS, VMX_SECONDARY_EXEC_RDRAND_EXITING},
    },
    {
        .from = {FEAT_7_0_EBX, CPUID_7_0_EBX_INVPCID},
        .to = {FEAT_VMX_SECONDARY_CTLS, VMX_SECONDARY_EXEC_ENABLE_INVPCID},
    },
    {
        .from = {FEAT_7_0_EBX, CPUID_7_0_EBX_MPX},
        .to = {FEAT_VMX_EXIT_CTLS, VMX_VM_EXIT_CLEAR_BNDCFGS},
    },
    {
        .from = {FEAT_7_0_EBX, CPUID_7_0_EBX_MPX},
        .to = {FEAT_VMX_ENTRY_CTLS, VMX_VM_ENTRY_LOAD_BNDCFGS},
    },
    {
        .from = {FEAT_7_0_EBX, CPUID_7_0_EBX_RDSEED},
        .to = {FEAT_VMX_SECONDARY_CTLS, VMX_SECONDARY_EXEC_RDSEED_EXITING},
    },
    {
        .from = {FEAT_7_0_EBX, CPUID_7_0_EBX_INTEL_PT},
        .to = {FEAT_14_0_ECX, ~0ull},
    },
    {
        .from = {FEAT_8000_0001_EDX, CPUID_EXT2_RDTSCP},
        .to = {FEAT_VMX_SECONDARY_CTLS, VMX_SECONDARY_EXEC_RDTSCP},
    },
    {
        .from = {FEAT_VMX_SECONDARY_CTLS, VMX_SECONDARY_EXEC_ENABLE_EPT},
        .to = {FEAT_VMX_EPT_VPID_CAPS, 0xffffffffull},
    },
    {
        .from = {FEAT_VMX_SECONDARY_CTLS, VMX_SECONDARY_EXEC_ENABLE_EPT},
        .to = {FEAT_VMX_SECONDARY_CTLS, VMX_SECONDARY_EXEC_UNRESTRICTED_GUEST},
    },
    {
        .from = {FEAT_VMX_SECONDARY_CTLS, VMX_SECONDARY_EXEC_ENABLE_EPT},
        .to = {FEAT_VMX_SECONDARY_CTLS, VMX_SECONDARY_EXEC_MODE_BASED_EPT_EXEC},
    },
    {
        .from = {FEAT_VMX_SECONDARY_CTLS, VMX_SECONDARY_EXEC_ENABLE_VPID},
        .to = {FEAT_VMX_EPT_VPID_CAPS, 0xffffffffull << 32},
    },
    {
        .from = {FEAT_VMX_SECONDARY_CTLS, VMX_SECONDARY_EXEC_ENABLE_VMFUNC},
        .to = {FEAT_VMX_VMFUNC, ~0ull},
    },
    {
        .from = {FEAT_8000_0001_ECX, CPUID_EXT3_SVM},
        .to = {FEAT_SVM, ~0ull},
    },
    {
        .from = {FEAT_7_0_ECX, CPUID_7_0_ECX_WAITPKG},
        .to = {FEAT_VMX_SECONDARY_CTLS, VMX_SECONDARY_EXEC_ENABLE_USER_WAIT_PAUSE},
    },
    {
        .from = {FEAT_8000_0001_EDX, CPUID_EXT2_LM},
        .to = {FEAT_7_1_EAX, CPUID_7_1_EAX_FRED},
    },
    {
        .from = {FEAT_7_1_EAX, CPUID_7_1_EAX_LKGS},
        .to = {FEAT_7_1_EAX, CPUID_7_1_EAX_FRED},
    },
    {
        .from = {FEAT_7_0_EBX, CPUID_7_0_EBX_SGX},
        .to = {FEAT_7_0_ECX, CPUID_7_0_ECX_SGX_LC},
    },
    {
        .from = {FEAT_7_0_EBX, CPUID_7_0_EBX_SGX},
        .to = {FEAT_SGX_12_0_EAX, ~0ull},
    },
    {
        .from = {FEAT_7_0_EBX, CPUID_7_0_EBX_SGX},
        .to = {FEAT_SGX_12_0_EBX, ~0ull},
    },
    {
        .from = {FEAT_7_0_EBX, CPUID_7_0_EBX_SGX},
        .to = {FEAT_SGX_12_1_EAX, ~0ull},
    },
    {
        .from = {FEAT_24_0_EBX, CPUID_24_0_EBX_AVX10_128},
        .to = {FEAT_24_0_EBX, CPUID_24_0_EBX_AVX10_256},
    },
    {
        .from = {FEAT_24_0_EBX, CPUID_24_0_EBX_AVX10_256},
        .to = {FEAT_24_0_EBX, CPUID_24_0_EBX_AVX10_512},
    },
    {
        .from = {FEAT_24_0_EBX, CPUID_24_0_EBX_AVX10_VL_MASK},
        .to = {FEAT_7_1_EDX, CPUID_7_1_EDX_AVX10},
    },
    {
        .from = {FEAT_7_1_EDX, CPUID_7_1_EDX_AVX10},
        .to = {FEAT_24_0_EBX, ~0ull},
    },
    {
        .from = {FEAT_7_1_EDX, CPUID_7_1_EDX_APXF},
        .to = {FEAT_29_0_EBX, ~0ull},
    },

    {
        .from = {FEAT_7_1_EDX, CPUID_7_1_EDX_AVX10},
        .to = {FEAT_24_1_ECX, ~0ull},
    },
    {
        .from = {FEAT_7_1_EAX, CPUID_7_1_EAX_FRED},
        .to = {FEAT_VMX_ENTRY_CTLS, VMX_VM_ENTRY_LOAD_IA32_FRED},
    },
};

typedef struct X86RegisterInfo32 {
    /* Name of register */
    const char *name;
    /* QAPI enum value register */
    X86CPURegister32 qapi_enum;
} X86RegisterInfo32;

#define REGISTER(reg) [R_##reg] = {.name = #reg, .qapi_enum = X86_CPU_REGISTER32_##reg}
static const X86RegisterInfo32 x86_reg_info_32[CPU_NB_REGS32] = {
    REGISTER(EAX), REGISTER(ECX), REGISTER(EDX), REGISTER(EBX),
    REGISTER(ESP), REGISTER(EBP), REGISTER(ESI), REGISTER(EDI),
};
#undef REGISTER

static inline uint64_t x86_cpu_xsave_xcr0_components(X86CPU *cpu) {
    return ((uint64_t) cpu->env.features[FEAT_XSAVE_XCR0_HI]) << 32 | cpu->env.features[FEAT_XSAVE_XCR0_LO];
}

/* Return name of 32-bit register, from a R_* constant */
static const char *get_register_name_32(unsigned int reg) {
    if (reg >= CPU_NB_REGS32) {
        return NULL;
    }
    return x86_reg_info_32[reg].name;
}

static inline uint64_t x86_cpu_xsave_xss_components(X86CPU *cpu) {
    return ((uint64_t) cpu->env.features[FEAT_XSAVE_XSS_HI]) << 32 | cpu->env.features[FEAT_XSAVE_XSS_LO];
}

/* CPU class name definitions: */

typedef struct X86CPUVersionDefinition {
    X86CPUVersion version;
    const char *alias;
    const char *note;
    PropValue *props;
    const CPUCaches *const cache_info;
} X86CPUVersionDefinition;

/* Base definition for a CPU model */
typedef struct X86CPUDefinition {
    const char *name;
    uint32_t level;
    uint32_t xlevel;
    /* vendor is zero-terminated, 12 character ASCII string */
    char vendor[CPUID_VENDOR_SZ + 1];
    int family;
    int model;
    int stepping;
    uint8_t avx10_version;
    /*
     * Whether to present CPUID 0x1f by default.
     * If true, encode CPU topology in 0x1f leaf even if there's no
     * extended topology levels.
     */
    bool cpuid_0x1f;
    FeatureWordArray features;
    const char *model_id;
    const CPUCaches *const cache_info;
    /*
     * Definitions for alternative versions of CPU model.
     * List is terminated by item with version == 0.
     * If NULL, version 1 will be registered automatically.
     */
    const X86CPUVersionDefinition *versions;
    const char *deprecation_note;
} X86CPUDefinition;

static const CPUCaches epyc_cache_info = {
    .l1d_cache =
        &(CPUCacheInfo) {
            .type = DATA_CACHE,
            .level = 1,
            .size = 32 * KiB,
            .line_size = 64,
            .associativity = 8,
            .partitions = 1,
            .sets = 64,
            .lines_per_tag = 1,
            .self_init = 1,
            .no_invd_sharing = true,
            .share_level = CPU_TOPOLOGY_LEVEL_CORE,
        },
    .l1i_cache =
        &(CPUCacheInfo) {
            .type = INSTRUCTION_CACHE,
            .level = 1,
            .size = 64 * KiB,
            .line_size = 64,
            .associativity = 4,
            .partitions = 1,
            .sets = 256,
            .lines_per_tag = 1,
            .self_init = 1,
            .no_invd_sharing = true,
            .share_level = CPU_TOPOLOGY_LEVEL_CORE,
        },
    .l2_cache =
        &(CPUCacheInfo) {
            .type = UNIFIED_CACHE,
            .level = 2,
            .size = 512 * KiB,
            .line_size = 64,
            .associativity = 8,
            .partitions = 1,
            .sets = 1024,
            .lines_per_tag = 1,
            .share_level = CPU_TOPOLOGY_LEVEL_CORE,
        },
    .l3_cache =
        &(CPUCacheInfo) {
            .type = UNIFIED_CACHE,
            .level = 3,
            .size = 8 * MiB,
            .line_size = 64,
            .associativity = 16,
            .partitions = 1,
            .sets = 8192,
            .lines_per_tag = 1,
            .self_init = true,
            .inclusive = true,
            .complex_indexing = true,
            .share_level = CPU_TOPOLOGY_LEVEL_DIE,
        },
};

static CPUCaches epyc_v4_cache_info = {
    .l1d_cache =
        &(CPUCacheInfo) {
            .type = DATA_CACHE,
            .level = 1,
            .size = 32 * KiB,
            .line_size = 64,
            .associativity = 8,
            .partitions = 1,
            .sets = 64,
            .lines_per_tag = 1,
            .self_init = 1,
            .no_invd_sharing = true,
            .share_level = CPU_TOPOLOGY_LEVEL_CORE,
        },
    .l1i_cache =
        &(CPUCacheInfo) {
            .type = INSTRUCTION_CACHE,
            .level = 1,
            .size = 64 * KiB,
            .line_size = 64,
            .associativity = 4,
            .partitions = 1,
            .sets = 256,
            .lines_per_tag = 1,
            .self_init = 1,
            .no_invd_sharing = true,
            .share_level = CPU_TOPOLOGY_LEVEL_CORE,
        },
    .l2_cache =
        &(CPUCacheInfo) {
            .type = UNIFIED_CACHE,
            .level = 2,
            .size = 512 * KiB,
            .line_size = 64,
            .associativity = 8,
            .partitions = 1,
            .sets = 1024,
            .lines_per_tag = 1,
            .share_level = CPU_TOPOLOGY_LEVEL_CORE,
        },
    .l3_cache =
        &(CPUCacheInfo) {
            .type = UNIFIED_CACHE,
            .level = 3,
            .size = 8 * MiB,
            .line_size = 64,
            .associativity = 16,
            .partitions = 1,
            .sets = 8192,
            .lines_per_tag = 1,
            .self_init = true,
            .inclusive = true,
            .complex_indexing = false,
            .share_level = CPU_TOPOLOGY_LEVEL_DIE,
        },
};

static CPUCaches epyc_v5_cache_info = {
    .l1d_cache =
        &(CPUCacheInfo) {
            .type = DATA_CACHE,
            .level = 1,
            .size = 32 * KiB,
            .line_size = 64,
            .associativity = 8,
            .partitions = 1,
            .sets = 64,
            .lines_per_tag = 1,
            .self_init = true,
            .share_level = CPU_TOPOLOGY_LEVEL_CORE,
        },
    .l1i_cache =
        &(CPUCacheInfo) {
            .type = INSTRUCTION_CACHE,
            .level = 1,
            .size = 64 * KiB,
            .line_size = 64,
            .associativity = 4,
            .partitions = 1,
            .sets = 256,
            .lines_per_tag = 1,
            .self_init = true,
            .share_level = CPU_TOPOLOGY_LEVEL_CORE,
        },
    .l2_cache =
        &(CPUCacheInfo) {
            .type = UNIFIED_CACHE,
            .level = 2,
            .size = 512 * KiB,
            .line_size = 64,
            .associativity = 8,
            .partitions = 1,
            .sets = 1024,
            .lines_per_tag = 1,
            .self_init = true,
            .inclusive = true,
            .share_level = CPU_TOPOLOGY_LEVEL_CORE,
        },
    .l3_cache =
        &(CPUCacheInfo) {
            .type = UNIFIED_CACHE,
            .level = 3,
            .size = 8 * MiB,
            .line_size = 64,
            .associativity = 16,
            .partitions = 1,
            .sets = 8192,
            .lines_per_tag = 1,
            .self_init = true,
            .no_invd_sharing = true,
            .complex_indexing = false,
            .share_level = CPU_TOPOLOGY_LEVEL_DIE,
        },
};

static const CPUCaches epyc_rome_cache_info = {
    .l1d_cache =
        &(CPUCacheInfo) {
            .type = DATA_CACHE,
            .level = 1,
            .size = 32 * KiB,
            .line_size = 64,
            .associativity = 8,
            .partitions = 1,
            .sets = 64,
            .lines_per_tag = 1,
            .self_init = 1,
            .no_invd_sharing = true,
            .share_level = CPU_TOPOLOGY_LEVEL_CORE,
        },
    .l1i_cache =
        &(CPUCacheInfo) {
            .type = INSTRUCTION_CACHE,
            .level = 1,
            .size = 32 * KiB,
            .line_size = 64,
            .associativity = 8,
            .partitions = 1,
            .sets = 64,
            .lines_per_tag = 1,
            .self_init = 1,
            .no_invd_sharing = true,
            .share_level = CPU_TOPOLOGY_LEVEL_CORE,
        },
    .l2_cache =
        &(CPUCacheInfo) {
            .type = UNIFIED_CACHE,
            .level = 2,
            .size = 512 * KiB,
            .line_size = 64,
            .associativity = 8,
            .partitions = 1,
            .sets = 1024,
            .lines_per_tag = 1,
            .share_level = CPU_TOPOLOGY_LEVEL_CORE,
        },
    .l3_cache =
        &(CPUCacheInfo) {
            .type = UNIFIED_CACHE,
            .level = 3,
            .size = 16 * MiB,
            .line_size = 64,
            .associativity = 16,
            .partitions = 1,
            .sets = 16384,
            .lines_per_tag = 1,
            .self_init = true,
            .inclusive = true,
            .complex_indexing = true,
            .share_level = CPU_TOPOLOGY_LEVEL_DIE,
        },
};

static const CPUCaches epyc_rome_v3_cache_info = {
    .l1d_cache =
        &(CPUCacheInfo) {
            .type = DATA_CACHE,
            .level = 1,
            .size = 32 * KiB,
            .line_size = 64,
            .associativity = 8,
            .partitions = 1,
            .sets = 64,
            .lines_per_tag = 1,
            .self_init = 1,
            .no_invd_sharing = true,
            .share_level = CPU_TOPOLOGY_LEVEL_CORE,
        },
    .l1i_cache =
        &(CPUCacheInfo) {
            .type = INSTRUCTION_CACHE,
            .level = 1,
            .size = 32 * KiB,
            .line_size = 64,
            .associativity = 8,
            .partitions = 1,
            .sets = 64,
            .lines_per_tag = 1,
            .self_init = 1,
            .no_invd_sharing = true,
            .share_level = CPU_TOPOLOGY_LEVEL_CORE,
        },
    .l2_cache =
        &(CPUCacheInfo) {
            .type = UNIFIED_CACHE,
            .level = 2,
            .size = 512 * KiB,
            .line_size = 64,
            .associativity = 8,
            .partitions = 1,
            .sets = 1024,
            .lines_per_tag = 1,
            .share_level = CPU_TOPOLOGY_LEVEL_CORE,
        },
    .l3_cache =
        &(CPUCacheInfo) {
            .type = UNIFIED_CACHE,
            .level = 3,
            .size = 16 * MiB,
            .line_size = 64,
            .associativity = 16,
            .partitions = 1,
            .sets = 16384,
            .lines_per_tag = 1,
            .self_init = true,
            .inclusive = true,
            .complex_indexing = false,
            .share_level = CPU_TOPOLOGY_LEVEL_DIE,
        },
};

static const CPUCaches epyc_rome_v5_cache_info = {
    .l1d_cache =
        &(CPUCacheInfo) {
            .type = DATA_CACHE,
            .level = 1,
            .size = 32 * KiB,
            .line_size = 64,
            .associativity = 8,
            .partitions = 1,
            .sets = 64,
            .lines_per_tag = 1,
            .self_init = true,
            .share_level = CPU_TOPOLOGY_LEVEL_CORE,
        },
    .l1i_cache =
        &(CPUCacheInfo) {
            .type = INSTRUCTION_CACHE,
            .level = 1,
            .size = 32 * KiB,
            .line_size = 64,
            .associativity = 8,
            .partitions = 1,
            .sets = 64,
            .lines_per_tag = 1,
            .self_init = true,
            .share_level = CPU_TOPOLOGY_LEVEL_CORE,
        },
    .l2_cache =
        &(CPUCacheInfo) {
            .type = UNIFIED_CACHE,
            .level = 2,
            .size = 512 * KiB,
            .line_size = 64,
            .associativity = 8,
            .partitions = 1,
            .sets = 1024,
            .lines_per_tag = 1,
            .self_init = true,
            .inclusive = true,
            .share_level = CPU_TOPOLOGY_LEVEL_CORE,
        },
    .l3_cache =
        &(CPUCacheInfo) {
            .type = UNIFIED_CACHE,
            .level = 3,
            .size = 16 * MiB,
            .line_size = 64,
            .associativity = 16,
            .partitions = 1,
            .sets = 16384,
            .lines_per_tag = 1,
            .self_init = true,
            .no_invd_sharing = true,
            .complex_indexing = false,
            .share_level = CPU_TOPOLOGY_LEVEL_DIE,
        },
};

static const CPUCaches epyc_milan_cache_info = {
    .l1d_cache =
        &(CPUCacheInfo) {
            .type = DATA_CACHE,
            .level = 1,
            .size = 32 * KiB,
            .line_size = 64,
            .associativity = 8,
            .partitions = 1,
            .sets = 64,
            .lines_per_tag = 1,
            .self_init = 1,
            .no_invd_sharing = true,
            .share_level = CPU_TOPOLOGY_LEVEL_CORE,
        },
    .l1i_cache =
        &(CPUCacheInfo) {
            .type = INSTRUCTION_CACHE,
            .level = 1,
            .size = 32 * KiB,
            .line_size = 64,
            .associativity = 8,
            .partitions = 1,
            .sets = 64,
            .lines_per_tag = 1,
            .self_init = 1,
            .no_invd_sharing = true,
            .share_level = CPU_TOPOLOGY_LEVEL_CORE,
        },
    .l2_cache =
        &(CPUCacheInfo) {
            .type = UNIFIED_CACHE,
            .level = 2,
            .size = 512 * KiB,
            .line_size = 64,
            .associativity = 8,
            .partitions = 1,
            .sets = 1024,
            .lines_per_tag = 1,
            .share_level = CPU_TOPOLOGY_LEVEL_CORE,
        },
    .l3_cache =
        &(CPUCacheInfo) {
            .type = UNIFIED_CACHE,
            .level = 3,
            .size = 32 * MiB,
            .line_size = 64,
            .associativity = 16,
            .partitions = 1,
            .sets = 32768,
            .lines_per_tag = 1,
            .self_init = true,
            .inclusive = true,
            .complex_indexing = true,
            .share_level = CPU_TOPOLOGY_LEVEL_DIE,
        },
};

static const CPUCaches epyc_milan_v2_cache_info = {
    .l1d_cache =
        &(CPUCacheInfo) {
            .type = DATA_CACHE,
            .level = 1,
            .size = 32 * KiB,
            .line_size = 64,
            .associativity = 8,
            .partitions = 1,
            .sets = 64,
            .lines_per_tag = 1,
            .self_init = 1,
            .no_invd_sharing = true,
            .share_level = CPU_TOPOLOGY_LEVEL_CORE,
        },
    .l1i_cache =
        &(CPUCacheInfo) {
            .type = INSTRUCTION_CACHE,
            .level = 1,
            .size = 32 * KiB,
            .line_size = 64,
            .associativity = 8,
            .partitions = 1,
            .sets = 64,
            .lines_per_tag = 1,
            .self_init = 1,
            .no_invd_sharing = true,
            .share_level = CPU_TOPOLOGY_LEVEL_CORE,
        },
    .l2_cache =
        &(CPUCacheInfo) {
            .type = UNIFIED_CACHE,
            .level = 2,
            .size = 512 * KiB,
            .line_size = 64,
            .associativity = 8,
            .partitions = 1,
            .sets = 1024,
            .lines_per_tag = 1,
            .share_level = CPU_TOPOLOGY_LEVEL_CORE,
        },
    .l3_cache =
        &(CPUCacheInfo) {
            .type = UNIFIED_CACHE,
            .level = 3,
            .size = 32 * MiB,
            .line_size = 64,
            .associativity = 16,
            .partitions = 1,
            .sets = 32768,
            .lines_per_tag = 1,
            .self_init = true,
            .inclusive = true,
            .complex_indexing = false,
            .share_level = CPU_TOPOLOGY_LEVEL_DIE,
        },
};

static const CPUCaches epyc_milan_v3_cache_info = {
    .l1d_cache =
        &(CPUCacheInfo) {
            .type = DATA_CACHE,
            .level = 1,
            .size = 32 * KiB,
            .line_size = 64,
            .associativity = 8,
            .partitions = 1,
            .sets = 64,
            .lines_per_tag = 1,
            .self_init = true,
            .share_level = CPU_TOPOLOGY_LEVEL_CORE,
        },
    .l1i_cache =
        &(CPUCacheInfo) {
            .type = INSTRUCTION_CACHE,
            .level = 1,
            .size = 32 * KiB,
            .line_size = 64,
            .associativity = 8,
            .partitions = 1,
            .sets = 64,
            .lines_per_tag = 1,
            .self_init = true,
            .share_level = CPU_TOPOLOGY_LEVEL_CORE,
        },
    .l2_cache =
        &(CPUCacheInfo) {
            .type = UNIFIED_CACHE,
            .level = 2,
            .size = 512 * KiB,
            .line_size = 64,
            .associativity = 8,
            .partitions = 1,
            .sets = 1024,
            .lines_per_tag = 1,
            .self_init = true,
            .inclusive = true,
            .share_level = CPU_TOPOLOGY_LEVEL_CORE,
        },
    .l3_cache =
        &(CPUCacheInfo) {
            .type = UNIFIED_CACHE,
            .level = 3,
            .size = 32 * MiB,
            .line_size = 64,
            .associativity = 16,
            .partitions = 1,
            .sets = 32768,
            .lines_per_tag = 1,
            .self_init = true,
            .no_invd_sharing = true,
            .complex_indexing = false,
            .share_level = CPU_TOPOLOGY_LEVEL_DIE,
        },
};

static const CPUCaches epyc_genoa_cache_info = {
    .l1d_cache =
        &(CPUCacheInfo) {
            .type = DATA_CACHE,
            .level = 1,
            .size = 32 * KiB,
            .line_size = 64,
            .associativity = 8,
            .partitions = 1,
            .sets = 64,
            .lines_per_tag = 1,
            .self_init = 1,
            .no_invd_sharing = true,
            .share_level = CPU_TOPOLOGY_LEVEL_CORE,
        },
    .l1i_cache =
        &(CPUCacheInfo) {
            .type = INSTRUCTION_CACHE,
            .level = 1,
            .size = 32 * KiB,
            .line_size = 64,
            .associativity = 8,
            .partitions = 1,
            .sets = 64,
            .lines_per_tag = 1,
            .self_init = 1,
            .no_invd_sharing = true,
            .share_level = CPU_TOPOLOGY_LEVEL_CORE,
        },
    .l2_cache =
        &(CPUCacheInfo) {
            .type = UNIFIED_CACHE,
            .level = 2,
            .size = 1 * MiB,
            .line_size = 64,
            .associativity = 8,
            .partitions = 1,
            .sets = 2048,
            .lines_per_tag = 1,
            .share_level = CPU_TOPOLOGY_LEVEL_CORE,
        },
    .l3_cache =
        &(CPUCacheInfo) {
            .type = UNIFIED_CACHE,
            .level = 3,
            .size = 32 * MiB,
            .line_size = 64,
            .associativity = 16,
            .partitions = 1,
            .sets = 32768,
            .lines_per_tag = 1,
            .self_init = true,
            .inclusive = true,
            .complex_indexing = false,
            .share_level = CPU_TOPOLOGY_LEVEL_DIE,
        },
};

static const CPUCaches epyc_genoa_v2_cache_info = {
    .l1d_cache =
        &(CPUCacheInfo) {
            .type = DATA_CACHE,
            .level = 1,
            .size = 32 * KiB,
            .line_size = 64,
            .associativity = 8,
            .partitions = 1,
            .sets = 64,
            .lines_per_tag = 1,
            .self_init = true,
            .share_level = CPU_TOPOLOGY_LEVEL_CORE,
        },
    .l1i_cache =
        &(CPUCacheInfo) {
            .type = INSTRUCTION_CACHE,
            .level = 1,
            .size = 32 * KiB,
            .line_size = 64,
            .associativity = 8,
            .partitions = 1,
            .sets = 64,
            .lines_per_tag = 1,
            .self_init = true,
            .share_level = CPU_TOPOLOGY_LEVEL_CORE,
        },
    .l2_cache =
        &(CPUCacheInfo) {
            .type = UNIFIED_CACHE,
            .level = 2,
            .size = 1 * MiB,
            .line_size = 64,
            .associativity = 8,
            .partitions = 1,
            .sets = 2048,
            .lines_per_tag = 1,
            .self_init = true,
            .inclusive = true,
            .share_level = CPU_TOPOLOGY_LEVEL_CORE,
        },
    .l3_cache =
        &(CPUCacheInfo) {
            .type = UNIFIED_CACHE,
            .level = 3,
            .size = 32 * MiB,
            .line_size = 64,
            .associativity = 16,
            .partitions = 1,
            .sets = 32768,
            .lines_per_tag = 1,
            .self_init = true,
            .no_invd_sharing = true,
            .complex_indexing = false,
            .share_level = CPU_TOPOLOGY_LEVEL_DIE,
        },
};

static const CPUCaches epyc_turin_cache_info = {.l1d_cache =
                                                    &(CPUCacheInfo) {
                                                        .type = DATA_CACHE,
                                                        .level = 1,
                                                        .size = 48 * KiB,
                                                        .line_size = 64,
                                                        .associativity = 12,
                                                        .partitions = 1,
                                                        .sets = 64,
                                                        .lines_per_tag = 1,
                                                        .self_init = true,
                                                        .share_level = CPU_TOPOLOGY_LEVEL_CORE,
                                                    },
                                                .l1i_cache =
                                                    &(CPUCacheInfo) {
                                                        .type = INSTRUCTION_CACHE,
                                                        .level = 1,
                                                        .size = 32 * KiB,
                                                        .line_size = 64,
                                                        .associativity = 8,
                                                        .partitions = 1,
                                                        .sets = 64,
                                                        .lines_per_tag = 1,
                                                        .self_init = true,
                                                        .share_level = CPU_TOPOLOGY_LEVEL_CORE,
                                                    },
                                                .l2_cache =
                                                    &(CPUCacheInfo) {
                                                        .type = UNIFIED_CACHE,
                                                        .level = 2,
                                                        .size = 1 * MiB,
                                                        .line_size = 64,
                                                        .associativity = 16,
                                                        .partitions = 1,
                                                        .sets = 1024,
                                                        .lines_per_tag = 1,
                                                        .self_init = true,
                                                        .inclusive = true,
                                                        .share_level = CPU_TOPOLOGY_LEVEL_CORE,
                                                    },
                                                .l3_cache = &(CPUCacheInfo) {
                                                    .type = UNIFIED_CACHE,
                                                    .level = 3,
                                                    .size = 32 * MiB,
                                                    .line_size = 64,
                                                    .associativity = 16,
                                                    .partitions = 1,
                                                    .sets = 32768,
                                                    .lines_per_tag = 1,
                                                    .self_init = true,
                                                    .no_invd_sharing = true,
                                                    .complex_indexing = false,
                                                    .share_level = CPU_TOPOLOGY_LEVEL_DIE,
                                                }};

static const CPUCaches xeon_spr_cache_info = {
    .l1d_cache =
        &(CPUCacheInfo) {
            /* CPUID 0x4.0x0.EAX */
            .type = DATA_CACHE,
            .level = 1,
            .self_init = true,

            /* CPUID 0x4.0x0.EBX */
            .line_size = 64,
            .partitions = 1,
            .associativity = 12,

            /* CPUID 0x4.0x0.ECX */
            .sets = 64,

            /* CPUID 0x4.0x0.EDX */
            .no_invd_sharing = false,
            .inclusive = false,
            .complex_indexing = false,

            .size = 48 * KiB,
            .share_level = CPU_TOPOLOGY_LEVEL_CORE,
        },
    .l1i_cache =
        &(CPUCacheInfo) {
            /* CPUID 0x4.0x1.EAX */
            .type = INSTRUCTION_CACHE,
            .level = 1,
            .self_init = true,

            /* CPUID 0x4.0x1.EBX */
            .line_size = 64,
            .partitions = 1,
            .associativity = 8,

            /* CPUID 0x4.0x1.ECX */
            .sets = 64,

            /* CPUID 0x4.0x1.EDX */
            .no_invd_sharing = false,
            .inclusive = false,
            .complex_indexing = false,

            .size = 32 * KiB,
            .share_level = CPU_TOPOLOGY_LEVEL_CORE,
        },
    .l2_cache =
        &(CPUCacheInfo) {
            /* CPUID 0x4.0x2.EAX */
            .type = UNIFIED_CACHE,
            .level = 2,
            .self_init = true,

            /* CPUID 0x4.0x2.EBX */
            .line_size = 64,
            .partitions = 1,
            .associativity = 16,

            /* CPUID 0x4.0x2.ECX */
            .sets = 2048,

            /* CPUID 0x4.0x2.EDX */
            .no_invd_sharing = false,
            .inclusive = false,
            .complex_indexing = false,

            .size = 2 * MiB,
            .share_level = CPU_TOPOLOGY_LEVEL_CORE,
        },
    .l3_cache =
        &(CPUCacheInfo) {
            /* CPUID 0x4.0x3.EAX */
            .type = UNIFIED_CACHE,
            .level = 3,
            .self_init = true,

            /* CPUID 0x4.0x3.EBX */
            .line_size = 64,
            .partitions = 1,
            .associativity = 15,

            /* CPUID 0x4.0x3.ECX */
            .sets = 65536,

            /* CPUID 0x4.0x3.EDX */
            .no_invd_sharing = false,
            .inclusive = false,
            .complex_indexing = true,

            .size = 60 * MiB,
            .share_level = CPU_TOPOLOGY_LEVEL_SOCKET,
        },
};

static const CPUCaches xeon_gnr_cache_info = {
    .l1d_cache =
        &(CPUCacheInfo) {
            /* CPUID 0x4.0x0.EAX */
            .type = DATA_CACHE,
            .level = 1,
            .self_init = true,

            /* CPUID 0x4.0x0.EBX */
            .line_size = 64,
            .partitions = 1,
            .associativity = 12,

            /* CPUID 0x4.0x0.ECX */
            .sets = 64,

            /* CPUID 0x4.0x0.EDX */
            .no_invd_sharing = false,
            .inclusive = false,
            .complex_indexing = false,

            .size = 48 * KiB,
            .share_level = CPU_TOPOLOGY_LEVEL_CORE,
        },
    .l1i_cache =
        &(CPUCacheInfo) {
            /* CPUID 0x4.0x1.EAX */
            .type = INSTRUCTION_CACHE,
            .level = 1,
            .self_init = true,

            /* CPUID 0x4.0x1.EBX */
            .line_size = 64,
            .partitions = 1,
            .associativity = 16,

            /* CPUID 0x4.0x1.ECX */
            .sets = 64,

            /* CPUID 0x4.0x1.EDX */
            .no_invd_sharing = false,
            .inclusive = false,
            .complex_indexing = false,

            .size = 64 * KiB,
            .share_level = CPU_TOPOLOGY_LEVEL_CORE,
        },
    .l2_cache =
        &(CPUCacheInfo) {
            /* CPUID 0x4.0x2.EAX */
            .type = UNIFIED_CACHE,
            .level = 2,
            .self_init = true,

            /* CPUID 0x4.0x2.EBX */
            .line_size = 64,
            .partitions = 1,
            .associativity = 16,

            /* CPUID 0x4.0x2.ECX */
            .sets = 2048,

            /* CPUID 0x4.0x2.EDX */
            .no_invd_sharing = false,
            .inclusive = false,
            .complex_indexing = false,

            .size = 2 * MiB,
            .share_level = CPU_TOPOLOGY_LEVEL_CORE,
        },
    .l3_cache =
        &(CPUCacheInfo) {
            /* CPUID 0x4.0x3.EAX */
            .type = UNIFIED_CACHE,
            .level = 3,
            .self_init = true,

            /* CPUID 0x4.0x3.EBX */
            .line_size = 64,
            .partitions = 1,
            .associativity = 16,

            /* CPUID 0x4.0x3.ECX */
            .sets = 294912,

            /* CPUID 0x4.0x3.EDX */
            .no_invd_sharing = false,
            .inclusive = false,
            .complex_indexing = true,

            .size = 288 * MiB,
            .share_level = CPU_TOPOLOGY_LEVEL_SOCKET,
        },
};

static const CPUCaches xeon_srf_cache_info = {
    .l1d_cache =
        &(CPUCacheInfo) {
            /* CPUID 0x4.0x0.EAX */
            .type = DATA_CACHE,
            .level = 1,
            .self_init = true,

            /* CPUID 0x4.0x0.EBX */
            .line_size = 64,
            .partitions = 1,
            .associativity = 8,

            /* CPUID 0x4.0x0.ECX */
            .sets = 64,

            /* CPUID 0x4.0x0.EDX */
            .no_invd_sharing = false,
            .inclusive = false,
            .complex_indexing = false,

            .size = 32 * KiB,
            .share_level = CPU_TOPOLOGY_LEVEL_CORE,
        },
    .l1i_cache =
        &(CPUCacheInfo) {
            /* CPUID 0x4.0x1.EAX */
            .type = INSTRUCTION_CACHE,
            .level = 1,
            .self_init = true,

            /* CPUID 0x4.0x1.EBX */
            .line_size = 64,
            .partitions = 1,
            .associativity = 8,

            /* CPUID 0x4.0x1.ECX */
            .sets = 128,

            /* CPUID 0x4.0x1.EDX */
            .no_invd_sharing = false,
            .inclusive = false,
            .complex_indexing = false,

            .size = 64 * KiB,
            .share_level = CPU_TOPOLOGY_LEVEL_CORE,
        },
    .l2_cache =
        &(CPUCacheInfo) {
            /* CPUID 0x4.0x2.EAX */
            .type = UNIFIED_CACHE,
            .level = 2,
            .self_init = true,

            /* CPUID 0x4.0x2.EBX */
            .line_size = 64,
            .partitions = 1,
            .associativity = 16,

            /* CPUID 0x4.0x2.ECX */
            .sets = 4096,

            /* CPUID 0x4.0x2.EDX */
            .no_invd_sharing = false,
            .inclusive = false,
            .complex_indexing = false,

            .size = 4 * MiB,
            .share_level = CPU_TOPOLOGY_LEVEL_MODULE,
        },
    .l3_cache =
        &(CPUCacheInfo) {
            /* CPUID 0x4.0x3.EAX */
            .type = UNIFIED_CACHE,
            .level = 3,
            .self_init = true,

            /* CPUID 0x4.0x3.EBX */
            .line_size = 64,
            .partitions = 1,
            .associativity = 12,

            /* CPUID 0x4.0x3.ECX */
            .sets = 147456,

            /* CPUID 0x4.0x3.EDX */
            .no_invd_sharing = false,
            .inclusive = false,
            .complex_indexing = true,

            .size = 108 * MiB,
            .share_level = CPU_TOPOLOGY_LEVEL_SOCKET,
        },
};

static const CPUCaches xeon_cwf_cache_info = {
    .l1d_cache =
        &(CPUCacheInfo) {
            /* CPUID 0x4.0x0.EAX */
            .type = DATA_CACHE,
            .level = 1,
            .self_init = true,

            /* CPUID 0x4.0x0.EBX */
            .line_size = 64,
            .partitions = 1,
            .associativity = 8,

            /* CPUID 0x4.0x0.ECX */
            .sets = 64,

            /* CPUID 0x4.0x0.EDX */
            .no_invd_sharing = false,
            .inclusive = false,
            .complex_indexing = false,

            .size = 32 * KiB,
            .share_level = CPU_TOPOLOGY_LEVEL_CORE,
        },
    .l1i_cache =
        &(CPUCacheInfo) {
            /* CPUID 0x4.0x1.EAX */
            .type = INSTRUCTION_CACHE,
            .level = 1,
            .self_init = true,

            /* CPUID 0x4.0x1.EBX */
            .line_size = 64,
            .partitions = 1,
            .associativity = 8,

            /* CPUID 0x4.0x1.ECX */
            .sets = 128,

            /* CPUID 0x4.0x1.EDX */
            .no_invd_sharing = false,
            .inclusive = false,
            .complex_indexing = false,

            .size = 64 * KiB,
            .share_level = CPU_TOPOLOGY_LEVEL_CORE,
        },
    .l2_cache =
        &(CPUCacheInfo) {
            /* CPUID 0x4.0x2.EAX */
            .type = UNIFIED_CACHE,
            .level = 2,
            .self_init = true,

            /* CPUID 0x4.0x2.EBX */
            .line_size = 64,
            .partitions = 1,
            .associativity = 16,

            /* CPUID 0x4.0x2.ECX */
            .sets = 4096,

            /* CPUID 0x4.0x2.EDX */
            .no_invd_sharing = false,
            .inclusive = false,
            .complex_indexing = false,

            .size = 4 * MiB,
            .share_level = CPU_TOPOLOGY_LEVEL_MODULE,
        },
    .l3_cache =
        &(CPUCacheInfo) {
            /* CPUID 0x4.0x3.EAX */
            .type = UNIFIED_CACHE,
            .level = 3,
            .self_init = true,

            /* CPUID 0x4.0x3.EBX */
            .line_size = 64,
            .partitions = 1,
            .associativity = 16,

            /* CPUID 0x4.0x3.ECX */
            .sets = 540672,

            /* CPUID 0x4.0x3.EDX */
            .no_invd_sharing = false,
            .inclusive = false,
            .complex_indexing = true,

            .size = 528 * MiB,
            .share_level = CPU_TOPOLOGY_LEVEL_SOCKET,
        },
};

static const CPUCaches yongfeng_cache_info = {
    .l1d_cache =
        &(CPUCacheInfo) {
            /* CPUID 0x4.0x0.EAX */
            .type = DATA_CACHE,
            .level = 1,
            .self_init = true,

            /* CPUID 0x4.0x0.EBX */
            .line_size = 64,
            .partitions = 1,
            .associativity = 8,

            /* CPUID 0x4.0x0.ECX */
            .sets = 64,

            /* CPUID 0x4.0x0.EDX */
            .no_invd_sharing = false,
            .inclusive = false,
            .complex_indexing = false,

            /* CPUID 0x80000005.ECX */
            .lines_per_tag = 1,
            .size = 32 * KiB,

            .share_level = CPU_TOPOLOGY_LEVEL_CORE,
        },
    .l1i_cache =
        &(CPUCacheInfo) {
            /* CPUID 0x4.0x1.EAX */
            .type = INSTRUCTION_CACHE,
            .level = 1,
            .self_init = true,

            /* CPUID 0x4.0x1.EBX */
            .line_size = 64,
            .partitions = 1,
            .associativity = 16,

            /* CPUID 0x4.0x1.ECX */
            .sets = 64,

            /* CPUID 0x4.0x1.EDX */
            .no_invd_sharing = false,
            .inclusive = false,
            .complex_indexing = false,

            /* CPUID 0x80000005.EDX */
            .lines_per_tag = 1,
            .size = 64 * KiB,

            .share_level = CPU_TOPOLOGY_LEVEL_CORE,
        },
    .l2_cache =
        &(CPUCacheInfo) {
            /* CPUID 0x4.0x2.EAX */
            .type = UNIFIED_CACHE,
            .level = 2,
            .self_init = true,

            /* CPUID 0x4.0x2.EBX */
            .line_size = 64,
            .partitions = 1,
            .associativity = 8,

            /* CPUID 0x4.0x2.ECX */
            .sets = 512,

            /* CPUID 0x4.0x2.EDX */
            .no_invd_sharing = false,
            .inclusive = true,
            .complex_indexing = false,

            /* CPUID 0x80000006.ECX */
            .size = 256 * KiB,

            .share_level = CPU_TOPOLOGY_LEVEL_CORE,
        },
    .l3_cache =
        &(CPUCacheInfo) {
            /* CPUID 0x4.0x3.EAX */
            .type = UNIFIED_CACHE,
            .level = 3,
            .self_init = true,

            /* CPUID 0x4.0x3.EBX */
            .line_size = 64,
            .partitions = 1,
            .associativity = 16,

            /* CPUID 0x4.0x3.ECX */
            .sets = 8192,

            /* CPUID 0x4.0x3.EDX */
            .no_invd_sharing = true,
            .inclusive = true,
            .complex_indexing = false,

            .size = 8 * MiB,
            .share_level = CPU_TOPOLOGY_LEVEL_DIE,
        },
};

/* The following VMX features are not supported by KVM and are left out in the
 * CPU definitions:
 *
 *  Dual-monitor support (all processors)
 *  Entry to SMM
 *  Deactivate dual-monitor treatment
 *  Number of CR3-target values
 *  Shutdown activity state
 *  Wait-for-SIPI activity state
 *  PAUSE-loop exiting (Westmere and newer)
 *  EPT-violation #VE (Broadwell and newer)
 *  Inject event with insn length=0 (Skylake and newer)
 *  Conceal non-root operation from PT
 *  Conceal VM exits from PT
 *  Conceal VM entries from PT
 *  Enable ENCLS exiting
 *  Mode-based execute control (XS/XU)
 *  TSC scaling (Skylake Server and newer)
 *  GPA translation for PT (IceLake and newer)
 *  User wait and pause
 *  ENCLV exiting
 *  Load IA32_RTIT_CTL
 *  Clear IA32_RTIT_CTL
 *  Advanced VM-exit information for EPT violations
 *  Sub-page write permissions
 *  PT in VMX operation
 */

static const X86CPUDefinition builtin_x86_defs[] = {
    {
        .name = "qemu64",
        .level = 0xd,
        .vendor = CPUID_VENDOR_AMD,
        .family = 15,
        .model = 107,
        .stepping = 1,
        .features[FEAT_1_EDX] = PPRO_FEATURES | CPUID_MTRR | CPUID_CLFLUSH | CPUID_MCA | CPUID_PSE36,
        .features[FEAT_1_ECX] = CPUID_EXT_SSE3 | CPUID_EXT_CX16,
        .features[FEAT_8000_0001_EDX] = CPUID_EXT2_LM | CPUID_EXT2_SYSCALL | CPUID_EXT2_NX,
        .features[FEAT_8000_0001_ECX] = CPUID_EXT3_LAHF_LM | CPUID_EXT3_SVM,
        .xlevel = 0x8000000A,
        .model_id = "QEMU Virtual CPU version " QEMU_HW_VERSION,
    },
    {.name = "phenom",
     .level = 5,
     .vendor = CPUID_VENDOR_AMD,
     .family = 16,
     .model = 2,
     .stepping = 3,
     /* Missing: CPUID_HT */
     .features[FEAT_1_EDX] = PPRO_FEATURES | CPUID_MTRR | CPUID_CLFLUSH | CPUID_MCA | CPUID_PSE36 | CPUID_VME,
     .features[FEAT_1_ECX] = CPUID_EXT_SSE3 | CPUID_EXT_MONITOR | CPUID_EXT_CX16 | CPUID_EXT_POPCNT,
     .features[FEAT_8000_0001_EDX] = CPUID_EXT2_LM | CPUID_EXT2_SYSCALL | CPUID_EXT2_NX | CPUID_EXT2_3DNOW |
                                     CPUID_EXT2_3DNOWEXT | CPUID_EXT2_MMXEXT | CPUID_EXT2_FFXSR | CPUID_EXT2_PDPE1GB |
                                     CPUID_EXT2_RDTSCP,
     /* Missing: CPUID_EXT3_CMP_LEG, CPUID_EXT3_EXTAPIC,
                 CPUID_EXT3_CR8LEG,
                 CPUID_EXT3_MISALIGNSSE, CPUID_EXT3_3DNOWPREFETCH,
                 CPUID_EXT3_OSVW, CPUID_EXT3_IBS */
     .features[FEAT_8000_0001_ECX] = CPUID_EXT3_LAHF_LM | CPUID_EXT3_SVM | CPUID_EXT3_ABM | CPUID_EXT3_SSE4A,
     /* Missing: CPUID_SVM_LBRV */
     .features[FEAT_SVM] = CPUID_SVM_NPT,
     .xlevel = 0x8000001A,
     .model_id = "AMD Phenom(tm) 9550 Quad-Core Processor"},
    {
        .name = "core2duo",
        .level = 10,
        .vendor = CPUID_VENDOR_INTEL,
        .family = 6,
        .model = 15,
        .stepping = 11,
        /* Missing: CPUID_DTS, CPUID_HT, CPUID_TM, CPUID_PBE */
        .features[FEAT_1_EDX] =
            PPRO_FEATURES | CPUID_MTRR | CPUID_CLFLUSH | CPUID_MCA | CPUID_PSE36 | CPUID_VME | CPUID_ACPI | CPUID_SS,
        /* Missing: CPUID_EXT_DTES64, CPUID_EXT_DSCPL, CPUID_EXT_EST,
         * CPUID_EXT_TM2, CPUID_EXT_XTPR, CPUID_EXT_PDCM, CPUID_EXT_VMX */
        .features[FEAT_1_ECX] = CPUID_EXT_SSE3 | CPUID_EXT_MONITOR | CPUID_EXT_SSSE3 | CPUID_EXT_CX16,
        .features[FEAT_8000_0001_EDX] = CPUID_EXT2_LM | CPUID_EXT2_SYSCALL | CPUID_EXT2_NX,
        .features[FEAT_8000_0001_ECX] = CPUID_EXT3_LAHF_LM,
        .features[FEAT_VMX_BASIC] = MSR_VMX_BASIC_INS_OUTS,
        .features[FEAT_VMX_ENTRY_CTLS] = VMX_VM_ENTRY_IA32E_MODE,
        .features[FEAT_VMX_EXIT_CTLS] = VMX_VM_EXIT_ACK_INTR_ON_EXIT,
        .features[FEAT_VMX_MISC] = MSR_VMX_MISC_ACTIVITY_HLT,
        .features[FEAT_VMX_PINBASED_CTLS] =
            VMX_PIN_BASED_EXT_INTR_MASK | VMX_PIN_BASED_NMI_EXITING | VMX_PIN_BASED_VIRTUAL_NMIS,
        .features[FEAT_VMX_PROCBASED_CTLS] =
            VMX_CPU_BASED_VIRTUAL_INTR_PENDING | VMX_CPU_BASED_USE_TSC_OFFSETING | VMX_CPU_BASED_HLT_EXITING |
            VMX_CPU_BASED_INVLPG_EXITING | VMX_CPU_BASED_MWAIT_EXITING | VMX_CPU_BASED_RDPMC_EXITING |
            VMX_CPU_BASED_RDTSC_EXITING | VMX_CPU_BASED_CR8_LOAD_EXITING | VMX_CPU_BASED_CR8_STORE_EXITING |
            VMX_CPU_BASED_TPR_SHADOW | VMX_CPU_BASED_MOV_DR_EXITING | VMX_CPU_BASED_UNCOND_IO_EXITING |
            VMX_CPU_BASED_USE_IO_BITMAPS | VMX_CPU_BASED_MONITOR_EXITING | VMX_CPU_BASED_PAUSE_EXITING |
            VMX_CPU_BASED_VIRTUAL_NMI_PENDING | VMX_CPU_BASED_USE_MSR_BITMAPS |
            VMX_CPU_BASED_ACTIVATE_SECONDARY_CONTROLS,
        .features[FEAT_VMX_SECONDARY_CTLS] = VMX_SECONDARY_EXEC_VIRTUALIZE_APIC_ACCESSES,
        .xlevel = 0x80000008,
        .model_id = "Intel(R) Core(TM)2 Duo CPU     T7700  @ 2.40GHz",
    },
    {.name = "kvm64",
     .level = 0xd,
     .vendor = CPUID_VENDOR_INTEL,
     .family = 15,
     .model = 6,
     .stepping = 1,
     /* Missing: CPUID_HT */
     .features[FEAT_1_EDX] = PPRO_FEATURES | CPUID_VME | CPUID_MTRR | CPUID_CLFLUSH | CPUID_MCA | CPUID_PSE36,
     /* Missing: CPUID_EXT_POPCNT, CPUID_EXT_MONITOR */
     .features[FEAT_1_ECX] = CPUID_EXT_SSE3 | CPUID_EXT_CX16,
     /* Missing: CPUID_EXT2_PDPE1GB, CPUID_EXT2_RDTSCP */
     .features[FEAT_8000_0001_EDX] = CPUID_EXT2_LM | CPUID_EXT2_SYSCALL | CPUID_EXT2_NX,
     /* Missing: CPUID_EXT3_LAHF_LM, CPUID_EXT3_CMP_LEG, CPUID_EXT3_EXTAPIC,
                 CPUID_EXT3_CR8LEG, CPUID_EXT3_ABM, CPUID_EXT3_SSE4A,
                 CPUID_EXT3_MISALIGNSSE, CPUID_EXT3_3DNOWPREFETCH,
                 CPUID_EXT3_OSVW, CPUID_EXT3_IBS, CPUID_EXT3_SVM */
     .features[FEAT_8000_0001_ECX] = 0,
     /* VMX features from Cedar Mill/Prescott */
     .features[FEAT_VMX_ENTRY_CTLS] = VMX_VM_ENTRY_IA32E_MODE,
     .features[FEAT_VMX_EXIT_CTLS] = VMX_VM_EXIT_ACK_INTR_ON_EXIT,
     .features[FEAT_VMX_MISC] = MSR_VMX_MISC_ACTIVITY_HLT,
     .features[FEAT_VMX_PINBASED_CTLS] = VMX_PIN_BASED_EXT_INTR_MASK | VMX_PIN_BASED_NMI_EXITING,
     .features[FEAT_VMX_PROCBASED_CTLS] =
         VMX_CPU_BASED_VIRTUAL_INTR_PENDING | VMX_CPU_BASED_USE_TSC_OFFSETING | VMX_CPU_BASED_HLT_EXITING |
         VMX_CPU_BASED_INVLPG_EXITING | VMX_CPU_BASED_MWAIT_EXITING | VMX_CPU_BASED_RDPMC_EXITING |
         VMX_CPU_BASED_RDTSC_EXITING | VMX_CPU_BASED_CR8_LOAD_EXITING | VMX_CPU_BASED_CR8_STORE_EXITING |
         VMX_CPU_BASED_TPR_SHADOW | VMX_CPU_BASED_MOV_DR_EXITING | VMX_CPU_BASED_UNCOND_IO_EXITING |
         VMX_CPU_BASED_USE_IO_BITMAPS | VMX_CPU_BASED_MONITOR_EXITING | VMX_CPU_BASED_PAUSE_EXITING,
     .xlevel = 0x80000008,
     .model_id = "Common KVM processor"},
    {
        .name = "qemu32",
        .level = 4,
        .vendor = CPUID_VENDOR_INTEL,
        .family = 6,
        .model = 6,
        .stepping = 3,
        .features[FEAT_1_EDX] = PPRO_FEATURES,
        .features[FEAT_1_ECX] = CPUID_EXT_SSE3,
        .xlevel = 0x80000004,
        .model_id = "QEMU Virtual CPU version " QEMU_HW_VERSION,
    },
    {.name = "kvm32",
     .level = 5,
     .vendor = CPUID_VENDOR_INTEL,
     .family = 15,
     .model = 6,
     .stepping = 1,
     .features[FEAT_1_EDX] = PPRO_FEATURES | CPUID_VME | CPUID_MTRR | CPUID_CLFLUSH | CPUID_MCA | CPUID_PSE36,
     .features[FEAT_1_ECX] = CPUID_EXT_SSE3,
     .features[FEAT_8000_0001_ECX] = 0,
     /* VMX features from Yonah */
     .features[FEAT_VMX_ENTRY_CTLS] = VMX_VM_ENTRY_IA32E_MODE,
     .features[FEAT_VMX_EXIT_CTLS] = VMX_VM_EXIT_ACK_INTR_ON_EXIT,
     .features[FEAT_VMX_MISC] = MSR_VMX_MISC_ACTIVITY_HLT,
     .features[FEAT_VMX_PINBASED_CTLS] = VMX_PIN_BASED_EXT_INTR_MASK | VMX_PIN_BASED_NMI_EXITING,
     .features[FEAT_VMX_PROCBASED_CTLS] =
         VMX_CPU_BASED_VIRTUAL_INTR_PENDING | VMX_CPU_BASED_USE_TSC_OFFSETING | VMX_CPU_BASED_HLT_EXITING |
         VMX_CPU_BASED_INVLPG_EXITING | VMX_CPU_BASED_MWAIT_EXITING | VMX_CPU_BASED_RDPMC_EXITING |
         VMX_CPU_BASED_RDTSC_EXITING | VMX_CPU_BASED_MOV_DR_EXITING | VMX_CPU_BASED_UNCOND_IO_EXITING |
         VMX_CPU_BASED_USE_IO_BITMAPS | VMX_CPU_BASED_MONITOR_EXITING | VMX_CPU_BASED_PAUSE_EXITING |
         VMX_CPU_BASED_USE_MSR_BITMAPS,
     .xlevel = 0x80000008,
     .model_id = "Common 32-bit KVM processor"},
    {
        .name = "coreduo",
        .level = 10,
        .vendor = CPUID_VENDOR_INTEL,
        .family = 6,
        .model = 14,
        .stepping = 8,
        /* Missing: CPUID_DTS, CPUID_HT, CPUID_TM, CPUID_PBE */
        .features[FEAT_1_EDX] =
            PPRO_FEATURES | CPUID_VME | CPUID_MTRR | CPUID_CLFLUSH | CPUID_MCA | CPUID_ACPI | CPUID_SS,
        /* Missing: CPUID_EXT_EST, CPUID_EXT_TM2 , CPUID_EXT_XTPR,
         * CPUID_EXT_PDCM, CPUID_EXT_VMX */
        .features[FEAT_1_ECX] = CPUID_EXT_SSE3 | CPUID_EXT_MONITOR,
        .features[FEAT_8000_0001_EDX] = CPUID_EXT2_NX,
        .features[FEAT_VMX_ENTRY_CTLS] = VMX_VM_ENTRY_IA32E_MODE,
        .features[FEAT_VMX_EXIT_CTLS] = VMX_VM_EXIT_ACK_INTR_ON_EXIT,
        .features[FEAT_VMX_MISC] = MSR_VMX_MISC_ACTIVITY_HLT,
        .features[FEAT_VMX_PINBASED_CTLS] = VMX_PIN_BASED_EXT_INTR_MASK | VMX_PIN_BASED_NMI_EXITING,
        .features[FEAT_VMX_PROCBASED_CTLS] =
            VMX_CPU_BASED_VIRTUAL_INTR_PENDING | VMX_CPU_BASED_USE_TSC_OFFSETING | VMX_CPU_BASED_HLT_EXITING |
            VMX_CPU_BASED_INVLPG_EXITING | VMX_CPU_BASED_MWAIT_EXITING | VMX_CPU_BASED_RDPMC_EXITING |
            VMX_CPU_BASED_RDTSC_EXITING | VMX_CPU_BASED_MOV_DR_EXITING | VMX_CPU_BASED_UNCOND_IO_EXITING |
            VMX_CPU_BASED_USE_IO_BITMAPS | VMX_CPU_BASED_MONITOR_EXITING | VMX_CPU_BASED_PAUSE_EXITING |
            VMX_CPU_BASED_USE_MSR_BITMAPS,
        .xlevel = 0x80000008,
        .model_id = "Genuine Intel(R) CPU           T2600  @ 2.16GHz",
    },
    {
        .name = "486",
        .level = 1,
        .vendor = CPUID_VENDOR_INTEL,
        .family = 4,
        .model = 8,
        .stepping = 0,
        .features[FEAT_1_EDX] = I486_FEATURES,
        .xlevel = 0,
        .model_id = "",
        .cache_info = &legacy_intel_cpuid2_cache_info,
    },
    {
        .name = "pentium",
        .level = 1,
        .vendor = CPUID_VENDOR_INTEL,
        .family = 5,
        .model = 4,
        .stepping = 3,
        .features[FEAT_1_EDX] = PENTIUM_FEATURES,
        .xlevel = 0,
        .model_id = "",
        .cache_info = &legacy_intel_cpuid2_cache_info,
    },
    {
        .name = "pentium2",
        .level = 2,
        .vendor = CPUID_VENDOR_INTEL,
        .family = 6,
        .model = 5,
        .stepping = 2,
        .features[FEAT_1_EDX] = PENTIUM2_FEATURES,
        .xlevel = 0,
        .model_id = "",
        .cache_info = &legacy_intel_cpuid2_cache_info,
    },
    {
        .name = "pentium3",
        .level = 3,
        .vendor = CPUID_VENDOR_INTEL,
        .family = 6,
        .model = 7,
        .stepping = 3,
        .features[FEAT_1_EDX] = PENTIUM3_FEATURES,
        .xlevel = 0,
        .model_id = "",
        .cache_info = &legacy_intel_cpuid2_cache_info,
    },
    {
        .name = "athlon",
        .level = 2,
        .vendor = CPUID_VENDOR_AMD,
        .family = 6,
        .model = 2,
        .stepping = 3,
        .features[FEAT_1_EDX] = PPRO_FEATURES | CPUID_PSE36 | CPUID_VME | CPUID_MTRR | CPUID_MCA,
        .features[FEAT_8000_0001_EDX] = CPUID_EXT2_MMXEXT | CPUID_EXT2_3DNOW | CPUID_EXT2_3DNOWEXT,
        .xlevel = 0x80000008,
        .model_id = "QEMU Virtual CPU version " QEMU_HW_VERSION,
    },
    {
        .name = "n270",
        .level = 10,
        .vendor = CPUID_VENDOR_INTEL,
        .family = 6,
        .model = 28,
        .stepping = 2,
        /* Missing: CPUID_DTS, CPUID_HT, CPUID_TM, CPUID_PBE */
        .features[FEAT_1_EDX] =
            PPRO_FEATURES | CPUID_MTRR | CPUID_CLFLUSH | CPUID_MCA | CPUID_VME | CPUID_ACPI | CPUID_SS,
        /* Some CPUs got no CPUID_SEP */
        /* Missing: CPUID_EXT_DSCPL, CPUID_EXT_EST, CPUID_EXT_TM2,
         * CPUID_EXT_XTPR */
        .features[FEAT_1_ECX] = CPUID_EXT_SSE3 | CPUID_EXT_MONITOR | CPUID_EXT_SSSE3 | CPUID_EXT_MOVBE,
        .features[FEAT_8000_0001_EDX] = CPUID_EXT2_NX,
        .features[FEAT_8000_0001_ECX] = CPUID_EXT3_LAHF_LM,
        .xlevel = 0x80000008,
        .model_id = "Intel(R) Atom(TM) CPU N270   @ 1.60GHz",
    },
    {
        .name = "Conroe",
        .level = 10,
        .vendor = CPUID_VENDOR_INTEL,
        .family = 6,
        .model = 15,
        .stepping = 3,
        .features[FEAT_1_EDX] = CPUID_VME | CPUID_SSE2 | CPUID_SSE | CPUID_FXSR | CPUID_MMX | CPUID_CLFLUSH |
                                CPUID_PSE36 | CPUID_PAT | CPUID_CMOV | CPUID_MCA | CPUID_PGE | CPUID_MTRR | CPUID_SEP |
                                CPUID_APIC | CPUID_CX8 | CPUID_MCE | CPUID_PAE | CPUID_MSR | CPUID_TSC | CPUID_PSE |
                                CPUID_DE | CPUID_FP87,
        .features[FEAT_1_ECX] = CPUID_EXT_SSSE3 | CPUID_EXT_SSE3,
        .features[FEAT_8000_0001_EDX] = CPUID_EXT2_LM | CPUID_EXT2_NX | CPUID_EXT2_SYSCALL,
        .features[FEAT_8000_0001_ECX] = CPUID_EXT3_LAHF_LM,
        .features[FEAT_VMX_BASIC] = MSR_VMX_BASIC_INS_OUTS,
        .features[FEAT_VMX_ENTRY_CTLS] = VMX_VM_ENTRY_IA32E_MODE,
        .features[FEAT_VMX_EXIT_CTLS] = VMX_VM_EXIT_ACK_INTR_ON_EXIT,
        .features[FEAT_VMX_MISC] = MSR_VMX_MISC_ACTIVITY_HLT,
        .features[FEAT_VMX_PINBASED_CTLS] =
            VMX_PIN_BASED_EXT_INTR_MASK | VMX_PIN_BASED_NMI_EXITING | VMX_PIN_BASED_VIRTUAL_NMIS,
        .features[FEAT_VMX_PROCBASED_CTLS] =
            VMX_CPU_BASED_VIRTUAL_INTR_PENDING | VMX_CPU_BASED_USE_TSC_OFFSETING | VMX_CPU_BASED_HLT_EXITING |
            VMX_CPU_BASED_INVLPG_EXITING | VMX_CPU_BASED_MWAIT_EXITING | VMX_CPU_BASED_RDPMC_EXITING |
            VMX_CPU_BASED_RDTSC_EXITING | VMX_CPU_BASED_CR8_LOAD_EXITING | VMX_CPU_BASED_CR8_STORE_EXITING |
            VMX_CPU_BASED_TPR_SHADOW | VMX_CPU_BASED_MOV_DR_EXITING | VMX_CPU_BASED_UNCOND_IO_EXITING |
            VMX_CPU_BASED_USE_IO_BITMAPS | VMX_CPU_BASED_MONITOR_EXITING | VMX_CPU_BASED_PAUSE_EXITING |
            VMX_CPU_BASED_VIRTUAL_NMI_PENDING | VMX_CPU_BASED_USE_MSR_BITMAPS |
            VMX_CPU_BASED_ACTIVATE_SECONDARY_CONTROLS,
        .features[FEAT_VMX_SECONDARY_CTLS] = VMX_SECONDARY_EXEC_VIRTUALIZE_APIC_ACCESSES,
        .xlevel = 0x80000008,
        .model_id = "Intel Celeron_4x0 (Conroe/Merom Class Core 2)",
    },
    {
        .name = "Penryn",
        .level = 10,
        .vendor = CPUID_VENDOR_INTEL,
        .family = 6,
        .model = 23,
        .stepping = 3,
        .features[FEAT_1_EDX] = CPUID_VME | CPUID_SSE2 | CPUID_SSE | CPUID_FXSR | CPUID_MMX | CPUID_CLFLUSH |
                                CPUID_PSE36 | CPUID_PAT | CPUID_CMOV | CPUID_MCA | CPUID_PGE | CPUID_MTRR | CPUID_SEP |
                                CPUID_APIC | CPUID_CX8 | CPUID_MCE | CPUID_PAE | CPUID_MSR | CPUID_TSC | CPUID_PSE |
                                CPUID_DE | CPUID_FP87,
        .features[FEAT_1_ECX] = CPUID_EXT_SSE41 | CPUID_EXT_CX16 | CPUID_EXT_SSSE3 | CPUID_EXT_SSE3,
        .features[FEAT_8000_0001_EDX] = CPUID_EXT2_LM | CPUID_EXT2_NX | CPUID_EXT2_SYSCALL,
        .features[FEAT_8000_0001_ECX] = CPUID_EXT3_LAHF_LM,
        .features[FEAT_VMX_BASIC] = MSR_VMX_BASIC_INS_OUTS,
        .features[FEAT_VMX_ENTRY_CTLS] = VMX_VM_ENTRY_IA32E_MODE | VMX_VM_ENTRY_LOAD_IA32_PERF_GLOBAL_CTRL,
        .features[FEAT_VMX_EXIT_CTLS] = VMX_VM_EXIT_ACK_INTR_ON_EXIT | VMX_VM_EXIT_LOAD_IA32_PERF_GLOBAL_CTRL,
        .features[FEAT_VMX_MISC] = MSR_VMX_MISC_ACTIVITY_HLT,
        .features[FEAT_VMX_PINBASED_CTLS] =
            VMX_PIN_BASED_EXT_INTR_MASK | VMX_PIN_BASED_NMI_EXITING | VMX_PIN_BASED_VIRTUAL_NMIS,
        .features[FEAT_VMX_PROCBASED_CTLS] =
            VMX_CPU_BASED_VIRTUAL_INTR_PENDING | VMX_CPU_BASED_USE_TSC_OFFSETING | VMX_CPU_BASED_HLT_EXITING |
            VMX_CPU_BASED_INVLPG_EXITING | VMX_CPU_BASED_MWAIT_EXITING | VMX_CPU_BASED_RDPMC_EXITING |
            VMX_CPU_BASED_RDTSC_EXITING | VMX_CPU_BASED_CR8_LOAD_EXITING | VMX_CPU_BASED_CR8_STORE_EXITING |
            VMX_CPU_BASED_TPR_SHADOW | VMX_CPU_BASED_MOV_DR_EXITING | VMX_CPU_BASED_UNCOND_IO_EXITING |
            VMX_CPU_BASED_USE_IO_BITMAPS | VMX_CPU_BASED_MONITOR_EXITING | VMX_CPU_BASED_PAUSE_EXITING |
            VMX_CPU_BASED_VIRTUAL_NMI_PENDING | VMX_CPU_BASED_USE_MSR_BITMAPS |
            VMX_CPU_BASED_ACTIVATE_SECONDARY_CONTROLS,
        .features[FEAT_VMX_SECONDARY_CTLS] =
            VMX_SECONDARY_EXEC_VIRTUALIZE_APIC_ACCESSES | VMX_SECONDARY_EXEC_WBINVD_EXITING,
        .xlevel = 0x80000008,
        .model_id = "Intel Core 2 Duo P9xxx (Penryn Class Core 2)",
    },
    {.name = "Nehalem",
     .level = 11,
     .vendor = CPUID_VENDOR_INTEL,
     .family = 6,
     .model = 26,
     .stepping = 3,
     .features[FEAT_1_EDX] = CPUID_VME | CPUID_SSE2 | CPUID_SSE | CPUID_FXSR | CPUID_MMX | CPUID_CLFLUSH | CPUID_PSE36 |
                             CPUID_PAT | CPUID_CMOV | CPUID_MCA | CPUID_PGE | CPUID_MTRR | CPUID_SEP | CPUID_APIC |
                             CPUID_CX8 | CPUID_MCE | CPUID_PAE | CPUID_MSR | CPUID_TSC | CPUID_PSE | CPUID_DE |
                             CPUID_FP87,
     .features[FEAT_1_ECX] =
         CPUID_EXT_POPCNT | CPUID_EXT_SSE42 | CPUID_EXT_SSE41 | CPUID_EXT_CX16 | CPUID_EXT_SSSE3 | CPUID_EXT_SSE3,
     .features[FEAT_8000_0001_EDX] = CPUID_EXT2_LM | CPUID_EXT2_SYSCALL | CPUID_EXT2_NX,
     .features[FEAT_8000_0001_ECX] = CPUID_EXT3_LAHF_LM,
     .features[FEAT_VMX_BASIC] = MSR_VMX_BASIC_INS_OUTS | MSR_VMX_BASIC_TRUE_CTLS,
     .features[FEAT_VMX_ENTRY_CTLS] = VMX_VM_ENTRY_IA32E_MODE | VMX_VM_ENTRY_LOAD_IA32_PERF_GLOBAL_CTRL |
                                      VMX_VM_ENTRY_LOAD_IA32_PAT | VMX_VM_ENTRY_LOAD_DEBUG_CONTROLS |
                                      VMX_VM_ENTRY_LOAD_IA32_EFER,
     .features[FEAT_VMX_EPT_VPID_CAPS] =
         MSR_VMX_EPT_EXECONLY | MSR_VMX_EPT_PAGE_WALK_LENGTH_4 | MSR_VMX_EPT_WB | MSR_VMX_EPT_2MB | MSR_VMX_EPT_1GB |
         MSR_VMX_EPT_INVEPT | MSR_VMX_EPT_INVEPT_SINGLE_CONTEXT | MSR_VMX_EPT_INVEPT_ALL_CONTEXT | MSR_VMX_EPT_INVVPID |
         MSR_VMX_EPT_INVVPID_SINGLE_ADDR | MSR_VMX_EPT_INVVPID_SINGLE_CONTEXT | MSR_VMX_EPT_INVVPID_ALL_CONTEXT |
         MSR_VMX_EPT_INVVPID_SINGLE_CONTEXT_NOGLOBALS,
     .features[FEAT_VMX_EXIT_CTLS] = VMX_VM_EXIT_ACK_INTR_ON_EXIT | VMX_VM_EXIT_SAVE_DEBUG_CONTROLS |
                                     VMX_VM_EXIT_LOAD_IA32_PERF_GLOBAL_CTRL | VMX_VM_EXIT_LOAD_IA32_PAT |
                                     VMX_VM_EXIT_LOAD_IA32_EFER | VMX_VM_EXIT_SAVE_IA32_PAT |
                                     VMX_VM_EXIT_SAVE_IA32_EFER | VMX_VM_EXIT_SAVE_VMX_PREEMPTION_TIMER,
     .features[FEAT_VMX_MISC] = MSR_VMX_MISC_ACTIVITY_HLT,
     .features[FEAT_VMX_PINBASED_CTLS] = VMX_PIN_BASED_EXT_INTR_MASK | VMX_PIN_BASED_NMI_EXITING |
                                         VMX_PIN_BASED_VIRTUAL_NMIS | VMX_PIN_BASED_VMX_PREEMPTION_TIMER,
     .features[FEAT_VMX_PROCBASED_CTLS] =
         VMX_CPU_BASED_VIRTUAL_INTR_PENDING | VMX_CPU_BASED_USE_TSC_OFFSETING | VMX_CPU_BASED_HLT_EXITING |
         VMX_CPU_BASED_INVLPG_EXITING | VMX_CPU_BASED_MWAIT_EXITING | VMX_CPU_BASED_RDPMC_EXITING |
         VMX_CPU_BASED_RDTSC_EXITING | VMX_CPU_BASED_CR8_LOAD_EXITING | VMX_CPU_BASED_CR8_STORE_EXITING |
         VMX_CPU_BASED_TPR_SHADOW | VMX_CPU_BASED_MOV_DR_EXITING | VMX_CPU_BASED_UNCOND_IO_EXITING |
         VMX_CPU_BASED_USE_IO_BITMAPS | VMX_CPU_BASED_MONITOR_EXITING | VMX_CPU_BASED_PAUSE_EXITING |
         VMX_CPU_BASED_VIRTUAL_NMI_PENDING | VMX_CPU_BASED_USE_MSR_BITMAPS | VMX_CPU_BASED_CR3_LOAD_EXITING |
         VMX_CPU_BASED_CR3_STORE_EXITING | VMX_CPU_BASED_MONITOR_TRAP_FLAG | VMX_CPU_BASED_ACTIVATE_SECONDARY_CONTROLS,
     .features[FEAT_VMX_SECONDARY_CTLS] = VMX_SECONDARY_EXEC_VIRTUALIZE_APIC_ACCESSES |
                                          VMX_SECONDARY_EXEC_WBINVD_EXITING | VMX_SECONDARY_EXEC_ENABLE_EPT |
                                          VMX_SECONDARY_EXEC_DESC | VMX_SECONDARY_EXEC_RDTSCP |
                                          VMX_SECONDARY_EXEC_VIRTUALIZE_X2APIC_MODE | VMX_SECONDARY_EXEC_ENABLE_VPID,
     .xlevel = 0x80000008,
     .model_id = "Intel Core i7 9xx (Nehalem Class Core i7)",
     .versions =
         (X86CPUVersionDefinition[]) {
             {.version = 1},
             {.version = 2,
              .alias = "Nehalem-IBRS",
              .props = (PropValue[]) {{"spec-ctrl", "on"},
                                      {"model-id", "Intel Core i7 9xx (Nehalem Core i7, IBRS update)"},
                                      {/* end of list */}}},
             {/* end of list */}}},
    {.name = "Westmere",
     .level = 11,
     .vendor = CPUID_VENDOR_INTEL,
     .family = 6,
     .model = 44,
     .stepping = 1,
     .features[FEAT_1_EDX] = CPUID_VME | CPUID_SSE2 | CPUID_SSE | CPUID_FXSR | CPUID_MMX | CPUID_CLFLUSH | CPUID_PSE36 |
                             CPUID_PAT | CPUID_CMOV | CPUID_MCA | CPUID_PGE | CPUID_MTRR | CPUID_SEP | CPUID_APIC |
                             CPUID_CX8 | CPUID_MCE | CPUID_PAE | CPUID_MSR | CPUID_TSC | CPUID_PSE | CPUID_DE |
                             CPUID_FP87,
     .features[FEAT_1_ECX] = CPUID_EXT_AES | CPUID_EXT_POPCNT | CPUID_EXT_SSE42 | CPUID_EXT_SSE41 | CPUID_EXT_CX16 |
                             CPUID_EXT_SSSE3 | CPUID_EXT_PCLMULQDQ | CPUID_EXT_SSE3,
     .features[FEAT_8000_0001_EDX] = CPUID_EXT2_LM | CPUID_EXT2_SYSCALL | CPUID_EXT2_NX,
     .features[FEAT_8000_0001_ECX] = CPUID_EXT3_LAHF_LM,
     .features[FEAT_6_EAX] = CPUID_6_EAX_ARAT,
     .features[FEAT_VMX_BASIC] = MSR_VMX_BASIC_INS_OUTS | MSR_VMX_BASIC_TRUE_CTLS,
     .features[FEAT_VMX_ENTRY_CTLS] = VMX_VM_ENTRY_IA32E_MODE | VMX_VM_ENTRY_LOAD_IA32_PERF_GLOBAL_CTRL |
                                      VMX_VM_ENTRY_LOAD_IA32_PAT | VMX_VM_ENTRY_LOAD_DEBUG_CONTROLS |
                                      VMX_VM_ENTRY_LOAD_IA32_EFER,
     .features[FEAT_VMX_EPT_VPID_CAPS] =
         MSR_VMX_EPT_EXECONLY | MSR_VMX_EPT_PAGE_WALK_LENGTH_4 | MSR_VMX_EPT_WB | MSR_VMX_EPT_2MB | MSR_VMX_EPT_1GB |
         MSR_VMX_EPT_INVEPT | MSR_VMX_EPT_INVEPT_SINGLE_CONTEXT | MSR_VMX_EPT_INVEPT_ALL_CONTEXT | MSR_VMX_EPT_INVVPID |
         MSR_VMX_EPT_INVVPID_SINGLE_ADDR | MSR_VMX_EPT_INVVPID_SINGLE_CONTEXT | MSR_VMX_EPT_INVVPID_ALL_CONTEXT |
         MSR_VMX_EPT_INVVPID_SINGLE_CONTEXT_NOGLOBALS,
     .features[FEAT_VMX_EXIT_CTLS] = VMX_VM_EXIT_ACK_INTR_ON_EXIT | VMX_VM_EXIT_SAVE_DEBUG_CONTROLS |
                                     VMX_VM_EXIT_LOAD_IA32_PERF_GLOBAL_CTRL | VMX_VM_EXIT_LOAD_IA32_PAT |
                                     VMX_VM_EXIT_LOAD_IA32_EFER | VMX_VM_EXIT_SAVE_IA32_PAT |
                                     VMX_VM_EXIT_SAVE_IA32_EFER | VMX_VM_EXIT_SAVE_VMX_PREEMPTION_TIMER,
     .features[FEAT_VMX_MISC] = MSR_VMX_MISC_ACTIVITY_HLT | MSR_VMX_MISC_STORE_LMA,
     .features[FEAT_VMX_PINBASED_CTLS] = VMX_PIN_BASED_EXT_INTR_MASK | VMX_PIN_BASED_NMI_EXITING |
                                         VMX_PIN_BASED_VIRTUAL_NMIS | VMX_PIN_BASED_VMX_PREEMPTION_TIMER,
     .features[FEAT_VMX_PROCBASED_CTLS] =
         VMX_CPU_BASED_VIRTUAL_INTR_PENDING | VMX_CPU_BASED_USE_TSC_OFFSETING | VMX_CPU_BASED_HLT_EXITING |
         VMX_CPU_BASED_INVLPG_EXITING | VMX_CPU_BASED_MWAIT_EXITING | VMX_CPU_BASED_RDPMC_EXITING |
         VMX_CPU_BASED_RDTSC_EXITING | VMX_CPU_BASED_CR8_LOAD_EXITING | VMX_CPU_BASED_CR8_STORE_EXITING |
         VMX_CPU_BASED_TPR_SHADOW | VMX_CPU_BASED_MOV_DR_EXITING | VMX_CPU_BASED_UNCOND_IO_EXITING |
         VMX_CPU_BASED_USE_IO_BITMAPS | VMX_CPU_BASED_MONITOR_EXITING | VMX_CPU_BASED_PAUSE_EXITING |
         VMX_CPU_BASED_VIRTUAL_NMI_PENDING | VMX_CPU_BASED_USE_MSR_BITMAPS | VMX_CPU_BASED_CR3_LOAD_EXITING |
         VMX_CPU_BASED_CR3_STORE_EXITING | VMX_CPU_BASED_MONITOR_TRAP_FLAG | VMX_CPU_BASED_ACTIVATE_SECONDARY_CONTROLS,
     .features[FEAT_VMX_SECONDARY_CTLS] = VMX_SECONDARY_EXEC_VIRTUALIZE_APIC_ACCESSES |
                                          VMX_SECONDARY_EXEC_WBINVD_EXITING | VMX_SECONDARY_EXEC_ENABLE_EPT |
                                          VMX_SECONDARY_EXEC_DESC | VMX_SECONDARY_EXEC_RDTSCP |
                                          VMX_SECONDARY_EXEC_VIRTUALIZE_X2APIC_MODE | VMX_SECONDARY_EXEC_ENABLE_VPID |
                                          VMX_SECONDARY_EXEC_UNRESTRICTED_GUEST,
     .xlevel = 0x80000008,
     .model_id = "Westmere E56xx/L56xx/X56xx (Nehalem-C)",
     .versions =
         (X86CPUVersionDefinition[]) {{.version = 1},
                                      {.version = 2,
                                       .alias = "Westmere-IBRS",
                                       .props = (PropValue[]) {{"spec-ctrl", "on"},
                                                               {"model-id", "Westmere E56xx/L56xx/X56xx (IBRS update)"},
                                                               {/* end of list */}}},
                                      {/* end of list */}}},
    {.name = "SandyBridge",
     .level = 0xd,
     .vendor = CPUID_VENDOR_INTEL,
     .family = 6,
     .model = 42,
     .stepping = 1,
     .features[FEAT_1_EDX] = CPUID_VME | CPUID_SSE2 | CPUID_SSE | CPUID_FXSR | CPUID_MMX | CPUID_CLFLUSH | CPUID_PSE36 |
                             CPUID_PAT | CPUID_CMOV | CPUID_MCA | CPUID_PGE | CPUID_MTRR | CPUID_SEP | CPUID_APIC |
                             CPUID_CX8 | CPUID_MCE | CPUID_PAE | CPUID_MSR | CPUID_TSC | CPUID_PSE | CPUID_DE |
                             CPUID_FP87,
     .features[FEAT_1_ECX] = CPUID_EXT_AVX | CPUID_EXT_XSAVE | CPUID_EXT_AES | CPUID_EXT_TSC_DEADLINE_TIMER |
                             CPUID_EXT_POPCNT | CPUID_EXT_X2APIC | CPUID_EXT_SSE42 | CPUID_EXT_SSE41 | CPUID_EXT_CX16 |
                             CPUID_EXT_SSSE3 | CPUID_EXT_PCLMULQDQ | CPUID_EXT_SSE3,
     .features[FEAT_8000_0001_EDX] = CPUID_EXT2_LM | CPUID_EXT2_RDTSCP | CPUID_EXT2_NX | CPUID_EXT2_SYSCALL,
     .features[FEAT_8000_0001_ECX] = CPUID_EXT3_LAHF_LM,
     .features[FEAT_XSAVE] = CPUID_XSAVE_XSAVEOPT,
     .features[FEAT_6_EAX] = CPUID_6_EAX_ARAT,
     .features[FEAT_VMX_BASIC] = MSR_VMX_BASIC_INS_OUTS | MSR_VMX_BASIC_TRUE_CTLS,
     .features[FEAT_VMX_ENTRY_CTLS] = VMX_VM_ENTRY_IA32E_MODE | VMX_VM_ENTRY_LOAD_IA32_PERF_GLOBAL_CTRL |
                                      VMX_VM_ENTRY_LOAD_IA32_PAT | VMX_VM_ENTRY_LOAD_DEBUG_CONTROLS |
                                      VMX_VM_ENTRY_LOAD_IA32_EFER,
     .features[FEAT_VMX_EPT_VPID_CAPS] =
         MSR_VMX_EPT_EXECONLY | MSR_VMX_EPT_PAGE_WALK_LENGTH_4 | MSR_VMX_EPT_WB | MSR_VMX_EPT_2MB | MSR_VMX_EPT_1GB |
         MSR_VMX_EPT_INVEPT | MSR_VMX_EPT_INVEPT_SINGLE_CONTEXT | MSR_VMX_EPT_INVEPT_ALL_CONTEXT | MSR_VMX_EPT_INVVPID |
         MSR_VMX_EPT_INVVPID_SINGLE_ADDR | MSR_VMX_EPT_INVVPID_SINGLE_CONTEXT | MSR_VMX_EPT_INVVPID_ALL_CONTEXT |
         MSR_VMX_EPT_INVVPID_SINGLE_CONTEXT_NOGLOBALS,
     .features[FEAT_VMX_EXIT_CTLS] = VMX_VM_EXIT_ACK_INTR_ON_EXIT | VMX_VM_EXIT_SAVE_DEBUG_CONTROLS |
                                     VMX_VM_EXIT_LOAD_IA32_PERF_GLOBAL_CTRL | VMX_VM_EXIT_LOAD_IA32_PAT |
                                     VMX_VM_EXIT_LOAD_IA32_EFER | VMX_VM_EXIT_SAVE_IA32_PAT |
                                     VMX_VM_EXIT_SAVE_IA32_EFER | VMX_VM_EXIT_SAVE_VMX_PREEMPTION_TIMER,
     .features[FEAT_VMX_MISC] = MSR_VMX_MISC_ACTIVITY_HLT | MSR_VMX_MISC_STORE_LMA,
     .features[FEAT_VMX_PINBASED_CTLS] = VMX_PIN_BASED_EXT_INTR_MASK | VMX_PIN_BASED_NMI_EXITING |
                                         VMX_PIN_BASED_VIRTUAL_NMIS | VMX_PIN_BASED_VMX_PREEMPTION_TIMER,
     .features[FEAT_VMX_PROCBASED_CTLS] =
         VMX_CPU_BASED_VIRTUAL_INTR_PENDING | VMX_CPU_BASED_USE_TSC_OFFSETING | VMX_CPU_BASED_HLT_EXITING |
         VMX_CPU_BASED_INVLPG_EXITING | VMX_CPU_BASED_MWAIT_EXITING | VMX_CPU_BASED_RDPMC_EXITING |
         VMX_CPU_BASED_RDTSC_EXITING | VMX_CPU_BASED_CR8_LOAD_EXITING | VMX_CPU_BASED_CR8_STORE_EXITING |
         VMX_CPU_BASED_TPR_SHADOW | VMX_CPU_BASED_MOV_DR_EXITING | VMX_CPU_BASED_UNCOND_IO_EXITING |
         VMX_CPU_BASED_USE_IO_BITMAPS | VMX_CPU_BASED_MONITOR_EXITING | VMX_CPU_BASED_PAUSE_EXITING |
         VMX_CPU_BASED_VIRTUAL_NMI_PENDING | VMX_CPU_BASED_USE_MSR_BITMAPS | VMX_CPU_BASED_CR3_LOAD_EXITING |
         VMX_CPU_BASED_CR3_STORE_EXITING | VMX_CPU_BASED_MONITOR_TRAP_FLAG | VMX_CPU_BASED_ACTIVATE_SECONDARY_CONTROLS,
     .features[FEAT_VMX_SECONDARY_CTLS] = VMX_SECONDARY_EXEC_VIRTUALIZE_APIC_ACCESSES |
                                          VMX_SECONDARY_EXEC_WBINVD_EXITING | VMX_SECONDARY_EXEC_ENABLE_EPT |
                                          VMX_SECONDARY_EXEC_DESC | VMX_SECONDARY_EXEC_RDTSCP |
                                          VMX_SECONDARY_EXEC_VIRTUALIZE_X2APIC_MODE | VMX_SECONDARY_EXEC_ENABLE_VPID |
                                          VMX_SECONDARY_EXEC_UNRESTRICTED_GUEST,
     .xlevel = 0x80000008,
     .model_id = "Intel Xeon E312xx (Sandy Bridge)",
     .versions =
         (X86CPUVersionDefinition[]) {
             {.version = 1},
             {.version = 2,
              .alias = "SandyBridge-IBRS",
              .props = (PropValue[]) {{"spec-ctrl", "on"},
                                      {"model-id", "Intel Xeon E312xx (Sandy Bridge, IBRS update)"},
                                      {/* end of list */}}},
             {/* end of list */}}},
    {.name = "IvyBridge",
     .level = 0xd,
     .vendor = CPUID_VENDOR_INTEL,
     .family = 6,
     .model = 58,
     .stepping = 9,
     .features[FEAT_1_EDX] = CPUID_VME | CPUID_SSE2 | CPUID_SSE | CPUID_FXSR | CPUID_MMX | CPUID_CLFLUSH | CPUID_PSE36 |
                             CPUID_PAT | CPUID_CMOV | CPUID_MCA | CPUID_PGE | CPUID_MTRR | CPUID_SEP | CPUID_APIC |
                             CPUID_CX8 | CPUID_MCE | CPUID_PAE | CPUID_MSR | CPUID_TSC | CPUID_PSE | CPUID_DE |
                             CPUID_FP87,
     .features[FEAT_1_ECX] = CPUID_EXT_AVX | CPUID_EXT_XSAVE | CPUID_EXT_AES | CPUID_EXT_TSC_DEADLINE_TIMER |
                             CPUID_EXT_POPCNT | CPUID_EXT_X2APIC | CPUID_EXT_SSE42 | CPUID_EXT_SSE41 | CPUID_EXT_CX16 |
                             CPUID_EXT_SSSE3 | CPUID_EXT_PCLMULQDQ | CPUID_EXT_SSE3 | CPUID_EXT_F16C | CPUID_EXT_RDRAND,
     .features[FEAT_7_0_EBX] = CPUID_7_0_EBX_FSGSBASE | CPUID_7_0_EBX_SMEP | CPUID_7_0_EBX_ERMS,
     .features[FEAT_8000_0001_EDX] = CPUID_EXT2_LM | CPUID_EXT2_RDTSCP | CPUID_EXT2_NX | CPUID_EXT2_SYSCALL,
     .features[FEAT_8000_0001_ECX] = CPUID_EXT3_LAHF_LM,
     .features[FEAT_XSAVE] = CPUID_XSAVE_XSAVEOPT,
     .features[FEAT_6_EAX] = CPUID_6_EAX_ARAT,
     .features[FEAT_VMX_BASIC] = MSR_VMX_BASIC_INS_OUTS | MSR_VMX_BASIC_TRUE_CTLS,
     .features[FEAT_VMX_ENTRY_CTLS] = VMX_VM_ENTRY_IA32E_MODE | VMX_VM_ENTRY_LOAD_IA32_PERF_GLOBAL_CTRL |
                                      VMX_VM_ENTRY_LOAD_IA32_PAT | VMX_VM_ENTRY_LOAD_DEBUG_CONTROLS |
                                      VMX_VM_ENTRY_LOAD_IA32_EFER,
     .features[FEAT_VMX_EPT_VPID_CAPS] =
         MSR_VMX_EPT_EXECONLY | MSR_VMX_EPT_PAGE_WALK_LENGTH_4 | MSR_VMX_EPT_WB | MSR_VMX_EPT_2MB | MSR_VMX_EPT_1GB |
         MSR_VMX_EPT_INVEPT | MSR_VMX_EPT_INVEPT_SINGLE_CONTEXT | MSR_VMX_EPT_INVEPT_ALL_CONTEXT | MSR_VMX_EPT_INVVPID |
         MSR_VMX_EPT_INVVPID_SINGLE_ADDR | MSR_VMX_EPT_INVVPID_SINGLE_CONTEXT | MSR_VMX_EPT_INVVPID_ALL_CONTEXT |
         MSR_VMX_EPT_INVVPID_SINGLE_CONTEXT_NOGLOBALS,
     .features[FEAT_VMX_EXIT_CTLS] = VMX_VM_EXIT_ACK_INTR_ON_EXIT | VMX_VM_EXIT_SAVE_DEBUG_CONTROLS |
                                     VMX_VM_EXIT_LOAD_IA32_PERF_GLOBAL_CTRL | VMX_VM_EXIT_LOAD_IA32_PAT |
                                     VMX_VM_EXIT_LOAD_IA32_EFER | VMX_VM_EXIT_SAVE_IA32_PAT |
                                     VMX_VM_EXIT_SAVE_IA32_EFER | VMX_VM_EXIT_SAVE_VMX_PREEMPTION_TIMER,
     .features[FEAT_VMX_MISC] = MSR_VMX_MISC_ACTIVITY_HLT | MSR_VMX_MISC_STORE_LMA,
     .features[FEAT_VMX_PINBASED_CTLS] = VMX_PIN_BASED_EXT_INTR_MASK | VMX_PIN_BASED_NMI_EXITING |
                                         VMX_PIN_BASED_VIRTUAL_NMIS | VMX_PIN_BASED_VMX_PREEMPTION_TIMER |
                                         VMX_PIN_BASED_POSTED_INTR,
     .features[FEAT_VMX_PROCBASED_CTLS] =
         VMX_CPU_BASED_VIRTUAL_INTR_PENDING | VMX_CPU_BASED_USE_TSC_OFFSETING | VMX_CPU_BASED_HLT_EXITING |
         VMX_CPU_BASED_INVLPG_EXITING | VMX_CPU_BASED_MWAIT_EXITING | VMX_CPU_BASED_RDPMC_EXITING |
         VMX_CPU_BASED_RDTSC_EXITING | VMX_CPU_BASED_CR8_LOAD_EXITING | VMX_CPU_BASED_CR8_STORE_EXITING |
         VMX_CPU_BASED_TPR_SHADOW | VMX_CPU_BASED_MOV_DR_EXITING | VMX_CPU_BASED_UNCOND_IO_EXITING |
         VMX_CPU_BASED_USE_IO_BITMAPS | VMX_CPU_BASED_MONITOR_EXITING | VMX_CPU_BASED_PAUSE_EXITING |
         VMX_CPU_BASED_VIRTUAL_NMI_PENDING | VMX_CPU_BASED_USE_MSR_BITMAPS | VMX_CPU_BASED_CR3_LOAD_EXITING |
         VMX_CPU_BASED_CR3_STORE_EXITING | VMX_CPU_BASED_MONITOR_TRAP_FLAG | VMX_CPU_BASED_ACTIVATE_SECONDARY_CONTROLS,
     .features[FEAT_VMX_SECONDARY_CTLS] =
         VMX_SECONDARY_EXEC_VIRTUALIZE_APIC_ACCESSES | VMX_SECONDARY_EXEC_WBINVD_EXITING |
         VMX_SECONDARY_EXEC_ENABLE_EPT | VMX_SECONDARY_EXEC_DESC | VMX_SECONDARY_EXEC_RDTSCP |
         VMX_SECONDARY_EXEC_VIRTUALIZE_X2APIC_MODE | VMX_SECONDARY_EXEC_ENABLE_VPID |
         VMX_SECONDARY_EXEC_UNRESTRICTED_GUEST | VMX_SECONDARY_EXEC_APIC_REGISTER_VIRT |
         VMX_SECONDARY_EXEC_VIRTUAL_INTR_DELIVERY | VMX_SECONDARY_EXEC_RDRAND_EXITING,
     .xlevel = 0x80000008,
     .model_id = "Intel Xeon E3-12xx v2 (Ivy Bridge)",
     .versions =
         (X86CPUVersionDefinition[]) {{.version = 1},
                                      {.version = 2,
                                       .alias = "IvyBridge-IBRS",
                                       .props = (PropValue[]) {{"spec-ctrl", "on"},
                                                               {"model-id", "Intel Xeon E3-12xx v2 (Ivy Bridge, IBRS)"},
                                                               {/* end of list */}}},
                                      {/* end of list */}}},
    {.name = "Haswell",
     .level = 0xd,
     .vendor = CPUID_VENDOR_INTEL,
     .family = 6,
     .model = 60,
     .stepping = 4,
     .features[FEAT_1_EDX] = CPUID_VME | CPUID_SSE2 | CPUID_SSE | CPUID_FXSR | CPUID_MMX | CPUID_CLFLUSH | CPUID_PSE36 |
                             CPUID_PAT | CPUID_CMOV | CPUID_MCA | CPUID_PGE | CPUID_MTRR | CPUID_SEP | CPUID_APIC |
                             CPUID_CX8 | CPUID_MCE | CPUID_PAE | CPUID_MSR | CPUID_TSC | CPUID_PSE | CPUID_DE |
                             CPUID_FP87,
     .features[FEAT_1_ECX] = CPUID_EXT_AVX | CPUID_EXT_XSAVE | CPUID_EXT_AES | CPUID_EXT_POPCNT | CPUID_EXT_X2APIC |
                             CPUID_EXT_SSE42 | CPUID_EXT_SSE41 | CPUID_EXT_CX16 | CPUID_EXT_SSSE3 |
                             CPUID_EXT_PCLMULQDQ | CPUID_EXT_SSE3 | CPUID_EXT_TSC_DEADLINE_TIMER | CPUID_EXT_FMA |
                             CPUID_EXT_MOVBE | CPUID_EXT_PCID | CPUID_EXT_F16C | CPUID_EXT_RDRAND,
     .features[FEAT_8000_0001_EDX] = CPUID_EXT2_LM | CPUID_EXT2_RDTSCP | CPUID_EXT2_NX | CPUID_EXT2_SYSCALL,
     .features[FEAT_8000_0001_ECX] = CPUID_EXT3_ABM | CPUID_EXT3_LAHF_LM,
     .features[FEAT_7_0_EBX] = CPUID_7_0_EBX_FSGSBASE | CPUID_7_0_EBX_BMI1 | CPUID_7_0_EBX_HLE | CPUID_7_0_EBX_AVX2 |
                               CPUID_7_0_EBX_SMEP | CPUID_7_0_EBX_BMI2 | CPUID_7_0_EBX_ERMS | CPUID_7_0_EBX_INVPCID |
                               CPUID_7_0_EBX_RTM,
     .features[FEAT_XSAVE] = CPUID_XSAVE_XSAVEOPT,
     .features[FEAT_6_EAX] = CPUID_6_EAX_ARAT,
     .features[FEAT_VMX_BASIC] = MSR_VMX_BASIC_INS_OUTS | MSR_VMX_BASIC_TRUE_CTLS,
     .features[FEAT_VMX_ENTRY_CTLS] = VMX_VM_ENTRY_IA32E_MODE | VMX_VM_ENTRY_LOAD_IA32_PERF_GLOBAL_CTRL |
                                      VMX_VM_ENTRY_LOAD_IA32_PAT | VMX_VM_ENTRY_LOAD_DEBUG_CONTROLS |
                                      VMX_VM_ENTRY_LOAD_IA32_EFER,
     .features[FEAT_VMX_EPT_VPID_CAPS] =
         MSR_VMX_EPT_EXECONLY | MSR_VMX_EPT_PAGE_WALK_LENGTH_4 | MSR_VMX_EPT_WB | MSR_VMX_EPT_2MB | MSR_VMX_EPT_1GB |
         MSR_VMX_EPT_INVEPT | MSR_VMX_EPT_INVEPT_SINGLE_CONTEXT | MSR_VMX_EPT_INVEPT_ALL_CONTEXT | MSR_VMX_EPT_INVVPID |
         MSR_VMX_EPT_INVVPID_SINGLE_ADDR | MSR_VMX_EPT_INVVPID_SINGLE_CONTEXT | MSR_VMX_EPT_INVVPID_ALL_CONTEXT |
         MSR_VMX_EPT_INVVPID_SINGLE_CONTEXT_NOGLOBALS | MSR_VMX_EPT_AD_BITS,
     .features[FEAT_VMX_EXIT_CTLS] = VMX_VM_EXIT_ACK_INTR_ON_EXIT | VMX_VM_EXIT_SAVE_DEBUG_CONTROLS |
                                     VMX_VM_EXIT_LOAD_IA32_PERF_GLOBAL_CTRL | VMX_VM_EXIT_LOAD_IA32_PAT |
                                     VMX_VM_EXIT_LOAD_IA32_EFER | VMX_VM_EXIT_SAVE_IA32_PAT |
                                     VMX_VM_EXIT_SAVE_IA32_EFER | VMX_VM_EXIT_SAVE_VMX_PREEMPTION_TIMER,
     .features[FEAT_VMX_MISC] = MSR_VMX_MISC_ACTIVITY_HLT | MSR_VMX_MISC_STORE_LMA | MSR_VMX_MISC_VMWRITE_VMEXIT,
     .features[FEAT_VMX_PINBASED_CTLS] = VMX_PIN_BASED_EXT_INTR_MASK | VMX_PIN_BASED_NMI_EXITING |
                                         VMX_PIN_BASED_VIRTUAL_NMIS | VMX_PIN_BASED_VMX_PREEMPTION_TIMER |
                                         VMX_PIN_BASED_POSTED_INTR,
     .features[FEAT_VMX_PROCBASED_CTLS] =
         VMX_CPU_BASED_VIRTUAL_INTR_PENDING | VMX_CPU_BASED_USE_TSC_OFFSETING | VMX_CPU_BASED_HLT_EXITING |
         VMX_CPU_BASED_INVLPG_EXITING | VMX_CPU_BASED_MWAIT_EXITING | VMX_CPU_BASED_RDPMC_EXITING |
         VMX_CPU_BASED_RDTSC_EXITING | VMX_CPU_BASED_CR8_LOAD_EXITING | VMX_CPU_BASED_CR8_STORE_EXITING |
         VMX_CPU_BASED_TPR_SHADOW | VMX_CPU_BASED_MOV_DR_EXITING | VMX_CPU_BASED_UNCOND_IO_EXITING |
         VMX_CPU_BASED_USE_IO_BITMAPS | VMX_CPU_BASED_MONITOR_EXITING | VMX_CPU_BASED_PAUSE_EXITING |
         VMX_CPU_BASED_VIRTUAL_NMI_PENDING | VMX_CPU_BASED_USE_MSR_BITMAPS | VMX_CPU_BASED_CR3_LOAD_EXITING |
         VMX_CPU_BASED_CR3_STORE_EXITING | VMX_CPU_BASED_MONITOR_TRAP_FLAG | VMX_CPU_BASED_ACTIVATE_SECONDARY_CONTROLS,
     .features[FEAT_VMX_SECONDARY_CTLS] =
         VMX_SECONDARY_EXEC_VIRTUALIZE_APIC_ACCESSES | VMX_SECONDARY_EXEC_WBINVD_EXITING |
         VMX_SECONDARY_EXEC_ENABLE_EPT | VMX_SECONDARY_EXEC_DESC | VMX_SECONDARY_EXEC_RDTSCP |
         VMX_SECONDARY_EXEC_VIRTUALIZE_X2APIC_MODE | VMX_SECONDARY_EXEC_ENABLE_VPID |
         VMX_SECONDARY_EXEC_UNRESTRICTED_GUEST | VMX_SECONDARY_EXEC_APIC_REGISTER_VIRT |
         VMX_SECONDARY_EXEC_VIRTUAL_INTR_DELIVERY | VMX_SECONDARY_EXEC_RDRAND_EXITING |
         VMX_SECONDARY_EXEC_ENABLE_INVPCID | VMX_SECONDARY_EXEC_ENABLE_VMFUNC | VMX_SECONDARY_EXEC_SHADOW_VMCS,
     .features[FEAT_VMX_VMFUNC] = MSR_VMX_VMFUNC_EPT_SWITCHING,
     .xlevel = 0x80000008,
     .model_id = "Intel Core Processor (Haswell)",
     .versions = (X86CPUVersionDefinition[]) {{.version = 1},
                                              {
                                                  .version = 2,
                                                  .alias = "Haswell-noTSX",
                                                  .props = (PropValue[]) {{"hle", "off"},
                                                                          {"rtm", "off"},
                                                                          {"stepping", "1"},
                                                                          {
                                                                              "model-id",
                                                                              "Intel Core Processor (Haswell, no TSX)",
                                                                          },
                                                                          {/* end of list */}},
                                              },
                                              {.version = 3,
                                               .alias = "Haswell-IBRS",
                                               .props =
                                                   (PropValue[]) {/* Restore TSX features removed by -v2 above */
                                                                  {"hle", "on"},
                                                                  {"rtm", "on"},
                                                                  /*
                                                                   * Haswell and Haswell-IBRS had stepping=4 in
                                                                   * QEMU 4.0 and older
                                                                   */
                                                                  {"stepping", "4"},
                                                                  {"spec-ctrl", "on"},
                                                                  {"model-id", "Intel Core Processor (Haswell, IBRS)"},
                                                                  {/* end of list */}}},
                                              {.version = 4,
                                               .alias = "Haswell-noTSX-IBRS",
                                               .props = (PropValue[]) {{"hle", "off"},
                                                                       {"rtm", "off"},
                                                                       /* spec-ctrl was already enabled by -v3 above */
                                                                       {"stepping", "1"},
                                                                       {"model-id",
                                                                        "Intel Core Processor (Haswell, no TSX, IBRS)"},
                                                                       {/* end of list */}}},
                                              {/* end of list */}}},
    {.name = "Broadwell",
     .level = 0xd,
     .vendor = CPUID_VENDOR_INTEL,
     .family = 6,
     .model = 61,
     .stepping = 2,
     .features[FEAT_1_EDX] = CPUID_VME | CPUID_SSE2 | CPUID_SSE | CPUID_FXSR | CPUID_MMX | CPUID_CLFLUSH | CPUID_PSE36 |
                             CPUID_PAT | CPUID_CMOV | CPUID_MCA | CPUID_PGE | CPUID_MTRR | CPUID_SEP | CPUID_APIC |
                             CPUID_CX8 | CPUID_MCE | CPUID_PAE | CPUID_MSR | CPUID_TSC | CPUID_PSE | CPUID_DE |
                             CPUID_FP87,
     .features[FEAT_1_ECX] = CPUID_EXT_AVX | CPUID_EXT_XSAVE | CPUID_EXT_AES | CPUID_EXT_POPCNT | CPUID_EXT_X2APIC |
                             CPUID_EXT_SSE42 | CPUID_EXT_SSE41 | CPUID_EXT_CX16 | CPUID_EXT_SSSE3 |
                             CPUID_EXT_PCLMULQDQ | CPUID_EXT_SSE3 | CPUID_EXT_TSC_DEADLINE_TIMER | CPUID_EXT_FMA |
                             CPUID_EXT_MOVBE | CPUID_EXT_PCID | CPUID_EXT_F16C | CPUID_EXT_RDRAND,
     .features[FEAT_8000_0001_EDX] = CPUID_EXT2_LM | CPUID_EXT2_RDTSCP | CPUID_EXT2_NX | CPUID_EXT2_SYSCALL,
     .features[FEAT_8000_0001_ECX] = CPUID_EXT3_ABM | CPUID_EXT3_LAHF_LM | CPUID_EXT3_3DNOWPREFETCH,
     .features[FEAT_7_0_EBX] = CPUID_7_0_EBX_FSGSBASE | CPUID_7_0_EBX_BMI1 | CPUID_7_0_EBX_HLE | CPUID_7_0_EBX_AVX2 |
                               CPUID_7_0_EBX_SMEP | CPUID_7_0_EBX_BMI2 | CPUID_7_0_EBX_ERMS | CPUID_7_0_EBX_INVPCID |
                               CPUID_7_0_EBX_RTM | CPUID_7_0_EBX_RDSEED | CPUID_7_0_EBX_ADX | CPUID_7_0_EBX_SMAP,
     .features[FEAT_XSAVE] = CPUID_XSAVE_XSAVEOPT,
     .features[FEAT_6_EAX] = CPUID_6_EAX_ARAT,
     .features[FEAT_VMX_BASIC] = MSR_VMX_BASIC_INS_OUTS | MSR_VMX_BASIC_TRUE_CTLS,
     .features[FEAT_VMX_ENTRY_CTLS] = VMX_VM_ENTRY_IA32E_MODE | VMX_VM_ENTRY_LOAD_IA32_PERF_GLOBAL_CTRL |
                                      VMX_VM_ENTRY_LOAD_IA32_PAT | VMX_VM_ENTRY_LOAD_DEBUG_CONTROLS |
                                      VMX_VM_ENTRY_LOAD_IA32_EFER,
     .features[FEAT_VMX_EPT_VPID_CAPS] =
         MSR_VMX_EPT_EXECONLY | MSR_VMX_EPT_PAGE_WALK_LENGTH_4 | MSR_VMX_EPT_WB | MSR_VMX_EPT_2MB | MSR_VMX_EPT_1GB |
         MSR_VMX_EPT_INVEPT | MSR_VMX_EPT_INVEPT_SINGLE_CONTEXT | MSR_VMX_EPT_INVEPT_ALL_CONTEXT | MSR_VMX_EPT_INVVPID |
         MSR_VMX_EPT_INVVPID_SINGLE_ADDR | MSR_VMX_EPT_INVVPID_SINGLE_CONTEXT | MSR_VMX_EPT_INVVPID_ALL_CONTEXT |
         MSR_VMX_EPT_INVVPID_SINGLE_CONTEXT_NOGLOBALS | MSR_VMX_EPT_AD_BITS,
     .features[FEAT_VMX_EXIT_CTLS] = VMX_VM_EXIT_ACK_INTR_ON_EXIT | VMX_VM_EXIT_SAVE_DEBUG_CONTROLS |
                                     VMX_VM_EXIT_LOAD_IA32_PERF_GLOBAL_CTRL | VMX_VM_EXIT_LOAD_IA32_PAT |
                                     VMX_VM_EXIT_LOAD_IA32_EFER | VMX_VM_EXIT_SAVE_IA32_PAT |
                                     VMX_VM_EXIT_SAVE_IA32_EFER | VMX_VM_EXIT_SAVE_VMX_PREEMPTION_TIMER,
     .features[FEAT_VMX_MISC] = MSR_VMX_MISC_ACTIVITY_HLT | MSR_VMX_MISC_STORE_LMA | MSR_VMX_MISC_VMWRITE_VMEXIT,
     .features[FEAT_VMX_PINBASED_CTLS] = VMX_PIN_BASED_EXT_INTR_MASK | VMX_PIN_BASED_NMI_EXITING |
                                         VMX_PIN_BASED_VIRTUAL_NMIS | VMX_PIN_BASED_VMX_PREEMPTION_TIMER |
                                         VMX_PIN_BASED_POSTED_INTR,
     .features[FEAT_VMX_PROCBASED_CTLS] =
         VMX_CPU_BASED_VIRTUAL_INTR_PENDING | VMX_CPU_BASED_USE_TSC_OFFSETING | VMX_CPU_BASED_HLT_EXITING |
         VMX_CPU_BASED_INVLPG_EXITING | VMX_CPU_BASED_MWAIT_EXITING | VMX_CPU_BASED_RDPMC_EXITING |
         VMX_CPU_BASED_RDTSC_EXITING | VMX_CPU_BASED_CR8_LOAD_EXITING | VMX_CPU_BASED_CR8_STORE_EXITING |
         VMX_CPU_BASED_TPR_SHADOW | VMX_CPU_BASED_MOV_DR_EXITING | VMX_CPU_BASED_UNCOND_IO_EXITING |
         VMX_CPU_BASED_USE_IO_BITMAPS | VMX_CPU_BASED_MONITOR_EXITING | VMX_CPU_BASED_PAUSE_EXITING |
         VMX_CPU_BASED_VIRTUAL_NMI_PENDING | VMX_CPU_BASED_USE_MSR_BITMAPS | VMX_CPU_BASED_CR3_LOAD_EXITING |
         VMX_CPU_BASED_CR3_STORE_EXITING | VMX_CPU_BASED_MONITOR_TRAP_FLAG | VMX_CPU_BASED_ACTIVATE_SECONDARY_CONTROLS,
     .features[FEAT_VMX_SECONDARY_CTLS] =
         VMX_SECONDARY_EXEC_VIRTUALIZE_APIC_ACCESSES | VMX_SECONDARY_EXEC_WBINVD_EXITING |
         VMX_SECONDARY_EXEC_ENABLE_EPT | VMX_SECONDARY_EXEC_DESC | VMX_SECONDARY_EXEC_RDTSCP |
         VMX_SECONDARY_EXEC_VIRTUALIZE_X2APIC_MODE | VMX_SECONDARY_EXEC_ENABLE_VPID |
         VMX_SECONDARY_EXEC_UNRESTRICTED_GUEST | VMX_SECONDARY_EXEC_APIC_REGISTER_VIRT |
         VMX_SECONDARY_EXEC_VIRTUAL_INTR_DELIVERY | VMX_SECONDARY_EXEC_RDRAND_EXITING |
         VMX_SECONDARY_EXEC_ENABLE_INVPCID | VMX_SECONDARY_EXEC_ENABLE_VMFUNC | VMX_SECONDARY_EXEC_SHADOW_VMCS |
         VMX_SECONDARY_EXEC_RDSEED_EXITING | VMX_SECONDARY_EXEC_ENABLE_PML,
     .features[FEAT_VMX_VMFUNC] = MSR_VMX_VMFUNC_EPT_SWITCHING,
     .xlevel = 0x80000008,
     .model_id = "Intel Core Processor (Broadwell)",
     .versions =
         (X86CPUVersionDefinition[]) {
             {.version = 1},
             {
                 .version = 2,
                 .alias = "Broadwell-noTSX",
                 .props = (PropValue[]) {{"hle", "off"},
                                         {"rtm", "off"},
                                         {
                                             "model-id",
                                             "Intel Core Processor (Broadwell, no TSX)",
                                         },
                                         {/* end of list */}},
             },
             {.version = 3,
              .alias = "Broadwell-IBRS",
              .props =
                  (PropValue[]) {/* Restore TSX features removed by -v2 above */
                                 {"hle", "on"},
                                 {"rtm", "on"},
                                 {"spec-ctrl", "on"},
                                 {"model-id", "Intel Core Processor (Broadwell, IBRS)"},
                                 {/* end of list */}}},
             {.version = 4,
              .alias = "Broadwell-noTSX-IBRS",
              .props = (PropValue[]) {{"hle", "off"},
                                      {"rtm", "off"},
                                      /* spec-ctrl was already enabled by -v3 above */
                                      {"model-id", "Intel Core Processor (Broadwell, no TSX, IBRS)"},
                                      {/* end of list */}}},
             {/* end of list */}}},
    {.name = "Skylake-Client",
     .level = 0xd,
     .vendor = CPUID_VENDOR_INTEL,
     .family = 6,
     .model = 94,
     .stepping = 3,
     .features[FEAT_1_EDX] = CPUID_VME | CPUID_SSE2 | CPUID_SSE | CPUID_FXSR | CPUID_MMX | CPUID_CLFLUSH | CPUID_PSE36 |
                             CPUID_PAT | CPUID_CMOV | CPUID_MCA | CPUID_PGE | CPUID_MTRR | CPUID_SEP | CPUID_APIC |
                             CPUID_CX8 | CPUID_MCE | CPUID_PAE | CPUID_MSR | CPUID_TSC | CPUID_PSE | CPUID_DE |
                             CPUID_FP87,
     .features[FEAT_1_ECX] = CPUID_EXT_AVX | CPUID_EXT_XSAVE | CPUID_EXT_AES | CPUID_EXT_POPCNT | CPUID_EXT_X2APIC |
                             CPUID_EXT_SSE42 | CPUID_EXT_SSE41 | CPUID_EXT_CX16 | CPUID_EXT_SSSE3 |
                             CPUID_EXT_PCLMULQDQ | CPUID_EXT_SSE3 | CPUID_EXT_TSC_DEADLINE_TIMER | CPUID_EXT_FMA |
                             CPUID_EXT_MOVBE | CPUID_EXT_PCID | CPUID_EXT_F16C | CPUID_EXT_RDRAND,
     .features[FEAT_8000_0001_EDX] = CPUID_EXT2_LM | CPUID_EXT2_RDTSCP | CPUID_EXT2_NX | CPUID_EXT2_SYSCALL,
     .features[FEAT_8000_0001_ECX] = CPUID_EXT3_ABM | CPUID_EXT3_LAHF_LM | CPUID_EXT3_3DNOWPREFETCH,
     .features[FEAT_7_0_EBX] = CPUID_7_0_EBX_FSGSBASE | CPUID_7_0_EBX_BMI1 | CPUID_7_0_EBX_HLE | CPUID_7_0_EBX_AVX2 |
                               CPUID_7_0_EBX_SMEP | CPUID_7_0_EBX_BMI2 | CPUID_7_0_EBX_ERMS | CPUID_7_0_EBX_INVPCID |
                               CPUID_7_0_EBX_RTM | CPUID_7_0_EBX_RDSEED | CPUID_7_0_EBX_ADX | CPUID_7_0_EBX_SMAP,
     /* XSAVES is added in version 4 */
     .features[FEAT_XSAVE] = CPUID_XSAVE_XSAVEOPT | CPUID_XSAVE_XSAVEC | CPUID_XSAVE_XGETBV1,
     .features[FEAT_6_EAX] = CPUID_6_EAX_ARAT,
     /* Missing: Mode-based execute control (XS/XU), processor tracing, TSC scaling */
     .features[FEAT_VMX_BASIC] = MSR_VMX_BASIC_INS_OUTS | MSR_VMX_BASIC_TRUE_CTLS,
     .features[FEAT_VMX_ENTRY_CTLS] = VMX_VM_ENTRY_IA32E_MODE | VMX_VM_ENTRY_LOAD_IA32_PERF_GLOBAL_CTRL |
                                      VMX_VM_ENTRY_LOAD_IA32_PAT | VMX_VM_ENTRY_LOAD_DEBUG_CONTROLS |
                                      VMX_VM_ENTRY_LOAD_IA32_EFER,
     .features[FEAT_VMX_EPT_VPID_CAPS] =
         MSR_VMX_EPT_EXECONLY | MSR_VMX_EPT_PAGE_WALK_LENGTH_4 | MSR_VMX_EPT_WB | MSR_VMX_EPT_2MB | MSR_VMX_EPT_1GB |
         MSR_VMX_EPT_INVEPT | MSR_VMX_EPT_INVEPT_SINGLE_CONTEXT | MSR_VMX_EPT_INVEPT_ALL_CONTEXT | MSR_VMX_EPT_INVVPID |
         MSR_VMX_EPT_INVVPID_SINGLE_ADDR | MSR_VMX_EPT_INVVPID_SINGLE_CONTEXT | MSR_VMX_EPT_INVVPID_ALL_CONTEXT |
         MSR_VMX_EPT_INVVPID_SINGLE_CONTEXT_NOGLOBALS | MSR_VMX_EPT_AD_BITS,
     .features[FEAT_VMX_EXIT_CTLS] = VMX_VM_EXIT_ACK_INTR_ON_EXIT | VMX_VM_EXIT_SAVE_DEBUG_CONTROLS |
                                     VMX_VM_EXIT_LOAD_IA32_PERF_GLOBAL_CTRL | VMX_VM_EXIT_LOAD_IA32_PAT |
                                     VMX_VM_EXIT_LOAD_IA32_EFER | VMX_VM_EXIT_SAVE_IA32_PAT |
                                     VMX_VM_EXIT_SAVE_IA32_EFER | VMX_VM_EXIT_SAVE_VMX_PREEMPTION_TIMER,
     .features[FEAT_VMX_MISC] = MSR_VMX_MISC_ACTIVITY_HLT | MSR_VMX_MISC_STORE_LMA | MSR_VMX_MISC_VMWRITE_VMEXIT,
     .features[FEAT_VMX_PINBASED_CTLS] = VMX_PIN_BASED_EXT_INTR_MASK | VMX_PIN_BASED_NMI_EXITING |
                                         VMX_PIN_BASED_VIRTUAL_NMIS | VMX_PIN_BASED_VMX_PREEMPTION_TIMER,
     .features[FEAT_VMX_PROCBASED_CTLS] =
         VMX_CPU_BASED_VIRTUAL_INTR_PENDING | VMX_CPU_BASED_USE_TSC_OFFSETING | VMX_CPU_BASED_HLT_EXITING |
         VMX_CPU_BASED_INVLPG_EXITING | VMX_CPU_BASED_MWAIT_EXITING | VMX_CPU_BASED_RDPMC_EXITING |
         VMX_CPU_BASED_RDTSC_EXITING | VMX_CPU_BASED_CR8_LOAD_EXITING | VMX_CPU_BASED_CR8_STORE_EXITING |
         VMX_CPU_BASED_TPR_SHADOW | VMX_CPU_BASED_MOV_DR_EXITING | VMX_CPU_BASED_UNCOND_IO_EXITING |
         VMX_CPU_BASED_USE_IO_BITMAPS | VMX_CPU_BASED_MONITOR_EXITING | VMX_CPU_BASED_PAUSE_EXITING |
         VMX_CPU_BASED_VIRTUAL_NMI_PENDING | VMX_CPU_BASED_USE_MSR_BITMAPS | VMX_CPU_BASED_CR3_LOAD_EXITING |
         VMX_CPU_BASED_CR3_STORE_EXITING | VMX_CPU_BASED_MONITOR_TRAP_FLAG | VMX_CPU_BASED_ACTIVATE_SECONDARY_CONTROLS,
     .features[FEAT_VMX_SECONDARY_CTLS] =
         VMX_SECONDARY_EXEC_VIRTUALIZE_APIC_ACCESSES | VMX_SECONDARY_EXEC_WBINVD_EXITING |
         VMX_SECONDARY_EXEC_ENABLE_EPT | VMX_SECONDARY_EXEC_DESC | VMX_SECONDARY_EXEC_RDTSCP |
         VMX_SECONDARY_EXEC_ENABLE_VPID | VMX_SECONDARY_EXEC_UNRESTRICTED_GUEST | VMX_SECONDARY_EXEC_RDRAND_EXITING |
         VMX_SECONDARY_EXEC_ENABLE_INVPCID | VMX_SECONDARY_EXEC_ENABLE_VMFUNC | VMX_SECONDARY_EXEC_SHADOW_VMCS |
         VMX_SECONDARY_EXEC_RDSEED_EXITING | VMX_SECONDARY_EXEC_ENABLE_PML,
     .features[FEAT_VMX_VMFUNC] = MSR_VMX_VMFUNC_EPT_SWITCHING,
     .xlevel = 0x80000008,
     .model_id = "Intel Core Processor (Skylake)",
     .versions =
         (X86CPUVersionDefinition[]) {
             {.version = 1},
             {.version = 2,
              .alias = "Skylake-Client-IBRS",
              .props = (PropValue[]) {{"spec-ctrl", "on"},
                                      {"model-id", "Intel Core Processor (Skylake, IBRS)"},
                                      {/* end of list */}}},
             {.version = 3,
              .alias = "Skylake-Client-noTSX-IBRS",
              .props = (PropValue[]) {{"hle", "off"},
                                      {"rtm", "off"},
                                      {"model-id", "Intel Core Processor (Skylake, IBRS, no TSX)"},
                                      {/* end of list */}}},
             {.version = 4,
              .note = "IBRS, XSAVES, no TSX",
              .props = (PropValue[]) {{"xsaves", "on"}, {"vmx-xsaves", "on"}, {/* end of list */}}},
             {/* end of list */}}},
    {.name = "Skylake-Server",
     .level = 0xd,
     .vendor = CPUID_VENDOR_INTEL,
     .family = 6,
     .model = 85,
     .stepping = 4,
     .features[FEAT_1_EDX] = CPUID_VME | CPUID_SSE2 | CPUID_SSE | CPUID_FXSR | CPUID_MMX | CPUID_CLFLUSH | CPUID_PSE36 |
                             CPUID_PAT | CPUID_CMOV | CPUID_MCA | CPUID_PGE | CPUID_MTRR | CPUID_SEP | CPUID_APIC |
                             CPUID_CX8 | CPUID_MCE | CPUID_PAE | CPUID_MSR | CPUID_TSC | CPUID_PSE | CPUID_DE |
                             CPUID_FP87,
     .features[FEAT_1_ECX] = CPUID_EXT_AVX | CPUID_EXT_XSAVE | CPUID_EXT_AES | CPUID_EXT_POPCNT | CPUID_EXT_X2APIC |
                             CPUID_EXT_SSE42 | CPUID_EXT_SSE41 | CPUID_EXT_CX16 | CPUID_EXT_SSSE3 |
                             CPUID_EXT_PCLMULQDQ | CPUID_EXT_SSE3 | CPUID_EXT_TSC_DEADLINE_TIMER | CPUID_EXT_FMA |
                             CPUID_EXT_MOVBE | CPUID_EXT_PCID | CPUID_EXT_F16C | CPUID_EXT_RDRAND,
     .features[FEAT_8000_0001_EDX] =
         CPUID_EXT2_LM | CPUID_EXT2_PDPE1GB | CPUID_EXT2_RDTSCP | CPUID_EXT2_NX | CPUID_EXT2_SYSCALL,
     .features[FEAT_8000_0001_ECX] = CPUID_EXT3_ABM | CPUID_EXT3_LAHF_LM | CPUID_EXT3_3DNOWPREFETCH,
     .features[FEAT_7_0_EBX] =
         CPUID_7_0_EBX_FSGSBASE | CPUID_7_0_EBX_BMI1 | CPUID_7_0_EBX_HLE | CPUID_7_0_EBX_AVX2 | CPUID_7_0_EBX_SMEP |
         CPUID_7_0_EBX_BMI2 | CPUID_7_0_EBX_ERMS | CPUID_7_0_EBX_INVPCID | CPUID_7_0_EBX_RTM | CPUID_7_0_EBX_RDSEED |
         CPUID_7_0_EBX_ADX | CPUID_7_0_EBX_SMAP | CPUID_7_0_EBX_CLWB | CPUID_7_0_EBX_AVX512F | CPUID_7_0_EBX_AVX512DQ |
         CPUID_7_0_EBX_AVX512BW | CPUID_7_0_EBX_AVX512CD | CPUID_7_0_EBX_AVX512VL | CPUID_7_0_EBX_CLFLUSHOPT,
     .features[FEAT_7_0_ECX] = CPUID_7_0_ECX_PKU,
     /* XSAVES is added in version 5 */
     .features[FEAT_XSAVE] = CPUID_XSAVE_XSAVEOPT | CPUID_XSAVE_XSAVEC | CPUID_XSAVE_XGETBV1,
     .features[FEAT_6_EAX] = CPUID_6_EAX_ARAT,
     /* Missing: Mode-based execute control (XS/XU), processor tracing, TSC scaling */
     .features[FEAT_VMX_BASIC] = MSR_VMX_BASIC_INS_OUTS | MSR_VMX_BASIC_TRUE_CTLS,
     .features[FEAT_VMX_ENTRY_CTLS] = VMX_VM_ENTRY_IA32E_MODE | VMX_VM_ENTRY_LOAD_IA32_PERF_GLOBAL_CTRL |
                                      VMX_VM_ENTRY_LOAD_IA32_PAT | VMX_VM_ENTRY_LOAD_DEBUG_CONTROLS |
                                      VMX_VM_ENTRY_LOAD_IA32_EFER,
     .features[FEAT_VMX_EPT_VPID_CAPS] =
         MSR_VMX_EPT_EXECONLY | MSR_VMX_EPT_PAGE_WALK_LENGTH_4 | MSR_VMX_EPT_WB | MSR_VMX_EPT_2MB | MSR_VMX_EPT_1GB |
         MSR_VMX_EPT_INVEPT | MSR_VMX_EPT_INVEPT_SINGLE_CONTEXT | MSR_VMX_EPT_INVEPT_ALL_CONTEXT | MSR_VMX_EPT_INVVPID |
         MSR_VMX_EPT_INVVPID_SINGLE_ADDR | MSR_VMX_EPT_INVVPID_SINGLE_CONTEXT | MSR_VMX_EPT_INVVPID_ALL_CONTEXT |
         MSR_VMX_EPT_INVVPID_SINGLE_CONTEXT_NOGLOBALS | MSR_VMX_EPT_AD_BITS,
     .features[FEAT_VMX_EXIT_CTLS] = VMX_VM_EXIT_ACK_INTR_ON_EXIT | VMX_VM_EXIT_SAVE_DEBUG_CONTROLS |
                                     VMX_VM_EXIT_LOAD_IA32_PERF_GLOBAL_CTRL | VMX_VM_EXIT_LOAD_IA32_PAT |
                                     VMX_VM_EXIT_LOAD_IA32_EFER | VMX_VM_EXIT_SAVE_IA32_PAT |
                                     VMX_VM_EXIT_SAVE_IA32_EFER | VMX_VM_EXIT_SAVE_VMX_PREEMPTION_TIMER,
     .features[FEAT_VMX_MISC] = MSR_VMX_MISC_ACTIVITY_HLT | MSR_VMX_MISC_STORE_LMA | MSR_VMX_MISC_VMWRITE_VMEXIT,
     .features[FEAT_VMX_PINBASED_CTLS] = VMX_PIN_BASED_EXT_INTR_MASK | VMX_PIN_BASED_NMI_EXITING |
                                         VMX_PIN_BASED_VIRTUAL_NMIS | VMX_PIN_BASED_VMX_PREEMPTION_TIMER |
                                         VMX_PIN_BASED_POSTED_INTR,
     .features[FEAT_VMX_PROCBASED_CTLS] =
         VMX_CPU_BASED_VIRTUAL_INTR_PENDING | VMX_CPU_BASED_USE_TSC_OFFSETING | VMX_CPU_BASED_HLT_EXITING |
         VMX_CPU_BASED_INVLPG_EXITING | VMX_CPU_BASED_MWAIT_EXITING | VMX_CPU_BASED_RDPMC_EXITING |
         VMX_CPU_BASED_RDTSC_EXITING | VMX_CPU_BASED_CR8_LOAD_EXITING | VMX_CPU_BASED_CR8_STORE_EXITING |
         VMX_CPU_BASED_TPR_SHADOW | VMX_CPU_BASED_MOV_DR_EXITING | VMX_CPU_BASED_UNCOND_IO_EXITING |
         VMX_CPU_BASED_USE_IO_BITMAPS | VMX_CPU_BASED_MONITOR_EXITING | VMX_CPU_BASED_PAUSE_EXITING |
         VMX_CPU_BASED_VIRTUAL_NMI_PENDING | VMX_CPU_BASED_USE_MSR_BITMAPS | VMX_CPU_BASED_CR3_LOAD_EXITING |
         VMX_CPU_BASED_CR3_STORE_EXITING | VMX_CPU_BASED_MONITOR_TRAP_FLAG | VMX_CPU_BASED_ACTIVATE_SECONDARY_CONTROLS,
     .features[FEAT_VMX_SECONDARY_CTLS] =
         VMX_SECONDARY_EXEC_VIRTUALIZE_APIC_ACCESSES | VMX_SECONDARY_EXEC_WBINVD_EXITING |
         VMX_SECONDARY_EXEC_ENABLE_EPT | VMX_SECONDARY_EXEC_DESC | VMX_SECONDARY_EXEC_RDTSCP |
         VMX_SECONDARY_EXEC_VIRTUALIZE_X2APIC_MODE | VMX_SECONDARY_EXEC_ENABLE_VPID |
         VMX_SECONDARY_EXEC_UNRESTRICTED_GUEST | VMX_SECONDARY_EXEC_APIC_REGISTER_VIRT |
         VMX_SECONDARY_EXEC_VIRTUAL_INTR_DELIVERY | VMX_SECONDARY_EXEC_RDRAND_EXITING |
         VMX_SECONDARY_EXEC_ENABLE_INVPCID | VMX_SECONDARY_EXEC_ENABLE_VMFUNC | VMX_SECONDARY_EXEC_SHADOW_VMCS |
         VMX_SECONDARY_EXEC_RDSEED_EXITING | VMX_SECONDARY_EXEC_ENABLE_PML,
     .xlevel = 0x80000008,
     .model_id = "Intel Xeon Processor (Skylake)",
     .versions =
         (X86CPUVersionDefinition[]) {
             {.version = 1},
             {.version = 2,
              .alias = "Skylake-Server-IBRS",
              .props =
                  (PropValue[]) {/* clflushopt was not added to Skylake-Server-IBRS */
                                 /* TODO: add -v3 including clflushopt */
                                 {"clflushopt", "off"},
                                 {"spec-ctrl", "on"},
                                 {"model-id", "Intel Xeon Processor (Skylake, IBRS)"},
                                 {/* end of list */}}},
             {.version = 3,
              .alias = "Skylake-Server-noTSX-IBRS",
              .props = (PropValue[]) {{"hle", "off"},
                                      {"rtm", "off"},
                                      {"model-id", "Intel Xeon Processor (Skylake, IBRS, no TSX)"},
                                      {/* end of list */}}},
             {.version = 4,
              .note = "IBRS, EPT switching, no TSX",
              .props = (PropValue[]) {{"vmx-eptp-switching", "on"}, {/* end of list */}}},
             {.version = 5,
              .note = "IBRS, XSAVES, EPT switching, no TSX",
              .props = (PropValue[]) {{"xsaves", "on"}, {"vmx-xsaves", "on"}, {/* end of list */}}},
             {.version = 6,
              .note = "with MBEC enabled",
              .props = (PropValue[]) {{"vmx-mbec", "on"}, {/* end of list */}}},
             {/* end of list */}}},
    {.name = "Cascadelake-Server",
     .level = 0xd,
     .vendor = CPUID_VENDOR_INTEL,
     .family = 6,
     .model = 85,
     .stepping = 6,
     .features[FEAT_1_EDX] = CPUID_VME | CPUID_SSE2 | CPUID_SSE | CPUID_FXSR | CPUID_MMX | CPUID_CLFLUSH | CPUID_PSE36 |
                             CPUID_PAT | CPUID_CMOV | CPUID_MCA | CPUID_PGE | CPUID_MTRR | CPUID_SEP | CPUID_APIC |
                             CPUID_CX8 | CPUID_MCE | CPUID_PAE | CPUID_MSR | CPUID_TSC | CPUID_PSE | CPUID_DE |
                             CPUID_FP87,
     .features[FEAT_1_ECX] = CPUID_EXT_AVX | CPUID_EXT_XSAVE | CPUID_EXT_AES | CPUID_EXT_POPCNT | CPUID_EXT_X2APIC |
                             CPUID_EXT_SSE42 | CPUID_EXT_SSE41 | CPUID_EXT_CX16 | CPUID_EXT_SSSE3 |
                             CPUID_EXT_PCLMULQDQ | CPUID_EXT_SSE3 | CPUID_EXT_TSC_DEADLINE_TIMER | CPUID_EXT_FMA |
                             CPUID_EXT_MOVBE | CPUID_EXT_PCID | CPUID_EXT_F16C | CPUID_EXT_RDRAND,
     .features[FEAT_8000_0001_EDX] =
         CPUID_EXT2_LM | CPUID_EXT2_PDPE1GB | CPUID_EXT2_RDTSCP | CPUID_EXT2_NX | CPUID_EXT2_SYSCALL,
     .features[FEAT_8000_0001_ECX] = CPUID_EXT3_ABM | CPUID_EXT3_LAHF_LM | CPUID_EXT3_3DNOWPREFETCH,
     .features[FEAT_7_0_EBX] =
         CPUID_7_0_EBX_FSGSBASE | CPUID_7_0_EBX_BMI1 | CPUID_7_0_EBX_HLE | CPUID_7_0_EBX_AVX2 | CPUID_7_0_EBX_SMEP |
         CPUID_7_0_EBX_BMI2 | CPUID_7_0_EBX_ERMS | CPUID_7_0_EBX_INVPCID | CPUID_7_0_EBX_RTM | CPUID_7_0_EBX_RDSEED |
         CPUID_7_0_EBX_ADX | CPUID_7_0_EBX_SMAP | CPUID_7_0_EBX_CLWB | CPUID_7_0_EBX_AVX512F | CPUID_7_0_EBX_AVX512DQ |
         CPUID_7_0_EBX_AVX512BW | CPUID_7_0_EBX_AVX512CD | CPUID_7_0_EBX_AVX512VL | CPUID_7_0_EBX_CLFLUSHOPT,
     .features[FEAT_7_0_ECX] = CPUID_7_0_ECX_PKU | CPUID_7_0_ECX_AVX512VNNI,
     .features[FEAT_7_0_EDX] = CPUID_7_0_EDX_SPEC_CTRL | CPUID_7_0_EDX_SPEC_CTRL_SSBD,
     /* XSAVES is added in version 5 */
     .features[FEAT_XSAVE] = CPUID_XSAVE_XSAVEOPT | CPUID_XSAVE_XSAVEC | CPUID_XSAVE_XGETBV1,
     .features[FEAT_6_EAX] = CPUID_6_EAX_ARAT,
     /* Missing: Mode-based execute control (XS/XU), processor tracing, TSC scaling */
     .features[FEAT_VMX_BASIC] = MSR_VMX_BASIC_INS_OUTS | MSR_VMX_BASIC_TRUE_CTLS,
     .features[FEAT_VMX_ENTRY_CTLS] = VMX_VM_ENTRY_IA32E_MODE | VMX_VM_ENTRY_LOAD_IA32_PERF_GLOBAL_CTRL |
                                      VMX_VM_ENTRY_LOAD_IA32_PAT | VMX_VM_ENTRY_LOAD_DEBUG_CONTROLS |
                                      VMX_VM_ENTRY_LOAD_IA32_EFER,
     .features[FEAT_VMX_EPT_VPID_CAPS] =
         MSR_VMX_EPT_EXECONLY | MSR_VMX_EPT_PAGE_WALK_LENGTH_4 | MSR_VMX_EPT_WB | MSR_VMX_EPT_2MB | MSR_VMX_EPT_1GB |
         MSR_VMX_EPT_INVEPT | MSR_VMX_EPT_INVEPT_SINGLE_CONTEXT | MSR_VMX_EPT_INVEPT_ALL_CONTEXT | MSR_VMX_EPT_INVVPID |
         MSR_VMX_EPT_INVVPID_SINGLE_ADDR | MSR_VMX_EPT_INVVPID_SINGLE_CONTEXT | MSR_VMX_EPT_INVVPID_ALL_CONTEXT |
         MSR_VMX_EPT_INVVPID_SINGLE_CONTEXT_NOGLOBALS | MSR_VMX_EPT_AD_BITS,
     .features[FEAT_VMX_EXIT_CTLS] = VMX_VM_EXIT_ACK_INTR_ON_EXIT | VMX_VM_EXIT_SAVE_DEBUG_CONTROLS |
                                     VMX_VM_EXIT_LOAD_IA32_PERF_GLOBAL_CTRL | VMX_VM_EXIT_LOAD_IA32_PAT |
                                     VMX_VM_EXIT_LOAD_IA32_EFER | VMX_VM_EXIT_SAVE_IA32_PAT |
                                     VMX_VM_EXIT_SAVE_IA32_EFER | VMX_VM_EXIT_SAVE_VMX_PREEMPTION_TIMER,
     .features[FEAT_VMX_MISC] = MSR_VMX_MISC_ACTIVITY_HLT | MSR_VMX_MISC_STORE_LMA | MSR_VMX_MISC_VMWRITE_VMEXIT,
     .features[FEAT_VMX_PINBASED_CTLS] = VMX_PIN_BASED_EXT_INTR_MASK | VMX_PIN_BASED_NMI_EXITING |
                                         VMX_PIN_BASED_VIRTUAL_NMIS | VMX_PIN_BASED_VMX_PREEMPTION_TIMER |
                                         VMX_PIN_BASED_POSTED_INTR,
     .features[FEAT_VMX_PROCBASED_CTLS] =
         VMX_CPU_BASED_VIRTUAL_INTR_PENDING | VMX_CPU_BASED_USE_TSC_OFFSETING | VMX_CPU_BASED_HLT_EXITING |
         VMX_CPU_BASED_INVLPG_EXITING | VMX_CPU_BASED_MWAIT_EXITING | VMX_CPU_BASED_RDPMC_EXITING |
         VMX_CPU_BASED_RDTSC_EXITING | VMX_CPU_BASED_CR8_LOAD_EXITING | VMX_CPU_BASED_CR8_STORE_EXITING |
         VMX_CPU_BASED_TPR_SHADOW | VMX_CPU_BASED_MOV_DR_EXITING | VMX_CPU_BASED_UNCOND_IO_EXITING |
         VMX_CPU_BASED_USE_IO_BITMAPS | VMX_CPU_BASED_MONITOR_EXITING | VMX_CPU_BASED_PAUSE_EXITING |
         VMX_CPU_BASED_VIRTUAL_NMI_PENDING | VMX_CPU_BASED_USE_MSR_BITMAPS | VMX_CPU_BASED_CR3_LOAD_EXITING |
         VMX_CPU_BASED_CR3_STORE_EXITING | VMX_CPU_BASED_MONITOR_TRAP_FLAG | VMX_CPU_BASED_ACTIVATE_SECONDARY_CONTROLS,
     .features[FEAT_VMX_SECONDARY_CTLS] =
         VMX_SECONDARY_EXEC_VIRTUALIZE_APIC_ACCESSES | VMX_SECONDARY_EXEC_WBINVD_EXITING |
         VMX_SECONDARY_EXEC_ENABLE_EPT | VMX_SECONDARY_EXEC_DESC | VMX_SECONDARY_EXEC_RDTSCP |
         VMX_SECONDARY_EXEC_VIRTUALIZE_X2APIC_MODE | VMX_SECONDARY_EXEC_ENABLE_VPID |
         VMX_SECONDARY_EXEC_UNRESTRICTED_GUEST | VMX_SECONDARY_EXEC_APIC_REGISTER_VIRT |
         VMX_SECONDARY_EXEC_VIRTUAL_INTR_DELIVERY | VMX_SECONDARY_EXEC_RDRAND_EXITING |
         VMX_SECONDARY_EXEC_ENABLE_INVPCID | VMX_SECONDARY_EXEC_ENABLE_VMFUNC | VMX_SECONDARY_EXEC_SHADOW_VMCS |
         VMX_SECONDARY_EXEC_RDSEED_EXITING | VMX_SECONDARY_EXEC_ENABLE_PML,
     .xlevel = 0x80000008,
     .model_id = "Intel Xeon Processor (Cascadelake)",
     .versions =
         (X86CPUVersionDefinition[]) {
             {.version = 1},
             {
                 .version = 2,
                 .note = "ARCH_CAPABILITIES",
                 .props = (PropValue[]) {{"arch-capabilities", "on"},
                                         {"rdctl-no", "on"},
                                         {"ibrs-all", "on"},
                                         {"skip-l1dfl-vmentry", "on"},
                                         {"mds-no", "on"},
                                         {/* end of list */}},
             },
             {
                 .version = 3,
                 .alias = "Cascadelake-Server-noTSX",
                 .note = "ARCH_CAPABILITIES, no TSX",
                 .props = (PropValue[]) {{"hle", "off"}, {"rtm", "off"}, {/* end of list */}},
             },
             {
                 .version = 4,
                 .note = "ARCH_CAPABILITIES, EPT switching, no TSX",
                 .props = (PropValue[]) {{"vmx-eptp-switching", "on"}, {/* end of list */}},
             },
             {
                 .version = 5,
                 .note = "ARCH_CAPABILITIES, EPT switching, XSAVES, no TSX",
                 .props = (PropValue[]) {{"xsaves", "on"}, {"vmx-xsaves", "on"}, {/* end of list */}},
             },
             {
                 .version = 6,
                 .note = "with MMIO/GDS/RFDS mitigation status",
                 .props = (PropValue[]) {{"fb-clear", "on"},
                                         {"gds-no", "on"},
                                         {"psdp-no", "on"},
                                         {"rfds-no", "on"},
                                         {"sbdr-ssdp-no", "on"},
                                         {/* end of list */}},
             },
             {
                 .version = 7,
                 .note = "with MBEC enabled",
                 .props = (PropValue[]) {{"vmx-mbec", "on"}, {/* end of list */}},
             },
             {/* end of list */}}},
    {.name = "Cooperlake",
     .level = 0xd,
     .vendor = CPUID_VENDOR_INTEL,
     .family = 6,
     .model = 85,
     .stepping = 10,
     .features[FEAT_1_EDX] = CPUID_VME | CPUID_SSE2 | CPUID_SSE | CPUID_FXSR | CPUID_MMX | CPUID_CLFLUSH | CPUID_PSE36 |
                             CPUID_PAT | CPUID_CMOV | CPUID_MCA | CPUID_PGE | CPUID_MTRR | CPUID_SEP | CPUID_APIC |
                             CPUID_CX8 | CPUID_MCE | CPUID_PAE | CPUID_MSR | CPUID_TSC | CPUID_PSE | CPUID_DE |
                             CPUID_FP87,
     .features[FEAT_1_ECX] = CPUID_EXT_AVX | CPUID_EXT_XSAVE | CPUID_EXT_AES | CPUID_EXT_POPCNT | CPUID_EXT_X2APIC |
                             CPUID_EXT_SSE42 | CPUID_EXT_SSE41 | CPUID_EXT_CX16 | CPUID_EXT_SSSE3 |
                             CPUID_EXT_PCLMULQDQ | CPUID_EXT_SSE3 | CPUID_EXT_TSC_DEADLINE_TIMER | CPUID_EXT_FMA |
                             CPUID_EXT_MOVBE | CPUID_EXT_PCID | CPUID_EXT_F16C | CPUID_EXT_RDRAND,
     .features[FEAT_8000_0001_EDX] =
         CPUID_EXT2_LM | CPUID_EXT2_PDPE1GB | CPUID_EXT2_RDTSCP | CPUID_EXT2_NX | CPUID_EXT2_SYSCALL,
     .features[FEAT_8000_0001_ECX] = CPUID_EXT3_ABM | CPUID_EXT3_LAHF_LM | CPUID_EXT3_3DNOWPREFETCH,
     .features[FEAT_7_0_EBX] =
         CPUID_7_0_EBX_FSGSBASE | CPUID_7_0_EBX_BMI1 | CPUID_7_0_EBX_HLE | CPUID_7_0_EBX_AVX2 | CPUID_7_0_EBX_SMEP |
         CPUID_7_0_EBX_BMI2 | CPUID_7_0_EBX_ERMS | CPUID_7_0_EBX_INVPCID | CPUID_7_0_EBX_RTM | CPUID_7_0_EBX_RDSEED |
         CPUID_7_0_EBX_ADX | CPUID_7_0_EBX_SMAP | CPUID_7_0_EBX_CLWB | CPUID_7_0_EBX_AVX512F | CPUID_7_0_EBX_AVX512DQ |
         CPUID_7_0_EBX_AVX512BW | CPUID_7_0_EBX_AVX512CD | CPUID_7_0_EBX_AVX512VL | CPUID_7_0_EBX_CLFLUSHOPT,
     .features[FEAT_7_0_ECX] = CPUID_7_0_ECX_PKU | CPUID_7_0_ECX_AVX512VNNI,
     .features[FEAT_7_0_EDX] =
         CPUID_7_0_EDX_SPEC_CTRL | CPUID_7_0_EDX_STIBP | CPUID_7_0_EDX_SPEC_CTRL_SSBD | CPUID_7_0_EDX_ARCH_CAPABILITIES,
     .features[FEAT_ARCH_CAPABILITIES] = MSR_ARCH_CAP_RDCL_NO | MSR_ARCH_CAP_IBRS_ALL |
                                         MSR_ARCH_CAP_SKIP_L1DFL_VMENTRY | MSR_ARCH_CAP_MDS_NO |
                                         MSR_ARCH_CAP_PSCHANGE_MC_NO | MSR_ARCH_CAP_TAA_NO,
     .features[FEAT_7_1_EAX] = CPUID_7_1_EAX_AVX512_BF16,
     /* XSAVES is added in version 2 */
     .features[FEAT_XSAVE] = CPUID_XSAVE_XSAVEOPT | CPUID_XSAVE_XSAVEC | CPUID_XSAVE_XGETBV1,
     .features[FEAT_6_EAX] = CPUID_6_EAX_ARAT,
     /* Missing: Mode-based execute control (XS/XU), processor tracing, TSC scaling */
     .features[FEAT_VMX_BASIC] = MSR_VMX_BASIC_INS_OUTS | MSR_VMX_BASIC_TRUE_CTLS,
     .features[FEAT_VMX_ENTRY_CTLS] = VMX_VM_ENTRY_IA32E_MODE | VMX_VM_ENTRY_LOAD_IA32_PERF_GLOBAL_CTRL |
                                      VMX_VM_ENTRY_LOAD_IA32_PAT | VMX_VM_ENTRY_LOAD_DEBUG_CONTROLS |
                                      VMX_VM_ENTRY_LOAD_IA32_EFER,
     .features[FEAT_VMX_EPT_VPID_CAPS] =
         MSR_VMX_EPT_EXECONLY | MSR_VMX_EPT_PAGE_WALK_LENGTH_4 | MSR_VMX_EPT_WB | MSR_VMX_EPT_2MB | MSR_VMX_EPT_1GB |
         MSR_VMX_EPT_INVEPT | MSR_VMX_EPT_INVEPT_SINGLE_CONTEXT | MSR_VMX_EPT_INVEPT_ALL_CONTEXT | MSR_VMX_EPT_INVVPID |
         MSR_VMX_EPT_INVVPID_SINGLE_ADDR | MSR_VMX_EPT_INVVPID_SINGLE_CONTEXT | MSR_VMX_EPT_INVVPID_ALL_CONTEXT |
         MSR_VMX_EPT_INVVPID_SINGLE_CONTEXT_NOGLOBALS | MSR_VMX_EPT_AD_BITS,
     .features[FEAT_VMX_EXIT_CTLS] = VMX_VM_EXIT_ACK_INTR_ON_EXIT | VMX_VM_EXIT_SAVE_DEBUG_CONTROLS |
                                     VMX_VM_EXIT_LOAD_IA32_PERF_GLOBAL_CTRL | VMX_VM_EXIT_LOAD_IA32_PAT |
                                     VMX_VM_EXIT_LOAD_IA32_EFER | VMX_VM_EXIT_SAVE_IA32_PAT |
                                     VMX_VM_EXIT_SAVE_IA32_EFER | VMX_VM_EXIT_SAVE_VMX_PREEMPTION_TIMER,
     .features[FEAT_VMX_MISC] = MSR_VMX_MISC_ACTIVITY_HLT | MSR_VMX_MISC_STORE_LMA | MSR_VMX_MISC_VMWRITE_VMEXIT,
     .features[FEAT_VMX_PINBASED_CTLS] = VMX_PIN_BASED_EXT_INTR_MASK | VMX_PIN_BASED_NMI_EXITING |
                                         VMX_PIN_BASED_VIRTUAL_NMIS | VMX_PIN_BASED_VMX_PREEMPTION_TIMER |
                                         VMX_PIN_BASED_POSTED_INTR,
     .features[FEAT_VMX_PROCBASED_CTLS] =
         VMX_CPU_BASED_VIRTUAL_INTR_PENDING | VMX_CPU_BASED_USE_TSC_OFFSETING | VMX_CPU_BASED_HLT_EXITING |
         VMX_CPU_BASED_INVLPG_EXITING | VMX_CPU_BASED_MWAIT_EXITING | VMX_CPU_BASED_RDPMC_EXITING |
         VMX_CPU_BASED_RDTSC_EXITING | VMX_CPU_BASED_CR8_LOAD_EXITING | VMX_CPU_BASED_CR8_STORE_EXITING |
         VMX_CPU_BASED_TPR_SHADOW | VMX_CPU_BASED_MOV_DR_EXITING | VMX_CPU_BASED_UNCOND_IO_EXITING |
         VMX_CPU_BASED_USE_IO_BITMAPS | VMX_CPU_BASED_MONITOR_EXITING | VMX_CPU_BASED_PAUSE_EXITING |
         VMX_CPU_BASED_VIRTUAL_NMI_PENDING | VMX_CPU_BASED_USE_MSR_BITMAPS | VMX_CPU_BASED_CR3_LOAD_EXITING |
         VMX_CPU_BASED_CR3_STORE_EXITING | VMX_CPU_BASED_MONITOR_TRAP_FLAG | VMX_CPU_BASED_ACTIVATE_SECONDARY_CONTROLS,
     .features[FEAT_VMX_SECONDARY_CTLS] =
         VMX_SECONDARY_EXEC_VIRTUALIZE_APIC_ACCESSES | VMX_SECONDARY_EXEC_WBINVD_EXITING |
         VMX_SECONDARY_EXEC_ENABLE_EPT | VMX_SECONDARY_EXEC_DESC | VMX_SECONDARY_EXEC_RDTSCP |
         VMX_SECONDARY_EXEC_VIRTUALIZE_X2APIC_MODE | VMX_SECONDARY_EXEC_ENABLE_VPID |
         VMX_SECONDARY_EXEC_UNRESTRICTED_GUEST | VMX_SECONDARY_EXEC_APIC_REGISTER_VIRT |
         VMX_SECONDARY_EXEC_VIRTUAL_INTR_DELIVERY | VMX_SECONDARY_EXEC_RDRAND_EXITING |
         VMX_SECONDARY_EXEC_ENABLE_INVPCID | VMX_SECONDARY_EXEC_ENABLE_VMFUNC | VMX_SECONDARY_EXEC_SHADOW_VMCS |
         VMX_SECONDARY_EXEC_RDSEED_EXITING | VMX_SECONDARY_EXEC_ENABLE_PML,
     .features[FEAT_VMX_VMFUNC] = MSR_VMX_VMFUNC_EPT_SWITCHING,
     .xlevel = 0x80000008,
     .model_id = "Intel Xeon Processor (Cooperlake)",
     .versions =
         (X86CPUVersionDefinition[]) {
             {.version = 1},
             {
                 .version = 2,
                 .note = "XSAVES",
                 .props = (PropValue[]) {{"xsaves", "on"}, {"vmx-xsaves", "on"}, {/* end of list */}},
             },
             {/* end of list */}}},
    {.name = "Icelake-Server",
     .level = 0xd,
     .vendor = CPUID_VENDOR_INTEL,
     .family = 6,
     .model = 134,
     .stepping = 0,
     .features[FEAT_1_EDX] = CPUID_VME | CPUID_SSE2 | CPUID_SSE | CPUID_FXSR | CPUID_MMX | CPUID_CLFLUSH | CPUID_PSE36 |
                             CPUID_PAT | CPUID_CMOV | CPUID_MCA | CPUID_PGE | CPUID_MTRR | CPUID_SEP | CPUID_APIC |
                             CPUID_CX8 | CPUID_MCE | CPUID_PAE | CPUID_MSR | CPUID_TSC | CPUID_PSE | CPUID_DE |
                             CPUID_FP87,
     .features[FEAT_1_ECX] = CPUID_EXT_AVX | CPUID_EXT_XSAVE | CPUID_EXT_AES | CPUID_EXT_POPCNT | CPUID_EXT_X2APIC |
                             CPUID_EXT_SSE42 | CPUID_EXT_SSE41 | CPUID_EXT_CX16 | CPUID_EXT_SSSE3 |
                             CPUID_EXT_PCLMULQDQ | CPUID_EXT_SSE3 | CPUID_EXT_TSC_DEADLINE_TIMER | CPUID_EXT_FMA |
                             CPUID_EXT_MOVBE | CPUID_EXT_PCID | CPUID_EXT_F16C | CPUID_EXT_RDRAND,
     .features[FEAT_8000_0001_EDX] =
         CPUID_EXT2_LM | CPUID_EXT2_PDPE1GB | CPUID_EXT2_RDTSCP | CPUID_EXT2_NX | CPUID_EXT2_SYSCALL,
     .features[FEAT_8000_0001_ECX] = CPUID_EXT3_ABM | CPUID_EXT3_LAHF_LM | CPUID_EXT3_3DNOWPREFETCH,
     .features[FEAT_8000_0008_EBX] = CPUID_8000_0008_EBX_WBNOINVD,
     .features[FEAT_7_0_EBX] =
         CPUID_7_0_EBX_FSGSBASE | CPUID_7_0_EBX_BMI1 | CPUID_7_0_EBX_HLE | CPUID_7_0_EBX_AVX2 | CPUID_7_0_EBX_SMEP |
         CPUID_7_0_EBX_BMI2 | CPUID_7_0_EBX_ERMS | CPUID_7_0_EBX_INVPCID | CPUID_7_0_EBX_RTM | CPUID_7_0_EBX_RDSEED |
         CPUID_7_0_EBX_ADX | CPUID_7_0_EBX_SMAP | CPUID_7_0_EBX_CLWB | CPUID_7_0_EBX_AVX512F | CPUID_7_0_EBX_AVX512DQ |
         CPUID_7_0_EBX_AVX512BW | CPUID_7_0_EBX_AVX512CD | CPUID_7_0_EBX_AVX512VL | CPUID_7_0_EBX_CLFLUSHOPT,
     .features[FEAT_7_0_ECX] = CPUID_7_0_ECX_AVX512_VBMI | CPUID_7_0_ECX_UMIP | CPUID_7_0_ECX_PKU |
                               CPUID_7_0_ECX_AVX512_VBMI2 | CPUID_7_0_ECX_GFNI | CPUID_7_0_ECX_VAES |
                               CPUID_7_0_ECX_VPCLMULQDQ | CPUID_7_0_ECX_AVX512VNNI | CPUID_7_0_ECX_AVX512BITALG |
                               CPUID_7_0_ECX_AVX512_VPOPCNTDQ | CPUID_7_0_ECX_LA57,
     .features[FEAT_7_0_EDX] = CPUID_7_0_EDX_SPEC_CTRL | CPUID_7_0_EDX_SPEC_CTRL_SSBD,
     /* XSAVES is added in version 5 */
     .features[FEAT_XSAVE] = CPUID_XSAVE_XSAVEOPT | CPUID_XSAVE_XSAVEC | CPUID_XSAVE_XGETBV1,
     .features[FEAT_6_EAX] = CPUID_6_EAX_ARAT,
     /* Missing: Mode-based execute control (XS/XU), processor tracing, TSC scaling */
     .features[FEAT_VMX_BASIC] = MSR_VMX_BASIC_INS_OUTS | MSR_VMX_BASIC_TRUE_CTLS,
     .features[FEAT_VMX_ENTRY_CTLS] = VMX_VM_ENTRY_IA32E_MODE | VMX_VM_ENTRY_LOAD_IA32_PERF_GLOBAL_CTRL |
                                      VMX_VM_ENTRY_LOAD_IA32_PAT | VMX_VM_ENTRY_LOAD_DEBUG_CONTROLS |
                                      VMX_VM_ENTRY_LOAD_IA32_EFER,
     .features[FEAT_VMX_EPT_VPID_CAPS] =
         MSR_VMX_EPT_EXECONLY | MSR_VMX_EPT_PAGE_WALK_LENGTH_4 | MSR_VMX_EPT_WB | MSR_VMX_EPT_2MB | MSR_VMX_EPT_1GB |
         MSR_VMX_EPT_INVEPT | MSR_VMX_EPT_INVEPT_SINGLE_CONTEXT | MSR_VMX_EPT_INVEPT_ALL_CONTEXT | MSR_VMX_EPT_INVVPID |
         MSR_VMX_EPT_INVVPID_SINGLE_ADDR | MSR_VMX_EPT_INVVPID_SINGLE_CONTEXT | MSR_VMX_EPT_INVVPID_ALL_CONTEXT |
         MSR_VMX_EPT_INVVPID_SINGLE_CONTEXT_NOGLOBALS | MSR_VMX_EPT_AD_BITS,
     .features[FEAT_VMX_EXIT_CTLS] = VMX_VM_EXIT_ACK_INTR_ON_EXIT | VMX_VM_EXIT_SAVE_DEBUG_CONTROLS |
                                     VMX_VM_EXIT_LOAD_IA32_PERF_GLOBAL_CTRL | VMX_VM_EXIT_LOAD_IA32_PAT |
                                     VMX_VM_EXIT_LOAD_IA32_EFER | VMX_VM_EXIT_SAVE_IA32_PAT |
                                     VMX_VM_EXIT_SAVE_IA32_EFER | VMX_VM_EXIT_SAVE_VMX_PREEMPTION_TIMER,
     .features[FEAT_VMX_MISC] = MSR_VMX_MISC_ACTIVITY_HLT | MSR_VMX_MISC_STORE_LMA | MSR_VMX_MISC_VMWRITE_VMEXIT,
     .features[FEAT_VMX_PINBASED_CTLS] = VMX_PIN_BASED_EXT_INTR_MASK | VMX_PIN_BASED_NMI_EXITING |
                                         VMX_PIN_BASED_VIRTUAL_NMIS | VMX_PIN_BASED_VMX_PREEMPTION_TIMER |
                                         VMX_PIN_BASED_POSTED_INTR,
     .features[FEAT_VMX_PROCBASED_CTLS] =
         VMX_CPU_BASED_VIRTUAL_INTR_PENDING | VMX_CPU_BASED_USE_TSC_OFFSETING | VMX_CPU_BASED_HLT_EXITING |
         VMX_CPU_BASED_INVLPG_EXITING | VMX_CPU_BASED_MWAIT_EXITING | VMX_CPU_BASED_RDPMC_EXITING |
         VMX_CPU_BASED_RDTSC_EXITING | VMX_CPU_BASED_CR8_LOAD_EXITING | VMX_CPU_BASED_CR8_STORE_EXITING |
         VMX_CPU_BASED_TPR_SHADOW | VMX_CPU_BASED_MOV_DR_EXITING | VMX_CPU_BASED_UNCOND_IO_EXITING |
         VMX_CPU_BASED_USE_IO_BITMAPS | VMX_CPU_BASED_MONITOR_EXITING | VMX_CPU_BASED_PAUSE_EXITING |
         VMX_CPU_BASED_VIRTUAL_NMI_PENDING | VMX_CPU_BASED_USE_MSR_BITMAPS | VMX_CPU_BASED_CR3_LOAD_EXITING |
         VMX_CPU_BASED_CR3_STORE_EXITING | VMX_CPU_BASED_MONITOR_TRAP_FLAG | VMX_CPU_BASED_ACTIVATE_SECONDARY_CONTROLS,
     .features[FEAT_VMX_SECONDARY_CTLS] =
         VMX_SECONDARY_EXEC_VIRTUALIZE_APIC_ACCESSES | VMX_SECONDARY_EXEC_WBINVD_EXITING |
         VMX_SECONDARY_EXEC_ENABLE_EPT | VMX_SECONDARY_EXEC_DESC | VMX_SECONDARY_EXEC_RDTSCP |
         VMX_SECONDARY_EXEC_VIRTUALIZE_X2APIC_MODE | VMX_SECONDARY_EXEC_ENABLE_VPID |
         VMX_SECONDARY_EXEC_UNRESTRICTED_GUEST | VMX_SECONDARY_EXEC_APIC_REGISTER_VIRT |
         VMX_SECONDARY_EXEC_VIRTUAL_INTR_DELIVERY | VMX_SECONDARY_EXEC_RDRAND_EXITING |
         VMX_SECONDARY_EXEC_ENABLE_INVPCID | VMX_SECONDARY_EXEC_ENABLE_VMFUNC | VMX_SECONDARY_EXEC_SHADOW_VMCS,
     .xlevel = 0x80000008,
     .model_id = "Intel Xeon Processor (Icelake)",
     .versions =
         (X86CPUVersionDefinition[]) {
             {.version = 1},
             {
                 .version = 2,
                 .note = "no TSX",
                 .alias = "Icelake-Server-noTSX",
                 .props = (PropValue[]) {{"hle", "off"}, {"rtm", "off"}, {/* end of list */}},
             },
             {
                 .version = 3,
                 .props = (PropValue[]) {{"arch-capabilities", "on"},
                                         {"rdctl-no", "on"},
                                         {"ibrs-all", "on"},
                                         {"skip-l1dfl-vmentry", "on"},
                                         {"mds-no", "on"},
                                         {"pschange-mc-no", "on"},
                                         {"taa-no", "on"},
                                         {/* end of list */}},
             },
             {
                 .version = 4,
                 .props = (PropValue[]) {{"sha-ni", "on"},
                                         {"avx512ifma", "on"},
                                         {"rdpid", "on"},
                                         {"fsrm", "on"},
                                         {"vmx-rdseed-exit", "on"},
                                         {"vmx-pml", "on"},
                                         {"vmx-eptp-switching", "on"},
                                         {"model", "106"},
                                         {/* end of list */}},
             },
             {
                 .version = 5,
                 .note = "XSAVES",
                 .props = (PropValue[]) {{"xsaves", "on"}, {"vmx-xsaves", "on"}, {/* end of list */}},
             },
             {
                 .version = 6,
                 .note = "5-level EPT",
                 .props = (PropValue[]) {{"vmx-page-walk-5", "on"}, {/* end of list */}},
             },
             {
                 .version = 7,
                 .note = "TSX, taa-no",
                 .props =
                     (PropValue[]) {/* Restore TSX features removed by -v2 above */
                                    {"hle", "on"},
                                    {"rtm", "on"},
                                    {/* end of list */}},
             },
             {
                 .version = 8,
                 .note = "with MMIO/GDS/RFDS mitigation status",
                 .props = (PropValue[]) {{"fb-clear", "on"},
                                         {"gds-no", "on"},
                                         {"psdp-no", "on"},
                                         {"rfds-no", "on"},
                                         {"sbdr-ssdp-no", "on"},
                                         {/* end of list */}},
             },
             {.version = 9,
              .note = "with MBEC enabled",
              .props = (PropValue[]) {{"vmx-mbec", "on"}, {/* end of list */}}},
             {/* end of list */}}},
    {.name = "SapphireRapids",
     .level = 0x20,
     .vendor = CPUID_VENDOR_INTEL,
     .family = 6,
     .model = 143,
     .stepping = 4,
     /*
      * please keep the ascending order so that we can have a clear view of
      * bit position of each feature.
      */
     .features[FEAT_1_EDX] = CPUID_FP87 | CPUID_VME | CPUID_DE | CPUID_PSE | CPUID_TSC | CPUID_MSR | CPUID_PAE |
                             CPUID_MCE | CPUID_CX8 | CPUID_APIC | CPUID_SEP | CPUID_MTRR | CPUID_PGE | CPUID_MCA |
                             CPUID_CMOV | CPUID_PAT | CPUID_PSE36 | CPUID_CLFLUSH | CPUID_MMX | CPUID_FXSR | CPUID_SSE |
                             CPUID_SSE2,
     .features[FEAT_1_ECX] = CPUID_EXT_SSE3 | CPUID_EXT_PCLMULQDQ | CPUID_EXT_SSSE3 | CPUID_EXT_FMA | CPUID_EXT_CX16 |
                             CPUID_EXT_PCID | CPUID_EXT_SSE41 | CPUID_EXT_SSE42 | CPUID_EXT_X2APIC | CPUID_EXT_MOVBE |
                             CPUID_EXT_POPCNT | CPUID_EXT_TSC_DEADLINE_TIMER | CPUID_EXT_AES | CPUID_EXT_XSAVE |
                             CPUID_EXT_AVX | CPUID_EXT_F16C | CPUID_EXT_RDRAND,
     .features[FEAT_8000_0001_EDX] =
         CPUID_EXT2_SYSCALL | CPUID_EXT2_NX | CPUID_EXT2_PDPE1GB | CPUID_EXT2_RDTSCP | CPUID_EXT2_LM,
     .features[FEAT_8000_0001_ECX] = CPUID_EXT3_LAHF_LM | CPUID_EXT3_ABM | CPUID_EXT3_3DNOWPREFETCH,
     .features[FEAT_8000_0008_EBX] = CPUID_8000_0008_EBX_WBNOINVD,
     .features[FEAT_7_0_EBX] =
         CPUID_7_0_EBX_FSGSBASE | CPUID_7_0_EBX_BMI1 | CPUID_7_0_EBX_HLE | CPUID_7_0_EBX_AVX2 | CPUID_7_0_EBX_SMEP |
         CPUID_7_0_EBX_BMI2 | CPUID_7_0_EBX_ERMS | CPUID_7_0_EBX_INVPCID | CPUID_7_0_EBX_RTM | CPUID_7_0_EBX_AVX512F |
         CPUID_7_0_EBX_AVX512DQ | CPUID_7_0_EBX_RDSEED | CPUID_7_0_EBX_ADX | CPUID_7_0_EBX_SMAP |
         CPUID_7_0_EBX_AVX512IFMA | CPUID_7_0_EBX_CLFLUSHOPT | CPUID_7_0_EBX_CLWB | CPUID_7_0_EBX_AVX512CD |
         CPUID_7_0_EBX_SHA_NI | CPUID_7_0_EBX_AVX512BW | CPUID_7_0_EBX_AVX512VL,
     .features[FEAT_7_0_ECX] = CPUID_7_0_ECX_AVX512_VBMI | CPUID_7_0_ECX_UMIP | CPUID_7_0_ECX_PKU |
                               CPUID_7_0_ECX_AVX512_VBMI2 | CPUID_7_0_ECX_GFNI | CPUID_7_0_ECX_VAES |
                               CPUID_7_0_ECX_VPCLMULQDQ | CPUID_7_0_ECX_AVX512VNNI | CPUID_7_0_ECX_AVX512BITALG |
                               CPUID_7_0_ECX_AVX512_VPOPCNTDQ | CPUID_7_0_ECX_LA57 | CPUID_7_0_ECX_RDPID |
                               CPUID_7_0_ECX_BUS_LOCK_DETECT,
     .features[FEAT_7_0_EDX] = CPUID_7_0_EDX_FSRM | CPUID_7_0_EDX_SERIALIZE | CPUID_7_0_EDX_TSX_LDTRK |
                               CPUID_7_0_EDX_AMX_BF16 | CPUID_7_0_EDX_AVX512_FP16 | CPUID_7_0_EDX_AMX_TILE |
                               CPUID_7_0_EDX_AMX_INT8 | CPUID_7_0_EDX_SPEC_CTRL | CPUID_7_0_EDX_ARCH_CAPABILITIES |
                               CPUID_7_0_EDX_SPEC_CTRL_SSBD,
     .features[FEAT_ARCH_CAPABILITIES] = MSR_ARCH_CAP_RDCL_NO | MSR_ARCH_CAP_IBRS_ALL |
                                         MSR_ARCH_CAP_SKIP_L1DFL_VMENTRY | MSR_ARCH_CAP_MDS_NO |
                                         MSR_ARCH_CAP_PSCHANGE_MC_NO | MSR_ARCH_CAP_TAA_NO,
     .features[FEAT_XSAVE] =
         CPUID_XSAVE_XSAVEOPT | CPUID_XSAVE_XSAVEC | CPUID_XSAVE_XGETBV1 | CPUID_XSAVE_XSAVES | CPUID_D_1_EAX_XFD,
     .features[FEAT_6_EAX] = CPUID_6_EAX_ARAT,
     .features[FEAT_7_1_EAX] = CPUID_7_1_EAX_AVX_VNNI | CPUID_7_1_EAX_AVX512_BF16 | CPUID_7_1_EAX_FZRM |
                               CPUID_7_1_EAX_FSRS | CPUID_7_1_EAX_FSRC,
     .features[FEAT_VMX_BASIC] = MSR_VMX_BASIC_INS_OUTS | MSR_VMX_BASIC_TRUE_CTLS,
     .features[FEAT_VMX_ENTRY_CTLS] = VMX_VM_ENTRY_LOAD_DEBUG_CONTROLS | VMX_VM_ENTRY_IA32E_MODE |
                                      VMX_VM_ENTRY_LOAD_IA32_PERF_GLOBAL_CTRL | VMX_VM_ENTRY_LOAD_IA32_PAT |
                                      VMX_VM_ENTRY_LOAD_IA32_EFER,
     .features[FEAT_VMX_EPT_VPID_CAPS] =
         MSR_VMX_EPT_EXECONLY | MSR_VMX_EPT_PAGE_WALK_LENGTH_4 | MSR_VMX_EPT_PAGE_WALK_LENGTH_5 | MSR_VMX_EPT_WB |
         MSR_VMX_EPT_2MB | MSR_VMX_EPT_1GB | MSR_VMX_EPT_INVEPT | MSR_VMX_EPT_AD_BITS |
         MSR_VMX_EPT_INVEPT_SINGLE_CONTEXT | MSR_VMX_EPT_INVEPT_ALL_CONTEXT | MSR_VMX_EPT_INVVPID |
         MSR_VMX_EPT_INVVPID_SINGLE_ADDR | MSR_VMX_EPT_INVVPID_SINGLE_CONTEXT | MSR_VMX_EPT_INVVPID_ALL_CONTEXT |
         MSR_VMX_EPT_INVVPID_SINGLE_CONTEXT_NOGLOBALS,
     .features[FEAT_VMX_EXIT_CTLS] = VMX_VM_EXIT_SAVE_DEBUG_CONTROLS | VMX_VM_EXIT_LOAD_IA32_PERF_GLOBAL_CTRL |
                                     VMX_VM_EXIT_ACK_INTR_ON_EXIT | VMX_VM_EXIT_SAVE_IA32_PAT |
                                     VMX_VM_EXIT_LOAD_IA32_PAT | VMX_VM_EXIT_SAVE_IA32_EFER |
                                     VMX_VM_EXIT_LOAD_IA32_EFER | VMX_VM_EXIT_SAVE_VMX_PREEMPTION_TIMER,
     .features[FEAT_VMX_MISC] = MSR_VMX_MISC_STORE_LMA | MSR_VMX_MISC_ACTIVITY_HLT | MSR_VMX_MISC_VMWRITE_VMEXIT,
     .features[FEAT_VMX_PINBASED_CTLS] = VMX_PIN_BASED_EXT_INTR_MASK | VMX_PIN_BASED_NMI_EXITING |
                                         VMX_PIN_BASED_VIRTUAL_NMIS | VMX_PIN_BASED_VMX_PREEMPTION_TIMER |
                                         VMX_PIN_BASED_POSTED_INTR,
     .features[FEAT_VMX_PROCBASED_CTLS] =
         VMX_CPU_BASED_VIRTUAL_INTR_PENDING | VMX_CPU_BASED_USE_TSC_OFFSETING | VMX_CPU_BASED_HLT_EXITING |
         VMX_CPU_BASED_INVLPG_EXITING | VMX_CPU_BASED_MWAIT_EXITING | VMX_CPU_BASED_RDPMC_EXITING |
         VMX_CPU_BASED_RDTSC_EXITING | VMX_CPU_BASED_CR3_LOAD_EXITING | VMX_CPU_BASED_CR3_STORE_EXITING |
         VMX_CPU_BASED_CR8_LOAD_EXITING | VMX_CPU_BASED_CR8_STORE_EXITING | VMX_CPU_BASED_TPR_SHADOW |
         VMX_CPU_BASED_VIRTUAL_NMI_PENDING | VMX_CPU_BASED_MOV_DR_EXITING | VMX_CPU_BASED_UNCOND_IO_EXITING |
         VMX_CPU_BASED_USE_IO_BITMAPS | VMX_CPU_BASED_MONITOR_TRAP_FLAG | VMX_CPU_BASED_USE_MSR_BITMAPS |
         VMX_CPU_BASED_MONITOR_EXITING | VMX_CPU_BASED_PAUSE_EXITING | VMX_CPU_BASED_ACTIVATE_SECONDARY_CONTROLS,
     .features[FEAT_VMX_SECONDARY_CTLS] =
         VMX_SECONDARY_EXEC_VIRTUALIZE_APIC_ACCESSES | VMX_SECONDARY_EXEC_ENABLE_EPT | VMX_SECONDARY_EXEC_DESC |
         VMX_SECONDARY_EXEC_RDTSCP | VMX_SECONDARY_EXEC_VIRTUALIZE_X2APIC_MODE | VMX_SECONDARY_EXEC_ENABLE_VPID |
         VMX_SECONDARY_EXEC_WBINVD_EXITING | VMX_SECONDARY_EXEC_UNRESTRICTED_GUEST |
         VMX_SECONDARY_EXEC_APIC_REGISTER_VIRT | VMX_SECONDARY_EXEC_VIRTUAL_INTR_DELIVERY |
         VMX_SECONDARY_EXEC_RDRAND_EXITING | VMX_SECONDARY_EXEC_ENABLE_INVPCID | VMX_SECONDARY_EXEC_ENABLE_VMFUNC |
         VMX_SECONDARY_EXEC_SHADOW_VMCS | VMX_SECONDARY_EXEC_RDSEED_EXITING | VMX_SECONDARY_EXEC_ENABLE_PML |
         VMX_SECONDARY_EXEC_XSAVES,
     .features[FEAT_VMX_VMFUNC] = MSR_VMX_VMFUNC_EPT_SWITCHING,
     .xlevel = 0x80000008,
     .model_id = "Intel Xeon Processor (SapphireRapids)",
     .versions =
         (X86CPUVersionDefinition[]) {
             {.version = 1},
             {.version = 2,
              .props =
                  (PropValue[]) {{"sbdr-ssdp-no", "on"}, {"fbsdp-no", "on"}, {"psdp-no", "on"}, {/* end of list */}}},
             {.version = 3,
              .props = (PropValue[]) {{"ss", "on"},
                                      {"tsc-adjust", "on"},
                                      {"cldemote", "on"},
                                      {"movdiri", "on"},
                                      {"movdir64b", "on"},
                                      {/* end of list */}}},
             {.version = 4,
              .note = "with spr-sp cache model and 0x1f leaf",
              .cache_info = &xeon_spr_cache_info,
              .props =
                  (PropValue[]) {
                      {"x-force-cpuid-0x1f", "on"},
                      {/* end of list */},
                  }},
             {.version = 5,
              .note = "with cet-ss and cet-ibt",
              .props =
                  (PropValue[]) {
                      {"cet-ss", "on"},
                      {"cet-ibt", "on"},
                      {"vmx-exit-save-cet", "on"},
                      {"vmx-entry-load-cet", "on"},
                      {/* end of list */},
                  }},
             {.version = 6,
              .note = "with its-no",
              .props =
                  (PropValue[]) {
                      {"its-no", "on"},
                      {/* end of list */},
                  }},
             {.version = 7,
              .note = "with GDS and RFDS mitigation status",
              .props =
                  (PropValue[]) {
                      {"gds-no", "on"},
                      {"rfds-no", "on"},
                      {/* end of list */},
                  }},
             {.version = 8,
              .note = "with MBEC enabled",
              .props =
                  (PropValue[]) {
                      {"vmx-mbec", "on"},
                      {/* end of list */},
                  }},
             {/* end of list */}}},
    {
        .name = "GraniteRapids",
        .level = 0x20,
        .vendor = CPUID_VENDOR_INTEL,
        .family = 6,
        .model = 173,
        .stepping = 0,
        /*
         * please keep the ascending order so that we can have a clear view of
         * bit position of each feature.
         */
        .features[FEAT_1_EDX] = CPUID_FP87 | CPUID_VME | CPUID_DE | CPUID_PSE | CPUID_TSC | CPUID_MSR | CPUID_PAE |
                                CPUID_MCE | CPUID_CX8 | CPUID_APIC | CPUID_SEP | CPUID_MTRR | CPUID_PGE | CPUID_MCA |
                                CPUID_CMOV | CPUID_PAT | CPUID_PSE36 | CPUID_CLFLUSH | CPUID_MMX | CPUID_FXSR |
                                CPUID_SSE | CPUID_SSE2,
        .features[FEAT_1_ECX] = CPUID_EXT_SSE3 | CPUID_EXT_PCLMULQDQ | CPUID_EXT_SSSE3 | CPUID_EXT_FMA |
                                CPUID_EXT_CX16 | CPUID_EXT_PCID | CPUID_EXT_SSE41 | CPUID_EXT_SSE42 | CPUID_EXT_X2APIC |
                                CPUID_EXT_MOVBE | CPUID_EXT_POPCNT | CPUID_EXT_TSC_DEADLINE_TIMER | CPUID_EXT_AES |
                                CPUID_EXT_XSAVE | CPUID_EXT_AVX | CPUID_EXT_F16C | CPUID_EXT_RDRAND,
        .features[FEAT_8000_0001_EDX] =
            CPUID_EXT2_SYSCALL | CPUID_EXT2_NX | CPUID_EXT2_PDPE1GB | CPUID_EXT2_RDTSCP | CPUID_EXT2_LM,
        .features[FEAT_8000_0001_ECX] = CPUID_EXT3_LAHF_LM | CPUID_EXT3_ABM | CPUID_EXT3_3DNOWPREFETCH,
        .features[FEAT_8000_0008_EBX] = CPUID_8000_0008_EBX_WBNOINVD,
        .features[FEAT_7_0_EBX] =
            CPUID_7_0_EBX_FSGSBASE | CPUID_7_0_EBX_BMI1 | CPUID_7_0_EBX_HLE | CPUID_7_0_EBX_AVX2 | CPUID_7_0_EBX_SMEP |
            CPUID_7_0_EBX_BMI2 | CPUID_7_0_EBX_ERMS | CPUID_7_0_EBX_INVPCID | CPUID_7_0_EBX_RTM |
            CPUID_7_0_EBX_AVX512F | CPUID_7_0_EBX_AVX512DQ | CPUID_7_0_EBX_RDSEED | CPUID_7_0_EBX_ADX |
            CPUID_7_0_EBX_SMAP | CPUID_7_0_EBX_AVX512IFMA | CPUID_7_0_EBX_CLFLUSHOPT | CPUID_7_0_EBX_CLWB |
            CPUID_7_0_EBX_AVX512CD | CPUID_7_0_EBX_SHA_NI | CPUID_7_0_EBX_AVX512BW | CPUID_7_0_EBX_AVX512VL,
        .features[FEAT_7_0_ECX] = CPUID_7_0_ECX_AVX512_VBMI | CPUID_7_0_ECX_UMIP | CPUID_7_0_ECX_PKU |
                                  CPUID_7_0_ECX_AVX512_VBMI2 | CPUID_7_0_ECX_GFNI | CPUID_7_0_ECX_VAES |
                                  CPUID_7_0_ECX_VPCLMULQDQ | CPUID_7_0_ECX_AVX512VNNI | CPUID_7_0_ECX_AVX512BITALG |
                                  CPUID_7_0_ECX_AVX512_VPOPCNTDQ | CPUID_7_0_ECX_LA57 | CPUID_7_0_ECX_RDPID |
                                  CPUID_7_0_ECX_BUS_LOCK_DETECT,
        .features[FEAT_7_0_EDX] = CPUID_7_0_EDX_FSRM | CPUID_7_0_EDX_SERIALIZE | CPUID_7_0_EDX_TSX_LDTRK |
                                  CPUID_7_0_EDX_AMX_BF16 | CPUID_7_0_EDX_AVX512_FP16 | CPUID_7_0_EDX_AMX_TILE |
                                  CPUID_7_0_EDX_AMX_INT8 | CPUID_7_0_EDX_SPEC_CTRL | CPUID_7_0_EDX_ARCH_CAPABILITIES |
                                  CPUID_7_0_EDX_SPEC_CTRL_SSBD,
        .features[FEAT_ARCH_CAPABILITIES] =
            MSR_ARCH_CAP_RDCL_NO | MSR_ARCH_CAP_IBRS_ALL | MSR_ARCH_CAP_SKIP_L1DFL_VMENTRY | MSR_ARCH_CAP_MDS_NO |
            MSR_ARCH_CAP_PSCHANGE_MC_NO | MSR_ARCH_CAP_TAA_NO | MSR_ARCH_CAP_SBDR_SSDP_NO | MSR_ARCH_CAP_FBSDP_NO |
            MSR_ARCH_CAP_PSDP_NO | MSR_ARCH_CAP_PBRSB_NO,
        .features[FEAT_XSAVE] =
            CPUID_XSAVE_XSAVEOPT | CPUID_XSAVE_XSAVEC | CPUID_XSAVE_XGETBV1 | CPUID_XSAVE_XSAVES | CPUID_D_1_EAX_XFD,
        .features[FEAT_6_EAX] = CPUID_6_EAX_ARAT,
        .features[FEAT_7_1_EAX] = CPUID_7_1_EAX_AVX_VNNI | CPUID_7_1_EAX_AVX512_BF16 | CPUID_7_1_EAX_FZRM |
                                  CPUID_7_1_EAX_FSRS | CPUID_7_1_EAX_FSRC | CPUID_7_1_EAX_AMX_FP16,
        .features[FEAT_7_1_EDX] = CPUID_7_1_EDX_PREFETCHITI,
        .features[FEAT_7_2_EDX] = CPUID_7_2_EDX_MCDT_NO,
        .features[FEAT_VMX_BASIC] = MSR_VMX_BASIC_INS_OUTS | MSR_VMX_BASIC_TRUE_CTLS,
        .features[FEAT_VMX_ENTRY_CTLS] = VMX_VM_ENTRY_LOAD_DEBUG_CONTROLS | VMX_VM_ENTRY_IA32E_MODE |
                                         VMX_VM_ENTRY_LOAD_IA32_PERF_GLOBAL_CTRL | VMX_VM_ENTRY_LOAD_IA32_PAT |
                                         VMX_VM_ENTRY_LOAD_IA32_EFER,
        .features[FEAT_VMX_EPT_VPID_CAPS] =
            MSR_VMX_EPT_EXECONLY | MSR_VMX_EPT_PAGE_WALK_LENGTH_4 | MSR_VMX_EPT_PAGE_WALK_LENGTH_5 | MSR_VMX_EPT_WB |
            MSR_VMX_EPT_2MB | MSR_VMX_EPT_1GB | MSR_VMX_EPT_INVEPT | MSR_VMX_EPT_AD_BITS |
            MSR_VMX_EPT_INVEPT_SINGLE_CONTEXT | MSR_VMX_EPT_INVEPT_ALL_CONTEXT | MSR_VMX_EPT_INVVPID |
            MSR_VMX_EPT_INVVPID_SINGLE_ADDR | MSR_VMX_EPT_INVVPID_SINGLE_CONTEXT | MSR_VMX_EPT_INVVPID_ALL_CONTEXT |
            MSR_VMX_EPT_INVVPID_SINGLE_CONTEXT_NOGLOBALS,
        .features[FEAT_VMX_EXIT_CTLS] = VMX_VM_EXIT_SAVE_DEBUG_CONTROLS | VMX_VM_EXIT_LOAD_IA32_PERF_GLOBAL_CTRL |
                                        VMX_VM_EXIT_ACK_INTR_ON_EXIT | VMX_VM_EXIT_SAVE_IA32_PAT |
                                        VMX_VM_EXIT_LOAD_IA32_PAT | VMX_VM_EXIT_SAVE_IA32_EFER |
                                        VMX_VM_EXIT_LOAD_IA32_EFER | VMX_VM_EXIT_SAVE_VMX_PREEMPTION_TIMER,
        .features[FEAT_VMX_MISC] = MSR_VMX_MISC_STORE_LMA | MSR_VMX_MISC_ACTIVITY_HLT | MSR_VMX_MISC_VMWRITE_VMEXIT,
        .features[FEAT_VMX_PINBASED_CTLS] = VMX_PIN_BASED_EXT_INTR_MASK | VMX_PIN_BASED_NMI_EXITING |
                                            VMX_PIN_BASED_VIRTUAL_NMIS | VMX_PIN_BASED_VMX_PREEMPTION_TIMER |
                                            VMX_PIN_BASED_POSTED_INTR,
        .features[FEAT_VMX_PROCBASED_CTLS] =
            VMX_CPU_BASED_VIRTUAL_INTR_PENDING | VMX_CPU_BASED_USE_TSC_OFFSETING | VMX_CPU_BASED_HLT_EXITING |
            VMX_CPU_BASED_INVLPG_EXITING | VMX_CPU_BASED_MWAIT_EXITING | VMX_CPU_BASED_RDPMC_EXITING |
            VMX_CPU_BASED_RDTSC_EXITING | VMX_CPU_BASED_CR3_LOAD_EXITING | VMX_CPU_BASED_CR3_STORE_EXITING |
            VMX_CPU_BASED_CR8_LOAD_EXITING | VMX_CPU_BASED_CR8_STORE_EXITING | VMX_CPU_BASED_TPR_SHADOW |
            VMX_CPU_BASED_VIRTUAL_NMI_PENDING | VMX_CPU_BASED_MOV_DR_EXITING | VMX_CPU_BASED_UNCOND_IO_EXITING |
            VMX_CPU_BASED_USE_IO_BITMAPS | VMX_CPU_BASED_MONITOR_TRAP_FLAG | VMX_CPU_BASED_USE_MSR_BITMAPS |
            VMX_CPU_BASED_MONITOR_EXITING | VMX_CPU_BASED_PAUSE_EXITING | VMX_CPU_BASED_ACTIVATE_SECONDARY_CONTROLS,
        .features[FEAT_VMX_SECONDARY_CTLS] =
            VMX_SECONDARY_EXEC_VIRTUALIZE_APIC_ACCESSES | VMX_SECONDARY_EXEC_ENABLE_EPT | VMX_SECONDARY_EXEC_DESC |
            VMX_SECONDARY_EXEC_RDTSCP | VMX_SECONDARY_EXEC_VIRTUALIZE_X2APIC_MODE | VMX_SECONDARY_EXEC_ENABLE_VPID |
            VMX_SECONDARY_EXEC_WBINVD_EXITING | VMX_SECONDARY_EXEC_UNRESTRICTED_GUEST |
            VMX_SECONDARY_EXEC_APIC_REGISTER_VIRT | VMX_SECONDARY_EXEC_VIRTUAL_INTR_DELIVERY |
            VMX_SECONDARY_EXEC_RDRAND_EXITING | VMX_SECONDARY_EXEC_ENABLE_INVPCID | VMX_SECONDARY_EXEC_ENABLE_VMFUNC |
            VMX_SECONDARY_EXEC_SHADOW_VMCS | VMX_SECONDARY_EXEC_RDSEED_EXITING | VMX_SECONDARY_EXEC_ENABLE_PML |
            VMX_SECONDARY_EXEC_XSAVES,
        .features[FEAT_VMX_VMFUNC] = MSR_VMX_VMFUNC_EPT_SWITCHING,
        .xlevel = 0x80000008,
        .model_id = "Intel Xeon Processor (GraniteRapids)",
        .versions =
            (X86CPUVersionDefinition[]) {
                {.version = 1},
                {.version = 2,
                 .props = (PropValue[]) {{"ss", "on"},
                                         {"tsc-adjust", "on"},
                                         {"cldemote", "on"},
                                         {"movdiri", "on"},
                                         {"movdir64b", "on"},
                                         {"avx10", "on"},
                                         {"avx10-128", "on"},
                                         {"avx10-256", "on"},
                                         {"avx10-512", "on"},
                                         {"avx10-version", "1"},
                                         {"stepping", "1"},
                                         {/* end of list */}}},
                {.version = 3,
                 .note = "with gnr-sp cache model and 0x1f leaf",
                 .cache_info = &xeon_gnr_cache_info,
                 .props =
                     (PropValue[]) {
                         {"x-force-cpuid-0x1f", "on"},
                         {/* end of list */},
                     }},
                {.version = 4,
                 .note = "with cet-ss and cet-ibt",
                 .props =
                     (PropValue[]) {
                         {"cet-ss", "on"},
                         {"cet-ibt", "on"},
                         {"vmx-exit-save-cet", "on"},
                         {"vmx-entry-load-cet", "on"},
                         {/* end of list */},
                     }},
                {.version = 5,
                 .note = "with its-no",
                 .props =
                     (PropValue[]) {
                         {"its-no", "on"},
                         {/* end of list */},
                     }},
                {.version = 6,
                 .note = "with GDS and RFDS mitigation status",
                 .props =
                     (PropValue[]) {
                         {"gds-no", "on"},
                         {"rfds-no", "on"},
                         {/* end of list */},
                     }},
                {.version = 7,
                 .note = "with MBEC enabled",
                 .props =
                     (PropValue[]) {
                         {"vmx-mbec", "on"},
                         {/* end of list */},
                     }},
                {/* end of list */},
            },
    },
    {
        .name = "DiamondRapids",
        .level = 0x29,
        .vendor = CPUID_VENDOR_INTEL,
        .family = 0x13, /* family: 0xf, extended famil: 0x4 */
        .model = 0x1,   /* model: 0x1, extended model: 0x0 */
        .stepping = 0,
        .avx10_version = 2, /* avx10.2 */
        .cpuid_0x1f = true,
        /*
         * Please keep the ascending order so that we can have a clear view of
         * bit position of each feature.
         *
         * Missing: CPUID_EXT_DTES64, CPUID_EXT_MONITOR, CPUID_EXT_DSCPL,
         * CPUID_EXT_VMX, CPUID_EXT_SMX, CPUID_EXT_EST, CPUID_EXT_TM2,
         * CPUID_EXT_XTPR, CPUID_EXT_PDCM, CPUID_EXT_DCA, CPUID_EXT_OSXSAVE
         */
        .features[FEAT_1_ECX] = CPUID_EXT_SSE3 | CPUID_EXT_PCLMULQDQ | CPUID_EXT_SSSE3 | CPUID_EXT_FMA |
                                CPUID_EXT_CX16 | CPUID_EXT_PCID | CPUID_EXT_SSE41 | CPUID_EXT_SSE42 | CPUID_EXT_X2APIC |
                                CPUID_EXT_MOVBE | CPUID_EXT_POPCNT | CPUID_EXT_TSC_DEADLINE_TIMER | CPUID_EXT_AES |
                                CPUID_EXT_XSAVE | CPUID_EXT_AVX | CPUID_EXT_F16C | CPUID_EXT_RDRAND,
        /* Missing: CPUID_DTS, CPUID_ACPI, CPUID_HT, CPUID_TM, CPUID_PBE */
        .features[FEAT_1_EDX] = CPUID_FP87 | CPUID_VME | CPUID_DE | CPUID_PSE | CPUID_TSC | CPUID_MSR | CPUID_PAE |
                                CPUID_MCE | CPUID_CX8 | CPUID_APIC | CPUID_SEP | CPUID_MTRR | CPUID_PGE | CPUID_MCA |
                                CPUID_CMOV | CPUID_PAT | CPUID_PSE36 | CPUID_CLFLUSH | CPUID_MMX | CPUID_FXSR |
                                CPUID_SSE | CPUID_SSE2 | CPUID_SS,
        .features[FEAT_6_EAX] = CPUID_6_EAX_ARAT,
        /*
         * Missing: CPUID_7_0_EBX_SGX, "cqm" Cache QoS Monitoring,
         * "rdt_a" Resource Director Technology Allocation,
         * CPUID_7_0_EBX_INTEL_PT,
         */
        .features[FEAT_7_0_EBX] =
            CPUID_7_0_EBX_FSGSBASE | CPUID_7_0_EBX_TSC_ADJUST | CPUID_7_0_EBX_BMI1 | CPUID_7_0_EBX_HLE |
            CPUID_7_0_EBX_AVX2 | CPUID_7_0_EBX_FDP_EXCPTN_ONLY | CPUID_7_0_EBX_SMEP | CPUID_7_0_EBX_BMI2 |
            CPUID_7_0_EBX_ERMS | CPUID_7_0_EBX_INVPCID | CPUID_7_0_EBX_RTM | CPUID_7_0_EBX_ZERO_FCS_FDS |
            CPUID_7_0_EBX_AVX512F | CPUID_7_0_EBX_AVX512DQ | CPUID_7_0_EBX_RDSEED | CPUID_7_0_EBX_ADX |
            CPUID_7_0_EBX_SMAP | CPUID_7_0_EBX_AVX512IFMA | CPUID_7_0_EBX_CLFLUSHOPT | CPUID_7_0_EBX_CLWB |
            CPUID_7_0_EBX_AVX512CD | CPUID_7_0_EBX_SHA_NI | CPUID_7_0_EBX_AVX512BW | CPUID_7_0_EBX_AVX512VL,
        /*
         * Missing: CPUID_7_0_ECX_OSPKE, CPUID_7_0_ECX_WAITPKG, TME, ENQCMD,
         * CPUID_7_0_ECX_SGX_LC, CPUID_7_0_ECX_PKS
         */
        .features[FEAT_7_0_ECX] = CPUID_7_0_ECX_AVX512_VBMI | CPUID_7_0_ECX_UMIP | CPUID_7_0_ECX_PKU |
                                  CPUID_7_0_ECX_AVX512_VBMI2 | CPUID_7_0_ECX_CET_SHSTK | CPUID_7_0_ECX_GFNI |
                                  CPUID_7_0_ECX_VAES | CPUID_7_0_ECX_VPCLMULQDQ | CPUID_7_0_ECX_AVX512VNNI |
                                  CPUID_7_0_ECX_AVX512BITALG | CPUID_7_0_ECX_AVX512_VPOPCNTDQ | CPUID_7_0_ECX_LA57 |
                                  CPUID_7_0_ECX_RDPID | CPUID_7_0_ECX_BUS_LOCK_DETECT | CPUID_7_0_ECX_CLDEMOTE |
                                  CPUID_7_0_ECX_MOVDIRI | CPUID_7_0_ECX_MOVDIR64B,
        /*
         * Missing: SGX-KEYS, UINTR, PCONFIG, ARCH LBR,
         * CPUID_7_0_EDX_CORE_CAPABILITY
         */
        .features[FEAT_7_0_EDX] = CPUID_7_0_EDX_FSRM | CPUID_7_0_EDX_MD_CLEAR | CPUID_7_0_EDX_SERIALIZE |
                                  CPUID_7_0_EDX_TSX_LDTRK | CPUID_7_0_EDX_CET_IBT | CPUID_7_0_EDX_AMX_BF16 |
                                  CPUID_7_0_EDX_AVX512_FP16 | CPUID_7_0_EDX_AMX_TILE | CPUID_7_0_EDX_AMX_INT8 |
                                  CPUID_7_0_EDX_SPEC_CTRL | CPUID_7_0_EDX_STIBP | CPUID_7_0_EDX_FLUSH_L1D |
                                  CPUID_7_0_EDX_ARCH_CAPABILITIES | CPUID_7_0_EDX_SPEC_CTRL_SSBD,
        /* Missing: CPUID_7_1_EAX_LASS, ArchPerfmonExt (0x23 leaf), MSRLIST */
        .features[FEAT_7_1_EAX] = CPUID_7_1_EAX_AVX_VNNI | CPUID_7_1_EAX_AVX512_BF16 | CPUID_7_1_EAX_CMPCCXADD |
                                  CPUID_7_1_EAX_FZRM | CPUID_7_1_EAX_FSRS | CPUID_7_1_EAX_FSRC | CPUID_7_1_EAX_FRED |
                                  CPUID_7_1_EAX_LKGS | CPUID_7_1_EAX_WRMSRNS | CPUID_7_1_EAX_AMX_FP16 |
                                  CPUID_7_1_EAX_AVX_IFMA | CPUID_7_1_EAX_LAM | CPUID_7_1_EAX_MOVRS,
        /* Missing: CET_SSS */
        .features[FEAT_7_1_EDX] = CPUID_7_1_EDX_AVX_VNNI_INT8 | CPUID_7_1_EDX_AVX_NE_CONVERT |
                                  CPUID_7_1_EDX_AMX_COMPLEX | CPUID_7_1_EDX_PREFETCHITI | CPUID_7_1_EDX_AVX10 |
                                  CPUID_7_1_EDX_APXF,
        /* Missing: UC-lock disable */
        .features[FEAT_7_2_EDX] = CPUID_7_2_EDX_PSFD | CPUID_7_2_EDX_IPRED_CTRL | CPUID_7_2_EDX_RRSBA_CTRL |
                                  CPUID_7_2_EDX_DDPD_U | CPUID_7_2_EDX_BHI_CTRL | CPUID_7_2_EDX_MCDT_NO,
        .features[FEAT_XSAVE] =
            CPUID_XSAVE_XSAVEOPT | CPUID_XSAVE_XSAVEC | CPUID_XSAVE_XGETBV1 | CPUID_XSAVE_XSAVES | CPUID_D_1_EAX_XFD,
        .features[FEAT_1E_1_EAX] = CPUID_1E_1_EAX_AMX_INT8_ALIAS | CPUID_1E_1_EAX_AMX_BF16_ALIAS |
                                   CPUID_1E_1_EAX_AMX_COMPLEX_ALIAS | CPUID_1E_1_EAX_AMX_FP16_ALIAS |
                                   CPUID_1E_1_EAX_AMX_FP8 | CPUID_1E_1_EAX_AMX_TF32 | CPUID_1E_1_EAX_AMX_AVX512 |
                                   CPUID_1E_1_EAX_AMX_MOVRS,
        .features[FEAT_29_0_EBX] = CPUID_29_0_EBX_APX_NCI_NDD_NF,
        /*
         * Though this bit will be set by avx_version=2, it's better to
         * explicitly enumerate this feature here.
         */
        .features[FEAT_24_1_ECX] = CPUID_24_1_ECX_AVX10_VNNI_INT,
        .features[FEAT_8000_0001_ECX] = CPUID_EXT3_LAHF_LM | CPUID_EXT3_ABM | CPUID_EXT3_3DNOWPREFETCH,
        .features[FEAT_8000_0001_EDX] =
            CPUID_EXT2_SYSCALL | CPUID_EXT2_NX | CPUID_EXT2_PDPE1GB | CPUID_EXT2_RDTSCP | CPUID_EXT2_LM,
        .features[FEAT_8000_0008_EBX] = CPUID_8000_0008_EBX_WBNOINVD,
        /*
         * Missing: ARCH_CAP_RRSBA (KVM bit 19), ARCH_CAP_RFDS_CLEAR (KVM bit
         * 28), MCU_CONTROL (bit 9), MISC_PACKAGE_CTLS (bit 10),
         * ENERGY_FILTERING_CTL (bit 11), DOITM (bit 12), MCU_ENUMERATION (bit
         * 16), RRSBA (bit 19), XAPIC_DISABLE_STATUS (bit 21),
         * OVERCLOCKING_STATUS (bit 23).
         */
        .features[FEAT_ARCH_CAPABILITIES] =
            MSR_ARCH_CAP_RDCL_NO | MSR_ARCH_CAP_IBRS_ALL | MSR_ARCH_CAP_SKIP_L1DFL_VMENTRY | MSR_ARCH_CAP_MDS_NO |
            MSR_ARCH_CAP_PSCHANGE_MC_NO | MSR_ARCH_CAP_TAA_NO | MSR_ARCH_CAP_SBDR_SSDP_NO | MSR_ARCH_CAP_FBSDP_NO |
            MSR_ARCH_CAP_PSDP_NO | MSR_ARCH_CAP_BHI_NO | MSR_ARCH_CAP_PBRSB_NO | MSR_ARCH_CAP_GDS_NO |
            MSR_ARCH_CAP_RFDS_NO,
        .features[FEAT_VMX_BASIC] = MSR_VMX_BASIC_INS_OUTS | MSR_VMX_BASIC_TRUE_CTLS | MSR_VMX_BASIC_NESTED_EXCEPTION,
        .features[FEAT_VMX_ENTRY_CTLS] = VMX_VM_ENTRY_LOAD_DEBUG_CONTROLS | VMX_VM_ENTRY_IA32E_MODE |
                                         VMX_VM_ENTRY_LOAD_IA32_PERF_GLOBAL_CTRL | VMX_VM_ENTRY_LOAD_IA32_PAT |
                                         VMX_VM_ENTRY_LOAD_IA32_EFER | VMX_VM_ENTRY_LOAD_CET |
                                         VMX_VM_ENTRY_LOAD_IA32_FRED,
        .features[FEAT_VMX_EPT_VPID_CAPS] =
            MSR_VMX_EPT_EXECONLY | MSR_VMX_EPT_PAGE_WALK_LENGTH_4 | MSR_VMX_EPT_PAGE_WALK_LENGTH_5 | MSR_VMX_EPT_WB |
            MSR_VMX_EPT_2MB | MSR_VMX_EPT_1GB | MSR_VMX_EPT_INVEPT | MSR_VMX_EPT_AD_BITS |
            MSR_VMX_EPT_INVEPT_SINGLE_CONTEXT | MSR_VMX_EPT_INVEPT_ALL_CONTEXT | MSR_VMX_EPT_INVVPID |
            MSR_VMX_EPT_INVVPID_SINGLE_ADDR | MSR_VMX_EPT_INVVPID_SINGLE_CONTEXT | MSR_VMX_EPT_INVVPID_ALL_CONTEXT |
            MSR_VMX_EPT_INVVPID_SINGLE_CONTEXT_NOGLOBALS,
        .features[FEAT_VMX_EXIT_CTLS] = VMX_VM_EXIT_SAVE_DEBUG_CONTROLS | VMX_VM_EXIT_HOST_ADDR_SPACE_SIZE |
                                        VMX_VM_EXIT_LOAD_IA32_PERF_GLOBAL_CTRL | VMX_VM_EXIT_ACK_INTR_ON_EXIT |
                                        VMX_VM_EXIT_SAVE_IA32_PAT | VMX_VM_EXIT_LOAD_IA32_PAT |
                                        VMX_VM_EXIT_SAVE_IA32_EFER | VMX_VM_EXIT_LOAD_IA32_EFER |
                                        VMX_VM_EXIT_SAVE_VMX_PREEMPTION_TIMER | VMX_VM_EXIT_SAVE_CET |
                                        VMX_VM_EXIT_ACTIVATE_SECONDARY_CONTROLS,
        .features[FEAT_VMX_MISC] = MSR_VMX_MISC_STORE_LMA | MSR_VMX_MISC_ACTIVITY_HLT | MSR_VMX_MISC_ACTIVITY_SHUTDOWN |
                                   MSR_VMX_MISC_ACTIVITY_WAIT_SIPI | MSR_VMX_MISC_VMWRITE_VMEXIT,
        .features[FEAT_VMX_PINBASED_CTLS] = VMX_PIN_BASED_EXT_INTR_MASK | VMX_PIN_BASED_NMI_EXITING |
                                            VMX_PIN_BASED_VIRTUAL_NMIS | VMX_PIN_BASED_VMX_PREEMPTION_TIMER |
                                            VMX_PIN_BASED_POSTED_INTR,
        .features[FEAT_VMX_PROCBASED_CTLS] =
            VMX_CPU_BASED_VIRTUAL_INTR_PENDING | VMX_CPU_BASED_USE_TSC_OFFSETING | VMX_CPU_BASED_HLT_EXITING |
            VMX_CPU_BASED_INVLPG_EXITING | VMX_CPU_BASED_MWAIT_EXITING | VMX_CPU_BASED_RDPMC_EXITING |
            VMX_CPU_BASED_RDTSC_EXITING | VMX_CPU_BASED_CR3_LOAD_EXITING | VMX_CPU_BASED_CR3_STORE_EXITING |
            VMX_CPU_BASED_CR8_LOAD_EXITING | VMX_CPU_BASED_CR8_STORE_EXITING | VMX_CPU_BASED_TPR_SHADOW |
            VMX_CPU_BASED_VIRTUAL_NMI_PENDING | VMX_CPU_BASED_MOV_DR_EXITING | VMX_CPU_BASED_UNCOND_IO_EXITING |
            VMX_CPU_BASED_USE_IO_BITMAPS | VMX_CPU_BASED_MONITOR_TRAP_FLAG | VMX_CPU_BASED_USE_MSR_BITMAPS |
            VMX_CPU_BASED_MONITOR_EXITING | VMX_CPU_BASED_PAUSE_EXITING | VMX_CPU_BASED_ACTIVATE_SECONDARY_CONTROLS,
        .features[FEAT_VMX_SECONDARY_CTLS] =
            VMX_SECONDARY_EXEC_VIRTUALIZE_APIC_ACCESSES | VMX_SECONDARY_EXEC_ENABLE_EPT | VMX_SECONDARY_EXEC_DESC |
            VMX_SECONDARY_EXEC_RDTSCP | VMX_SECONDARY_EXEC_VIRTUALIZE_X2APIC_MODE | VMX_SECONDARY_EXEC_ENABLE_VPID |
            VMX_SECONDARY_EXEC_WBINVD_EXITING | VMX_SECONDARY_EXEC_UNRESTRICTED_GUEST |
            VMX_SECONDARY_EXEC_APIC_REGISTER_VIRT | VMX_SECONDARY_EXEC_VIRTUAL_INTR_DELIVERY |
            VMX_SECONDARY_EXEC_RDRAND_EXITING | VMX_SECONDARY_EXEC_ENABLE_INVPCID | VMX_SECONDARY_EXEC_ENABLE_VMFUNC |
            VMX_SECONDARY_EXEC_SHADOW_VMCS | VMX_SECONDARY_EXEC_RDSEED_EXITING | VMX_SECONDARY_EXEC_ENABLE_PML |
            VMX_SECONDARY_EXEC_XSAVES | VMX_SECONDARY_EXEC_TSC_SCALING | VMX_SECONDARY_EXEC_ENABLE_USER_WAIT_PAUSE,
        .features[FEAT_VMX_VMFUNC] = MSR_VMX_VMFUNC_EPT_SWITCHING,
        .xlevel = 0x80000008,
        .model_id = "Intel Xeon Processor (DiamondRapids)",
        .versions =
            (X86CPUVersionDefinition[]) {
                {.version = 1},
                {.version = 2,
                 .note = "with MBEC enabled",
                 .props =
                     (PropValue[]) {
                         {"vmx-mbec", "on"},
                         {/* end of list */},
                     }},
                {/* end of list */},
            },
    },
    {
        .name = "SierraForest",
        .level = 0x23,
        .vendor = CPUID_VENDOR_INTEL,
        .family = 6,
        .model = 175,
        .stepping = 0,
        /*
         * please keep the ascending order so that we can have a clear view of
         * bit position of each feature.
         */
        .features[FEAT_1_EDX] = CPUID_FP87 | CPUID_VME | CPUID_DE | CPUID_PSE | CPUID_TSC | CPUID_MSR | CPUID_PAE |
                                CPUID_MCE | CPUID_CX8 | CPUID_APIC | CPUID_SEP | CPUID_MTRR | CPUID_PGE | CPUID_MCA |
                                CPUID_CMOV | CPUID_PAT | CPUID_PSE36 | CPUID_CLFLUSH | CPUID_MMX | CPUID_FXSR |
                                CPUID_SSE | CPUID_SSE2,
        .features[FEAT_1_ECX] = CPUID_EXT_SSE3 | CPUID_EXT_PCLMULQDQ | CPUID_EXT_SSSE3 | CPUID_EXT_FMA |
                                CPUID_EXT_CX16 | CPUID_EXT_PCID | CPUID_EXT_SSE41 | CPUID_EXT_SSE42 | CPUID_EXT_X2APIC |
                                CPUID_EXT_MOVBE | CPUID_EXT_POPCNT | CPUID_EXT_TSC_DEADLINE_TIMER | CPUID_EXT_AES |
                                CPUID_EXT_XSAVE | CPUID_EXT_AVX | CPUID_EXT_F16C | CPUID_EXT_RDRAND,
        .features[FEAT_8000_0001_EDX] =
            CPUID_EXT2_SYSCALL | CPUID_EXT2_NX | CPUID_EXT2_PDPE1GB | CPUID_EXT2_RDTSCP | CPUID_EXT2_LM,
        .features[FEAT_8000_0001_ECX] = CPUID_EXT3_LAHF_LM | CPUID_EXT3_ABM | CPUID_EXT3_3DNOWPREFETCH,
        .features[FEAT_8000_0008_EBX] = CPUID_8000_0008_EBX_WBNOINVD,
        .features[FEAT_7_0_EBX] = CPUID_7_0_EBX_FSGSBASE | CPUID_7_0_EBX_BMI1 | CPUID_7_0_EBX_AVX2 |
                                  CPUID_7_0_EBX_SMEP | CPUID_7_0_EBX_BMI2 | CPUID_7_0_EBX_ERMS | CPUID_7_0_EBX_INVPCID |
                                  CPUID_7_0_EBX_RDSEED | CPUID_7_0_EBX_ADX | CPUID_7_0_EBX_SMAP |
                                  CPUID_7_0_EBX_CLFLUSHOPT | CPUID_7_0_EBX_CLWB | CPUID_7_0_EBX_SHA_NI,
        .features[FEAT_7_0_ECX] = CPUID_7_0_ECX_UMIP | CPUID_7_0_ECX_PKU | CPUID_7_0_ECX_GFNI | CPUID_7_0_ECX_VAES |
                                  CPUID_7_0_ECX_VPCLMULQDQ | CPUID_7_0_ECX_RDPID | CPUID_7_0_ECX_BUS_LOCK_DETECT,
        .features[FEAT_7_0_EDX] = CPUID_7_0_EDX_FSRM | CPUID_7_0_EDX_SERIALIZE | CPUID_7_0_EDX_SPEC_CTRL |
                                  CPUID_7_0_EDX_ARCH_CAPABILITIES | CPUID_7_0_EDX_SPEC_CTRL_SSBD,
        .features[FEAT_ARCH_CAPABILITIES] = MSR_ARCH_CAP_RDCL_NO | MSR_ARCH_CAP_IBRS_ALL |
                                            MSR_ARCH_CAP_SKIP_L1DFL_VMENTRY | MSR_ARCH_CAP_MDS_NO |
                                            MSR_ARCH_CAP_PSCHANGE_MC_NO | MSR_ARCH_CAP_SBDR_SSDP_NO |
                                            MSR_ARCH_CAP_FBSDP_NO | MSR_ARCH_CAP_PSDP_NO | MSR_ARCH_CAP_PBRSB_NO,
        .features[FEAT_XSAVE] = CPUID_XSAVE_XSAVEOPT | CPUID_XSAVE_XSAVEC | CPUID_XSAVE_XGETBV1 | CPUID_XSAVE_XSAVES,
        .features[FEAT_6_EAX] = CPUID_6_EAX_ARAT,
        .features[FEAT_7_1_EAX] =
            CPUID_7_1_EAX_AVX_VNNI | CPUID_7_1_EAX_CMPCCXADD | CPUID_7_1_EAX_FSRS | CPUID_7_1_EAX_AVX_IFMA,
        .features[FEAT_7_1_EDX] = CPUID_7_1_EDX_AVX_VNNI_INT8 | CPUID_7_1_EDX_AVX_NE_CONVERT,
        .features[FEAT_7_2_EDX] = CPUID_7_2_EDX_MCDT_NO,
        .features[FEAT_VMX_BASIC] = MSR_VMX_BASIC_INS_OUTS | MSR_VMX_BASIC_TRUE_CTLS,
        .features[FEAT_VMX_ENTRY_CTLS] = VMX_VM_ENTRY_LOAD_DEBUG_CONTROLS | VMX_VM_ENTRY_IA32E_MODE |
                                         VMX_VM_ENTRY_LOAD_IA32_PERF_GLOBAL_CTRL | VMX_VM_ENTRY_LOAD_IA32_PAT |
                                         VMX_VM_ENTRY_LOAD_IA32_EFER,
        .features[FEAT_VMX_EPT_VPID_CAPS] =
            MSR_VMX_EPT_EXECONLY | MSR_VMX_EPT_PAGE_WALK_LENGTH_4 | MSR_VMX_EPT_WB | MSR_VMX_EPT_2MB | MSR_VMX_EPT_1GB |
            MSR_VMX_EPT_INVEPT | MSR_VMX_EPT_AD_BITS | MSR_VMX_EPT_INVEPT_SINGLE_CONTEXT |
            MSR_VMX_EPT_INVEPT_ALL_CONTEXT | MSR_VMX_EPT_INVVPID | MSR_VMX_EPT_INVVPID_SINGLE_ADDR |
            MSR_VMX_EPT_INVVPID_SINGLE_CONTEXT | MSR_VMX_EPT_INVVPID_ALL_CONTEXT |
            MSR_VMX_EPT_INVVPID_SINGLE_CONTEXT_NOGLOBALS,
        .features[FEAT_VMX_EXIT_CTLS] = VMX_VM_EXIT_SAVE_DEBUG_CONTROLS | VMX_VM_EXIT_LOAD_IA32_PERF_GLOBAL_CTRL |
                                        VMX_VM_EXIT_ACK_INTR_ON_EXIT | VMX_VM_EXIT_SAVE_IA32_PAT |
                                        VMX_VM_EXIT_LOAD_IA32_PAT | VMX_VM_EXIT_SAVE_IA32_EFER |
                                        VMX_VM_EXIT_LOAD_IA32_EFER | VMX_VM_EXIT_SAVE_VMX_PREEMPTION_TIMER,
        .features[FEAT_VMX_MISC] = MSR_VMX_MISC_STORE_LMA | MSR_VMX_MISC_ACTIVITY_HLT | MSR_VMX_MISC_VMWRITE_VMEXIT,
        .features[FEAT_VMX_PINBASED_CTLS] = VMX_PIN_BASED_EXT_INTR_MASK | VMX_PIN_BASED_NMI_EXITING |
                                            VMX_PIN_BASED_VIRTUAL_NMIS | VMX_PIN_BASED_VMX_PREEMPTION_TIMER |
                                            VMX_PIN_BASED_POSTED_INTR,
        .features[FEAT_VMX_PROCBASED_CTLS] =
            VMX_CPU_BASED_VIRTUAL_INTR_PENDING | VMX_CPU_BASED_USE_TSC_OFFSETING | VMX_CPU_BASED_HLT_EXITING |
            VMX_CPU_BASED_INVLPG_EXITING | VMX_CPU_BASED_MWAIT_EXITING | VMX_CPU_BASED_RDPMC_EXITING |
            VMX_CPU_BASED_RDTSC_EXITING | VMX_CPU_BASED_CR3_LOAD_EXITING | VMX_CPU_BASED_CR3_STORE_EXITING |
            VMX_CPU_BASED_CR8_LOAD_EXITING | VMX_CPU_BASED_CR8_STORE_EXITING | VMX_CPU_BASED_TPR_SHADOW |
            VMX_CPU_BASED_VIRTUAL_NMI_PENDING | VMX_CPU_BASED_MOV_DR_EXITING | VMX_CPU_BASED_UNCOND_IO_EXITING |
            VMX_CPU_BASED_USE_IO_BITMAPS | VMX_CPU_BASED_MONITOR_TRAP_FLAG | VMX_CPU_BASED_USE_MSR_BITMAPS |
            VMX_CPU_BASED_MONITOR_EXITING | VMX_CPU_BASED_PAUSE_EXITING | VMX_CPU_BASED_ACTIVATE_SECONDARY_CONTROLS,
        .features[FEAT_VMX_SECONDARY_CTLS] =
            VMX_SECONDARY_EXEC_VIRTUALIZE_APIC_ACCESSES | VMX_SECONDARY_EXEC_ENABLE_EPT | VMX_SECONDARY_EXEC_DESC |
            VMX_SECONDARY_EXEC_RDTSCP | VMX_SECONDARY_EXEC_VIRTUALIZE_X2APIC_MODE | VMX_SECONDARY_EXEC_ENABLE_VPID |
            VMX_SECONDARY_EXEC_WBINVD_EXITING | VMX_SECONDARY_EXEC_UNRESTRICTED_GUEST |
            VMX_SECONDARY_EXEC_APIC_REGISTER_VIRT | VMX_SECONDARY_EXEC_VIRTUAL_INTR_DELIVERY |
            VMX_SECONDARY_EXEC_RDRAND_EXITING | VMX_SECONDARY_EXEC_ENABLE_INVPCID | VMX_SECONDARY_EXEC_ENABLE_VMFUNC |
            VMX_SECONDARY_EXEC_SHADOW_VMCS | VMX_SECONDARY_EXEC_RDSEED_EXITING | VMX_SECONDARY_EXEC_ENABLE_PML |
            VMX_SECONDARY_EXEC_XSAVES,
        .features[FEAT_VMX_VMFUNC] = MSR_VMX_VMFUNC_EPT_SWITCHING,
        .xlevel = 0x80000008,
        .model_id = "Intel Xeon Processor (SierraForest)",
        .versions =
            (X86CPUVersionDefinition[]) {
                {.version = 1},
                {.version = 2,
                 .props = (PropValue[]) {{"ss", "on"},
                                         {"tsc-adjust", "on"},
                                         {"cldemote", "on"},
                                         {"movdiri", "on"},
                                         {"movdir64b", "on"},
                                         {"gds-no", "on"},
                                         {"rfds-no", "on"},
                                         {"lam", "on"},
                                         {"intel-psfd", "on"},
                                         {"ipred-ctrl", "on"},
                                         {"rrsba-ctrl", "on"},
                                         {"bhi-ctrl", "on"},
                                         {"stepping", "3"},
                                         {/* end of list */}}},
                {.version = 3,
                 .note = "with srf-sp cache model and 0x1f leaf",
                 .cache_info = &xeon_srf_cache_info,
                 .props =
                     (PropValue[]) {
                         {"x-force-cpuid-0x1f", "on"},
                         {/* end of list */},
                     }},
                {.version = 4,
                 .note = "with cet-ss and cet-ibt",
                 .props =
                     (PropValue[]) {
                         {"cet-ss", "on"},
                         {"cet-ibt", "on"},
                         {"vmx-exit-save-cet", "on"},
                         {"vmx-entry-load-cet", "on"},
                         {/* end of list */},
                     }},
                {.version = 5,
                 .note = "with its-no",
                 .props =
                     (PropValue[]) {
                         {"its-no", "on"},
                         {/* end of list */},
                     }},
                {.version = 6,
                 .note = "with MBEC enabled",
                 .props =
                     (PropValue[]) {
                         {"vmx-mbec", "on"},
                         {/* end of list */},
                     }},
                {/* end of list */},
            },
    },
    {
        .name = "ClearwaterForest",
        .level = 0x23,
        .xlevel = 0x80000008,
        .vendor = CPUID_VENDOR_INTEL,
        .family = 6,
        .model = 221,
        .stepping = 0,
        /*
         * please keep the ascending order so that we can have a clear view of
         * bit position of each feature.
         */
        .features[FEAT_1_EDX] = CPUID_FP87 | CPUID_VME | CPUID_DE | CPUID_PSE | CPUID_TSC | CPUID_MSR | CPUID_PAE |
                                CPUID_MCE | CPUID_CX8 | CPUID_APIC | CPUID_SEP | CPUID_MTRR | CPUID_PGE | CPUID_MCA |
                                CPUID_CMOV | CPUID_PAT | CPUID_PSE36 | CPUID_CLFLUSH | CPUID_MMX | CPUID_FXSR |
                                CPUID_SSE | CPUID_SSE2 | CPUID_SS,
        .features[FEAT_1_ECX] = CPUID_EXT_SSE3 | CPUID_EXT_PCLMULQDQ | CPUID_EXT_SSSE3 | CPUID_EXT_FMA |
                                CPUID_EXT_CX16 | CPUID_EXT_PCID | CPUID_EXT_SSE41 | CPUID_EXT_SSE42 | CPUID_EXT_X2APIC |
                                CPUID_EXT_MOVBE | CPUID_EXT_POPCNT | CPUID_EXT_TSC_DEADLINE_TIMER | CPUID_EXT_AES |
                                CPUID_EXT_XSAVE | CPUID_EXT_AVX | CPUID_EXT_F16C | CPUID_EXT_RDRAND,
        .features[FEAT_8000_0001_EDX] =
            CPUID_EXT2_SYSCALL | CPUID_EXT2_NX | CPUID_EXT2_PDPE1GB | CPUID_EXT2_RDTSCP | CPUID_EXT2_LM,
        .features[FEAT_8000_0001_ECX] = CPUID_EXT3_LAHF_LM | CPUID_EXT3_ABM | CPUID_EXT3_3DNOWPREFETCH,
        .features[FEAT_8000_0008_EBX] = CPUID_8000_0008_EBX_WBNOINVD,
        .features[FEAT_7_0_EBX] = CPUID_7_0_EBX_FSGSBASE | CPUID_7_0_EBX_TSC_ADJUST | CPUID_7_0_EBX_BMI1 |
                                  CPUID_7_0_EBX_AVX2 | CPUID_7_0_EBX_SMEP | CPUID_7_0_EBX_BMI2 | CPUID_7_0_EBX_ERMS |
                                  CPUID_7_0_EBX_INVPCID | CPUID_7_0_EBX_RDSEED | CPUID_7_0_EBX_ADX |
                                  CPUID_7_0_EBX_SMAP | CPUID_7_0_EBX_CLFLUSHOPT | CPUID_7_0_EBX_CLWB |
                                  CPUID_7_0_EBX_SHA_NI,
        .features[FEAT_7_0_ECX] = CPUID_7_0_ECX_UMIP | CPUID_7_0_ECX_PKU | CPUID_7_0_ECX_GFNI | CPUID_7_0_ECX_VAES |
                                  CPUID_7_0_ECX_VPCLMULQDQ | CPUID_7_0_ECX_RDPID | CPUID_7_0_ECX_BUS_LOCK_DETECT |
                                  CPUID_7_0_ECX_CLDEMOTE | CPUID_7_0_ECX_MOVDIRI | CPUID_7_0_ECX_MOVDIR64B,
        .features[FEAT_7_0_EDX] = CPUID_7_0_EDX_FSRM | CPUID_7_0_EDX_SERIALIZE | CPUID_7_0_EDX_SPEC_CTRL |
                                  CPUID_7_0_EDX_ARCH_CAPABILITIES | CPUID_7_0_EDX_SPEC_CTRL_SSBD,
        .features[FEAT_ARCH_CAPABILITIES] =
            MSR_ARCH_CAP_RDCL_NO | MSR_ARCH_CAP_IBRS_ALL | MSR_ARCH_CAP_SKIP_L1DFL_VMENTRY | MSR_ARCH_CAP_MDS_NO |
            MSR_ARCH_CAP_PSCHANGE_MC_NO | MSR_ARCH_CAP_SBDR_SSDP_NO | MSR_ARCH_CAP_FBSDP_NO | MSR_ARCH_CAP_PSDP_NO |
            MSR_ARCH_CAP_BHI_NO | MSR_ARCH_CAP_PBRSB_NO | MSR_ARCH_CAP_GDS_NO | MSR_ARCH_CAP_RFDS_NO,
        .features[FEAT_XSAVE] = CPUID_XSAVE_XSAVEOPT | CPUID_XSAVE_XSAVEC | CPUID_XSAVE_XGETBV1 | CPUID_XSAVE_XSAVES,
        .features[FEAT_6_EAX] = CPUID_6_EAX_ARAT,
        .features[FEAT_7_1_EAX] = CPUID_7_1_EAX_SHA512 | CPUID_7_1_EAX_SM3 | CPUID_7_1_EAX_SM4 |
                                  CPUID_7_1_EAX_AVX_VNNI | CPUID_7_1_EAX_CMPCCXADD | CPUID_7_1_EAX_FSRS |
                                  CPUID_7_1_EAX_AVX_IFMA | CPUID_7_1_EAX_LAM,
        .features[FEAT_7_1_EDX] = CPUID_7_1_EDX_AVX_VNNI_INT8 | CPUID_7_1_EDX_AVX_NE_CONVERT |
                                  CPUID_7_1_EDX_AVX_VNNI_INT16 | CPUID_7_1_EDX_PREFETCHITI,
        .features[FEAT_7_2_EDX] = CPUID_7_2_EDX_PSFD | CPUID_7_2_EDX_IPRED_CTRL | CPUID_7_2_EDX_RRSBA_CTRL |
                                  CPUID_7_2_EDX_DDPD_U | CPUID_7_2_EDX_BHI_CTRL | CPUID_7_2_EDX_MCDT_NO,
        .features[FEAT_VMX_BASIC] = MSR_VMX_BASIC_INS_OUTS | MSR_VMX_BASIC_TRUE_CTLS,
        .features[FEAT_VMX_ENTRY_CTLS] = VMX_VM_ENTRY_LOAD_DEBUG_CONTROLS | VMX_VM_ENTRY_IA32E_MODE |
                                         VMX_VM_ENTRY_LOAD_IA32_PERF_GLOBAL_CTRL | VMX_VM_ENTRY_LOAD_IA32_PAT |
                                         VMX_VM_ENTRY_LOAD_IA32_EFER,
        .features[FEAT_VMX_EPT_VPID_CAPS] =
            MSR_VMX_EPT_EXECONLY | MSR_VMX_EPT_PAGE_WALK_LENGTH_4 | MSR_VMX_EPT_WB | MSR_VMX_EPT_2MB | MSR_VMX_EPT_1GB |
            MSR_VMX_EPT_INVEPT | MSR_VMX_EPT_AD_BITS | MSR_VMX_EPT_INVEPT_SINGLE_CONTEXT |
            MSR_VMX_EPT_INVEPT_ALL_CONTEXT | MSR_VMX_EPT_INVVPID | MSR_VMX_EPT_INVVPID_SINGLE_ADDR |
            MSR_VMX_EPT_INVVPID_SINGLE_CONTEXT | MSR_VMX_EPT_INVVPID_ALL_CONTEXT |
            MSR_VMX_EPT_INVVPID_SINGLE_CONTEXT_NOGLOBALS,
        .features[FEAT_VMX_EXIT_CTLS] = VMX_VM_EXIT_SAVE_DEBUG_CONTROLS | VMX_VM_EXIT_LOAD_IA32_PERF_GLOBAL_CTRL |
                                        VMX_VM_EXIT_ACK_INTR_ON_EXIT | VMX_VM_EXIT_SAVE_IA32_PAT |
                                        VMX_VM_EXIT_LOAD_IA32_PAT | VMX_VM_EXIT_SAVE_IA32_EFER |
                                        VMX_VM_EXIT_LOAD_IA32_EFER | VMX_VM_EXIT_SAVE_VMX_PREEMPTION_TIMER,
        .features[FEAT_VMX_MISC] = MSR_VMX_MISC_STORE_LMA | MSR_VMX_MISC_ACTIVITY_HLT | MSR_VMX_MISC_VMWRITE_VMEXIT,
        .features[FEAT_VMX_PINBASED_CTLS] = VMX_PIN_BASED_EXT_INTR_MASK | VMX_PIN_BASED_NMI_EXITING |
                                            VMX_PIN_BASED_VIRTUAL_NMIS | VMX_PIN_BASED_VMX_PREEMPTION_TIMER |
                                            VMX_PIN_BASED_POSTED_INTR,
        .features[FEAT_VMX_PROCBASED_CTLS] =
            VMX_CPU_BASED_VIRTUAL_INTR_PENDING | VMX_CPU_BASED_USE_TSC_OFFSETING | VMX_CPU_BASED_HLT_EXITING |
            VMX_CPU_BASED_INVLPG_EXITING | VMX_CPU_BASED_MWAIT_EXITING | VMX_CPU_BASED_RDPMC_EXITING |
            VMX_CPU_BASED_RDTSC_EXITING | VMX_CPU_BASED_CR3_LOAD_EXITING | VMX_CPU_BASED_CR3_STORE_EXITING |
            VMX_CPU_BASED_CR8_LOAD_EXITING | VMX_CPU_BASED_CR8_STORE_EXITING | VMX_CPU_BASED_TPR_SHADOW |
            VMX_CPU_BASED_VIRTUAL_NMI_PENDING | VMX_CPU_BASED_MOV_DR_EXITING | VMX_CPU_BASED_UNCOND_IO_EXITING |
            VMX_CPU_BASED_USE_IO_BITMAPS | VMX_CPU_BASED_MONITOR_TRAP_FLAG | VMX_CPU_BASED_USE_MSR_BITMAPS |
            VMX_CPU_BASED_MONITOR_EXITING | VMX_CPU_BASED_PAUSE_EXITING | VMX_CPU_BASED_ACTIVATE_SECONDARY_CONTROLS,
        .features[FEAT_VMX_SECONDARY_CTLS] =
            VMX_SECONDARY_EXEC_VIRTUALIZE_APIC_ACCESSES | VMX_SECONDARY_EXEC_ENABLE_EPT | VMX_SECONDARY_EXEC_DESC |
            VMX_SECONDARY_EXEC_RDTSCP | VMX_SECONDARY_EXEC_VIRTUALIZE_X2APIC_MODE | VMX_SECONDARY_EXEC_ENABLE_VPID |
            VMX_SECONDARY_EXEC_WBINVD_EXITING | VMX_SECONDARY_EXEC_UNRESTRICTED_GUEST |
            VMX_SECONDARY_EXEC_APIC_REGISTER_VIRT | VMX_SECONDARY_EXEC_VIRTUAL_INTR_DELIVERY |
            VMX_SECONDARY_EXEC_RDRAND_EXITING | VMX_SECONDARY_EXEC_ENABLE_INVPCID | VMX_SECONDARY_EXEC_ENABLE_VMFUNC |
            VMX_SECONDARY_EXEC_SHADOW_VMCS | VMX_SECONDARY_EXEC_RDSEED_EXITING | VMX_SECONDARY_EXEC_ENABLE_PML |
            VMX_SECONDARY_EXEC_XSAVES,
        .features[FEAT_VMX_VMFUNC] = MSR_VMX_VMFUNC_EPT_SWITCHING,
        .model_id = "Intel Xeon Processor (ClearwaterForest)",
        .versions =
            (X86CPUVersionDefinition[]) {
                {.version = 1},
                {.version = 2,
                 .note = "with cet-ss and cet-ibt",
                 .props =
                     (PropValue[]) {
                         {"cet-ss", "on"},
                         {"cet-ibt", "on"},
                         {"vmx-exit-save-cet", "on"},
                         {"vmx-entry-load-cet", "on"},
                         {/* end of list */},
                     }},
                {.version = 3,
                 .note = "with its-no, cwf-ap cache model and 0x1f leaf",
                 .cache_info = &xeon_cwf_cache_info,
                 .props =
                     (PropValue[]) {
                         {"its-no", "on"},
                         {"x-force-cpuid-0x1f", "on"},
                         {/* end of list */},
                     }},
                {.version = 4,
                 .note = "with MBEC enabled",
                 .props =
                     (PropValue[]) {
                         {"vmx-mbec", "on"},
                         {/* end of list */},
                     }},
                {/* end of list */},
            },
    },
    {
        .name = "Denverton",
        .level = 21,
        .vendor = CPUID_VENDOR_INTEL,
        .family = 6,
        .model = 95,
        .stepping = 1,
        .features[FEAT_1_EDX] = CPUID_FP87 | CPUID_VME | CPUID_DE | CPUID_PSE | CPUID_TSC | CPUID_MSR | CPUID_PAE |
                                CPUID_MCE | CPUID_CX8 | CPUID_APIC | CPUID_SEP | CPUID_MTRR | CPUID_PGE | CPUID_MCA |
                                CPUID_CMOV | CPUID_PAT | CPUID_PSE36 | CPUID_CLFLUSH | CPUID_MMX | CPUID_FXSR |
                                CPUID_SSE | CPUID_SSE2,
        .features[FEAT_1_ECX] = CPUID_EXT_SSE3 | CPUID_EXT_PCLMULQDQ | CPUID_EXT_MONITOR | CPUID_EXT_SSSE3 |
                                CPUID_EXT_CX16 | CPUID_EXT_SSE41 | CPUID_EXT_SSE42 | CPUID_EXT_X2APIC |
                                CPUID_EXT_MOVBE | CPUID_EXT_POPCNT | CPUID_EXT_TSC_DEADLINE_TIMER | CPUID_EXT_AES |
                                CPUID_EXT_XSAVE | CPUID_EXT_RDRAND,
        .features[FEAT_8000_0001_EDX] =
            CPUID_EXT2_SYSCALL | CPUID_EXT2_NX | CPUID_EXT2_PDPE1GB | CPUID_EXT2_RDTSCP | CPUID_EXT2_LM,
        .features[FEAT_8000_0001_ECX] = CPUID_EXT3_LAHF_LM | CPUID_EXT3_3DNOWPREFETCH,
        .features[FEAT_7_0_EBX] = CPUID_7_0_EBX_FSGSBASE | CPUID_7_0_EBX_SMEP | CPUID_7_0_EBX_ERMS | CPUID_7_0_EBX_MPX |
                                  CPUID_7_0_EBX_RDSEED | CPUID_7_0_EBX_SMAP | CPUID_7_0_EBX_CLFLUSHOPT |
                                  CPUID_7_0_EBX_SHA_NI,
        .features[FEAT_7_0_EDX] =
            CPUID_7_0_EDX_SPEC_CTRL | CPUID_7_0_EDX_ARCH_CAPABILITIES | CPUID_7_0_EDX_SPEC_CTRL_SSBD,
        /* XSAVES is added in version 3 */
        .features[FEAT_XSAVE] = CPUID_XSAVE_XSAVEOPT | CPUID_XSAVE_XSAVEC | CPUID_XSAVE_XGETBV1,
        .features[FEAT_6_EAX] = CPUID_6_EAX_ARAT,
        .features[FEAT_ARCH_CAPABILITIES] = MSR_ARCH_CAP_RDCL_NO | MSR_ARCH_CAP_SKIP_L1DFL_VMENTRY,
        .features[FEAT_VMX_BASIC] = MSR_VMX_BASIC_INS_OUTS | MSR_VMX_BASIC_TRUE_CTLS,
        .features[FEAT_VMX_ENTRY_CTLS] = VMX_VM_ENTRY_IA32E_MODE | VMX_VM_ENTRY_LOAD_IA32_PERF_GLOBAL_CTRL |
                                         VMX_VM_ENTRY_LOAD_IA32_PAT | VMX_VM_ENTRY_LOAD_DEBUG_CONTROLS |
                                         VMX_VM_ENTRY_LOAD_IA32_EFER,
        .features[FEAT_VMX_EPT_VPID_CAPS] =
            MSR_VMX_EPT_EXECONLY | MSR_VMX_EPT_PAGE_WALK_LENGTH_4 | MSR_VMX_EPT_WB | MSR_VMX_EPT_2MB | MSR_VMX_EPT_1GB |
            MSR_VMX_EPT_INVEPT | MSR_VMX_EPT_INVEPT_SINGLE_CONTEXT | MSR_VMX_EPT_INVEPT_ALL_CONTEXT |
            MSR_VMX_EPT_INVVPID | MSR_VMX_EPT_INVVPID_SINGLE_ADDR | MSR_VMX_EPT_INVVPID_SINGLE_CONTEXT |
            MSR_VMX_EPT_INVVPID_ALL_CONTEXT | MSR_VMX_EPT_INVVPID_SINGLE_CONTEXT_NOGLOBALS | MSR_VMX_EPT_AD_BITS,
        .features[FEAT_VMX_EXIT_CTLS] = VMX_VM_EXIT_ACK_INTR_ON_EXIT | VMX_VM_EXIT_SAVE_DEBUG_CONTROLS |
                                        VMX_VM_EXIT_LOAD_IA32_PERF_GLOBAL_CTRL | VMX_VM_EXIT_LOAD_IA32_PAT |
                                        VMX_VM_EXIT_LOAD_IA32_EFER | VMX_VM_EXIT_SAVE_IA32_PAT |
                                        VMX_VM_EXIT_SAVE_IA32_EFER | VMX_VM_EXIT_SAVE_VMX_PREEMPTION_TIMER,
        .features[FEAT_VMX_MISC] = MSR_VMX_MISC_ACTIVITY_HLT | MSR_VMX_MISC_STORE_LMA | MSR_VMX_MISC_VMWRITE_VMEXIT,
        .features[FEAT_VMX_PINBASED_CTLS] = VMX_PIN_BASED_EXT_INTR_MASK | VMX_PIN_BASED_NMI_EXITING |
                                            VMX_PIN_BASED_VIRTUAL_NMIS | VMX_PIN_BASED_VMX_PREEMPTION_TIMER |
                                            VMX_PIN_BASED_POSTED_INTR,
        .features[FEAT_VMX_PROCBASED_CTLS] =
            VMX_CPU_BASED_VIRTUAL_INTR_PENDING | VMX_CPU_BASED_USE_TSC_OFFSETING | VMX_CPU_BASED_HLT_EXITING |
            VMX_CPU_BASED_INVLPG_EXITING | VMX_CPU_BASED_MWAIT_EXITING | VMX_CPU_BASED_RDPMC_EXITING |
            VMX_CPU_BASED_RDTSC_EXITING | VMX_CPU_BASED_CR8_LOAD_EXITING | VMX_CPU_BASED_CR8_STORE_EXITING |
            VMX_CPU_BASED_TPR_SHADOW | VMX_CPU_BASED_MOV_DR_EXITING | VMX_CPU_BASED_UNCOND_IO_EXITING |
            VMX_CPU_BASED_USE_IO_BITMAPS | VMX_CPU_BASED_MONITOR_EXITING | VMX_CPU_BASED_PAUSE_EXITING |
            VMX_CPU_BASED_VIRTUAL_NMI_PENDING | VMX_CPU_BASED_USE_MSR_BITMAPS | VMX_CPU_BASED_CR3_LOAD_EXITING |
            VMX_CPU_BASED_CR3_STORE_EXITING | VMX_CPU_BASED_MONITOR_TRAP_FLAG |
            VMX_CPU_BASED_ACTIVATE_SECONDARY_CONTROLS,
        .features[FEAT_VMX_SECONDARY_CTLS] =
            VMX_SECONDARY_EXEC_VIRTUALIZE_APIC_ACCESSES | VMX_SECONDARY_EXEC_WBINVD_EXITING |
            VMX_SECONDARY_EXEC_ENABLE_EPT | VMX_SECONDARY_EXEC_DESC | VMX_SECONDARY_EXEC_RDTSCP |
            VMX_SECONDARY_EXEC_VIRTUALIZE_X2APIC_MODE | VMX_SECONDARY_EXEC_ENABLE_VPID |
            VMX_SECONDARY_EXEC_UNRESTRICTED_GUEST | VMX_SECONDARY_EXEC_APIC_REGISTER_VIRT |
            VMX_SECONDARY_EXEC_VIRTUAL_INTR_DELIVERY | VMX_SECONDARY_EXEC_RDRAND_EXITING |
            VMX_SECONDARY_EXEC_ENABLE_INVPCID | VMX_SECONDARY_EXEC_ENABLE_VMFUNC | VMX_SECONDARY_EXEC_SHADOW_VMCS |
            VMX_SECONDARY_EXEC_RDSEED_EXITING | VMX_SECONDARY_EXEC_ENABLE_PML,
        .features[FEAT_VMX_VMFUNC] = MSR_VMX_VMFUNC_EPT_SWITCHING,
        .xlevel = 0x80000008,
        .model_id = "Intel Atom Processor (Denverton)",
        .versions =
            (X86CPUVersionDefinition[]) {
                {.version = 1},
                {
                    .version = 2,
                    .note = "no MPX, no MONITOR",
                    .props =
                        (PropValue[]) {
                            {"monitor", "off"},
                            {"mpx", "off"},
                            {/* end of list */},
                        },
                },
                {
                    .version = 3,
                    .note = "XSAVES, no MPX, no MONITOR",
                    .props =
                        (PropValue[]) {
                            {"xsaves", "on"},
                            {"vmx-xsaves", "on"},
                            {/* end of list */},
                        },
                },
                {/* end of list */},
            },
    },
    {
        .name = "Snowridge",
        .level = 27,
        .vendor = CPUID_VENDOR_INTEL,
        .family = 6,
        .model = 134,
        .stepping = 1,
        .features[FEAT_1_EDX] =
            /* missing: CPUID_PN CPUID_IA64 */
        /* missing: CPUID_DTS, CPUID_HT, CPUID_TM, CPUID_PBE */
        CPUID_FP87 | CPUID_VME | CPUID_DE | CPUID_PSE | CPUID_TSC | CPUID_MSR | CPUID_PAE | CPUID_MCE | CPUID_CX8 |
        CPUID_APIC | CPUID_SEP | CPUID_MTRR | CPUID_PGE | CPUID_MCA | CPUID_CMOV | CPUID_PAT | CPUID_PSE36 |
        CPUID_CLFLUSH | CPUID_MMX | CPUID_FXSR | CPUID_SSE | CPUID_SSE2,
        .features[FEAT_1_ECX] = CPUID_EXT_SSE3 | CPUID_EXT_PCLMULQDQ | CPUID_EXT_MONITOR | CPUID_EXT_SSSE3 |
                                CPUID_EXT_CX16 | CPUID_EXT_SSE41 | CPUID_EXT_SSE42 | CPUID_EXT_X2APIC |
                                CPUID_EXT_MOVBE | CPUID_EXT_POPCNT | CPUID_EXT_TSC_DEADLINE_TIMER | CPUID_EXT_AES |
                                CPUID_EXT_XSAVE | CPUID_EXT_RDRAND,
        .features[FEAT_8000_0001_EDX] =
            CPUID_EXT2_SYSCALL | CPUID_EXT2_NX | CPUID_EXT2_PDPE1GB | CPUID_EXT2_RDTSCP | CPUID_EXT2_LM,
        .features[FEAT_8000_0001_ECX] = CPUID_EXT3_LAHF_LM | CPUID_EXT3_3DNOWPREFETCH,
        .features[FEAT_7_0_EBX] = CPUID_7_0_EBX_FSGSBASE | CPUID_7_0_EBX_SMEP | CPUID_7_0_EBX_ERMS |
                                  CPUID_7_0_EBX_MPX | /* missing bits 13, 15 */
                                  CPUID_7_0_EBX_RDSEED | CPUID_7_0_EBX_SMAP | CPUID_7_0_EBX_CLFLUSHOPT |
                                  CPUID_7_0_EBX_CLWB | CPUID_7_0_EBX_SHA_NI,
        .features[FEAT_7_0_ECX] = CPUID_7_0_ECX_UMIP |
                                  /* missing bit 5 */
                                  CPUID_7_0_ECX_GFNI | CPUID_7_0_ECX_MOVDIRI | CPUID_7_0_ECX_CLDEMOTE |
                                  CPUID_7_0_ECX_MOVDIR64B,
        .features[FEAT_7_0_EDX] = CPUID_7_0_EDX_SPEC_CTRL | CPUID_7_0_EDX_ARCH_CAPABILITIES |
                                  CPUID_7_0_EDX_SPEC_CTRL_SSBD | CPUID_7_0_EDX_CORE_CAPABILITY,
        .features[FEAT_CORE_CAPABILITY] = MSR_CORE_CAP_SPLIT_LOCK_DETECT,
        /* XSAVES is added in version 3 */
        .features[FEAT_XSAVE] = CPUID_XSAVE_XSAVEOPT | CPUID_XSAVE_XSAVEC | CPUID_XSAVE_XGETBV1,
        .features[FEAT_6_EAX] = CPUID_6_EAX_ARAT,
        .features[FEAT_VMX_BASIC] = MSR_VMX_BASIC_INS_OUTS | MSR_VMX_BASIC_TRUE_CTLS,
        .features[FEAT_VMX_ENTRY_CTLS] = VMX_VM_ENTRY_IA32E_MODE | VMX_VM_ENTRY_LOAD_IA32_PERF_GLOBAL_CTRL |
                                         VMX_VM_ENTRY_LOAD_IA32_PAT | VMX_VM_ENTRY_LOAD_DEBUG_CONTROLS |
                                         VMX_VM_ENTRY_LOAD_IA32_EFER,
        .features[FEAT_VMX_EPT_VPID_CAPS] =
            MSR_VMX_EPT_EXECONLY | MSR_VMX_EPT_PAGE_WALK_LENGTH_4 | MSR_VMX_EPT_WB | MSR_VMX_EPT_2MB | MSR_VMX_EPT_1GB |
            MSR_VMX_EPT_INVEPT | MSR_VMX_EPT_INVEPT_SINGLE_CONTEXT | MSR_VMX_EPT_INVEPT_ALL_CONTEXT |
            MSR_VMX_EPT_INVVPID | MSR_VMX_EPT_INVVPID_SINGLE_ADDR | MSR_VMX_EPT_INVVPID_SINGLE_CONTEXT |
            MSR_VMX_EPT_INVVPID_ALL_CONTEXT | MSR_VMX_EPT_INVVPID_SINGLE_CONTEXT_NOGLOBALS | MSR_VMX_EPT_AD_BITS,
        .features[FEAT_VMX_EXIT_CTLS] = VMX_VM_EXIT_ACK_INTR_ON_EXIT | VMX_VM_EXIT_SAVE_DEBUG_CONTROLS |
                                        VMX_VM_EXIT_LOAD_IA32_PERF_GLOBAL_CTRL | VMX_VM_EXIT_LOAD_IA32_PAT |
                                        VMX_VM_EXIT_LOAD_IA32_EFER | VMX_VM_EXIT_SAVE_IA32_PAT |
                                        VMX_VM_EXIT_SAVE_IA32_EFER | VMX_VM_EXIT_SAVE_VMX_PREEMPTION_TIMER,
        .features[FEAT_VMX_MISC] = MSR_VMX_MISC_ACTIVITY_HLT | MSR_VMX_MISC_STORE_LMA | MSR_VMX_MISC_VMWRITE_VMEXIT,
        .features[FEAT_VMX_PINBASED_CTLS] = VMX_PIN_BASED_EXT_INTR_MASK | VMX_PIN_BASED_NMI_EXITING |
                                            VMX_PIN_BASED_VIRTUAL_NMIS | VMX_PIN_BASED_VMX_PREEMPTION_TIMER |
                                            VMX_PIN_BASED_POSTED_INTR,
        .features[FEAT_VMX_PROCBASED_CTLS] =
            VMX_CPU_BASED_VIRTUAL_INTR_PENDING | VMX_CPU_BASED_USE_TSC_OFFSETING | VMX_CPU_BASED_HLT_EXITING |
            VMX_CPU_BASED_INVLPG_EXITING | VMX_CPU_BASED_MWAIT_EXITING | VMX_CPU_BASED_RDPMC_EXITING |
            VMX_CPU_BASED_RDTSC_EXITING | VMX_CPU_BASED_CR8_LOAD_EXITING | VMX_CPU_BASED_CR8_STORE_EXITING |
            VMX_CPU_BASED_TPR_SHADOW | VMX_CPU_BASED_MOV_DR_EXITING | VMX_CPU_BASED_UNCOND_IO_EXITING |
            VMX_CPU_BASED_USE_IO_BITMAPS | VMX_CPU_BASED_MONITOR_EXITING | VMX_CPU_BASED_PAUSE_EXITING |
            VMX_CPU_BASED_VIRTUAL_NMI_PENDING | VMX_CPU_BASED_USE_MSR_BITMAPS | VMX_CPU_BASED_CR3_LOAD_EXITING |
            VMX_CPU_BASED_CR3_STORE_EXITING | VMX_CPU_BASED_MONITOR_TRAP_FLAG |
            VMX_CPU_BASED_ACTIVATE_SECONDARY_CONTROLS,
        .features[FEAT_VMX_SECONDARY_CTLS] =
            VMX_SECONDARY_EXEC_VIRTUALIZE_APIC_ACCESSES | VMX_SECONDARY_EXEC_WBINVD_EXITING |
            VMX_SECONDARY_EXEC_ENABLE_EPT | VMX_SECONDARY_EXEC_DESC | VMX_SECONDARY_EXEC_RDTSCP |
            VMX_SECONDARY_EXEC_VIRTUALIZE_X2APIC_MODE | VMX_SECONDARY_EXEC_ENABLE_VPID |
            VMX_SECONDARY_EXEC_UNRESTRICTED_GUEST | VMX_SECONDARY_EXEC_APIC_REGISTER_VIRT |
            VMX_SECONDARY_EXEC_VIRTUAL_INTR_DELIVERY | VMX_SECONDARY_EXEC_RDRAND_EXITING |
            VMX_SECONDARY_EXEC_ENABLE_INVPCID | VMX_SECONDARY_EXEC_ENABLE_VMFUNC | VMX_SECONDARY_EXEC_SHADOW_VMCS |
            VMX_SECONDARY_EXEC_RDSEED_EXITING | VMX_SECONDARY_EXEC_ENABLE_PML,
        .features[FEAT_VMX_VMFUNC] = MSR_VMX_VMFUNC_EPT_SWITCHING,
        .xlevel = 0x80000008,
        .model_id = "Intel Atom Processor (SnowRidge)",
        .versions =
            (X86CPUVersionDefinition[]) {
                {.version = 1},
                {
                    .version = 2,
                    .props =
                        (PropValue[]) {
                            {"mpx", "off"},
                            {"model-id", "Intel Atom Processor (Snowridge, no MPX)"},
                            {/* end of list */},
                        },
                },
                {
                    .version = 3,
                    .note = "XSAVES, no MPX",
                    .props =
                        (PropValue[]) {
                            {"xsaves", "on"},
                            {"vmx-xsaves", "on"},
                            {/* end of list */},
                        },
                },
                {
                    .version = 4,
                    .note = "no split lock detect, no core-capability",
                    .props =
                        (PropValue[]) {
                            {"split-lock-detect", "off"},
                            {"core-capability", "off"},
                            {/* end of list */},
                        },
                },
                {/* end of list */},
            },
    },
    {
        .name = "KnightsMill",
        .level = 0xd,
        .vendor = CPUID_VENDOR_INTEL,
        .family = 6,
        .model = 133,
        .stepping = 0,
        .features[FEAT_1_EDX] = CPUID_VME | CPUID_SS | CPUID_SSE2 | CPUID_SSE | CPUID_FXSR | CPUID_MMX | CPUID_CLFLUSH |
                                CPUID_PSE36 | CPUID_PAT | CPUID_CMOV | CPUID_MCA | CPUID_PGE | CPUID_MTRR | CPUID_SEP |
                                CPUID_APIC | CPUID_CX8 | CPUID_MCE | CPUID_PAE | CPUID_MSR | CPUID_TSC | CPUID_PSE |
                                CPUID_DE | CPUID_FP87,
        .features[FEAT_1_ECX] = CPUID_EXT_AVX | CPUID_EXT_XSAVE | CPUID_EXT_AES | CPUID_EXT_POPCNT | CPUID_EXT_X2APIC |
                                CPUID_EXT_SSE42 | CPUID_EXT_SSE41 | CPUID_EXT_CX16 | CPUID_EXT_SSSE3 |
                                CPUID_EXT_PCLMULQDQ | CPUID_EXT_SSE3 | CPUID_EXT_TSC_DEADLINE_TIMER | CPUID_EXT_FMA |
                                CPUID_EXT_MOVBE | CPUID_EXT_F16C | CPUID_EXT_RDRAND,
        .features[FEAT_8000_0001_EDX] =
            CPUID_EXT2_LM | CPUID_EXT2_PDPE1GB | CPUID_EXT2_RDTSCP | CPUID_EXT2_NX | CPUID_EXT2_SYSCALL,
        .features[FEAT_8000_0001_ECX] = CPUID_EXT3_ABM | CPUID_EXT3_LAHF_LM | CPUID_EXT3_3DNOWPREFETCH,
        .features[FEAT_7_0_EBX] = CPUID_7_0_EBX_FSGSBASE | CPUID_7_0_EBX_BMI1 | CPUID_7_0_EBX_AVX2 |
                                  CPUID_7_0_EBX_SMEP | CPUID_7_0_EBX_BMI2 | CPUID_7_0_EBX_ERMS | CPUID_7_0_EBX_RDSEED |
                                  CPUID_7_0_EBX_ADX | CPUID_7_0_EBX_AVX512F | CPUID_7_0_EBX_AVX512CD |
                                  CPUID_7_0_EBX_AVX512PF | CPUID_7_0_EBX_AVX512ER,
        .features[FEAT_7_0_ECX] = CPUID_7_0_ECX_AVX512_VPOPCNTDQ,
        .features[FEAT_7_0_EDX] = CPUID_7_0_EDX_AVX512_4VNNIW | CPUID_7_0_EDX_AVX512_4FMAPS,
        .features[FEAT_XSAVE] = CPUID_XSAVE_XSAVEOPT,
        .features[FEAT_6_EAX] = CPUID_6_EAX_ARAT,
        .xlevel = 0x80000008,
        .model_id = "Intel Xeon Phi Processor (Knights Mill)",
    },
    {
        .name = "Opteron_G1",
        .level = 5,
        .vendor = CPUID_VENDOR_AMD,
        .family = 15,
        .model = 6,
        .stepping = 1,
        .features[FEAT_1_EDX] = CPUID_VME | CPUID_SSE2 | CPUID_SSE | CPUID_FXSR | CPUID_MMX | CPUID_CLFLUSH |
                                CPUID_PSE36 | CPUID_PAT | CPUID_CMOV | CPUID_MCA | CPUID_PGE | CPUID_MTRR | CPUID_SEP |
                                CPUID_APIC | CPUID_CX8 | CPUID_MCE | CPUID_PAE | CPUID_MSR | CPUID_TSC | CPUID_PSE |
                                CPUID_DE | CPUID_FP87,
        .features[FEAT_1_ECX] = CPUID_EXT_SSE3,
        .features[FEAT_8000_0001_EDX] = CPUID_EXT2_LM | CPUID_EXT2_NX | CPUID_EXT2_SYSCALL,
        .xlevel = 0x80000008,
        .model_id = "AMD Opteron 240 (Gen 1 Class Opteron)",
    },
    {
        .name = "Opteron_G2",
        .level = 5,
        .vendor = CPUID_VENDOR_AMD,
        .family = 15,
        .model = 6,
        .stepping = 1,
        .features[FEAT_1_EDX] = CPUID_VME | CPUID_SSE2 | CPUID_SSE | CPUID_FXSR | CPUID_MMX | CPUID_CLFLUSH |
                                CPUID_PSE36 | CPUID_PAT | CPUID_CMOV | CPUID_MCA | CPUID_PGE | CPUID_MTRR | CPUID_SEP |
                                CPUID_APIC | CPUID_CX8 | CPUID_MCE | CPUID_PAE | CPUID_MSR | CPUID_TSC | CPUID_PSE |
                                CPUID_DE | CPUID_FP87,
        .features[FEAT_1_ECX] = CPUID_EXT_CX16 | CPUID_EXT_SSE3,
        .features[FEAT_8000_0001_EDX] = CPUID_EXT2_LM | CPUID_EXT2_NX | CPUID_EXT2_SYSCALL,
        .features[FEAT_8000_0001_ECX] = CPUID_EXT3_SVM | CPUID_EXT3_LAHF_LM,
        .xlevel = 0x80000008,
        .model_id = "AMD Opteron 22xx (Gen 2 Class Opteron)",
    },
    {
        .name = "Opteron_G3",
        .level = 5,
        .vendor = CPUID_VENDOR_AMD,
        .family = 16,
        .model = 2,
        .stepping = 3,
        .features[FEAT_1_EDX] = CPUID_VME | CPUID_SSE2 | CPUID_SSE | CPUID_FXSR | CPUID_MMX | CPUID_CLFLUSH |
                                CPUID_PSE36 | CPUID_PAT | CPUID_CMOV | CPUID_MCA | CPUID_PGE | CPUID_MTRR | CPUID_SEP |
                                CPUID_APIC | CPUID_CX8 | CPUID_MCE | CPUID_PAE | CPUID_MSR | CPUID_TSC | CPUID_PSE |
                                CPUID_DE | CPUID_FP87,
        .features[FEAT_1_ECX] = CPUID_EXT_POPCNT | CPUID_EXT_CX16 | CPUID_EXT_MONITOR | CPUID_EXT_SSE3,
        .features[FEAT_8000_0001_EDX] = CPUID_EXT2_LM | CPUID_EXT2_NX | CPUID_EXT2_SYSCALL | CPUID_EXT2_RDTSCP,
        .features[FEAT_8000_0001_ECX] =
            CPUID_EXT3_MISALIGNSSE | CPUID_EXT3_SSE4A | CPUID_EXT3_ABM | CPUID_EXT3_SVM | CPUID_EXT3_LAHF_LM,
        .xlevel = 0x80000008,
        .model_id = "AMD Opteron 23xx (Gen 3 Class Opteron)",
    },
    {
        .name = "Opteron_G4",
        .level = 0xd,
        .vendor = CPUID_VENDOR_AMD,
        .family = 21,
        .model = 1,
        .stepping = 2,
        .features[FEAT_1_EDX] = CPUID_VME | CPUID_SSE2 | CPUID_SSE | CPUID_FXSR | CPUID_MMX | CPUID_CLFLUSH |
                                CPUID_PSE36 | CPUID_PAT | CPUID_CMOV | CPUID_MCA | CPUID_PGE | CPUID_MTRR | CPUID_SEP |
                                CPUID_APIC | CPUID_CX8 | CPUID_MCE | CPUID_PAE | CPUID_MSR | CPUID_TSC | CPUID_PSE |
                                CPUID_DE | CPUID_FP87,
        .features[FEAT_1_ECX] = CPUID_EXT_AVX | CPUID_EXT_XSAVE | CPUID_EXT_AES | CPUID_EXT_POPCNT | CPUID_EXT_SSE42 |
                                CPUID_EXT_SSE41 | CPUID_EXT_CX16 | CPUID_EXT_SSSE3 | CPUID_EXT_PCLMULQDQ |
                                CPUID_EXT_SSE3,
        .features[FEAT_8000_0001_EDX] =
            CPUID_EXT2_LM | CPUID_EXT2_PDPE1GB | CPUID_EXT2_NX | CPUID_EXT2_SYSCALL | CPUID_EXT2_RDTSCP,
        .features[FEAT_8000_0001_ECX] = CPUID_EXT3_FMA4 | CPUID_EXT3_XOP | CPUID_EXT3_3DNOWPREFETCH |
                                        CPUID_EXT3_MISALIGNSSE | CPUID_EXT3_SSE4A | CPUID_EXT3_ABM | CPUID_EXT3_SVM |
                                        CPUID_EXT3_LAHF_LM,
        .features[FEAT_SVM] = CPUID_SVM_NPT | CPUID_SVM_NRIPSAVE,
        /* no xsaveopt! */
        .xlevel = 0x8000001A,
        .model_id = "AMD Opteron 62xx class CPU",
    },
    {
        .name = "Opteron_G5",
        .level = 0xd,
        .vendor = CPUID_VENDOR_AMD,
        .family = 21,
        .model = 2,
        .stepping = 0,
        .features[FEAT_1_EDX] = CPUID_VME | CPUID_SSE2 | CPUID_SSE | CPUID_FXSR | CPUID_MMX | CPUID_CLFLUSH |
                                CPUID_PSE36 | CPUID_PAT | CPUID_CMOV | CPUID_MCA | CPUID_PGE | CPUID_MTRR | CPUID_SEP |
                                CPUID_APIC | CPUID_CX8 | CPUID_MCE | CPUID_PAE | CPUID_MSR | CPUID_TSC | CPUID_PSE |
                                CPUID_DE | CPUID_FP87,
        .features[FEAT_1_ECX] = CPUID_EXT_F16C | CPUID_EXT_AVX | CPUID_EXT_XSAVE | CPUID_EXT_AES | CPUID_EXT_POPCNT |
                                CPUID_EXT_SSE42 | CPUID_EXT_SSE41 | CPUID_EXT_CX16 | CPUID_EXT_FMA | CPUID_EXT_SSSE3 |
                                CPUID_EXT_PCLMULQDQ | CPUID_EXT_SSE3,
        .features[FEAT_8000_0001_EDX] =
            CPUID_EXT2_LM | CPUID_EXT2_PDPE1GB | CPUID_EXT2_NX | CPUID_EXT2_SYSCALL | CPUID_EXT2_RDTSCP,
        .features[FEAT_8000_0001_ECX] = CPUID_EXT3_TBM | CPUID_EXT3_FMA4 | CPUID_EXT3_XOP | CPUID_EXT3_3DNOWPREFETCH |
                                        CPUID_EXT3_MISALIGNSSE | CPUID_EXT3_SSE4A | CPUID_EXT3_ABM | CPUID_EXT3_SVM |
                                        CPUID_EXT3_LAHF_LM,
        .features[FEAT_SVM] = CPUID_SVM_NPT | CPUID_SVM_NRIPSAVE,
        /* no xsaveopt! */
        .xlevel = 0x8000001A,
        .model_id = "AMD Opteron 63xx class CPU",
    },
    {.name = "EPYC",
     .level = 0xd,
     .vendor = CPUID_VENDOR_AMD,
     .family = 23,
     .model = 1,
     .stepping = 2,
     .features[FEAT_1_EDX] = CPUID_SSE2 | CPUID_SSE | CPUID_FXSR | CPUID_MMX | CPUID_CLFLUSH | CPUID_PSE36 | CPUID_PAT |
                             CPUID_CMOV | CPUID_MCA | CPUID_PGE | CPUID_MTRR | CPUID_SEP | CPUID_APIC | CPUID_CX8 |
                             CPUID_MCE | CPUID_PAE | CPUID_MSR | CPUID_TSC | CPUID_PSE | CPUID_DE | CPUID_VME |
                             CPUID_FP87,
     .features[FEAT_1_ECX] = CPUID_EXT_RDRAND | CPUID_EXT_F16C | CPUID_EXT_AVX | CPUID_EXT_XSAVE | CPUID_EXT_AES |
                             CPUID_EXT_POPCNT | CPUID_EXT_MOVBE | CPUID_EXT_SSE42 | CPUID_EXT_SSE41 | CPUID_EXT_CX16 |
                             CPUID_EXT_FMA | CPUID_EXT_SSSE3 | CPUID_EXT_MONITOR | CPUID_EXT_PCLMULQDQ | CPUID_EXT_SSE3,
     .features[FEAT_8000_0001_EDX] = CPUID_EXT2_LM | CPUID_EXT2_RDTSCP | CPUID_EXT2_PDPE1GB | CPUID_EXT2_FFXSR |
                                     CPUID_EXT2_MMXEXT | CPUID_EXT2_NX | CPUID_EXT2_SYSCALL,
     .features[FEAT_8000_0001_ECX] = CPUID_EXT3_OSVW | CPUID_EXT3_3DNOWPREFETCH | CPUID_EXT3_MISALIGNSSE |
                                     CPUID_EXT3_SSE4A | CPUID_EXT3_ABM | CPUID_EXT3_CR8LEG | CPUID_EXT3_SVM |
                                     CPUID_EXT3_LAHF_LM | CPUID_EXT3_TOPOEXT,
     .features[FEAT_7_0_EBX] = CPUID_7_0_EBX_FSGSBASE | CPUID_7_0_EBX_BMI1 | CPUID_7_0_EBX_AVX2 | CPUID_7_0_EBX_SMEP |
                               CPUID_7_0_EBX_BMI2 | CPUID_7_0_EBX_RDSEED | CPUID_7_0_EBX_ADX | CPUID_7_0_EBX_SMAP |
                               CPUID_7_0_EBX_CLFLUSHOPT | CPUID_7_0_EBX_SHA_NI,
     .features[FEAT_XSAVE] = CPUID_XSAVE_XSAVEOPT | CPUID_XSAVE_XSAVEC | CPUID_XSAVE_XGETBV1,
     .features[FEAT_6_EAX] = CPUID_6_EAX_ARAT,
     .features[FEAT_SVM] = CPUID_SVM_NPT | CPUID_SVM_NRIPSAVE,
     .xlevel = 0x8000001E,
     .model_id = "AMD EPYC Processor",
     .cache_info = &epyc_cache_info,
     .versions =
         (X86CPUVersionDefinition[]) {
             {.version = 1},
             {.version = 2,
              .alias = "EPYC-IBPB",
              .props =
                  (PropValue[]) {{"ibpb", "on"}, {"model-id", "AMD EPYC Processor (with IBPB)"}, {/* end of list */}}},
             {.version = 3,
              .props = (PropValue[]) {{"ibpb", "on"},
                                      {"perfctr-core", "on"},
                                      {"clzero", "on"},
                                      {"xsaveerptr", "on"},
                                      {"xsaves", "on"},
                                      {"model-id", "AMD EPYC Processor"},
                                      {/* end of list */}}},
             {.version = 4,
              .props = (PropValue[]) {{"model-id", "AMD EPYC-v4 Processor"}, {/* end of list */}},
              .cache_info = &epyc_v4_cache_info},
             {.version = 5,
              .props = (PropValue[]) {{"overflow-recov", "on"},
                                      {"succor", "on"},
                                      {"lbrv", "on"},
                                      {"tsc-scale", "on"},
                                      {"vmcb-clean", "on"},
                                      {"flushbyasid", "on"},
                                      {"pause-filter", "on"},
                                      {"pfthreshold", "on"},
                                      {"v-vmsave-vmload", "on"},
                                      {"vgif", "on"},
                                      {"model-id", "AMD EPYC-v5 Processor"},
                                      {/* end of list */}},
              .cache_info = &epyc_v5_cache_info},
             {/* end of list */}}},
    {.name = "Dhyana",
     .level = 0xd,
     .vendor = CPUID_VENDOR_HYGON,
     .family = 24,
     .model = 0,
     .stepping = 1,
     .features[FEAT_1_EDX] = CPUID_SSE2 | CPUID_SSE | CPUID_FXSR | CPUID_MMX | CPUID_CLFLUSH | CPUID_PSE36 | CPUID_PAT |
                             CPUID_CMOV | CPUID_MCA | CPUID_PGE | CPUID_MTRR | CPUID_SEP | CPUID_APIC | CPUID_CX8 |
                             CPUID_MCE | CPUID_PAE | CPUID_MSR | CPUID_TSC | CPUID_PSE | CPUID_DE | CPUID_VME |
                             CPUID_FP87,
     .features[FEAT_1_ECX] = CPUID_EXT_RDRAND | CPUID_EXT_F16C | CPUID_EXT_AVX | CPUID_EXT_XSAVE | CPUID_EXT_POPCNT |
                             CPUID_EXT_MOVBE | CPUID_EXT_SSE42 | CPUID_EXT_SSE41 | CPUID_EXT_CX16 | CPUID_EXT_FMA |
                             CPUID_EXT_SSSE3 | CPUID_EXT_MONITOR | CPUID_EXT_SSE3,
     .features[FEAT_8000_0001_EDX] = CPUID_EXT2_LM | CPUID_EXT2_RDTSCP | CPUID_EXT2_PDPE1GB | CPUID_EXT2_FFXSR |
                                     CPUID_EXT2_MMXEXT | CPUID_EXT2_NX | CPUID_EXT2_SYSCALL,
     .features[FEAT_8000_0001_ECX] = CPUID_EXT3_OSVW | CPUID_EXT3_3DNOWPREFETCH | CPUID_EXT3_MISALIGNSSE |
                                     CPUID_EXT3_SSE4A | CPUID_EXT3_ABM | CPUID_EXT3_CR8LEG | CPUID_EXT3_SVM |
                                     CPUID_EXT3_LAHF_LM | CPUID_EXT3_TOPOEXT,
     .features[FEAT_8000_0008_EBX] = CPUID_8000_0008_EBX_IBPB,
     .features[FEAT_7_0_EBX] = CPUID_7_0_EBX_FSGSBASE | CPUID_7_0_EBX_BMI1 | CPUID_7_0_EBX_AVX2 | CPUID_7_0_EBX_SMEP |
                               CPUID_7_0_EBX_BMI2 | CPUID_7_0_EBX_RDSEED | CPUID_7_0_EBX_ADX | CPUID_7_0_EBX_SMAP |
                               CPUID_7_0_EBX_CLFLUSHOPT,
     /* XSAVES is added in version 2 */
     .features[FEAT_XSAVE] = CPUID_XSAVE_XSAVEOPT | CPUID_XSAVE_XSAVEC | CPUID_XSAVE_XGETBV1,
     .features[FEAT_6_EAX] = CPUID_6_EAX_ARAT,
     .features[FEAT_SVM] = CPUID_SVM_NPT | CPUID_SVM_NRIPSAVE,
     .xlevel = 0x8000001E,
     .model_id = "Hygon Dhyana Processor",
     .cache_info = &epyc_cache_info,
     .versions = (X86CPUVersionDefinition[]) {{.version = 1},
                                              {
                                                  .version = 2,
                                                  .note = "XSAVES",
                                                  .props = (PropValue[]) {{"xsaves", "on"}, {/* end of list */}},
                                              },
                                              {/* end of list */}}},
    {.name = "EPYC-Rome",
     .level = 0xd,
     .vendor = CPUID_VENDOR_AMD,
     .family = 23,
     .model = 49,
     .stepping = 0,
     .features[FEAT_1_EDX] = CPUID_SSE2 | CPUID_SSE | CPUID_FXSR | CPUID_MMX | CPUID_CLFLUSH | CPUID_PSE36 | CPUID_PAT |
                             CPUID_CMOV | CPUID_MCA | CPUID_PGE | CPUID_MTRR | CPUID_SEP | CPUID_APIC | CPUID_CX8 |
                             CPUID_MCE | CPUID_PAE | CPUID_MSR | CPUID_TSC | CPUID_PSE | CPUID_DE | CPUID_VME |
                             CPUID_FP87,
     .features[FEAT_1_ECX] = CPUID_EXT_RDRAND | CPUID_EXT_F16C | CPUID_EXT_AVX | CPUID_EXT_XSAVE | CPUID_EXT_AES |
                             CPUID_EXT_POPCNT | CPUID_EXT_MOVBE | CPUID_EXT_SSE42 | CPUID_EXT_SSE41 | CPUID_EXT_CX16 |
                             CPUID_EXT_FMA | CPUID_EXT_SSSE3 | CPUID_EXT_MONITOR | CPUID_EXT_PCLMULQDQ | CPUID_EXT_SSE3,
     .features[FEAT_8000_0001_EDX] = CPUID_EXT2_LM | CPUID_EXT2_RDTSCP | CPUID_EXT2_PDPE1GB | CPUID_EXT2_FFXSR |
                                     CPUID_EXT2_MMXEXT | CPUID_EXT2_NX | CPUID_EXT2_SYSCALL,
     .features[FEAT_8000_0001_ECX] = CPUID_EXT3_OSVW | CPUID_EXT3_3DNOWPREFETCH | CPUID_EXT3_MISALIGNSSE |
                                     CPUID_EXT3_SSE4A | CPUID_EXT3_ABM | CPUID_EXT3_CR8LEG | CPUID_EXT3_SVM |
                                     CPUID_EXT3_LAHF_LM | CPUID_EXT3_TOPOEXT | CPUID_EXT3_PERFCORE,
     .features[FEAT_8000_0008_EBX] = CPUID_8000_0008_EBX_CLZERO | CPUID_8000_0008_EBX_XSAVEERPTR |
                                     CPUID_8000_0008_EBX_WBNOINVD | CPUID_8000_0008_EBX_IBPB |
                                     CPUID_8000_0008_EBX_STIBP,
     .features[FEAT_7_0_EBX] = CPUID_7_0_EBX_FSGSBASE | CPUID_7_0_EBX_BMI1 | CPUID_7_0_EBX_AVX2 | CPUID_7_0_EBX_SMEP |
                               CPUID_7_0_EBX_BMI2 | CPUID_7_0_EBX_RDSEED | CPUID_7_0_EBX_ADX | CPUID_7_0_EBX_SMAP |
                               CPUID_7_0_EBX_CLFLUSHOPT | CPUID_7_0_EBX_SHA_NI | CPUID_7_0_EBX_CLWB,
     .features[FEAT_7_0_ECX] = CPUID_7_0_ECX_UMIP | CPUID_7_0_ECX_RDPID,
     .features[FEAT_XSAVE] = CPUID_XSAVE_XSAVEOPT | CPUID_XSAVE_XSAVEC | CPUID_XSAVE_XGETBV1 | CPUID_XSAVE_XSAVES,
     .features[FEAT_6_EAX] = CPUID_6_EAX_ARAT,
     .features[FEAT_SVM] = CPUID_SVM_NPT | CPUID_SVM_NRIPSAVE,
     .xlevel = 0x8000001E,
     .model_id = "AMD EPYC-Rome Processor",
     .cache_info = &epyc_rome_cache_info,
     .versions =
         (X86CPUVersionDefinition[]) {
             {.version = 1},
             {.version = 2, .props = (PropValue[]) {{"ibrs", "on"}, {"amd-ssbd", "on"}, {/* end of list */}}},
             {.version = 3,
              .props = (PropValue[]) {{"model-id", "AMD EPYC-Rome-v3 Processor"}, {/* end of list */}},
              .cache_info = &epyc_rome_v3_cache_info},
             {
                 .version = 4,
                 .props =
                     (PropValue[]) {/* Erratum 1386 */
                                    {"model-id", "AMD EPYC-Rome-v4 Processor (no XSAVES)"},
                                    {"xsaves", "off"},
                                    {/* end of list */}},
             },
             {.version = 5,
              .props = (PropValue[]) {{"overflow-recov", "on"},
                                      {"succor", "on"},
                                      {"lbrv", "on"},
                                      {"tsc-scale", "on"},
                                      {"vmcb-clean", "on"},
                                      {"flushbyasid", "on"},
                                      {"pause-filter", "on"},
                                      {"pfthreshold", "on"},
                                      {"v-vmsave-vmload", "on"},
                                      {"vgif", "on"},
                                      {"model-id", "AMD EPYC-Rome-v5 Processor"},
                                      {/* end of list */}},
              .cache_info = &epyc_rome_v5_cache_info},
             {/* end of list */}}},
    {.name = "EPYC-Milan",
     .level = 0xd,
     .vendor = CPUID_VENDOR_AMD,
     .family = 25,
     .model = 1,
     .stepping = 1,
     .features[FEAT_1_EDX] = CPUID_SSE2 | CPUID_SSE | CPUID_FXSR | CPUID_MMX | CPUID_CLFLUSH | CPUID_PSE36 | CPUID_PAT |
                             CPUID_CMOV | CPUID_MCA | CPUID_PGE | CPUID_MTRR | CPUID_SEP | CPUID_APIC | CPUID_CX8 |
                             CPUID_MCE | CPUID_PAE | CPUID_MSR | CPUID_TSC | CPUID_PSE | CPUID_DE | CPUID_VME |
                             CPUID_FP87,
     .features[FEAT_1_ECX] = CPUID_EXT_RDRAND | CPUID_EXT_F16C | CPUID_EXT_AVX | CPUID_EXT_XSAVE | CPUID_EXT_AES |
                             CPUID_EXT_POPCNT | CPUID_EXT_MOVBE | CPUID_EXT_SSE42 | CPUID_EXT_SSE41 | CPUID_EXT_CX16 |
                             CPUID_EXT_FMA | CPUID_EXT_SSSE3 | CPUID_EXT_MONITOR | CPUID_EXT_PCLMULQDQ |
                             CPUID_EXT_SSE3 | CPUID_EXT_PCID,
     .features[FEAT_8000_0001_EDX] = CPUID_EXT2_LM | CPUID_EXT2_RDTSCP | CPUID_EXT2_PDPE1GB | CPUID_EXT2_FFXSR |
                                     CPUID_EXT2_MMXEXT | CPUID_EXT2_NX | CPUID_EXT2_SYSCALL,
     .features[FEAT_8000_0001_ECX] = CPUID_EXT3_OSVW | CPUID_EXT3_3DNOWPREFETCH | CPUID_EXT3_MISALIGNSSE |
                                     CPUID_EXT3_SSE4A | CPUID_EXT3_ABM | CPUID_EXT3_CR8LEG | CPUID_EXT3_SVM |
                                     CPUID_EXT3_LAHF_LM | CPUID_EXT3_TOPOEXT | CPUID_EXT3_PERFCORE,
     .features[FEAT_8000_0008_EBX] =
         CPUID_8000_0008_EBX_CLZERO | CPUID_8000_0008_EBX_XSAVEERPTR | CPUID_8000_0008_EBX_WBNOINVD |
         CPUID_8000_0008_EBX_IBPB | CPUID_8000_0008_EBX_IBRS | CPUID_8000_0008_EBX_STIBP | CPUID_8000_0008_EBX_AMD_SSBD,
     .features[FEAT_7_0_EBX] = CPUID_7_0_EBX_FSGSBASE | CPUID_7_0_EBX_BMI1 | CPUID_7_0_EBX_AVX2 | CPUID_7_0_EBX_SMEP |
                               CPUID_7_0_EBX_BMI2 | CPUID_7_0_EBX_RDSEED | CPUID_7_0_EBX_ADX | CPUID_7_0_EBX_SMAP |
                               CPUID_7_0_EBX_CLFLUSHOPT | CPUID_7_0_EBX_SHA_NI | CPUID_7_0_EBX_CLWB |
                               CPUID_7_0_EBX_ERMS | CPUID_7_0_EBX_INVPCID,
     .features[FEAT_7_0_ECX] = CPUID_7_0_ECX_UMIP | CPUID_7_0_ECX_RDPID | CPUID_7_0_ECX_PKU,
     .features[FEAT_7_0_EDX] = CPUID_7_0_EDX_FSRM,
     .features[FEAT_XSAVE] = CPUID_XSAVE_XSAVEOPT | CPUID_XSAVE_XSAVEC | CPUID_XSAVE_XGETBV1 | CPUID_XSAVE_XSAVES,
     .features[FEAT_6_EAX] = CPUID_6_EAX_ARAT,
     .features[FEAT_SVM] = CPUID_SVM_NPT | CPUID_SVM_NRIPSAVE | CPUID_SVM_SVME_ADDR_CHK,
     .xlevel = 0x8000001E,
     .model_id = "AMD EPYC-Milan Processor",
     .cache_info = &epyc_milan_cache_info,
     .versions =
         (X86CPUVersionDefinition[]) {
             {.version = 1},
             {.version = 2,
              .props = (PropValue[]) {{"model-id", "AMD EPYC-Milan-v2 Processor"},
                                      {"vaes", "on"},
                                      {"vpclmulqdq", "on"},
                                      {"stibp-always-on", "on"},
                                      {"amd-psfd", "on"},
                                      {"no-nested-data-bp", "on"},
                                      {"lfence-always-serializing", "on"},
                                      {"null-sel-clr-base", "on"},
                                      {/* end of list */}},
              .cache_info = &epyc_milan_v2_cache_info},
             {.version = 3,
              .props = (PropValue[]) {{"overflow-recov", "on"},
                                      {"succor", "on"},
                                      {"lbrv", "on"},
                                      {"tsc-scale", "on"},
                                      {"vmcb-clean", "on"},
                                      {"flushbyasid", "on"},
                                      {"pause-filter", "on"},
                                      {"pfthreshold", "on"},
                                      {"v-vmsave-vmload", "on"},
                                      {"vgif", "on"},
                                      {"model-id", "AMD EPYC-Milan-v3 Processor"},
                                      {/* end of list */}},
              .cache_info = &epyc_milan_v3_cache_info},
             {.version = 4,
              .props = (PropValue[]) {{"gmet", "on"}, {"model-id", "AMD EPYC-Milan-v4 Processor"}, {/* end of list */}},
              .cache_info = &epyc_milan_v3_cache_info},
             {/* end of list */}}},
    {.name = "EPYC-Genoa",
     .level = 0xd,
     .vendor = CPUID_VENDOR_AMD,
     .family = 25,
     .model = 17,
     .stepping = 0,
     .features[FEAT_1_EDX] = CPUID_SSE2 | CPUID_SSE | CPUID_FXSR | CPUID_MMX | CPUID_CLFLUSH | CPUID_PSE36 | CPUID_PAT |
                             CPUID_CMOV | CPUID_MCA | CPUID_PGE | CPUID_MTRR | CPUID_SEP | CPUID_APIC | CPUID_CX8 |
                             CPUID_MCE | CPUID_PAE | CPUID_MSR | CPUID_TSC | CPUID_PSE | CPUID_DE | CPUID_VME |
                             CPUID_FP87,
     .features[FEAT_1_ECX] = CPUID_EXT_RDRAND | CPUID_EXT_F16C | CPUID_EXT_AVX | CPUID_EXT_XSAVE | CPUID_EXT_AES |
                             CPUID_EXT_POPCNT | CPUID_EXT_MOVBE | CPUID_EXT_SSE42 | CPUID_EXT_SSE41 | CPUID_EXT_PCID |
                             CPUID_EXT_CX16 | CPUID_EXT_FMA | CPUID_EXT_SSSE3 | CPUID_EXT_MONITOR |
                             CPUID_EXT_PCLMULQDQ | CPUID_EXT_SSE3,
     .features[FEAT_8000_0001_EDX] = CPUID_EXT2_LM | CPUID_EXT2_RDTSCP | CPUID_EXT2_PDPE1GB | CPUID_EXT2_FFXSR |
                                     CPUID_EXT2_MMXEXT | CPUID_EXT2_NX | CPUID_EXT2_SYSCALL,
     .features[FEAT_8000_0001_ECX] = CPUID_EXT3_OSVW | CPUID_EXT3_3DNOWPREFETCH | CPUID_EXT3_MISALIGNSSE |
                                     CPUID_EXT3_SSE4A | CPUID_EXT3_ABM | CPUID_EXT3_CR8LEG | CPUID_EXT3_SVM |
                                     CPUID_EXT3_LAHF_LM | CPUID_EXT3_TOPOEXT | CPUID_EXT3_PERFCORE,
     .features[FEAT_8000_0008_EBX] =
         CPUID_8000_0008_EBX_CLZERO | CPUID_8000_0008_EBX_XSAVEERPTR | CPUID_8000_0008_EBX_WBNOINVD |
         CPUID_8000_0008_EBX_IBPB | CPUID_8000_0008_EBX_IBRS | CPUID_8000_0008_EBX_STIBP |
         CPUID_8000_0008_EBX_STIBP_ALWAYS_ON | CPUID_8000_0008_EBX_AMD_SSBD | CPUID_8000_0008_EBX_AMD_PSFD,
     .features[FEAT_8000_0021_EAX] = CPUID_8000_0021_EAX_NO_NESTED_DATA_BP |
                                     CPUID_8000_0021_EAX_LFENCE_ALWAYS_SERIALIZING |
                                     CPUID_8000_0021_EAX_NULL_SEL_CLR_BASE | CPUID_8000_0021_EAX_AUTO_IBRS,
     .features[FEAT_7_0_EBX] = CPUID_7_0_EBX_FSGSBASE | CPUID_7_0_EBX_BMI1 | CPUID_7_0_EBX_AVX2 | CPUID_7_0_EBX_SMEP |
                               CPUID_7_0_EBX_BMI2 | CPUID_7_0_EBX_ERMS | CPUID_7_0_EBX_INVPCID | CPUID_7_0_EBX_AVX512F |
                               CPUID_7_0_EBX_AVX512DQ | CPUID_7_0_EBX_RDSEED | CPUID_7_0_EBX_ADX | CPUID_7_0_EBX_SMAP |
                               CPUID_7_0_EBX_AVX512IFMA | CPUID_7_0_EBX_CLFLUSHOPT | CPUID_7_0_EBX_CLWB |
                               CPUID_7_0_EBX_AVX512CD | CPUID_7_0_EBX_SHA_NI | CPUID_7_0_EBX_AVX512BW |
                               CPUID_7_0_EBX_AVX512VL,
     .features[FEAT_7_0_ECX] = CPUID_7_0_ECX_AVX512_VBMI | CPUID_7_0_ECX_UMIP | CPUID_7_0_ECX_PKU |
                               CPUID_7_0_ECX_AVX512_VBMI2 | CPUID_7_0_ECX_GFNI | CPUID_7_0_ECX_VAES |
                               CPUID_7_0_ECX_VPCLMULQDQ | CPUID_7_0_ECX_AVX512VNNI | CPUID_7_0_ECX_AVX512BITALG |
                               CPUID_7_0_ECX_AVX512_VPOPCNTDQ | CPUID_7_0_ECX_LA57 | CPUID_7_0_ECX_RDPID,
     .features[FEAT_7_0_EDX] = CPUID_7_0_EDX_FSRM,
     .features[FEAT_7_1_EAX] = CPUID_7_1_EAX_AVX512_BF16,
     .features[FEAT_XSAVE] = CPUID_XSAVE_XSAVEOPT | CPUID_XSAVE_XSAVEC | CPUID_XSAVE_XGETBV1 | CPUID_XSAVE_XSAVES,
     .features[FEAT_6_EAX] = CPUID_6_EAX_ARAT,
     .features[FEAT_SVM] = CPUID_SVM_NPT | CPUID_SVM_NRIPSAVE | CPUID_SVM_VNMI | CPUID_SVM_SVME_ADDR_CHK,
     .xlevel = 0x80000022,
     .model_id = "AMD EPYC-Genoa Processor",
     .cache_info = &epyc_genoa_cache_info,
     .versions =
         (X86CPUVersionDefinition[]) {
             {.version = 1},
             {.version = 2,
              .props = (PropValue[]) {{"overflow-recov", "on"},
                                      {"succor", "on"},
                                      {"lbrv", "on"},
                                      {"tsc-scale", "on"},
                                      {"vmcb-clean", "on"},
                                      {"flushbyasid", "on"},
                                      {"pause-filter", "on"},
                                      {"pfthreshold", "on"},
                                      {"v-vmsave-vmload", "on"},
                                      {"vgif", "on"},
                                      {"fs-gs-base-ns", "on"},
                                      {"perfmon-v2", "on"},
                                      {"model-id", "AMD EPYC-Genoa-v2 Processor"},
                                      {/* end of list */}},
              .cache_info = &epyc_genoa_v2_cache_info},
             {.version = 3,
              .props = (PropValue[]) {{"gmet", "on"}, {"model-id", "AMD EPYC-Genoa-v3 Processor"}, {/* end of list */}},
              .cache_info = &epyc_genoa_v2_cache_info},
             {/* end of list */}}},
    {.name = "YongFeng",
     .level = 0x1F,
     .vendor = CPUID_VENDOR_ZHAOXIN1,
     .family = 7,
     .model = 11,
     .stepping = 3,
     /* missing: CPUID_HT, CPUID_TM, CPUID_PBE */
     .features[FEAT_1_EDX] = CPUID_SS | CPUID_SSE2 | CPUID_SSE | CPUID_FXSR | CPUID_MMX | CPUID_ACPI | CPUID_CLFLUSH |
                             CPUID_PSE36 | CPUID_PAT | CPUID_CMOV | CPUID_MCA | CPUID_PGE | CPUID_MTRR | CPUID_SEP |
                             CPUID_APIC | CPUID_CX8 | CPUID_MCE | CPUID_PAE | CPUID_MSR | CPUID_TSC | CPUID_PSE |
                             CPUID_DE | CPUID_VME | CPUID_FP87,
     /*
      * missing: CPUID_EXT_OSXSAVE, CPUID_EXT_XTPR, CPUID_EXT_TM2,
      * CPUID_EXT_EST, CPUID_EXT_SMX, CPUID_EXT_VMX
      */
     .features[FEAT_1_ECX] = CPUID_EXT_RDRAND | CPUID_EXT_F16C | CPUID_EXT_AVX | CPUID_EXT_XSAVE | CPUID_EXT_AES |
                             CPUID_EXT_TSC_DEADLINE_TIMER | CPUID_EXT_POPCNT | CPUID_EXT_MOVBE | CPUID_EXT_X2APIC |
                             CPUID_EXT_SSE42 | CPUID_EXT_SSE41 | CPUID_EXT_PCID | CPUID_EXT_CX16 | CPUID_EXT_FMA |
                             CPUID_EXT_SSSE3 | CPUID_EXT_MONITOR | CPUID_EXT_PCLMULQDQ | CPUID_EXT_SSE3,
     .features[FEAT_7_0_EBX] = CPUID_7_0_EBX_SHA_NI | CPUID_7_0_EBX_SMAP | CPUID_7_0_EBX_ADX | CPUID_7_0_EBX_RDSEED |
                               CPUID_7_0_EBX_INVPCID | CPUID_7_0_EBX_BMI2 | CPUID_7_0_EBX_SMEP | CPUID_7_0_EBX_AVX2 |
                               CPUID_7_0_EBX_BMI1 | CPUID_7_0_EBX_FSGSBASE,
     /* missing: CPUID_7_0_ECX_OSPKE */
     .features[FEAT_7_0_ECX] = CPUID_7_0_ECX_RDPID | CPUID_7_0_ECX_PKU | CPUID_7_0_ECX_UMIP,
     .features[FEAT_7_0_EDX] = CPUID_7_0_EDX_ARCH_CAPABILITIES | CPUID_7_0_EDX_SPEC_CTRL,
     .features[FEAT_8000_0001_EDX] =
         CPUID_EXT2_LM | CPUID_EXT2_RDTSCP | CPUID_EXT2_PDPE1GB | CPUID_EXT2_NX | CPUID_EXT2_SYSCALL,
     .features[FEAT_8000_0001_ECX] = CPUID_EXT3_3DNOWPREFETCH | CPUID_EXT3_ABM | CPUID_EXT3_LAHF_LM,
     .features[FEAT_8000_0007_EDX] = CPUID_APM_INVTSC,
     /*
      * TODO: When the Linux kernel introduces other existing definitions
      * for this leaf, remember to update the definitions here.
      */
     .features[FEAT_C000_0001_EDX] = CPUID_C000_0001_EDX_PMM_EN | CPUID_C000_0001_EDX_PMM | CPUID_C000_0001_EDX_PHE_EN |
                                     CPUID_C000_0001_EDX_PHE | CPUID_C000_0001_EDX_ACE2 |
                                     CPUID_C000_0001_EDX_XCRYPT_EN | CPUID_C000_0001_EDX_XCRYPT |
                                     CPUID_C000_0001_EDX_XSTORE_EN | CPUID_C000_0001_EDX_XSTORE,
     .features[FEAT_XSAVE] = CPUID_XSAVE_XSAVEOPT,
     .features[FEAT_ARCH_CAPABILITIES] = MSR_ARCH_CAP_RDCL_NO | MSR_ARCH_CAP_SKIP_L1DFL_VMENTRY | MSR_ARCH_CAP_MDS_NO |
                                         MSR_ARCH_CAP_PSCHANGE_MC_NO | MSR_ARCH_CAP_SSB_NO,
     .features[FEAT_VMX_PROCBASED_CTLS] =
         VMX_CPU_BASED_VIRTUAL_INTR_PENDING | VMX_CPU_BASED_HLT_EXITING | VMX_CPU_BASED_USE_TSC_OFFSETING |
         VMX_CPU_BASED_INVLPG_EXITING | VMX_CPU_BASED_MWAIT_EXITING | VMX_CPU_BASED_RDPMC_EXITING |
         VMX_CPU_BASED_RDTSC_EXITING | VMX_CPU_BASED_CR3_LOAD_EXITING | VMX_CPU_BASED_CR3_STORE_EXITING |
         VMX_CPU_BASED_CR8_LOAD_EXITING | VMX_CPU_BASED_CR8_STORE_EXITING | VMX_CPU_BASED_TPR_SHADOW |
         VMX_CPU_BASED_VIRTUAL_NMI_PENDING | VMX_CPU_BASED_MOV_DR_EXITING | VMX_CPU_BASED_UNCOND_IO_EXITING |
         VMX_CPU_BASED_USE_IO_BITMAPS | VMX_CPU_BASED_MONITOR_TRAP_FLAG | VMX_CPU_BASED_USE_MSR_BITMAPS |
         VMX_CPU_BASED_MONITOR_EXITING | VMX_CPU_BASED_PAUSE_EXITING | VMX_CPU_BASED_ACTIVATE_SECONDARY_CONTROLS,
     /*
      * missing: VMX_SECONDARY_EXEC_PAUSE_LOOP_EXITING,
      * VMX_SECONDARY_EXEC_TSC_SCALING
      */
     .features[FEAT_VMX_SECONDARY_CTLS] =
         VMX_SECONDARY_EXEC_VIRTUALIZE_APIC_ACCESSES | VMX_SECONDARY_EXEC_ENABLE_EPT | VMX_SECONDARY_EXEC_DESC |
         VMX_SECONDARY_EXEC_RDTSCP | VMX_SECONDARY_EXEC_ENABLE_VPID | VMX_SECONDARY_EXEC_VIRTUALIZE_X2APIC_MODE |
         VMX_SECONDARY_EXEC_WBINVD_EXITING | VMX_SECONDARY_EXEC_UNRESTRICTED_GUEST |
         VMX_SECONDARY_EXEC_APIC_REGISTER_VIRT | VMX_SECONDARY_EXEC_VIRTUAL_INTR_DELIVERY |
         VMX_SECONDARY_EXEC_RDRAND_EXITING | VMX_SECONDARY_EXEC_ENABLE_INVPCID | VMX_SECONDARY_EXEC_ENABLE_VMFUNC |
         VMX_SECONDARY_EXEC_SHADOW_VMCS | VMX_SECONDARY_EXEC_ENABLE_PML,
     .features[FEAT_VMX_PINBASED_CTLS] = VMX_PIN_BASED_EXT_INTR_MASK | VMX_PIN_BASED_NMI_EXITING |
                                         VMX_PIN_BASED_VIRTUAL_NMIS | VMX_PIN_BASED_VMX_PREEMPTION_TIMER |
                                         VMX_PIN_BASED_POSTED_INTR,
     .features[FEAT_VMX_EXIT_CTLS] =
         VMX_VM_EXIT_SAVE_DEBUG_CONTROLS | VMX_VM_EXIT_HOST_ADDR_SPACE_SIZE | VMX_VM_EXIT_LOAD_IA32_PERF_GLOBAL_CTRL |
         VMX_VM_EXIT_ACK_INTR_ON_EXIT | VMX_VM_EXIT_SAVE_IA32_PAT | VMX_VM_EXIT_LOAD_IA32_PAT |
         VMX_VM_EXIT_SAVE_IA32_EFER | VMX_VM_EXIT_LOAD_IA32_EFER | VMX_VM_EXIT_SAVE_VMX_PREEMPTION_TIMER,
     /* missing: VMX_VM_ENTRY_SMM, VMX_VM_ENTRY_DEACT_DUAL_MONITOR */
     .features[FEAT_VMX_ENTRY_CTLS] = VMX_VM_ENTRY_LOAD_DEBUG_CONTROLS | VMX_VM_ENTRY_IA32E_MODE |
                                      VMX_VM_ENTRY_LOAD_IA32_PERF_GLOBAL_CTRL | VMX_VM_ENTRY_LOAD_IA32_PAT |
                                      VMX_VM_ENTRY_LOAD_IA32_EFER,
     /*
      * missing: MSR_VMX_MISC_ACTIVITY_SHUTDOWN,
      * MSR_VMX_MISC_ACTIVITY_WAIT_SIPI
      */
     .features[FEAT_VMX_MISC] = MSR_VMX_MISC_STORE_LMA | MSR_VMX_MISC_ACTIVITY_HLT | MSR_VMX_MISC_VMWRITE_VMEXIT,
     /* missing: MSR_VMX_EPT_UC */
     .features[FEAT_VMX_EPT_VPID_CAPS] =
         MSR_VMX_EPT_EXECONLY | MSR_VMX_EPT_PAGE_WALK_LENGTH_4 | MSR_VMX_EPT_WB | MSR_VMX_EPT_2MB | MSR_VMX_EPT_1GB |
         MSR_VMX_EPT_INVEPT | MSR_VMX_EPT_AD_BITS | MSR_VMX_EPT_INVEPT_SINGLE_CONTEXT | MSR_VMX_EPT_INVEPT_ALL_CONTEXT |
         MSR_VMX_EPT_INVVPID_SINGLE_CONTEXT | MSR_VMX_EPT_INVVPID | MSR_VMX_EPT_INVVPID_ALL_CONTEXT |
         MSR_VMX_EPT_INVVPID_SINGLE_ADDR | MSR_VMX_EPT_INVVPID_SINGLE_CONTEXT_NOGLOBALS,
     .features[FEAT_VMX_BASIC] = MSR_VMX_BASIC_INS_OUTS | MSR_VMX_BASIC_TRUE_CTLS,
     .features[FEAT_VMX_VMFUNC] = MSR_VMX_VMFUNC_EPT_SWITCHING,
     .xlevel = 0x80000008,
     .model_id = "Zhaoxin YongFeng Processor",
     .versions = (X86CPUVersionDefinition[]) {{.version = 1},
                                              {.version = 2,
                                               .note = "with the correct model number",
                                               .props = (PropValue[]) {{"model", "0x5b"}, {/* end of list */}}},
                                              {.version = 3,
                                               .note = "with the cache model and 0x1f leaf",
                                               .cache_info = &yongfeng_cache_info,
                                               .props =
                                                   (PropValue[]) {
                                                       {"x-force-cpuid-0x1f", "on"},
                                                       {/* end of list */},
                                                   }},
                                              {/* end of list */}}},
    {.name = "EPYC-Turin",
     .level = 0xd,
     .vendor = CPUID_VENDOR_AMD,
     .family = 26,
     .model = 0,
     .stepping = 0,
     .features[FEAT_1_ECX] = CPUID_EXT_RDRAND | CPUID_EXT_F16C | CPUID_EXT_AVX | CPUID_EXT_XSAVE | CPUID_EXT_AES |
                             CPUID_EXT_POPCNT | CPUID_EXT_MOVBE | CPUID_EXT_SSE42 | CPUID_EXT_SSE41 | CPUID_EXT_PCID |
                             CPUID_EXT_CX16 | CPUID_EXT_FMA | CPUID_EXT_SSSE3 | CPUID_EXT_MONITOR |
                             CPUID_EXT_PCLMULQDQ | CPUID_EXT_SSE3,
     .features[FEAT_1_EDX] = CPUID_SSE2 | CPUID_SSE | CPUID_FXSR | CPUID_MMX | CPUID_CLFLUSH | CPUID_PSE36 | CPUID_PAT |
                             CPUID_CMOV | CPUID_MCA | CPUID_PGE | CPUID_MTRR | CPUID_SEP | CPUID_APIC | CPUID_CX8 |
                             CPUID_MCE | CPUID_PAE | CPUID_MSR | CPUID_TSC | CPUID_PSE | CPUID_DE | CPUID_VME |
                             CPUID_FP87,
     .features[FEAT_6_EAX] = CPUID_6_EAX_ARAT,
     .features[FEAT_7_0_EBX] = CPUID_7_0_EBX_FSGSBASE | CPUID_7_0_EBX_BMI1 | CPUID_7_0_EBX_AVX2 | CPUID_7_0_EBX_SMEP |
                               CPUID_7_0_EBX_BMI2 | CPUID_7_0_EBX_ERMS | CPUID_7_0_EBX_INVPCID | CPUID_7_0_EBX_AVX512F |
                               CPUID_7_0_EBX_AVX512DQ | CPUID_7_0_EBX_RDSEED | CPUID_7_0_EBX_ADX | CPUID_7_0_EBX_SMAP |
                               CPUID_7_0_EBX_AVX512IFMA | CPUID_7_0_EBX_CLFLUSHOPT | CPUID_7_0_EBX_CLWB |
                               CPUID_7_0_EBX_AVX512CD | CPUID_7_0_EBX_SHA_NI | CPUID_7_0_EBX_AVX512BW |
                               CPUID_7_0_EBX_AVX512VL,
     .features[FEAT_7_0_ECX] = CPUID_7_0_ECX_AVX512_VBMI | CPUID_7_0_ECX_UMIP | CPUID_7_0_ECX_PKU |
                               CPUID_7_0_ECX_AVX512_VBMI2 | CPUID_7_0_ECX_GFNI | CPUID_7_0_ECX_VAES |
                               CPUID_7_0_ECX_VPCLMULQDQ | CPUID_7_0_ECX_AVX512VNNI | CPUID_7_0_ECX_AVX512BITALG |
                               CPUID_7_0_ECX_AVX512_VPOPCNTDQ | CPUID_7_0_ECX_LA57 | CPUID_7_0_ECX_RDPID |
                               CPUID_7_0_ECX_MOVDIRI | CPUID_7_0_ECX_MOVDIR64B,
     .features[FEAT_7_0_EDX] = CPUID_7_0_EDX_FSRM | CPUID_7_0_EDX_AVX512_VP2INTERSECT,
     .features[FEAT_7_1_EAX] = CPUID_7_1_EAX_AVX_VNNI | CPUID_7_1_EAX_AVX512_BF16,
     .features[FEAT_8000_0001_ECX] = CPUID_EXT3_OSVW | CPUID_EXT3_3DNOWPREFETCH | CPUID_EXT3_MISALIGNSSE |
                                     CPUID_EXT3_SSE4A | CPUID_EXT3_ABM | CPUID_EXT3_CR8LEG | CPUID_EXT3_SVM |
                                     CPUID_EXT3_LAHF_LM | CPUID_EXT3_TOPOEXT | CPUID_EXT3_PERFCORE,
     .features[FEAT_8000_0001_EDX] = CPUID_EXT2_LM | CPUID_EXT2_RDTSCP | CPUID_EXT2_PDPE1GB | CPUID_EXT2_FFXSR |
                                     CPUID_EXT2_MMXEXT | CPUID_EXT2_NX | CPUID_EXT2_SYSCALL,
     .features[FEAT_8000_0007_EBX] = CPUID_8000_0007_EBX_OVERFLOW_RECOV | CPUID_8000_0007_EBX_SUCCOR,
     .features[FEAT_8000_0008_EBX] =
         CPUID_8000_0008_EBX_CLZERO | CPUID_8000_0008_EBX_XSAVEERPTR | CPUID_8000_0008_EBX_WBNOINVD |
         CPUID_8000_0008_EBX_IBPB | CPUID_8000_0008_EBX_IBRS | CPUID_8000_0008_EBX_STIBP |
         CPUID_8000_0008_EBX_STIBP_ALWAYS_ON | CPUID_8000_0008_EBX_AMD_SSBD | CPUID_8000_0008_EBX_AMD_PSFD,
     .features[FEAT_8000_0021_EAX] = CPUID_8000_0021_EAX_NO_NESTED_DATA_BP | CPUID_8000_0021_EAX_FS_GS_BASE_NS |
                                     CPUID_8000_0021_EAX_LFENCE_ALWAYS_SERIALIZING |
                                     CPUID_8000_0021_EAX_NULL_SEL_CLR_BASE | CPUID_8000_0021_EAX_AUTO_IBRS |
                                     CPUID_8000_0021_EAX_PREFETCHI | CPUID_8000_0021_EAX_SBPB |
                                     CPUID_8000_0021_EAX_IBPB_BRTYPE | CPUID_8000_0021_EAX_SRSO_USER_KERNEL_NO,
     .features[FEAT_8000_0022_EAX] = CPUID_8000_0022_EAX_PERFMON_V2,
     .features[FEAT_XSAVE] = CPUID_XSAVE_XSAVEOPT | CPUID_XSAVE_XSAVEC | CPUID_XSAVE_XGETBV1 | CPUID_XSAVE_XSAVES,
     .features[FEAT_SVM] = CPUID_SVM_NPT | CPUID_SVM_LBRV | CPUID_SVM_NRIPSAVE | CPUID_SVM_TSCSCALE |
                           CPUID_SVM_VMCBCLEAN | CPUID_SVM_FLUSHASID | CPUID_SVM_PAUSEFILTER | CPUID_SVM_PFTHRESHOLD |
                           CPUID_SVM_V_VMSAVE_VMLOAD | CPUID_SVM_VGIF | CPUID_SVM_VNMI | CPUID_SVM_SVME_ADDR_CHK,
     .xlevel = 0x80000022,
     .model_id = "AMD EPYC-Turin Processor",
     .cache_info = &epyc_turin_cache_info,
     .versions =
         (X86CPUVersionDefinition[]) {
             {.version = 1},
             {.version = 2,
              .props = (PropValue[]) {{"gmet", "on"}, {"model-id", "AMD EPYC-Turin-v2 Processor"}, {/* end of list */}},
              .cache_info = &epyc_turin_cache_info},
             {/* end of list */}}},
};

static char *feature_word_description(FeatureWordInfo *f) {
    assert(f->type == CPUID_FEATURE_WORD || f->type == MSR_FEATURE_WORD);

    switch (f->type) {
        case CPUID_FEATURE_WORD: {
            const char *reg = get_register_name_32(f->cpuid.reg);
            assert(reg);
            if (!f->cpuid.needs_ecx) {
                return g_strdup_printf("CPUID[eax=%02Xh].%s", f->cpuid.eax, reg);
            } else {
                return g_strdup_printf("CPUID[eax=%02Xh,ecx=%02Xh].%s", f->cpuid.eax, f->cpuid.ecx, reg);
            }
        }
        case MSR_FEATURE_WORD:
            return g_strdup_printf("MSR(%02Xh)", f->msr.index);
    }

    return NULL;
}

static bool x86_cpu_have_filtered_features(X86CPU *cpu) {
    FeatureWord w;

    for (w = 0; w < FEATURE_WORDS; w++) {
        if (cpu->filtered_features[w]) {
            return true;
        }
    }

    return false;
}

void mark_unavailable_features(X86CPU *cpu, FeatureWord w, uint64_t mask, const char *verbose_prefix) {
    CPUX86State *env = &cpu->env;
    FeatureWordInfo *f = &feature_word_info[w];
    int i;
    g_autofree char *feat_word_str = feature_word_description(f);

    if (!cpu->force_features) {
        env->features[w] &= ~mask;
    }
    cpu->filtered_features[w] |= mask;

    if (!verbose_prefix) {
        return;
    }

    for (i = 0; i < 64; ++i) {
        if ((1ULL << i) & mask) {
            warn_report("%s: %s%s%s [bit %d]", verbose_prefix, feat_word_str, f->feat_names[i] ? "." : "",
                        f->feat_names[i] ? f->feat_names[i] : "", i);
        }
    }
}

static void x86_cpuid_version_set_family(Object *obj, Visitor *v, const char *name, void *opaque, Error **errp) {
    X86CPU *cpu = X86_CPU(obj);
    CPUX86State *env = &cpu->env;
    const uint64_t max = 0xff + 0xf;
    uint64_t value;

    if (!visit_type_uint64(v, name, &value, errp)) {
        return;
    }
    if (value > max) {
        error_setg(errp, "parameter '%s' can be at most %" PRIu64, name ? name : "null", max);
        return;
    }

    env->cpuid_version &= ~0xff00f00;
    if (value > 0x0f) {
        env->cpuid_version |= 0xf00 | ((value - 0x0f) << 20);
    } else {
        env->cpuid_version |= value << 8;
    }
}

static void x86_cpuid_version_set_model(Object *obj, Visitor *v, const char *name, void *opaque, Error **errp) {
    X86CPU *cpu = X86_CPU(obj);
    CPUX86State *env = &cpu->env;
    const uint64_t max = 0xff;
    uint64_t value;

    if (!visit_type_uint64(v, name, &value, errp)) {
        return;
    }
    if (value > max) {
        error_setg(errp, "parameter '%s' can be at most %" PRIu64, name ? name : "null", max);
        return;
    }

    env->cpuid_version &= ~0xf00f0;
    env->cpuid_version |= ((value & 0xf) << 4) | ((value >> 4) << 16);
}

static void x86_cpuid_version_set_stepping(Object *obj, Visitor *v, const char *name, void *opaque, Error **errp) {
    X86CPU *cpu = X86_CPU(obj);
    CPUX86State *env = &cpu->env;
    const uint64_t max = 0xf;
    uint64_t value;

    if (!visit_type_uint64(v, name, &value, errp)) {
        return;
    }
    if (value > max) {
        error_setg(errp, "parameter '%s' can be at most %" PRIu64, name ? name : "null", max);
        return;
    }

    env->cpuid_version &= ~0xf;
    env->cpuid_version |= value & 0xf;
}

static void x86_cpuid_set_vendor(Object *obj, const char *value, Error **errp) {
    X86CPU *cpu = X86_CPU(obj);
    CPUX86State *env = &cpu->env;
    int i;

    if (strlen(value) != CPUID_VENDOR_SZ) {
        error_setg(errp, "value of property 'vendor' must consist of"
                         " exactly " stringify(CPUID_VENDOR_SZ) " characters");
        return;
    }

    env->cpuid_vendor1 = 0;
    env->cpuid_vendor2 = 0;
    env->cpuid_vendor3 = 0;
    for (i = 0; i < 4; i++) {
        env->cpuid_vendor1 |= ((uint8_t) value[i]) << (8 * i);
        env->cpuid_vendor2 |= ((uint8_t) value[i + 4]) << (8 * i);
        env->cpuid_vendor3 |= ((uint8_t) value[i + 8]) << (8 * i);
    }
}

static void x86_cpuid_set_model_id(Object *obj, const char *model_id, Error **errp) {
    X86CPU *cpu = X86_CPU(obj);
    CPUX86State *env = &cpu->env;
    int c, len, i;

    if (model_id == NULL) {
        model_id = "";
    }
    len = strlen(model_id);
    memset(env->cpuid_model, 0, CPUID_MODEL_ID_SZ);
    for (i = 0; i < 48; i++) {
        if (i >= len) {
            c = '\0';
        } else {
            c = (uint8_t) model_id[i];
        }
        env->cpuid_model[i >> 2] |= c << (8 * (i & 3));
    }
}

uint64_t x86_cpu_get_supported_feature_word(X86CPU *cpu, FeatureWord w) {
    FeatureWordInfo *wi = &feature_word_info[w];
    uint64_t r = 0;
    uint64_t unavail = 0;

    if (kvm_enabled()) {
        switch (wi->type) {
            case CPUID_FEATURE_WORD:
                r = kvm_arch_get_supported_cpuid(kvm_state, wi->cpuid.eax, wi->cpuid.ecx, wi->cpuid.reg);
                break;
            case MSR_FEATURE_WORD:
                r = kvm_arch_get_supported_msr_feature(kvm_state, wi->msr.index);
                break;
        }
    } else if (hvf_enabled()) {
        if (wi->type != CPUID_FEATURE_WORD) {
            return 0;
        }
        r = hvf_get_supported_cpuid(wi->cpuid.eax, wi->cpuid.ecx, wi->cpuid.reg);
    } else if (mshv_enabled()) {
        if (wi->type != CPUID_FEATURE_WORD) {
            return 0;
        }
        r = mshv_get_supported_cpuid(wi->cpuid.eax, wi->cpuid.ecx, wi->cpuid.reg);
    } else if (whpx_enabled()) {
        switch (wi->type) {
            case CPUID_FEATURE_WORD:
                r = whpx_get_supported_cpuid(wi->cpuid.eax, wi->cpuid.ecx, wi->cpuid.reg);
                break;
            case MSR_FEATURE_WORD:
                r = whpx_get_supported_msr_feature(wi->msr.index);
                break;
        }
    } else if (tcg_enabled() || qtest_enabled()) {
        r = wi->tcg_features;
    } else {
        return ~0;
    }

    switch (w) {
#ifndef TARGET_X86_64
        case FEAT_8000_0001_EDX:
            /*
             * 32-bit TCG can emulate 64-bit compatibility mode.  If there is no
             * way for userspace to get out of its 32-bit jail, we can leave
             * the LM bit set.
             */
            unavail = tcg_enabled() ? CPUID_EXT2_LM & ~CPUID_EXT2_KERNEL_FEATURES : CPUID_EXT2_LM;
            break;
#endif

        case FEAT_8000_0007_EBX:
            if (cpu && !IS_AMD_CPU(&cpu->env)) {
                /* Disable AMD machine check architecture for Intel CPU.  */
                unavail = ~0;
            }
            break;

        case FEAT_7_0_EBX:
#ifndef CONFIG_USER_ONLY
            if (!check_sgx_support()) {
                unavail = CPUID_7_0_EBX_SGX;
            }
#endif
            break;
        case FEAT_7_0_ECX:
#ifndef CONFIG_USER_ONLY
            if (!check_sgx_support()) {
                unavail = CPUID_7_0_ECX_SGX_LC;
            }
#endif
            break;

        case FEAT_7_0_EDX:
            /*
             * Windows does not like ARCH_CAPABILITIES on AMD machines at all.
             * Do not show the fake ARCH_CAPABILITIES MSR that KVM sets up,
             * except if needed for migration.
             *
             * When arch_cap_always_on is removed, this tweak can move to
             * kvm_arch_get_supported_cpuid.
             */
            if (cpu && IS_AMD_CPU(&cpu->env) && !cpu->arch_cap_always_on) {
                unavail = CPUID_7_0_EDX_ARCH_CAPABILITIES;
            }
            break;

        default:
            break;
    }

    r &= ~unavail;
    if (cpu && cpu->migratable) {
        r &= x86_cpu_get_migratable_flags(cpu, w);
    }
    return r;
}

static void x86_cpu_get_supported_cpuid(uint32_t func, uint32_t index, uint32_t *eax, uint32_t *ebx, uint32_t *ecx,
                                        uint32_t *edx) {
    if (kvm_enabled()) {
        *eax = kvm_arch_get_supported_cpuid(kvm_state, func, index, R_EAX);
        *ebx = kvm_arch_get_supported_cpuid(kvm_state, func, index, R_EBX);
        *ecx = kvm_arch_get_supported_cpuid(kvm_state, func, index, R_ECX);
        *edx = kvm_arch_get_supported_cpuid(kvm_state, func, index, R_EDX);
    } else if (hvf_enabled()) {
        *eax = hvf_get_supported_cpuid(func, index, R_EAX);
        *ebx = hvf_get_supported_cpuid(func, index, R_EBX);
        *ecx = hvf_get_supported_cpuid(func, index, R_ECX);
        *edx = hvf_get_supported_cpuid(func, index, R_EDX);
    } else if (whpx_enabled()) {
        *eax = whpx_get_supported_cpuid(func, index, R_EAX);
        *ebx = whpx_get_supported_cpuid(func, index, R_EBX);
        *ecx = whpx_get_supported_cpuid(func, index, R_ECX);
        *edx = whpx_get_supported_cpuid(func, index, R_EDX);
    } else {
        *eax = 0;
        *ebx = 0;
        *ecx = 0;
        *edx = 0;
    }
}

/*
 * Load data from X86CPUDefinition into a X86CPU object.
 * Only for builtin_x86_defs models initialized with x86_register_cpudef_types.
 */
static void x86_cpu_load_model(X86CPU *cpu, const X86CPUModel *model) {
    const X86CPUDefinition *def = model->cpudef;
    CPUX86State *env = &cpu->env;
    FeatureWord w;

    /*NOTE: any property set by this function should be returned by
     * x86_cpu_static_props(), so static expansion of
     * query-cpu-model-expansion is always complete.
     */

    /* CPU models only set _minimum_ values for level/xlevel: */
    object_property_set_uint(OBJECT(cpu), "min-level", def->level, &error_abort);
    object_property_set_uint(OBJECT(cpu), "min-xlevel", def->xlevel, &error_abort);

    object_property_set_int(OBJECT(cpu), "family", def->family, &error_abort);
    object_property_set_int(OBJECT(cpu), "model", def->model, &error_abort);
    object_property_set_int(OBJECT(cpu), "stepping", def->stepping, &error_abort);
    object_property_set_str(OBJECT(cpu), "model-id", def->model_id, &error_abort);
    for (w = 0; w < FEATURE_WORDS; w++) {
        env->features[w] = def->features[w];
    }

    /* legacy-cache defaults to 'off' if CPU model provides cache info */
    cpu->legacy_cache = !x86_cpu_get_versioned_cache_info(cpu, model);

    env->features[FEAT_1_ECX] |= CPUID_EXT_HYPERVISOR;

    /* sysenter isn't supported in compatibility mode on AMD,
     * syscall isn't supported in compatibility mode on Intel.
     * Normally we advertise the actual CPU vendor, but you can
     * override this using the 'vendor' property if you want to use
     * KVM's sysenter/syscall emulation in compatibility mode and
     * when doing cross vendor migration
     */

    /*
     * vendor property is set here but then overloaded with the
     * host cpu vendor for KVM and HVF.
     */
    object_property_set_str(OBJECT(cpu), "vendor", def->vendor, &error_abort);

    if (def->avx10_version) {
        object_property_set_uint(OBJECT(cpu), "avx10-version", def->avx10_version, &error_abort);
    }

    if (def->cpuid_0x1f) {
        object_property_set_bool(OBJECT(cpu), "x-force-cpuid-0x1f", def->cpuid_0x1f, &error_abort);
    }
    x86_cpu_apply_version_props(cpu, model);

    /*
     * Properties in versioned CPU model are not user specified features.
     * We can simply clear env->user_features here since it will be filled later
     * in x86_cpu_expand_features() based on plus_features and minus_features.
     */
    memset(&env->user_features, 0, sizeof(env->user_features));
}

void cpu_x86_cpuid(CPUX86State *env, uint32_t index, uint32_t count, uint32_t *eax, uint32_t *ebx, uint32_t *ecx,
                   uint32_t *edx) {
    X86CPU *cpu = env_archcpu(env);
    CPUState *cs = env_cpu(env);
    uint32_t limit;
    uint32_t signature[3];
    X86CPUTopoInfo *topo_info = &env->topo_info;
    uint32_t threads_per_pkg;

    threads_per_pkg = x86_threads_per_pkg(topo_info);

    /* Calculate & apply limits for different index ranges */
    if (index >= 0xC0000000) {
        limit = env->cpuid_xlevel2;
    } else if (index >= 0x80000000) {
        limit = env->cpuid_xlevel;
    } else if (index >= 0x40000000) {
        limit = 0x40000001;
    } else {
        limit = env->cpuid_level;
    }

    if (index > limit) {
        /* Intel documentation states that invalid EAX input will
         * return the same information as EAX=cpuid_level
         * (Intel SDM Vol. 2A - Instruction Set Reference - CPUID)
         */
        index = env->cpuid_level;
    }

    switch (index) {
        case 0:
            *eax = env->cpuid_level;
            *ebx = env->cpuid_vendor1;
            *edx = env->cpuid_vendor2;
            *ecx = env->cpuid_vendor3;
            break;
        case 1:
            *eax = env->cpuid_version;
            *ebx = (cpu->apic_id << 24) | 8 << 8; /* CLFLUSH size in quad words, Linux wants it. */
            *ecx = env->features[FEAT_1_ECX];
            if ((*ecx & CPUID_EXT_XSAVE) && (env->cr[4] & CR4_OSXSAVE_MASK)) {
                *ecx |= CPUID_EXT_OSXSAVE;
            }
            *edx = env->features[FEAT_1_EDX];
            if (threads_per_pkg > 1) {
                uint32_t num;

                /*
                 * For CPUID.01H.EBX[Bits 23-16], AMD requires logical processor
                 * count, but Intel needs maximum number of addressable IDs for
                 * logical processors per package.
                 */
                if ((IS_INTEL_CPU(env) || IS_ZHAOXIN_CPU(env))) {
                    num = 1 << apicid_pkg_offset(topo_info);
                } else {
                    num = threads_per_pkg;
                }

                /* Fixup overflow: max value for bits 23-16 is 255. */
                *ebx |= MIN(num, 255) << 16;
            }
            if (cpu->pdcm_on_even_without_pmu) {
                if (!cpu->enable_pmu) {
                    *ecx &= ~CPUID_EXT_PDCM;
                }
            }
            break;
        case 2: { /* cache info: needed for Pentium Pro compatibility */
            const CPUCaches *caches;

            if (env->enable_legacy_cpuid2_cache) {
                caches = &legacy_intel_cpuid2_cache_info;
            } else if (env->enable_legacy_vendor_cache) {
                caches = &legacy_intel_cache_info;
            } else {
                caches = &env->cache_info;
            }

            if (cpu->cache_info_passthrough) {
                x86_cpu_get_cache_cpuid(index, 0, eax, ebx, ecx, edx);
                break;
            } else if (cpu->vendor_cpuid_only && IS_AMD_CPU(env)) {
                *eax = *ebx = *ecx = *edx = 0;
                break;
            }
            encode_cache_cpuid2(cpu, caches, eax, ebx, ecx, edx);
            break;
        }
        case 4: {
            const CPUCaches *caches;

            if (env->enable_legacy_vendor_cache) {
                caches = &legacy_intel_cache_info;
            } else {
                caches = &env->cache_info;
            }

            /* cache info: needed for Core compatibility */
            if (cpu->cache_info_passthrough) {
                x86_cpu_get_cache_cpuid(index, count, eax, ebx, ecx, edx);
                /*
                 * QEMU has its own number of cores/logical cpus,
                 * set 24..14, 31..26 bit to configured values
                 */
                if (*eax & 31) {
                    int host_vcpus_per_cache = 1 + ((*eax & 0x3FFC000) >> 14);

                    *eax &= ~0xFC000000;
                    *eax |= MIN(max_core_ids_in_package(topo_info), 63) << 26;
                    if (host_vcpus_per_cache > threads_per_pkg) {
                        *eax &= ~0x3FFC000;

                        /* Share the cache at package level. */
                        *eax |= MIN(max_thread_ids_for_cache(topo_info, CPU_TOPOLOGY_LEVEL_SOCKET), 4095) << 14;
                    }
                }
            } else if (cpu->vendor_cpuid_only && IS_AMD_CPU(env)) {
                *eax = *ebx = *ecx = *edx = 0;
            } else {
                *eax = 0;

                switch (count) {
                    case 0: /* L1 dcache info */
                        encode_cache_cpuid4(caches->l1d_cache, topo_info, eax, ebx, ecx, edx);
                        if (!cpu->l1_cache_per_core) {
                            *eax &= ~MAKE_64BIT_MASK(14, 12);
                        }
                        break;
                    case 1: /* L1 icache info */
                        encode_cache_cpuid4(caches->l1i_cache, topo_info, eax, ebx, ecx, edx);
                        if (!cpu->l1_cache_per_core) {
                            *eax &= ~MAKE_64BIT_MASK(14, 12);
                        }
                        break;
                    case 2: /* L2 cache info */
                        encode_cache_cpuid4(caches->l2_cache, topo_info, eax, ebx, ecx, edx);
                        break;
                    case 3: /* L3 cache info */
                        if (cpu->enable_l3_cache) {
                            encode_cache_cpuid4(caches->l3_cache, topo_info, eax, ebx, ecx, edx);
                            break;
                        }
                        /* fall through */
                    default: /* end of info */
                        *eax = *ebx = *ecx = *edx = 0;
                        break;
                }
            }
            break;
        }
        case 5:
            /* MONITOR/MWAIT Leaf */
            *eax = cpu->mwait.eax; /* Smallest monitor-line size in bytes */
            *ebx = cpu->mwait.ebx; /* Largest monitor-line size in bytes */
            *ecx = cpu->mwait.ecx; /* flags */
            *edx = cpu->mwait.edx; /* mwait substates */
            break;
        case 6:
            /* Thermal and Power Leaf */
            *eax = env->features[FEAT_6_EAX];
            *ebx = 0;
            *ecx = 0;
            *edx = 0;
            break;
        case 7:
            /* Structured Extended Feature Flags Enumeration Leaf */
            if (count == 0) {
                /* Maximum ECX value for sub-leaves */
                *eax = env->cpuid_level_func7;
                *ebx = env->features[FEAT_7_0_EBX]; /* Feature flags */
                *ecx = env->features[FEAT_7_0_ECX]; /* Feature flags */
                if ((*ecx & CPUID_7_0_ECX_PKU) && env->cr[4] & CR4_PKE_MASK) {
                    *ecx |= CPUID_7_0_ECX_OSPKE;
                }
                *edx = env->features[FEAT_7_0_EDX]; /* Feature flags */
            } else if (count == 1) {
                *eax = env->features[FEAT_7_1_EAX];
                *ecx = env->features[FEAT_7_1_ECX];
                *edx = env->features[FEAT_7_1_EDX];
                *ebx = 0;
            } else if (count == 2) {
                *edx = env->features[FEAT_7_2_EDX];
                *eax = 0;
                *ebx = 0;
                *ecx = 0;
            } else {
                *eax = 0;
                *ebx = 0;
                *ecx = 0;
                *edx = 0;
            }
            break;
        case 9:
            /* Direct Cache Access Information Leaf */
            *eax = 0; /* Bits 0-31 in DCA_CAP MSR */
            *ebx = 0;
            *ecx = 0;
            *edx = 0;
            break;
        case 0xA:
            /* Architectural Performance Monitoring Leaf */
            if (cpu->enable_pmu) {
                x86_cpu_get_supported_cpuid(0xA, count, eax, ebx, ecx, edx);
            } else {
                *eax = 0;
                *ebx = 0;
                *ecx = 0;
                *edx = 0;
            }
            break;
        case 0xB:
            /* Extended Topology Enumeration Leaf */
            if (!cpu->enable_cpuid_0xb) {
                *eax = *ebx = *ecx = *edx = 0;
                break;
            }

            *ecx = count & 0xff;
            *edx = cpu->apic_id;

            switch (count) {
                case 0:
                    *eax = apicid_core_offset(topo_info);
                    *ebx = topo_info->threads_per_core;
                    *ecx |= CPUID_B_ECX_TOPO_LEVEL_SMT << 8;
                    break;
                case 1:
                    *eax = apicid_pkg_offset(topo_info);
                    *ebx = threads_per_pkg;
                    *ecx |= CPUID_B_ECX_TOPO_LEVEL_CORE << 8;
                    break;
                default:
                    *eax = 0;
                    *ebx = 0;
                    *ecx |= CPUID_B_ECX_TOPO_LEVEL_INVALID << 8;
            }

            assert(!(*eax & ~0x1f));
            *ebx &= 0xffff; /* The count doesn't need to be reliable. */
            break;
        case 0xD: {
            /* Processor Extended State */
            *eax = 0;
            *ebx = 0;
            *ecx = 0;
            *edx = 0;
            if (!(env->features[FEAT_1_ECX] & CPUID_EXT_XSAVE)) {
                break;
            }

            if (count == 0) {
                *ecx = xsave_area_size(x86_cpu_xsave_xcr0_components(cpu), false);
                *eax = env->features[FEAT_XSAVE_XCR0_LO];
                *edx = env->features[FEAT_XSAVE_XCR0_HI];
                /*
                 * The initial value of xcr0 and ebx == 0, On host without kvm
                 * commit 412a3c41(e.g., CentOS 6), the ebx's value always == 0
                 * even through guest update xcr0, this will crash some legacy guest
                 * (e.g., CentOS 6), So set ebx == ecx to workaround it.
                 */
                *ebx = kvm_enabled() ? *ecx : xsave_area_size(env->xcr0, false);
            } else if (count == 1) {
                uint64_t xstate = x86_cpu_xsave_xcr0_components(cpu) | x86_cpu_xsave_xss_components(cpu);

                *eax = env->features[FEAT_XSAVE];
                *ebx = xsave_area_size(xstate, true);
                *ecx = env->features[FEAT_XSAVE_XSS_LO];
                *edx = env->features[FEAT_XSAVE_XSS_HI];
            } else if (count < ARRAY_SIZE(x86_ext_save_areas)) {
                const ExtSaveArea *esa = &x86_ext_save_areas[count];

                *eax = esa->size;
                *ebx = esa->offset;
                *ecx = esa->ecx;
            }
            break;
        }
        case 0x12:
#ifndef CONFIG_USER_ONLY
            if (!kvm_enabled() || !(env->features[FEAT_7_0_EBX] & CPUID_7_0_EBX_SGX)) {
                *eax = *ebx = *ecx = *edx = 0;
                break;
            }

            /*
             * SGX sub-leafs CPUID.0x12.{0x2..N} enumerate EPC sections.  Retrieve
             * the EPC properties, e.g. confidentiality and integrity, from the
             * host's first EPC section, i.e. assume there is one EPC section or
             * that all EPC sections have the same security properties.
             */
            if (count > 1) {
                uint64_t epc_addr, epc_size;

                if (sgx_epc_get_section(count - 2, &epc_addr, &epc_size)) {
                    *eax = *ebx = *ecx = *edx = 0;
                    break;
                }
                host_cpuid(index, 2, eax, ebx, ecx, edx);
                *eax = (uint32_t) (epc_addr & 0xfffff000) | 0x1;
                *ebx = (uint32_t) (epc_addr >> 32);
                *ecx = (uint32_t) (epc_size & 0xfffff000) | (*ecx & 0xf);
                *edx = (uint32_t) (epc_size >> 32);
                break;
            }

            /*
             * SGX sub-leafs CPUID.0x12.{0x0,0x1} are heavily dependent on hardware
             * and KVM, i.e. QEMU cannot emulate features to override what KVM
             * supports.  Features can be further restricted by userspace, but not
             * made more permissive.
             */
            x86_cpu_get_supported_cpuid(0x12, count, eax, ebx, ecx, edx);

            if (count == 0) {
                *eax &= env->features[FEAT_SGX_12_0_EAX];
                *ebx &= env->features[FEAT_SGX_12_0_EBX];
            } else {
                *eax &= env->features[FEAT_SGX_12_1_EAX];
                *ebx &= 0; /* ebx reserve */
                *ecx &= env->features[FEAT_XSAVE_XCR0_LO];
                *edx &= env->features[FEAT_XSAVE_XCR0_HI];

                /* FP and SSE are always allowed regardless of XSAVE/XCR0. */
                *ecx |= XSTATE_FP_MASK | XSTATE_SSE_MASK;

                /* Access to PROVISIONKEY requires additional credentials. */
                if ((*eax & (1U << 4)) && !kvm_enable_sgx_provisioning(cs->kvm_state)) {
                    *eax &= ~(1U << 4);
                }
            }
#endif
            break;
        case 0x14: {
            /* Intel Processor Trace Enumeration */
            *eax = 0;
            *ebx = 0;
            *ecx = 0;
            *edx = 0;
            if (!(env->features[FEAT_7_0_EBX] & CPUID_7_0_EBX_INTEL_PT) || !kvm_enabled()) {
                break;
            }

            /*
             * If these are changed, they should stay in sync with
             * x86_cpu_filter_features().
             */
            if (count == 0) {
                *eax = INTEL_PT_MAX_SUBLEAF;
                *ebx = INTEL_PT_MINIMAL_EBX;
                *ecx = INTEL_PT_MINIMAL_ECX;
                if (env->features[FEAT_14_0_ECX] & CPUID_14_0_ECX_LIP) {
                    *ecx |= CPUID_14_0_ECX_LIP;
                }
            } else if (count == 1) {
                *eax = INTEL_PT_MTC_BITMAP | INTEL_PT_ADDR_RANGES_NUM;
                *ebx = INTEL_PT_PSB_BITMAP | INTEL_PT_CYCLE_BITMAP;
            }
            break;
        }
        case 0x1C: /* Last Branch Records Information Leaf */
            *eax = 0;
            *ebx = 0;
            *ecx = 0;
            *edx = 0;
            if (!(env->features[FEAT_7_0_EDX] & CPUID_7_0_EDX_ARCH_LBR)) {
                break;
            }
            x86_cpu_get_supported_cpuid(0x1C, 0, eax, ebx, ecx, edx);
            *edx = 0; /* EDX is reserved. */
            break;
        case 0x1D: {
            /* AMX TILE */
            *eax = 0;
            *ebx = 0;
            *ecx = 0;
            *edx = 0;
            if (!(env->features[FEAT_7_0_EDX] & CPUID_7_0_EDX_AMX_TILE)) {
                break;
            }

            if (count == 0) {
                /* Highest numbered palette subleaf */
                *eax = INTEL_AMX_TILE_MAX_SUBLEAF;
            } else if (count == 1) {
                /* Tile palette 1 */
                *eax = INTEL_AMX_TOTAL_TILE_BYTES | (INTEL_AMX_BYTES_PER_TILE << 16);
                *ebx = INTEL_AMX_BYTES_PER_ROW | (INTEL_AMX_TILE_MAX_NAMES << 16);
                *ecx = INTEL_AMX_TILE_MAX_ROWS;
            }
            break;
        }
        case 0x1E: {
            /* AMX TMUL */
            *eax = 0;
            *ebx = 0;
            *ecx = 0;
            *edx = 0;
            if (!(env->features[FEAT_7_0_EDX] & CPUID_7_0_EDX_AMX_TILE)) {
                break;
            }

            if (count == 0) {
                uint32_t unused;
                x86_cpu_get_supported_cpuid(0x1E, 0, eax, &unused, &unused, &unused);
                /* Highest numbered palette subleaf */
                *ebx = INTEL_AMX_TMUL_MAX_K | (INTEL_AMX_TMUL_MAX_N << 8);
            } else if (count == 1) {
                *eax = env->features[FEAT_1E_1_EAX];
            }
            break;
        }
        case 0x1F:
            /* V2 Extended Topology Enumeration Leaf */
            if (!x86_has_cpuid_0x1f(cpu)) {
                *eax = *ebx = *ecx = *edx = 0;
                break;
            }

            encode_topo_cpuid1f(env, count, topo_info, eax, ebx, ecx, edx);
            break;
        case 0x24: {
            *eax = 0;
            *ebx = 0;
            *ecx = 0;
            *edx = 0;

            if (!(env->features[FEAT_7_1_EDX] & CPUID_7_1_EDX_AVX10)) {
                break;
            }
            if (count == 0) {
                *eax = env->avx10_max_subleaf;
                *ebx = env->features[FEAT_24_0_EBX] | env->avx10_version;
            } else if (count == 1) {
                *ecx = env->features[FEAT_24_1_ECX];
            }
            break;
        }
        case 0x29:
            *eax = 0;
            *ebx = 0;
            *ecx = 0;
            *edx = 0;
            if ((env->features[FEAT_7_1_EDX] & CPUID_7_1_EDX_APXF) && count == 0) {
                *ebx = env->features[FEAT_29_0_EBX];
            }
            break;
        case 0x40000000:
            /*
             * CPUID code in kvm_arch_init_vcpu() ignores stuff
             * set here, but we restrict to TCG none the less.
             */
            if (tcg_enabled() && cpu->expose_tcg) {
                memcpy(signature, "TCGTCGTCGTCG", 12);
                *eax = 0x40000001;
                *ebx = signature[0];
                *ecx = signature[1];
                *edx = signature[2];
            } else {
                *eax = 0;
                *ebx = 0;
                *ecx = 0;
                *edx = 0;
            }
            break;
        case 0x40000001:
            *eax = 0;
            *ebx = 0;
            *ecx = 0;
            *edx = 0;
            break;
        case 0x80000000:
            *eax = env->cpuid_xlevel;

            if (cpu->vendor_cpuid_only_v2 && (IS_INTEL_CPU(env) || IS_ZHAOXIN_CPU(env))) {
                *ebx = *ecx = *edx = 0;
            } else {
                *ebx = env->cpuid_vendor1;
                *edx = env->cpuid_vendor2;
                *ecx = env->cpuid_vendor3;
            }
            break;
        case 0x80000001:
            *eax = env->cpuid_version;
            *ebx = 0;
            *ecx = env->features[FEAT_8000_0001_ECX];
            *edx = env->features[FEAT_8000_0001_EDX];

            if (tcg_enabled() && IS_INTEL_CPU(env) && !(env->hflags & HF_LMA_MASK)) {
                *edx &= ~CPUID_EXT2_SYSCALL;
            }
            break;
        case 0x80000002:
        case 0x80000003:
        case 0x80000004:
            *eax = env->cpuid_model[(index - 0x80000002) * 4 + 0];
            *ebx = env->cpuid_model[(index - 0x80000002) * 4 + 1];
            *ecx = env->cpuid_model[(index - 0x80000002) * 4 + 2];
            *edx = env->cpuid_model[(index - 0x80000002) * 4 + 3];
            break;
        case 0x80000005: {
            /* cache info (L1 cache/TLB Associativity Field) */
            const CPUCaches *caches;

            if (env->enable_legacy_vendor_cache) {
                caches = &legacy_amd_cache_info;
            } else {
                caches = &env->cache_info;
            }

            if (cpu->cache_info_passthrough) {
                x86_cpu_get_cache_cpuid(index, 0, eax, ebx, ecx, edx);
                break;
            }

            if (cpu->vendor_cpuid_only_v2 && IS_INTEL_CPU(env)) {
                *eax = *ebx = *ecx = *edx = 0;
                break;
            }

            *eax =
                (L1_DTLB_2M_ASSOC << 24) | (L1_DTLB_2M_ENTRIES << 16) | (L1_ITLB_2M_ASSOC << 8) | (L1_ITLB_2M_ENTRIES);
            *ebx =
                (L1_DTLB_4K_ASSOC << 24) | (L1_DTLB_4K_ENTRIES << 16) | (L1_ITLB_4K_ASSOC << 8) | (L1_ITLB_4K_ENTRIES);
            *ecx = encode_cache_cpuid80000005(caches->l1d_cache);
            *edx = encode_cache_cpuid80000005(caches->l1i_cache);
            break;
        }
        case 0x80000006: { /* cache info (L2 cache/TLB/L3 cache) */
            const CPUCaches *caches;

            if (env->enable_legacy_vendor_cache) {
                caches = &legacy_amd_cache_info;
            } else {
                caches = &env->cache_info;
            }

            if (cpu->cache_info_passthrough) {
                x86_cpu_get_cache_cpuid(index, 0, eax, ebx, ecx, edx);
                break;
            }

            if (cpu->vendor_cpuid_only_v2 && (IS_INTEL_CPU(env) || IS_ZHAOXIN_CPU(env))) {
                *eax = *ebx = 0;
                encode_cache_cpuid80000006(caches->l2_cache, NULL, ecx, edx);
                break;
            }

            *eax = (X86_ENC_ASSOC(L2_DTLB_2M_ASSOC) << 28) | (L2_DTLB_2M_ENTRIES << 16) |
                   (X86_ENC_ASSOC(L2_ITLB_2M_ASSOC) << 12) | (L2_ITLB_2M_ENTRIES);
            *ebx = (X86_ENC_ASSOC(L2_DTLB_4K_ASSOC) << 28) | (L2_DTLB_4K_ENTRIES << 16) |
                   (X86_ENC_ASSOC(L2_ITLB_4K_ASSOC) << 12) | (L2_ITLB_4K_ENTRIES);

            encode_cache_cpuid80000006(caches->l2_cache, cpu->enable_l3_cache ? caches->l3_cache : NULL, ecx, edx);
            break;
        }
        case 0x80000007:
            *eax = 0;
            if (cpu->vendor_cpuid_only_v2 && IS_INTEL_CPU(env)) {
                *ebx = 0;
            } else {
                *ebx = env->features[FEAT_8000_0007_EBX];
            }
            *ecx = 0;
            *edx = env->features[FEAT_8000_0007_EDX];
            break;
        case 0x80000008:
            /* virtual & phys address size in low 2 bytes. */
            *eax = cpu->phys_bits;
            if (env->features[FEAT_8000_0001_EDX] & CPUID_EXT2_LM) {
                /* 64 bit processor */
                *eax |= (cpu_x86_virtual_addr_width(env) << 8);
                *eax |= (cpu->guest_phys_bits << 16);
            }
            *ebx = env->features[FEAT_8000_0008_EBX];

            /*
             * Don't emulate Bits [7:0] & Bits [15:12] for Intel/Zhaoxin, since
             * they're using 0x1f leaf.
             */
            if (cpu->vendor_cpuid_only_v2 && (IS_INTEL_CPU(env) || IS_ZHAOXIN_CPU(env))) {
                *ecx = *edx = 0;
                break;
            }

            if (threads_per_pkg > 1) {
                /*
                 * Bits 15:12 is "The number of bits in the initial
                 * Core::X86::Apic::ApicId[ApicId] value that indicate
                 * thread ID within a package".
                 * Bits 7:0 is "The number of threads in the package is NC+1"
                 */
                *ecx = (apicid_pkg_offset(topo_info) << 12) | (threads_per_pkg - 1);
            } else {
                *ecx = 0;
            }
            *edx = 0;
            break;
        case 0x8000000A:
            if (env->features[FEAT_8000_0001_ECX] & CPUID_EXT3_SVM) {
                *eax = 0x00000001; /* SVM Revision */
                *ebx = 0x00000010; /* nr of ASIDs */
                *ecx = 0;
                *edx = env->features[FEAT_SVM]; /* optional features */
            } else {
                *eax = 0;
                *ebx = 0;
                *ecx = 0;
                *edx = 0;
            }
            break;
        case 0x8000001D:
            *eax = 0;
            if (cpu->cache_info_passthrough) {
                x86_cpu_get_cache_cpuid(index, count, eax, ebx, ecx, edx);
                break;
            }
            switch (count) {
                case 0: /* L1 dcache info */
                    encode_cache_cpuid8000001d(env->cache_info.l1d_cache, topo_info, eax, ebx, ecx, edx);
                    break;
                case 1: /* L1 icache info */
                    encode_cache_cpuid8000001d(env->cache_info.l1i_cache, topo_info, eax, ebx, ecx, edx);
                    break;
                case 2: /* L2 cache info */
                    encode_cache_cpuid8000001d(env->cache_info.l2_cache, topo_info, eax, ebx, ecx, edx);
                    break;
                case 3: /* L3 cache info */
                    encode_cache_cpuid8000001d(env->cache_info.l3_cache, topo_info, eax, ebx, ecx, edx);
                    break;
                default: /* end of info */
                    *eax = *ebx = *ecx = *edx = 0;
                    break;
            }
            if (cpu->amd_topoext_features_only) {
                *edx &= CACHE_NO_INVD_SHARING | CACHE_INCLUSIVE;
            }
            break;
        case 0x8000001E:
            if (cpu->core_id <= 255) {
                encode_topo_cpuid8000001e(cpu, topo_info, eax, ebx, ecx, edx);
            } else {
                *eax = 0;
                *ebx = 0;
                *ecx = 0;
                *edx = 0;
            }
            break;
        case 0x8000001F:
            *eax = *ebx = *ecx = *edx = 0;
            if (sev_enabled()) {
                *eax = 0x2;
                *eax |= sev_es_enabled() ? 0x8 : 0;
                *eax |= sev_snp_enabled() ? 0x10 : 0;
                *ebx = sev_get_cbit_position() & 0x3f;             /* EBX[5:0] */
                *ebx |= (sev_get_reduced_phys_bits() & 0x3f) << 6; /* EBX[11:6] */
            }
            break;
        case 0x80000021:
            *eax = *ebx = *ecx = *edx = 0;
            *eax = env->features[FEAT_8000_0021_EAX];
            *ebx = env->features[FEAT_8000_0021_EBX];
            *ecx = env->features[FEAT_8000_0021_ECX];
            break;
        case 0x80000022:
            *eax = *ebx = *ecx = *edx = 0;
            /* AMD Extended Performance Monitoring and Debug */
            if (kvm_enabled() && cpu->enable_pmu &&
                (env->features[FEAT_8000_0022_EAX] & CPUID_8000_0022_EAX_PERFMON_V2)) {
                *eax |= CPUID_8000_0022_EAX_PERFMON_V2;
                *ebx |= kvm_arch_get_supported_cpuid(cs->kvm_state, index, count, R_EBX) & 0xf;
            }
            break;
        case 0xC0000000:
            *eax = env->cpuid_xlevel2;
            *ebx = 0;
            *ecx = 0;
            *edx = 0;
            break;
        case 0xC0000001:
            /* Support for VIA CPU's CPUID instruction */
            *eax = env->cpuid_version;
            *ebx = 0;
            *ecx = 0;
            *edx = env->features[FEAT_C000_0001_EDX];
            break;
        case 0xC0000002:
        case 0xC0000003:
        case 0xC0000004:
            /* Reserved for the future, and now filled with zero */
            *eax = 0;
            *ebx = 0;
            *ecx = 0;
            *edx = 0;
            break;
        default:
            /* reserved values: zero */
            *eax = 0;
            *ebx = 0;
            *ecx = 0;
            *edx = 0;
            break;
    }
}

static void x86_cpu_adjust_level(X86CPU *cpu, uint32_t *min, uint32_t value) {
    if (*min < value) {
        *min = value;
    }
}

/* Increase cpuid_min_{level,xlevel,xlevel2} automatically, if appropriate */
static void x86_cpu_adjust_feat_level(X86CPU *cpu, FeatureWord w) {
    CPUX86State *env = &cpu->env;
    FeatureWordInfo *fi = &feature_word_info[w];
    uint32_t eax = fi->cpuid.eax;
    uint32_t region = eax & 0xF0000000;

    assert(feature_word_info[w].type == CPUID_FEATURE_WORD);
    if (!env->features[w]) {
        return;
    }

    switch (region) {
        case 0x00000000:
            x86_cpu_adjust_level(cpu, &env->cpuid_min_level, eax);
            break;
        case 0x80000000:
            x86_cpu_adjust_level(cpu, &env->cpuid_min_xlevel, eax);
            break;
        case 0xC0000000:
            x86_cpu_adjust_level(cpu, &env->cpuid_min_xlevel2, eax);
            break;
    }

    if (eax == 7) {
        x86_cpu_adjust_level(cpu, &env->cpuid_min_level_func7, fi->cpuid.ecx);
    }
}

/***** Steps involved on loading and filtering CPUID data
 *
 * When initializing and realizing a CPU object, the steps
 * involved in setting up CPUID data are:
 *
 * 1) Loading CPU model definition (X86CPUDefinition). This is
 *    implemented by x86_cpu_load_model() and should be completely
 *    transparent, as it is done automatically by instance_init.
 *    No code should need to look at X86CPUDefinition structs
 *    outside instance_init.
 *
 * 2) CPU expansion. This is done by realize before CPUID
 *    filtering, and will make sure host/accelerator data is
 *    loaded for CPU models that depend on host capabilities
 *    (e.g. "host"). Done by x86_cpu_expand_features().
 *
 * 3) CPUID filtering. This initializes extra data related to
 *    CPUID, and checks if the host supports all capabilities
 *    required by the CPU. Runnability of a CPU model is
 *    determined at this step. Done by x86_cpu_filter_features().
 *
 * Some operations don't require all steps to be performed.
 * More precisely:
 *
 * - CPU instance creation (instance_init) will run only CPU
 *   model loading. CPU expansion can't run at instance_init-time
 *   because host/accelerator data may be not available yet.
 * - CPU realization will perform both CPU model expansion and CPUID
 *   filtering, and return an error in case one of them fails.
 * - query-cpu-definitions needs to run all 3 steps. It needs
 *   to run CPUID filtering, as the 'unavailable-features'
 *   field is set based on the filtering results.
 * - The query-cpu-model-expansion QMP command only needs to run
 *   CPU model loading and CPU expansion. It should not filter
 *   any CPUID data based on host capabilities.
 */

/* Expand CPU configuration data, based on configured features
 * and host/accelerator capabilities when appropriate.
 */
void x86_cpu_expand_features(X86CPU *cpu, Error **errp) {
    X86CPUClass *xcc = X86_CPU_GET_CLASS(cpu);
    CPUX86State *env = &cpu->env;
    FeatureWord w;
    int i;
    GList *l;

    for (l = plus_features; l; l = l->next) {
        const char *prop = l->data;
        if (!object_property_set_bool(OBJECT(cpu), prop, true, errp)) {
            return;
        }
    }

    for (l = minus_features; l; l = l->next) {
        const char *prop = l->data;
        if (!object_property_set_bool(OBJECT(cpu), prop, false, errp)) {
            return;
        }
    }

    /* TODO: Now xcc->max_features doesn't overwrite features
     * set using QOM properties, and we can convert
     * plus_features & minus_features to global properties
     * inside x86_cpu_parse_featurestr() too.
     */
    if (xcc->max_features) {
        for (w = 0; w < FEATURE_WORDS; w++) {
            /* Override only features that weren't set explicitly
             * by the user.
             */
            env->features[w] |= x86_cpu_get_supported_feature_word(cpu, w) & ~env->user_features[w] &
                                ~feature_word_info[w].no_autoenable_flags;
        }

        if ((env->features[FEAT_7_1_EDX] & CPUID_7_1_EDX_AVX10) && !env->avx10_version) {
            uint8_t version = x86_cpu_get_host_avx10_version();

            if (!object_property_set_uint(OBJECT(cpu), "avx10-version", version, errp)) {
                return;
            }
        }
    }

    if (x86_threads_per_pkg(&env->topo_info) > 1) {
        env->features[FEAT_1_EDX] |= CPUID_HT;

        /*
         * The Linux kernel checks for the CMPLegacy bit and
         * discards multiple thread information if it is set.
         * So don't set it here for Intel (and other processors
         * following Intel's behavior) to make Linux guests happy.
         */
        if (!IS_INTEL_CPU(env) && !IS_ZHAOXIN_CPU(env)) {
            env->features[FEAT_8000_0001_ECX] |= CPUID_EXT3_CMP_LEG;
        }
    }

    if (!cpu->enable_pmu) {
        /* PDCM is fixed1 bit for TDX */
        if (!cpu->pdcm_on_even_without_pmu && !is_tdx_vm()) {
            env->features[FEAT_1_ECX] &= ~CPUID_EXT_PDCM;
        }

        env->features[FEAT_7_0_EDX] &= ~CPUID_7_0_EDX_ARCH_LBR;
    }

    for (i = 0; i < ARRAY_SIZE(feature_dependencies); i++) {
        FeatureDep *d = &feature_dependencies[i];
        if (!(env->features[d->from.index] & d->from.mask)) {
            uint64_t unavailable_features = env->features[d->to.index] & d->to.mask;

            /* Not an error unless the dependent feature was added explicitly.  */
            mark_unavailable_features(cpu, d->to.index, unavailable_features & env->user_features[d->to.index],
                                      "This feature depends on other features that were not requested");

            env->features[d->to.index] &= ~unavailable_features;
        }
    }

    if (!kvm_enabled() || !cpu->expose_kvm) {
        env->features[FEAT_KVM] = 0;
    }

    /*
     * Since Intel MPX had been previously deprecated, APX re-purposes the
     * 128-byte XSAVE area that had been previously allocated by MPX (state
     * component indices 3 and 4, making up a 128-byte area located at an
     * offset of 960 bytes into an un-compacted XSAVE buffer), as a single
     * state component housing 128-bytes of storage for EGPRs (8-bytes * 16
     * registers).
     *
     * Check the conflict between MPX and APX before initializing xsave
     * components.
     */
    if ((env->features[FEAT_7_0_EBX] & CPUID_7_0_EBX_MPX) && (env->features[FEAT_7_1_EDX] & CPUID_7_1_EDX_APXF)) {
        mark_unavailable_features(cpu, FEAT_7_0_EBX, CPUID_7_0_EBX_MPX, "this feature conflicts with APX");
        mark_unavailable_features(cpu, FEAT_7_1_EDX, CPUID_7_1_EDX_APXF, "this feature conflicts with MPX");
    }

    x86_cpu_enable_xsave_components(cpu);

    /* CPUID[EAX=7,ECX=0].EBX always increased level automatically: */
    x86_cpu_adjust_feat_level(cpu, FEAT_7_0_EBX);
    x86_cpu_adjust_feat_level(cpu, FEAT_1_EDX);
    x86_cpu_adjust_feat_level(cpu, FEAT_1_ECX);
    x86_cpu_adjust_feat_level(cpu, FEAT_6_EAX);
    x86_cpu_adjust_feat_level(cpu, FEAT_7_0_ECX);
    x86_cpu_adjust_feat_level(cpu, FEAT_7_1_EAX);
    x86_cpu_adjust_feat_level(cpu, FEAT_7_1_ECX);
    x86_cpu_adjust_feat_level(cpu, FEAT_7_1_EDX);
    x86_cpu_adjust_feat_level(cpu, FEAT_7_2_EDX);
    x86_cpu_adjust_feat_level(cpu, FEAT_8000_0001_EDX);
    x86_cpu_adjust_feat_level(cpu, FEAT_8000_0001_ECX);
    x86_cpu_adjust_feat_level(cpu, FEAT_8000_0007_EDX);
    x86_cpu_adjust_feat_level(cpu, FEAT_8000_0008_EBX);
    x86_cpu_adjust_feat_level(cpu, FEAT_C000_0001_EDX);
    x86_cpu_adjust_feat_level(cpu, FEAT_SVM);
    x86_cpu_adjust_feat_level(cpu, FEAT_XSAVE);

    /* Intel Processor Trace requires CPUID[0x14] */
    if ((env->features[FEAT_7_0_EBX] & CPUID_7_0_EBX_INTEL_PT)) {
        x86_cpu_adjust_level(cpu, &cpu->env.cpuid_min_level, 0x14);
    }

    /*
     * Intel CPU topology with multi-dies support requires CPUID[0x1F].
     * For AMD Rome/Milan, cpuid level is 0x10, and guest OS should detect
     * extended toplogy by leaf 0xB. Only adjust it for Intel CPU, unless
     * cpu->vendor_cpuid_only has been unset for compatibility with older
     * machine types.
     */
    if (x86_has_cpuid_0x1f(cpu) && (IS_INTEL_CPU(env) || !cpu->vendor_cpuid_only)) {
        x86_cpu_adjust_level(cpu, &env->cpuid_min_level, 0x1F);
    }

    /* Advanced Vector Extensions 10 (AVX10) requires CPUID[0x24] */
    if (env->features[FEAT_7_1_EDX] & CPUID_7_1_EDX_AVX10) {
        x86_cpu_adjust_level(cpu, &env->cpuid_min_level, 0x24);
    }

    /* Advanced Performance Extensions (APX) requires CPUID[0x29] */
    if (env->features[FEAT_7_1_EDX] & CPUID_7_1_EDX_APXF) {
        x86_cpu_adjust_level(cpu, &env->cpuid_min_level, 0x29);
    }

    /* SVM requires CPUID[0x8000000A] */
    if (env->features[FEAT_8000_0001_ECX] & CPUID_EXT3_SVM) {
        x86_cpu_adjust_level(cpu, &env->cpuid_min_xlevel, 0x8000000A);
    }

    /* SEV requires CPUID[0x8000001F] */
    if (sev_enabled()) {
        x86_cpu_adjust_level(cpu, &env->cpuid_min_xlevel, 0x8000001F);
    }

    if (env->features[FEAT_8000_0021_EAX]) {
        x86_cpu_adjust_level(cpu, &env->cpuid_min_xlevel, 0x80000021);
    }

    /* SGX requires CPUID[0x12] for EPC enumeration */
    if (env->features[FEAT_7_0_EBX] & CPUID_7_0_EBX_SGX) {
        x86_cpu_adjust_level(cpu, &env->cpuid_min_level, 0x12);
    }

    /* Set cpuid_*level* based on cpuid_min_*level, if not explicitly set */
    if (env->cpuid_level_func7 == UINT32_MAX) {
        env->cpuid_level_func7 = env->cpuid_min_level_func7;
    }
    if (env->cpuid_level == UINT32_MAX) {
        env->cpuid_level = env->cpuid_min_level;
    }
    if (env->cpuid_xlevel == UINT32_MAX) {
        env->cpuid_xlevel = env->cpuid_min_xlevel;
    }
    if (env->cpuid_xlevel2 == UINT32_MAX) {
        env->cpuid_xlevel2 = env->cpuid_min_xlevel2;
    }

    if (kvm_enabled() && !kvm_hyperv_expand_features(cpu, errp)) {
        return;
    }
}

/*
 * Finishes initialization of CPUID data, filters CPU feature
 * words based on host availability of each feature.
 *
 * Returns: true if any flag is not supported by the host, false otherwise.
 */
static bool x86_cpu_filter_features(X86CPU *cpu, bool verbose) {
    CPUX86State *env = &cpu->env;
    FeatureWord w;
    const char *prefix = NULL;
    bool have_filtered_features;

    uint32_t eax_0, ebx_0, ecx_0, edx_0;
    uint32_t eax_1, ebx_1, ecx_1, edx_1;

    if (verbose) {
        prefix = accel_uses_host_cpuid() ? "host doesn't support requested feature"
                                         : "TCG doesn't support requested feature";
    }

    for (w = 0; w < FEATURE_WORDS; w++) {
        uint64_t host_feat = x86_cpu_get_supported_feature_word(NULL, w);
        uint64_t requested_features = env->features[w];
        uint64_t unavailable_features = requested_features & ~host_feat;
        mark_unavailable_features(cpu, w, unavailable_features, prefix);
    }

    /*
     * Check that KVM actually allows the processor tracing features that
     * are advertised by cpu_x86_cpuid().  Keep these two in sync.
     */
    if ((env->features[FEAT_7_0_EBX] & CPUID_7_0_EBX_INTEL_PT) && kvm_enabled()) {
        x86_cpu_get_supported_cpuid(0x14, 0, &eax_0, &ebx_0, &ecx_0, &edx_0);
        x86_cpu_get_supported_cpuid(0x14, 1, &eax_1, &ebx_1, &ecx_1, &edx_1);

        if (!eax_0 || ((ebx_0 & INTEL_PT_MINIMAL_EBX) != INTEL_PT_MINIMAL_EBX) ||
            ((ecx_0 & INTEL_PT_MINIMAL_ECX) != INTEL_PT_MINIMAL_ECX) ||
            ((eax_1 & INTEL_PT_MTC_BITMAP) != INTEL_PT_MTC_BITMAP) ||
            ((eax_1 & INTEL_PT_ADDR_RANGES_NUM_MASK) < INTEL_PT_ADDR_RANGES_NUM) ||
            ((ebx_1 & (INTEL_PT_PSB_BITMAP | INTEL_PT_CYCLE_BITMAP)) !=
             (INTEL_PT_PSB_BITMAP | INTEL_PT_CYCLE_BITMAP)) ||
            ((ecx_0 & CPUID_14_0_ECX_LIP) != (env->features[FEAT_14_0_ECX] & CPUID_14_0_ECX_LIP))) {
            /*
             * Processor Trace capabilities aren't configurable, so if the
             * host can't emulate the capabilities we report on
             * cpu_x86_cpuid(), intel-pt can't be enabled on the current host.
             */
            mark_unavailable_features(cpu, FEAT_7_0_EBX, CPUID_7_0_EBX_INTEL_PT, prefix);
        }
    }

    have_filtered_features = x86_cpu_have_filtered_features(cpu);

    if (env->features[FEAT_7_1_EDX] & CPUID_7_1_EDX_AVX10) {
        uint8_t version = x86_cpu_get_host_avx10_version();

        if (version < env->avx10_version) {
            /*
             * With x-force-features=on, CPUID_7_1_EDX_AVX10 will not be masked
             * off, so there's no need to zero avx10 version.
             */
            if (!cpu->force_features) {
                if (prefix) {
                    warn_report("%s: avx10.%d. Adjust to avx10.%d", prefix, env->avx10_version, version);
                }
                /*
                 * Discrete feature bits have been checked and filtered based
                 * on host support. So it's safe to change version without
                 * reverting other feature bits.
                 */
                env->avx10_version = version;
            } else {
                if (prefix) {
                    warn_report("%s: avx10.%d.", prefix, env->avx10_version);
                }
            }
            have_filtered_features = true;
        }
    } else if (env->avx10_version) {
        if (prefix) {
            warn_report("%s: avx10.%d.", prefix, env->avx10_version);
        }
        have_filtered_features = true;
    }

    return have_filtered_features;
}

static void x86_cpu_realizefn(DeviceState *dev, Error **errp) {
    CPUState *cs = CPU(dev);
    X86CPU *cpu = X86_CPU(dev);
    X86CPUClass *xcc = X86_CPU_GET_CLASS(dev);
    CPUX86State *env = &cpu->env;
    Error *local_err = NULL;
    unsigned requested_lbr_fmt;

#if defined(CONFIG_TCG) && !defined(CONFIG_USER_ONLY)
    /* Use pc-relative instructions in system-mode */
    tcg_cflags_set(cs, CF_PCREL);
#endif

    /*
     * x-vendor-cpuid-only and v2 should be initernal only. But
     * QEMU doesn't support "internal" property.
     */
    if (!cpu->vendor_cpuid_only && cpu->vendor_cpuid_only_v2) {
        error_setg(errp, "x-vendor-cpuid-only-v2 property "
                         "depends on x-vendor-cpuid-only");
        return;
    }

    if (cpu->apic_id == UNASSIGNED_APIC_ID) {
        error_setg(errp, "apic-id property was not initialized properly");
        return;
    }

    /*
     * Process Hyper-V enlightenments.
     * Note: this currently has to happen before the expansion of CPU features.
     */
    x86_cpu_hyperv_realize(cpu);

    x86_cpu_expand_features(cpu, &local_err);
    if (local_err) {
        goto out;
    }

    /*
     * Override env->features[FEAT_PERF_CAPABILITIES].LBR_FMT
     * with user-provided setting.
     */
    if (cpu->lbr_fmt != ~PERF_CAP_LBR_FMT) {
        if ((cpu->lbr_fmt & PERF_CAP_LBR_FMT) != cpu->lbr_fmt) {
            error_setg(errp, "invalid lbr-fmt");
            return;
        }
        env->features[FEAT_PERF_CAPABILITIES] &= ~PERF_CAP_LBR_FMT;
        env->features[FEAT_PERF_CAPABILITIES] |= cpu->lbr_fmt;
    }

    /*
     * vPMU LBR is supported when 1) KVM is enabled 2) Option pmu=on and
     * 3)vPMU LBR format matches that of host setting.
     */
    requested_lbr_fmt = env->features[FEAT_PERF_CAPABILITIES] & PERF_CAP_LBR_FMT;
    if (requested_lbr_fmt && kvm_enabled()) {
        uint64_t host_perf_cap = x86_cpu_get_supported_feature_word(NULL, FEAT_PERF_CAPABILITIES);
        unsigned host_lbr_fmt = host_perf_cap & PERF_CAP_LBR_FMT;

        if (!cpu->enable_pmu) {
            error_setg(errp, "vPMU: LBR is unsupported without pmu=on");
            return;
        }
        if (requested_lbr_fmt != host_lbr_fmt) {
            error_setg(errp,
                       "vPMU: the lbr-fmt value (0x%x) does not match "
                       "the host value (0x%x).",
                       requested_lbr_fmt, host_lbr_fmt);
            return;
        }
    }

    if (x86_cpu_filter_features(cpu, cpu->check_cpuid || cpu->enforce_cpuid)) {
        if (cpu->enforce_cpuid) {
            error_setg(&local_err, accel_uses_host_cpuid() ? "Host doesn't support requested features"
                                                           : "TCG doesn't support requested features");
            goto out;
        }
    }

    /* On AMD CPUs, some CPUID[8000_0001].EDX bits must match the bits on
     * CPUID[1].EDX.
     */
    if (IS_AMD_CPU(env)) {
        env->features[FEAT_8000_0001_EDX] &= ~CPUID_EXT2_AMD_ALIASES;
        env->features[FEAT_8000_0001_EDX] |= (env->features[FEAT_1_EDX] & CPUID_EXT2_AMD_ALIASES);
    }

    x86_cpu_set_sgxlepubkeyhash(env);

    /*
     * note: the call to the framework needs to happen after feature expansion,
     * but before the checks/modifications to ucode_rev, mwait, phys_bits.
     * These may be set by the accel-specific code,
     * and the results are subsequently checked / assumed in this function.
     */
    cpu_exec_realizefn(cs, &local_err);
    if (local_err != NULL) {
        error_propagate(errp, local_err);
        return;
    }

    if (xcc->host_cpuid_required && !accel_uses_host_cpuid()) {
        g_autofree char *name = x86_cpu_class_get_model_name(xcc);
        error_setg(&local_err, "CPU model '%s' requires KVM or HVF", name);
        goto out;
    }

    if (cpu->guest_phys_bits == -1) {
        /*
         * If it was not set by the user, or by the accelerator via
         * cpu_exec_realizefn, clear.
         */
        cpu->guest_phys_bits = 0;
    }

    if (cpu->ucode_rev == 0) {
        /*
         * The default is the same as KVM's. Note that this check
         * needs to happen after the evenual setting of ucode_rev in
         * accel-specific code in cpu_exec_realizefn.
         */
        if (IS_AMD_CPU(env)) {
            cpu->ucode_rev = 0x01000065;
        } else {
            cpu->ucode_rev = 0x100000000ULL;
        }
    }

    /*
     * mwait extended info: needed for Core compatibility
     * We always wake on interrupt even if host does not have the capability.
     *
     * requires the accel-specific code in cpu_exec_realizefn to
     * have already acquired the CPUID data into cpu->mwait.
     */
    cpu->mwait.ecx |= CPUID_MWAIT_EMX | CPUID_MWAIT_IBE;

    /*
     * Most Intel and certain AMD CPUs support hyperthreading. Even though QEMU
     * fixes this issue by adjusting CPUID_0000_0001_EBX and CPUID_8000_0008_ECX
     * based on inputs (sockets,cores,threads), it is still better to give
     * users a warning.
     */
    if (IS_AMD_CPU(env) && !(env->features[FEAT_8000_0001_ECX] & CPUID_EXT3_TOPOEXT) &&
        env->topo_info.threads_per_core > 1) {
        warn_report_once("This family of AMD CPU doesn't support "
                         "hyperthreading(%d). Please configure -smp "
                         "options properly or try enabling topoext "
                         "feature.",
                         env->topo_info.threads_per_core);
    }

    /* For 64bit systems think about the number of physical bits to present.
     * ideally this should be the same as the host; anything other than matching
     * the host can cause incorrect guest behaviour.
     * QEMU used to pick the magic value of 40 bits that corresponds to
     * consumer AMD devices but nothing else.
     *
     * Note that this code assumes features expansion has already been done
     * (as it checks for CPUID_EXT2_LM), and also assumes that potential
     * phys_bits adjustments to match the host have been already done in
     * accel-specific code in cpu_exec_realizefn.
     */
    if (env->features[FEAT_8000_0001_EDX] & CPUID_EXT2_LM) {
        if (cpu->phys_bits && cpu->phys_bits < 32) {
            error_setg(errp,
                       "phys-bits should be at least 32"
                       " (but is %u)",
                       cpu->phys_bits);
            return;
        }
        /*
         * 0 means it was not explicitly set by the user (or by machine
         * compat_props or by the host code in host-cpu.c).
         * In this case, the default is the value used by TCG (40).
         */
        if (cpu->phys_bits == 0) {
            cpu->phys_bits = TCG_PHYS_ADDR_BITS;
        }
        if (cpu->guest_phys_bits && (cpu->guest_phys_bits > cpu->phys_bits || cpu->guest_phys_bits < 32)) {
            error_setg(errp,
                       "guest-phys-bits should be between 32 and %u "
                       " (but is %u)",
                       cpu->phys_bits, cpu->guest_phys_bits);
            return;
        }
    } else {
        /* For 32 bit systems don't use the user set value, but keep
         * phys_bits consistent with what we tell the guest.
         */
        if (cpu->phys_bits != 0) {
            error_setg(errp, "phys-bits is not user-configurable in 32 bit");
            return;
        }
        if (cpu->guest_phys_bits != 0) {
            error_setg(errp, "guest-phys-bits is not user-configurable in 32 bit");
            return;
        }

        if (env->features[FEAT_1_EDX] & (CPUID_PSE36 | CPUID_PAE)) {
            cpu->phys_bits = 36;
        } else {
            cpu->phys_bits = 32;
        }
    }

    /* Cache information initialization */
    if (!cpu->legacy_cache) {
        const CPUCaches *cache_info = xcc->model ? x86_cpu_get_versioned_cache_info(cpu, xcc->model) : NULL;

        if (!cache_info) {
            g_autofree char *name = x86_cpu_class_get_model_name(xcc);
            error_setg(errp, "CPU model '%s' doesn't support legacy-cache=off", name);
            return;
        }
        env->cache_info = *cache_info;
    } else {
        /* Build legacy cache information */
        if (!cpu->consistent_cache) {
            env->enable_legacy_cpuid2_cache = true;
        }

        if (!cpu->vendor_cpuid_only_v2) {
            env->enable_legacy_vendor_cache = true;
        }

        if (IS_AMD_CPU(env)) {
            env->cache_info = legacy_amd_cache_info;
        } else {
            env->cache_info = legacy_intel_cache_info;
        }
    }

#ifndef CONFIG_USER_ONLY
    MachineState *ms = MACHINE(qdev_get_machine());
    MachineClass *mc = MACHINE_GET_CLASS(ms);

    if (mc->smp_props.has_caches) {
        if (!x86_cpu_update_smp_cache_topo(ms, cpu, errp)) {
            return;
        }
    }

    qemu_register_reset(x86_cpu_machine_reset_cb, cpu);

    if (cpu->env.features[FEAT_1_EDX] & CPUID_APIC || ms->smp.cpus > 1) {
        x86_cpu_apic_create(cpu, &local_err);
        if (local_err != NULL) {
            goto out;
        }
    }
#endif

    mce_init(cpu);

    x86_cpu_gdb_init(cs);
    qemu_init_vcpu(cs);

#ifndef CONFIG_USER_ONLY
    x86_cpu_apic_realize(cpu, &local_err);
    if (local_err != NULL) {
        goto out;
    }
#endif /* !CONFIG_USER_ONLY */
    cpu_reset(cs);

    xcc->parent_realize(dev, &local_err);

out:
    if (local_err != NULL) {
        error_propagate(errp, local_err);
        return;
    }
}

static void x86_cpu_init_default_topo(X86CPU *cpu) {
    CPUX86State *env = &cpu->env;

    env->topo_info = (X86CPUTopoInfo) {1, 1, 1, 1};

    /* thread, core and socket levels are set by default. */
    set_bit(CPU_TOPOLOGY_LEVEL_THREAD, env->avail_cpu_topo);
    set_bit(CPU_TOPOLOGY_LEVEL_CORE, env->avail_cpu_topo);
    set_bit(CPU_TOPOLOGY_LEVEL_SOCKET, env->avail_cpu_topo);
}
