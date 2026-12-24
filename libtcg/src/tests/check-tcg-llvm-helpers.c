/// Copyright (c) 2026, Vitaly Chipounov
///
/// Permission is hereby granted, free of charge, to any person obtaining a copy
/// of this software and associated documentation files (the "Software"), to deal
/// in the Software without restriction, including without limitation the rights
/// to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
/// copies of the Software, and to permit persons to whom the Software is
/// furnished to do so, subject to the following conditions:
///
/// The above copyright notice and this permission notice shall be included in all
/// copies or substantial portions of the Software.
///
/// THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
/// IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
/// FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
/// AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
/// LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
/// OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
/// SOFTWARE.

/// @file
/// The functions that libcpu provides to translated code, reduced to what
/// check-tcg-llvm needs.
///
/// The test links this file into its executable for the host code, and
/// compiles it to the bitcode library that the LLVM translator loads. Both
/// versions run the same code, so a difference between the two runs of a
/// translation block comes from the translation of its ops.
///
/// The memory helpers access TestEnv::mem in little endian byte order, the
/// host order. The test never sets MO_BSWAP. The MemOpIdx and return address
/// arguments do not change the result.

#include <stdint.h>

#include "check-tcg-llvm.h"

#if TARGET_LONG_BITS == 32
typedef uint32_t target_ulong;
#else
typedef uint64_t target_ulong;
#endif

typedef uint32_t MemOpIdx;

static uint64_t load(void *env, uint64_t addr, unsigned size) {
    TestEnv *e = (TestEnv *) env;
    uint64_t value = 0;
    for (unsigned i = 0; i < size; ++i) {
        value |= (uint64_t) e->mem[(addr + i) & (TEST_MEM_SIZE - 1)] << (i * 8);
    }
    return value;
}

static void store(void *env, uint64_t addr, uint64_t value, unsigned size) {
    TestEnv *e = (TestEnv *) env;
    for (unsigned i = 0; i < size; ++i) {
        e->mem[(addr + i) & (TEST_MEM_SIZE - 1)] = value >> (i * 8);
    }
}

uintptr_t helper_ldub_mmu(void *env, uint64_t addr, MemOpIdx oi, uintptr_t ra) {
    return load(env, addr, 1);
}

uintptr_t helper_lduw_mmu(void *env, uint64_t addr, MemOpIdx oi, uintptr_t ra) {
    return load(env, addr, 2);
}

uintptr_t helper_ldul_mmu(void *env, uint64_t addr, MemOpIdx oi, uintptr_t ra) {
    return load(env, addr, 4);
}

uint64_t helper_ldq_mmu(void *env, uint64_t addr, MemOpIdx oi, uintptr_t ra) {
    return load(env, addr, 8);
}

uintptr_t helper_ldsb_mmu(void *env, uint64_t addr, MemOpIdx oi, uintptr_t ra) {
    return (int8_t) load(env, addr, 1);
}

uintptr_t helper_ldsw_mmu(void *env, uint64_t addr, MemOpIdx oi, uintptr_t ra) {
    return (int16_t) load(env, addr, 2);
}

uintptr_t helper_ldsl_mmu(void *env, uint64_t addr, MemOpIdx oi, uintptr_t ra) {
    return (int32_t) load(env, addr, 4);
}

__int128_t helper_ld16_mmu(void *env, uint64_t addr, MemOpIdx oi, uintptr_t ra) {
    __uint128_t lo = load(env, addr, 8);
    __uint128_t hi = load(env, addr + 8, 8);
    return hi << 64 | lo;
}

void helper_stb_mmu(void *env, uint64_t addr, uint32_t val, MemOpIdx oi, uintptr_t ra) {
    store(env, addr, val, 1);
}

void helper_stw_mmu(void *env, uint64_t addr, uint32_t val, MemOpIdx oi, uintptr_t ra) {
    store(env, addr, val, 2);
}

void helper_stl_mmu(void *env, uint64_t addr, uint32_t val, MemOpIdx oi, uintptr_t ra) {
    store(env, addr, val, 4);
}

void helper_stq_mmu(void *env, uint64_t addr, uint64_t val, MemOpIdx oi, uintptr_t ra) {
    store(env, addr, val, 8);
}

void helper_st16_mmu(void *env, uint64_t addr, __int128_t val, MemOpIdx oi, uintptr_t ra) {
    store(env, addr, (uint64_t) val, 8);
    store(env, addr + 8, (uint64_t) ((__uint128_t) val >> 64), 8);
}

/// The helpers that the generic 128-bit expansion calls when the host backend
/// has no 128-bit memory ops (helper_ld_i128 and helper_st_i128 in
/// tcg-runtime.h).
__int128_t helper_ld_i128(void *env, uint64_t addr, uint32_t oi) {
    return helper_ld16_mmu(env, addr, oi, 0);
}

void helper_st_i128(void *env, uint64_t addr, __int128_t val, uint32_t oi) {
    helper_st16_mmu(env, addr, val, oi, 0);
}

/// In S2E, KLEE replaces this function with a handler that forks the state
/// for each value that a symbolic PC can take. The test has only concrete
/// values, which the handler returns unchanged.
target_ulong tcg_llvm_fork_and_concretize(target_ulong value, target_ulong knownMin, target_ulong knownMax,
                                          target_ulong reason) {
    return value;
}
