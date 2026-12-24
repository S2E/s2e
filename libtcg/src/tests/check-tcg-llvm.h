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
/// The CPU state that the translation blocks of check-tcg-llvm run on.
///
/// The test runs each translation block on a TestEnv, once as host code and
/// once as the LLVM function of the LLVM path, and compares the two states.
/// The memory helpers of check-tcg-llvm-helpers.c read and write the guest
/// memory array of the TestEnv that they get as their env argument.

#ifndef S2E_CHECK_TCG_LLVM_H
#define S2E_CHECK_TCG_LLVM_H

#include <stdint.h>

#define TEST_NB_REGS 4

/// Size of the guest memory in bytes. The helpers wrap guest addresses
/// around it, so it must be a power of two.
#define TEST_MEM_SIZE 64

typedef struct TestEnv {
    uint64_t in64[TEST_NB_REGS];
    uint64_t out64[TEST_NB_REGS];
    uint32_t in32[TEST_NB_REGS];
    uint32_t out32[TEST_NB_REGS];
    uint64_t eip;
    uint32_t cc_op;
    uint8_t mem[TEST_MEM_SIZE];
} TestEnv;

#endif
