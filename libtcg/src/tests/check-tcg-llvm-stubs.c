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
/// Stubs for the functions that libtcg and libutils reference but do not
/// define, so that check-tcg-llvm links without libcpu.
///
/// The helper table of tcg-runtime.c references every helper of
/// tcg-runtime.h. libcpu defines the atomic helpers and helper_lookup_tb_ptr,
/// and libtcg the others. The stubs are weak, so that the definitions of
/// libtcg and of check-tcg-llvm-helpers.c take precedence. The test emits
/// no op that calls a stub, and a stub that runs aborts the test.

#include <stdlib.h>

#define STUB_GLUE_(a, b) a##b
#define glue(a, b)       STUB_GLUE_(a, b)

#define STUB(name)                                         \
    __attribute__((weak)) void glue(helper_, name)(void) { \
        abort();                                           \
    }

#define DEF_HELPER_FLAGS_0(name, ...) STUB(name)
#define DEF_HELPER_FLAGS_1(name, ...) STUB(name)
#define DEF_HELPER_FLAGS_2(name, ...) STUB(name)
#define DEF_HELPER_FLAGS_3(name, ...) STUB(name)
#define DEF_HELPER_FLAGS_4(name, ...) STUB(name)
#define DEF_HELPER_FLAGS_5(name, ...) STUB(name)
#define DEF_HELPER_FLAGS_6(name, ...) STUB(name)
#define DEF_HELPER_FLAGS_7(name, ...) STUB(name)

// IN_HELPER_PROTO skips helper_memset, which is memset itself.
#define IN_HELPER_PROTO
#define HAVE_CMPXCHG128 1
#include <tcg/accel/tcg-runtime.h>

/// The libutils bitmap functions reference this function. QEMU defines it, and
/// libs2e.so resolves it there.
__attribute__((weak)) unsigned long find_next_bit(const unsigned long *addr, unsigned long size, unsigned long offset) {
    abort();
}
