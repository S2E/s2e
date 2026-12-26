// Copyright (c) 2026, Vitaly Chipounov
//
// Permission is hereby granted, free of charge, to any person obtaining a copy
// of this software and associated documentation files (the "Software"), to deal
// in the Software without restriction, including without limitation the rights
// to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
// copies of the Software, and to permit persons to whom the Software is
// furnished to do so, subject to the following conditions:
//
// The above copyright notice and this permission notice shall be included in all
// copies or substantial portions of the Software.
//
// THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
// IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
// FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
// AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
// LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
// OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
// SOFTWARE.

/// @file
/// Checks that a 32-bit address in 64-bit mode ignores the upper half of the
/// base register. The address size prefix (0x67) selects 32-bit addresses, so
/// "lea (%eax), %rdx" and "mov (%eax), %edx" use the low 32 bits of RAX. The
/// program is linked without PIE, so that its data is below 4 GB. The test also
/// runs ENTER and LEAVE, whose 64-bit stack pointer must not be truncated.

#include <inttypes.h>
#include <s2e/s2e.h>

static uint32_t g_value = 0x12345678;

static int test_lea(void) {
    uint64_t base = 0xabcd000000000001ULL;
    uint64_t result;

    __asm__ __volatile__("lea (%%eax), %0" : "=r"(result) : "a"(base));
    if (result != 1) {
        s2e_printf("FAILED: lea (%%eax) = %#" PRIx64 "\n", result);
        return 0;
    }

    __asm__ __volatile__("lea 4(%%eax), %0" : "=r"(result) : "a"(base));
    if (result != 5) {
        s2e_printf("FAILED: lea 4(%%eax) = %#" PRIx64 "\n", result);
        return 0;
    }
    return 1;
}

static int test_load(void) {
    uint64_t base = 0xabcd000000000000ULL | (uint32_t) (uintptr_t) &g_value;
    uint32_t value;

    // With the upper half of RAX, the address would not be canonical.
    __asm__ __volatile__("mov (%%eax), %0" : "=r"(value) : "a"(base) : "memory");
    if (value != g_value) {
        s2e_printf("FAILED: mov (%%eax) = %#x\n", value);
        return 0;
    }
    return 1;
}

static int test_enter(void) {
    uint64_t before, after;

    __asm__ __volatile__("mov %%rsp, %0\n"
                         "enter $16, $0\n"
                         "leave\n"
                         "mov %%rsp, %1\n"
                         : "=r"(before), "=r"(after)
                         :
                         : "memory");
    if (before != after) {
        s2e_printf("FAILED: enter/leave changed rsp from %#" PRIx64 " to %#" PRIx64 "\n", before, after);
        return 0;
    }
    return 1;
}

int main(int argc, char **argv) {
    int ok = test_lea();
    ok &= test_load();
    ok &= test_enter();
    if (ok) {
        s2e_printf("All good\n");
    }
    return 0;
}
