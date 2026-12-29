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
/// Checks that cpuid returns the same registers when it runs natively and in
/// KLEE. A block that loads a symbolic value into a register runs in KLEE.

#include <s2e/s2e.h>
#include <stdint.h>
#include <string.h>

struct regs {
    uint32_t eax, ebx, ecx, edx;
};

/// Runs cpuid in the same translation block as a load of @p value.
static struct regs cpuid(uint32_t leaf, uint32_t subleaf, const uint32_t *value) {
    struct regs r;
    uint32_t loaded;
    __asm__ __volatile__("mov (%[value]), %[loaded]\n"
                         "cpuid\n"
                         : "=a"(r.eax), "=b"(r.ebx), "=c"(r.ecx), "=d"(r.edx), [loaded] "=&S"(loaded)
                         : "a"(leaf), "c"(subleaf), [value] "D"(value)
                         : "memory");
    (void) loaded;
    return r;
}

int main(void) {
    static const uint32_t leaves[][2] = {
        {0, 0},          {1, 0},          {2, 0},          {4, 0},          {4, 1},          {4, 2},
        {4, 3},          {7, 0},          {0xd, 0},        {0x40000000, 0}, {0x80000000, 0}, {0x80000001, 0},
        {0x80000002, 0}, {0x80000003, 0}, {0x80000004, 0}, {0x80000005, 0}, {0x80000006, 0}, {0x80000008, 0},
    };
    uint32_t concrete = 0, symbolic = 0;

    s2e_make_symbolic(&symbolic, sizeof(symbolic), "symbolic");

    struct regs vendor = cpuid(0, 0, &concrete);
    if (!vendor.eax || !vendor.ebx || !vendor.ecx || !vendor.edx) {
        s2e_printf("FAILED: cpuid returned no vendor\n");
        return 1;
    }

    for (unsigned i = 0; i < sizeof(leaves) / sizeof(leaves[0]); ++i) {
        struct regs native = cpuid(leaves[i][0], leaves[i][1], &concrete);
        struct regs klee = cpuid(leaves[i][0], leaves[i][1], &symbolic);
        if (memcmp(&native, &klee, sizeof(native))) {
            s2e_printf("FAILED: leaf %#x.%u: native=%#x %#x %#x %#x klee=%#x %#x %#x %#x\n", leaves[i][0], leaves[i][1],
                       native.eax, native.ebx, native.ecx, native.edx, klee.eax, klee.ebx, klee.ecx, klee.edx);
            return 1;
        }
    }

    if (!s2e_is_symbolic(&symbolic, sizeof(symbolic))) {
        s2e_printf("FAILED: the symbolic value became concrete\n");
        return 1;
    }

    s2e_printf("All good\n");
    return 0;
}
