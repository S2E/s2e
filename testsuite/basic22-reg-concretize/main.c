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
/// Checks how S2E concretizes registers that native code reads. The program
/// puts a symbolic value into r8 and into the upper half of xmm1, then reads
/// the vmport I/O port. QEMU calls cpu_synchronize_state() when it handles that
/// port, so libs2e returns all registers to QEMU and concretizes the symbolic
/// ones. The test checks that the lower half of xmm1 keeps its value and
/// run-tests checks the register name that the concretization reports.

#include <s2e/s2e.h>
#include <stdint.h>
#include <sys/io.h>

#define VMPORT 0x5658

int main(int argc, char **argv) {
    uint64_t sym_r8 = 0, sym_xmm = 0;
    uint64_t lo = 0x1122334455667788ULL;
    uint64_t lo_out = 0;

    // The target runs as root, see fix-config.sh.
    if (ioperm(VMPORT, 4, 1) < 0) {
        s2e_printf("FAILED: could not get access to I/O port %#x\n", VMPORT);
        return 1;
    }

    s2e_make_symbolic(&sym_r8, sizeof(sym_r8), "sym_r8");
    s2e_make_symbolic(&sym_xmm, sizeof(sym_xmm), "sym_xmm");

    __asm__ __volatile__("mov %[sym_r8], %%r8\n"
                         "movq %[lo], %%xmm1\n"
                         "movhps %[sym_xmm], %%xmm1\n"
                         "mov %[port], %%edx\n"
                         "inl %%dx, %%eax\n"
                         "movq %%xmm1, %[lo_out]\n"
                         : [lo_out] "=m"(lo_out)
                         : [sym_r8] "m"(sym_r8), [sym_xmm] "m"(sym_xmm), [lo] "m"(lo), [port] "i"(VMPORT)
                         : "rax", "rdx", "r8", "xmm1", "memory");

    if (lo_out != lo) {
        s2e_printf("FAILED: the lower half of xmm1 changed from %#llx to %#llx\n", (unsigned long long) lo,
                   (unsigned long long) lo_out);
        return 1;
    }

    s2e_printf("All good\n");
    return 0;
}
