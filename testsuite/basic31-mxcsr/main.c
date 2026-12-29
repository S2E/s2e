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
/// Checks that the exception flags of MXCSR survive when the KVM client reads
/// the state of the cpu and writes it back. The VMware port of QEMU does that
/// for each access.

#include <s2e/s2e.h>
#include <stdint.h>
#include <sys/io.h>
#include <unistd.h>

#define VMPORT             0x5658
#define VMPORT_MAGIC       0x564d5868
#define VMPORT_GET_VERSION 10

#define MXCSR_DEFAULT 0x1f80
#define MXCSR_IE      0x01
#define MXCSR_ZE      0x04
#define MXCSR_PE      0x20

/// Computes @p a / @p b with clear exception flags, optionally accesses the
/// VMware port, and returns MXCSR. There is no other instruction that reads
/// MXCSR between the division and the end of the port access.
static uint32_t divide(float a, float b, int sync, uint32_t *version) {
    uint32_t mxcsr = MXCSR_DEFAULT;
    uint32_t eax = VMPORT_MAGIC, ebx = 0, ecx = VMPORT_GET_VERSION, edx = VMPORT;

    __asm__ __volatile__("ldmxcsr %[mxcsr]\n"
                         "divss %[b], %[a]\n"
                         "test %[sync], %[sync]\n"
                         "jz 1f\n"
                         "inl %%dx, %%eax\n"
                         "1:\n"
                         "stmxcsr %[mxcsr]\n"
                         : [mxcsr] "+m"(mxcsr), [a] "+x"(a), "+a"(eax), "+b"(ebx), "+c"(ecx), "+d"(edx)
                         : [b] "x"(b), [sync] "S"(sync)
                         : "cc", "memory");

    // The port returns its magic number in ebx.
    *version = ebx == VMPORT_MAGIC ? eax : 0;
    return mxcsr;
}

int main(int argc, char **argv) {
    static const struct {
        const char *name;
        float a, b;
        uint32_t flags;
    } tests[] = {
        {"no exception", 1.0f, 2.0f, 0},
        {"inexact", 1.0f, 3.0f, MXCSR_PE},
        {"division by zero", 1.0f, 0.0f, MXCSR_ZE},
        {"invalid operation", 0.0f, 0.0f, MXCSR_IE},
    };

    // Only root can access I/O ports.
    if (geteuid()) {
        execlp("sudo", "sudo", argv[0], (char *) NULL);
        s2e_printf("FAILED: could not run sudo\n");
        return -1;
    }

    if (iopl(3) < 0) {
        s2e_printf("FAILED: could not get access to the I/O ports\n");
        return -1;
    }

    int ret = 0;
    for (unsigned i = 0; i < sizeof(tests) / sizeof(tests[0]); ++i) {
        for (int sync = 0; sync < 2; ++sync) {
            uint32_t version;
            uint32_t mxcsr = divide(tests[i].a, tests[i].b, sync, &version);
            if (sync && !version) {
                s2e_printf("FAILED: there is no VMware port\n");
                return -1;
            }
            if (mxcsr != (MXCSR_DEFAULT | tests[i].flags)) {
                s2e_printf("FAILED: %s, sync=%d: mxcsr=%#x instead of %#x\n", tests[i].name, sync, mxcsr,
                           MXCSR_DEFAULT | tests[i].flags);
                ret = -1;
            }
        }
    }

    if (!ret) {
        s2e_printf("All good\n");
    }
    return ret;
}
