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
/// Loads and stores 16 bytes of device memory with one SSE instruction, in a
/// translation block that KLEE executes because it uses a symbolic register.
/// The device is the HPET (high precision event timer). The comparator and the
/// interrupt route of its timer 2 are two adjacent 8-byte registers that keep
/// the value that a guest writes. The timer is disabled, so the test does not
/// disturb the guest kernel.

// The address of the HPET does not fit in a signed 32-bit file offset.
#define _FILE_OFFSET_BITS 64

#include <fcntl.h>
#include <s2e/s2e.h>
#include <stdint.h>
#include <string.h>
#include <sys/mman.h>
#include <unistd.h>

#define HPET_BASE       0xfed00000
#define HPET_TIMER2_CMP 0x148
#define PAGE_SIZE       4096

/// Copies 16 bytes from @p src to @p dst and adds 1 to @p value, in one block.
static unsigned long copy16(void *dst, const void *src, unsigned long value) {
    __asm__ __volatile__("jmp 1f\n"
                         "1:\n"
                         "add $1, %0\n"
                         "movups (%1), %%xmm0\n"
                         "movups %%xmm0, (%2)\n"
                         "jmp 2f\n"
                         "2:\n"
                         : "+r"(value)
                         : "r"(src), "r"(dst)
                         : "xmm0", "memory", "cc");
    return value;
}

/// Writes a pattern to @p mmio and reads it back, each with one instruction.
static int check(uint8_t *mmio, unsigned long value, uint8_t seed, const char *name) {
    uint8_t in[16], out[16];
    for (unsigned i = 0; i < sizeof(in); ++i) {
        in[i] = seed + i * 7;
    }
    memset(out, 0, sizeof(out));

    if (copy16(mmio, in, value) != value + 1) {
        s2e_printf("FAILED: %s: wrong sum after the store\n", name);
        return -1;
    }

    // The HPET supports 4-byte reads. They check that the 16-byte store wrote
    // every register in its place.
    uint32_t expected[4];
    memcpy(expected, in, sizeof(expected));
    for (unsigned i = 0; i < 4; ++i) {
        if (((volatile uint32_t *) mmio)[i] != expected[i]) {
            s2e_printf("FAILED: %s: wrong word %d after the store\n", name, i);
            return -1;
        }
    }

    if (copy16(out, mmio, value) != value + 1) {
        s2e_printf("FAILED: %s: wrong sum after the load\n", name);
        return -1;
    }

    if (memcmp(in, out, sizeof(in))) {
        s2e_printf("FAILED: %s: the load returned wrong data\n", name);
        return -1;
    }

    s2e_printf("passed: %s\n", name);
    return 0;
}

int main(int argc, char **argv) {
    // Only root can map device memory.
    if (geteuid()) {
        execlp("sudo", "sudo", argv[0], (char *) NULL);
        s2e_printf("FAILED: could not run sudo\n");
        return -1;
    }

    int fd = open("/dev/mem", O_RDWR | O_SYNC);
    if (fd < 0) {
        s2e_printf("FAILED: could not open /dev/mem\n");
        return -1;
    }

    uint8_t *hpet = mmap(NULL, PAGE_SIZE, PROT_READ | PROT_WRITE, MAP_SHARED, fd, HPET_BASE);
    if (hpet == MAP_FAILED) {
        s2e_printf("FAILED: could not map the HPET\n");
        return -1;
    }
    uint8_t *mmio = hpet + HPET_TIMER2_CMP;

    unsigned long value = 1234;
    if (check(mmio, value, 0x11, "concrete register")) {
        return -1;
    }

    s2e_make_symbolic(&value, sizeof(value), "value");
    if (check(mmio, value, 0x35, "symbolic register")) {
        return -1;
    }

    s2e_printf("All good\n");
    return 0;
}
