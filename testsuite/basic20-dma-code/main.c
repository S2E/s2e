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
/// Checks that a disk read invalidates the translated code of the pages that it
/// overwrites. The program reads a file with O_DIRECT, so that the disk
/// controller writes the data into the buffer with DMA (direct memory access).
/// The buffer starts 512 bytes before a page that holds translated code, and the
/// two pages are physically contiguous because they belong to one huge page. The
/// controller then writes both pages with one DMA transfer whose start is not
/// page aligned.

#define _GNU_SOURCE
#include <fcntl.h>
#include <s2e/s2e.h>
#include <stdint.h>
#include <string.h>
#include <sys/mman.h>
#include <unistd.h>

#define PAGE_SIZE 4096

// The smallest huge page size of x86. Without PAE, i386 has 4 MB pages.
#define HUGE_SIZE (2 * 1024 * 1024)

// O_DIRECT requires the buffer, the length and the file offset to be multiples
// of the logical block size of the disk.
#define BLOCK_SIZE 512

// mov eax, imm32 with an 8-bit value. The encoding is the same in 32-bit and
// 64-bit mode.
#define MOV_EAX(imm) 0xb8, (imm), 0x00, 0x00, 0x00
#define RET          0xc3

#define FILE_NAME "basic20-dma-code.bin"

static int g_failures;

static void fail(const char *msg) {
    s2e_printf("FAILED: %s\n", msg);
    ++g_failures;
}

/// Returns an executable huge page, or NULL if there is none. fix-config.sh
/// makes the bootstrap script reserve one.
static uint8_t *alloc_huge(void) {
    // The kernel rounds the size up to the size of a huge page.
    uint8_t *ret =
        mmap(NULL, HUGE_SIZE, PROT_READ | PROT_WRITE | PROT_EXEC, MAP_PRIVATE | MAP_ANONYMOUS | MAP_HUGETLB, -1, 0);
    return ret == MAP_FAILED ? NULL : ret;
}

static uint32_t run(const uint8_t *code) {
    uint32_t (*volatile fn)(void) = (uint32_t (*)(void)) code;
    return fn();
}

static void check(const char *name, uint32_t actual, uint32_t expected) {
    if (actual != expected) {
        s2e_printf("FAILED: %s: got %#x, expected %#x\n", name, actual, expected);
        ++g_failures;
    } else {
        s2e_printf("passed: %s\n", name);
    }
}

/// Writes the file that the test reads. Its first BLOCK_SIZE bytes go to the
/// end of the page before the code, and the code that replaces the old one
/// follows them.
static int write_file(void) {
    const uint8_t new_code[] = {MOV_EAX(0x22), RET};
    uint8_t data[PAGE_SIZE];

    memset(data, 0xcc, sizeof(data));
    memcpy(data + BLOCK_SIZE, new_code, sizeof(new_code));

    int fd = open(FILE_NAME, O_CREAT | O_TRUNC | O_WRONLY, 0644);
    if (fd < 0) {
        return -1;
    }

    int ret = write(fd, data, sizeof(data)) == sizeof(data) && fsync(fd) == 0 ? 0 : -1;
    close(fd);
    return ret;
}

static void test_dma_into_code(void) {
    const uint8_t old_code[] = {MOV_EAX(0x11), RET};
    const uint8_t new_code[] = {MOV_EAX(0x22), RET};

    uint8_t *buf = alloc_huge();
    if (!buf) {
        fail("could not get a huge page");
        return;
    }

    if (write_file() < 0) {
        fail("could not write " FILE_NAME);
        return;
    }

    // The first page holds data only, and the second one holds the code.
    uint8_t *code = buf + PAGE_SIZE;
    memset(buf, 0xaa, PAGE_SIZE);
    memcpy(code, old_code, sizeof(old_code));
    check("code before the read", run(code), 0x11);

    int fd = open(FILE_NAME, O_RDONLY | O_DIRECT);
    if (fd < 0) {
        fail("could not open " FILE_NAME " with O_DIRECT");
        return;
    }

    ssize_t size = pread(fd, code - BLOCK_SIZE, PAGE_SIZE, 0);
    close(fd);
    unlink(FILE_NAME);

    if (size != PAGE_SIZE) {
        fail("could not read " FILE_NAME);
        return;
    }

    if (memcmp(code, new_code, sizeof(new_code)) != 0) {
        fail("the read did not write the new code");
        return;
    }

    check("code after the read", run(code), 0x22);
}

int main(int argc, char **argv) {
    test_dma_into_code();

    if (g_failures == 0) {
        s2e_printf("All good\n");
    }

    return 0;
}
