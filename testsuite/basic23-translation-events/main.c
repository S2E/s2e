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
/// Runs code in a code segment whose base is not zero, which the test creates
/// in the LDT with modify_ldt(), so that the TranslationEventChecker plugin can
/// check the pc that the instruction end handlers receive. The code also has a
/// "jmp rel8" and a "mov (%ebx), %eax", whose register masks the plugin checks.
/// It starts 32 bytes before the end of a page, so that the translation block
/// that starts after the jmp ends at the page boundary without a jump of its
/// own, where the instruction end event of its last instruction must run once.

#include <asm/ldt.h>
#include <inttypes.h>
#include <sys/syscall.h>
#include <unistd.h>

#include <s2e/s2e.h>

/// The base of the code segment. It is a multiple of the page size, so that
/// the page boundaries of eip and of the linear address coincide.
#define SEGMENT_BASE 0x1000

/// The selector of entry 0 of the LDT, with the requested privilege level 3.
#define SEGMENT_SELECTOR ((0 << 3) | 4 | 3)

/// Called with a far call through SEGMENT_SELECTOR. Loads the 32-bit value at
/// EBX into EAX, then returns with a far return.
extern char segment_code[];

__asm__(".text\n"
        ".p2align 12\n"
        ".fill 4096 - 32, 1, 0xcc\n"
        "segment_code:\n"
        "    jmp 1f\n"
        "1:  mov (%ebx), %eax\n"
        "    .fill 32, 1, 0x90\n"
        "    lret\n");

int main(void) {
    struct user_desc desc = {
        .entry_number = 0,
        .base_addr = SEGMENT_BASE,
        .limit = 0xfffff,
        .seg_32bit = 1,
        .contents = MODIFY_LDT_CONTENTS_CODE,
        .read_exec_only = 0,
        .limit_in_pages = 1,
        .seg_not_present = 0,
        .useable = 1,
    };

    if (syscall(SYS_modify_ldt, 1, &desc, sizeof(desc)) != 0) {
        s2e_printf("FAILED: modify_ldt\n");
        return 1;
    }

    struct {
        uint32_t offset;
        uint16_t selector;
    } __attribute__((packed)) target = {(uintptr_t) segment_code - SEGMENT_BASE, SEGMENT_SELECTOR};

    uint32_t value = 0x12345678;
    uint32_t result;

    // Run the code several times, so that it also runs from translated blocks
    // that are already in the cache.
    for (int i = 0; i < 3; ++i) {
        __asm__ __volatile__("lcall *%1" : "=a"(result) : "m"(target), "b"(&value) : "memory", "cc");
        if (result != value) {
            s2e_printf("FAILED: the segment code returned %#" PRIx32 "\n", result);
            return 1;
        }
    }

    s2e_printf("All good\n");
    return 0;
}
