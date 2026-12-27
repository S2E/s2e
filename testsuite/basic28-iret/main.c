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
/// Executes iret with a symbolic stack pointer in the frame that it pops. In
/// 64-bit mode, iret always pops the stack pointer and SS, so a user program
/// can do this without a change of privilege level.

#include <s2e/s2e.h>
#include <stdint.h>
#include <x86intrin.h>

/// The frame that iretq pops in 64-bit mode.
typedef struct {
    uint64_t rip;
    uint64_t cs;
    uint64_t rflags;
    uint64_t rsp;
    uint64_t ss;
} iret_frame_t;

/// Executes iretq with @p frame, whose rip field this function fills in.
///
/// @return the stack pointer after iretq
static uint64_t do_iret(iret_frame_t *frame) {
    uint64_t rsp;
    __asm__ __volatile__("mov %%rsp, %%rbx\n"
                         "lea 1f(%%rip), %%rax\n"
                         "mov %%rax, (%1)\n"
                         "mov %1, %%rsp\n"
                         "iretq\n"
                         "1:\n"
                         "mov %%rsp, %0\n"
                         "mov %%rbx, %%rsp\n"
                         : "=&r"(rsp)
                         : "r"(frame)
                         : "rax", "rbx", "memory", "cc");
    return rsp;
}

static int check(int symbolic) {
    static uint8_t stack[4096] __attribute__((aligned(16)));
    iret_frame_t frame;
    uint64_t expected = (uint64_t) &stack[sizeof(stack) / 2];
    uint64_t cs, ss;

    __asm__ __volatile__("mov %%cs, %0\nmov %%ss, %1\n" : "=r"(cs), "=r"(ss));
    frame.cs = cs;
    frame.ss = ss;
    frame.rflags = __readeflags();

    if (symbolic) {
        s2e_make_symbolic(&expected, sizeof(expected), "rsp");
    }
    frame.rsp = expected;

    uint64_t diff = do_iret(&frame) ^ expected;
    if (diff) {
        s2e_printf("FAILED: wrong stack pointer after iret (symbolic=%d)\n", symbolic);
        return -1;
    }

    s2e_printf("passed: iret (symbolic=%d)\n", symbolic);
    return 0;
}

int main(void) {
    // Run the block with concrete data first, then make sure that an iret works
    // after one that popped symbolic data.
    if (check(0) || check(1) || check(0) || check(1)) {
        return -1;
    }

    s2e_printf("All good\n");
    return 0;
}
