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
/// Runs an instruction that sets the flags, asks the FlagsReader plugin for the
/// flags, then uses the flags, all in one translation block. The plugin must
/// return the same flags as pushf, and reading them must not change what the
/// next instructions see. The test does this with concrete and with symbolic
/// operands, so that the instructions run natively and in KLEE.

#include <inttypes.h>
#include <s2e/s2e.h>
#include <stdint.h>

/// The bits of EFLAGS that the tested instructions define: CF, PF, ZF, SF, OF.
#define FLAGS_MASK 0x8c5

/// Runs INSN on operands a and b. Stores the flags that the plugin returns into
/// plugin, the ones that pushf returns after the plugin call into after, and
/// the result of the "below" condition after the plugin call into below.
/// s2e_invoke_plugin() returns its status in EAX, which is ignored here.
#define RUN(INSN, a, b, plugin, after, below)                                                                \
    __asm__ __volatile__("mov %[va], %%rsi\n"                                                                \
                         "mov %[vb], %%rdi\n" INSN                                                           \
                         "\n" S2E_INSTRUCTION_SIMPLE(BASE_S2E_INVOKE_PLUGIN) "setb %[vbelow]\n"              \
                                                                             "pushf\n"                       \
                                                                             "pop %[vafter]\n"               \
                         : [vafter] "=&r"(after), [vbelow] "=&b"(below), "=m"(plugin), "=a"(status)          \
                         : [va] "m"(a), [vb] "m"(b), "a"("FlagsReader"), "c"(&(plugin)), "d"(sizeof(plugin)) \
                         : "rsi", "rdi", "memory", "cc")

/// Runs INSN on operands a and b and returns the flags, without the plugin.
#define EXPECTED(INSN, a, b, flags)                     \
    __asm__ __volatile__("mov %[va], %%rsi\n"           \
                         "mov %[vb], %%rdi\n" INSN "\n" \
                         "pushf\n"                      \
                         "pop %[vflags]\n"              \
                         : [vflags] "=&r"(flags)        \
                         : [va] "m"(a), [vb] "m"(b)     \
                         : "rsi", "rdi", "memory", "cc")

#define CHECK(INSN, a, b)                                                                                           \
    do {                                                                                                            \
        uint64_t va = (a), vb = (b), plugin = 0, after, expected;                                                   \
        uint8_t below;                                                                                              \
        int status;                                                                                                 \
        RUN(INSN, va, vb, plugin, after, below);                                                                    \
        (void) status;                                                                                              \
        EXPECTED(INSN, va, vb, expected);                                                                           \
        if (((plugin ^ expected) | (after ^ expected)) & FLAGS_MASK || below != (expected & 1)) {                   \
            s2e_printf("FAILED: %s: plugin=%#" PRIx64 " after=%#" PRIx64 " below=%d expected=%#" PRIx64 "\n", INSN, \
                       plugin, after, below, expected);                                                             \
            return 1;                                                                                               \
        }                                                                                                           \
    } while (0)

/// Checks instructions whose flags depend on different cc_op values.
static int check(uint64_t a, uint64_t b) {
    CHECK("cmp %%rdi, %%rsi", a, b);
    CHECK("cmpb %%dil, %%sil", a, b);
    CHECK("add %%rdi, %%rsi", a, b);
    CHECK("stc\nadc %%rdi, %%rsi", a, b);
    CHECK("stc\nsbb %%rdi, %%rsi", a, b);
    CHECK("test %%rdi, %%rsi", a, b);
    CHECK("stc\ninc %%rsi", a, b);
    CHECK("clc\ndec %%rsi", a, b);
    CHECK("shl $1, %%rsi", a, b);
    return 0;
}

int main(void) {
    static const uint64_t values[] = {0, 1, 2, 3, 0x7f, 0x80, 0xff, INT64_MAX, (uint64_t) INT64_MIN, UINT64_MAX};
    const unsigned count = sizeof(values) / sizeof(values[0]);

    // S2E cannot page in the plugin name by itself.
    __s2e_touch_string("FlagsReader");

    for (unsigned i = 0; i < count; ++i) {
        for (unsigned j = 0; j < count; ++j) {
            if (check(values[i], values[j])) {
                return 1;
            }
        }
    }

    uint8_t sym_a = 0, other = 0;
    s2e_make_symbolic(&sym_a, sizeof(sym_a), "sym_a");
    s2e_make_symbolic(&other, sizeof(other), "other");

    if (check(sym_a, 3)) {
        return 1;
    }

    // Reading the flags must not make a value concrete that they do not depend on.
    if (!s2e_is_symbolic(&other, sizeof(other))) {
        s2e_printf("FAILED: an unrelated value became concrete\n");
        return 1;
    }

    s2e_printf("All good\n");
    return 0;
}
