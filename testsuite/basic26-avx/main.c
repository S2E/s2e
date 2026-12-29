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
/// Puts concrete and symbolic data in the AVX registers and checks that both
/// halves of the registers survive context switches of the guest (XSAVE and
/// XRSTOR), a fork and the switch to the other state. Also checks the registers
/// when an instruction in the middle of a translation block loads symbolic data.

#include <s2e/s2e.h>
#include <sched.h>
#include <signal.h>
#include <stdint.h>
#include <string.h>
#include <sys/wait.h>
#include <unistd.h>

#ifdef __x86_64__
#define NB_REGS         16
#define FOR_EACH_REG(X) X(0) X(1) X(2) X(3) X(4) X(5) X(6) X(7) X(8) X(9) X(10) X(11) X(12) X(13) X(14) X(15)
#define COUNTER         "%%r12d"
#define SCHED_YIELD     "mov $24, %%eax\nsyscall\n"
#define CLOBBERS        "rax", "rcx", "r11", "r12", "xmm8", "xmm9", "xmm10", "xmm11", "xmm12", "xmm13", "xmm14", "xmm15"
#else
#define NB_REGS         8
#define FOR_EACH_REG(X) X(0) X(1) X(2) X(3) X(4) X(5) X(6) X(7)
#define COUNTER         "%%ecx"
#define SCHED_YIELD     "mov $158, %%eax\nint $0x80\n"
#define CLOBBERS        "eax", "ecx"
#endif

typedef struct {
    uint8_t b[32];
} __attribute__((aligned(32))) ymm_t;

#define LOAD(i)  "vmovdqa " #i "*32(%0), %%ymm" #i "\n"
#define STORE(i) "vmovdqa %%ymm" #i ", " #i "*32(%1)\n"

/// Loads all registers, calls sched_yield() several times and stores the registers.
/// No compiler generated code runs in between.
static void load_switch_store(const ymm_t *in, ymm_t *out) {
    // clang-format off
    __asm__ __volatile__(FOR_EACH_REG(LOAD)
                         "mov $20, " COUNTER "\n"
                         "1:\n"
                         SCHED_YIELD
                         "dec " COUNTER "\n"
                         "jnz 1b\n"
                         FOR_EACH_REG(STORE)
                         :
                         : "S"(in), "D"(out)
                         : CLOBBERS, "memory", "cc", "xmm0", "xmm1", "xmm2", "xmm3", "xmm4", "xmm5", "xmm6", "xmm7");
    // clang-format on
}

/// Adds the bytes of @p a and @p b with one 256-bit instruction.
static void add_bytes(const ymm_t *a, const ymm_t *b, ymm_t *out) {
    __asm__ __volatile__("vmovdqa (%0), %%ymm1\n"
                         "vpaddb (%1), %%ymm1, %%ymm2\n"
                         "vmovdqa %%ymm2, (%2)\n"
                         :
                         : "r"(a), "r"(b), "r"(out)
                         : "memory", "xmm1", "xmm2");
}

/// Computes ymm1 to ymm4 from concrete data, then adds @p mem to ymm2 and to ymm3. If
/// @p mem is symbolic, the block starts natively, and KLEE continues at the first vpaddb
/// instruction with memory operand. The registers must then have the values of the
/// previous instructions, and no instruction may run twice.
static void add_in_block(const ymm_t *a, const ymm_t *mem, ymm_t out[4]) {
    __asm__ __volatile__("vmovdqa (%0), %%ymm1\n"
                         "vpaddb %%ymm1, %%ymm1, %%ymm2\n"
                         "vpxor %%ymm1, %%ymm2, %%ymm3\n"
                         "vpcmpeqb %%ymm1, %%ymm1, %%ymm4\n"
                         "vpaddb (%1), %%ymm2, %%ymm2\n"
                         "vpaddb (%1), %%ymm3, %%ymm3\n"
                         "vmovdqa %%ymm1, (%2)\n"
                         "vmovdqa %%ymm2, 32(%2)\n"
                         "vmovdqa %%ymm3, 64(%2)\n"
                         "vmovdqa %%ymm4, 96(%2)\n"
                         :
                         : "r"(a), "r"(mem), "r"(out)
                         : "memory", "xmm1", "xmm2", "xmm3", "xmm4");
}

/// Calls add_in_block() with an operand that is symbolic from byte @p first on.
static int check_in_block(unsigned first) {
    ymm_t a, mem, out[4];
    for (unsigned i = 0; i < sizeof(a); ++i) {
        a.b[i] = 3 * i + 1;
        mem.b[i] = 0x40 + i;
    }

    // Run the block a few times with concrete data first.
    for (unsigned i = 0; i < 10; ++i) {
        add_in_block(&a, &mem, out);
    }

    s2e_make_symbolic(&mem.b[first], sizeof(mem) - first, "mem");
    add_in_block(&a, &mem, out);

    uint8_t diff = 0;
    for (unsigned i = 0; i < sizeof(a); ++i) {
        uint8_t twice = a.b[i] + a.b[i];
        if (out[0].b[i] != a.b[i] || out[3].b[i] != 0xff) {
            s2e_printf("FAILED: symbolic from byte %d: byte %d of ymm1 or ymm4 changed\n", first, i);
            return -1;
        }
        if (s2e_is_symbolic(&out[1].b[i], 1) != (i >= first) || s2e_is_symbolic(&out[2].b[i], 1) != (i >= first)) {
            s2e_printf("FAILED: symbolic from byte %d: byte %d of ymm2 or ymm3 is wrong\n", first, i);
            return -1;
        }
        diff |= out[1].b[i] ^ (uint8_t) (twice + mem.b[i]);
        diff |= out[2].b[i] ^ (uint8_t) ((twice ^ a.b[i]) + mem.b[i]);
    }
    if (diff) {
        s2e_printf("FAILED: symbolic from byte %d: wrong sums\n", first);
        return -1;
    }
    return 0;
}

static int check(const ymm_t *regs, unsigned symb_reg, const char *step) {
    ymm_t out[NB_REGS];
    memset(out, 0, sizeof(out));
    load_switch_store(regs, out);

    for (unsigned i = 0; i < NB_REGS; ++i) {
        if (i == symb_reg) {
            continue;
        }
        if (memcmp(&out[i], &regs[i], sizeof(out[i]))) {
            s2e_printf("FAILED: %s: ymm%d changed\n", step, i);
            return -1;
        }
    }

    // Both halves must still be symbolic, and equal to the original data on every path.
    uint8_t diff = 0;
    for (unsigned i = 0; i < sizeof(out[symb_reg]); ++i) {
        if (!s2e_is_symbolic(&out[symb_reg].b[i], 1)) {
            s2e_printf("FAILED: %s: byte %d of ymm%d became concrete\n", step, i, symb_reg);
            return -1;
        }
        diff |= out[symb_reg].b[i] ^ regs[symb_reg].b[i];
    }
    if (diff) {
        s2e_printf("FAILED: %s: the symbolic data of ymm%d changed\n", step, symb_reg);
        return -1;
    }
    return 0;
}

int main(void) {
    static ymm_t regs[NB_REGS];
    ymm_t sum, one;

    __builtin_cpu_init();
    if (!__builtin_cpu_supports("avx2")) {
        s2e_printf("FAILED: the guest has no AVX2\n");
        return -1;
    }

    if (check_in_block(0) || check_in_block(16)) {
        return -1;
    }

    // Competes for the CPU, so that sched_yield() switches to another process.
    pid_t child = fork();
    if (!child) {
        while (1) {
            __asm__ __volatile__("vpcmpeqb %%ymm0, %%ymm0, %%ymm0\n"
                                 "vmovdqa %%ymm0, %%ymm7\n"
                                 "vmovdqa %%ymm0, %%ymm3\n"
                                 :
                                 :
                                 : "xmm0", "xmm3", "xmm7");
            sched_yield();
        }
    }

    for (unsigned i = 0; i < NB_REGS; ++i) {
        for (unsigned j = 0; j < sizeof(regs[i]); ++j) {
            regs[i].b[j] = i * 16 + j;
        }
    }

    int ret = -1;
    uint8_t choice = 0;
    s2e_make_symbolic(&regs[3], sizeof(regs[3]), "ymm3");
    s2e_make_symbolic(&choice, sizeof(choice), "choice");

    if (check(regs, 3, "before the fork")) {
        goto out;
    }

    // Each state continues with its own values in the registers.
    uint8_t id = choice ? 0x55 : 0xaa;
    for (unsigned i = NB_REGS / 2; i < NB_REGS; ++i) {
        memset(&regs[i], id, sizeof(regs[i]));
    }
    for (unsigned i = 0; i < 5; ++i) {
        if (check(regs, 3, "after the fork")) {
            goto out;
        }
    }

    // The upper half of the result depends on the upper half of the operand.
    memset(&one, 1, sizeof(one));
    add_bytes(&regs[3], &one, &sum);
    for (unsigned i = 0; i < sizeof(sum); ++i) {
        if (!s2e_is_symbolic(&sum.b[i], 1)) {
            s2e_printf("FAILED: byte %d of the sum is concrete\n", i);
            goto out;
        }
    }
    uint8_t diff = 0;
    for (unsigned i = 0; i < sizeof(sum); ++i) {
        diff |= sum.b[i] ^ (uint8_t) (regs[3].b[i] + 1);
    }
    if (diff) {
        s2e_printf("FAILED: wrong sum\n");
        goto out;
    }

    s2e_printf("All good\n");
    ret = 0;

out:
    kill(child, SIGKILL);
    waitpid(child, NULL, 0);
    return ret;
}
