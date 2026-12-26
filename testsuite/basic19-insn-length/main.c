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
/// Checks the 15-byte limit on the length of an x86 instruction. The cases are an
/// instruction of 15 bytes, which runs, an instruction of 16 bytes, which raises a
/// general protection fault (#GP), and an instruction of 16 bytes that ends just
/// before a page that cannot be read, which raises a #GP and no page fault. The
/// instructions are nops with repeated segment override prefixes, and follow an
/// add in the same TB. Two more cases use the multi-byte nop, whose displacement
/// counts in the length although the processor does not use it. Each case runs
/// natively and then in KLEE, which S2E uses while a register is symbolic.
///
/// The process catches the SIGSEGV of each fault. The kernel reports a #GP with
/// si_code SI_KERNEL.

// For REG_RIP and REG_EIP in <ucontext.h>
#define _GNU_SOURCE

#include <s2e/s2e.h>
#include <signal.h>
#include <stdint.h>
#include <string.h>
#include <sys/mman.h>
#include <ucontext.h>

#define PAGE_SIZE 4096

#define DS_PREFIX 0x3e
#define NOP       0x90
// nop dword ptr [eax + disp32]
#define NOP_DISP32 0x0f, 0x1f, 0x80, 0x00, 0x00, 0x00, 0x00
#define RET        0xc3
// add eax, 1
#define ADD_EAX_1 0x83, 0xc0, 0x01

#ifdef __x86_64__
#define REG_PC REG_RIP
#else
#define REG_PC REG_EIP
#endif

enum fault { FAULT_NONE, FAULT_GP, FAULT_PAGE, FAULT_OTHER };

static const char *const s_fault_names[] = {"no fault", "#GP", "page fault", "another fault"};

static int g_failures;

// The last fault that the SIGSEGV handler saw, and where.
static volatile enum fault g_fault;
static volatile uintptr_t g_fault_pc;
// The ret instruction at which the handler resumes the code.
static volatile uintptr_t g_resume_pc;

static void on_segv(int sig, siginfo_t *info, void *ctx) {
    ucontext_t *uc = ctx;

    g_fault_pc = uc->uc_mcontext.gregs[REG_PC];
    if (info->si_code == SI_KERNEL) {
        g_fault = FAULT_GP;
    } else if (info->si_code == SEGV_ACCERR || info->si_code == SEGV_MAPERR) {
        g_fault = FAULT_PAGE;
    } else {
        g_fault = FAULT_OTHER;
    }

    uc->uc_mcontext.gregs[REG_PC] = g_resume_pc;
}

/// Returns a new executable mapping of two pages, which no TB covers yet.
static uint8_t *alloc_code(void) {
    uint8_t *ret = mmap(NULL, 2 * PAGE_SIZE, PROT_READ | PROT_WRITE | PROT_EXEC, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (ret == MAP_FAILED) {
        s2e_kill_state(1, "mmap failed");
    }
    return ret;
}

/// Writes a ret, then "add eax, 1", then a nop with the given length that ends at
/// the given address, and then a ret unless the nop ends a page. The first ret is
/// where the SIGSEGV handler resumes.
///
/// @param end the address after the last byte of the nop
/// @param len the length of the nop, including its prefixes
/// @param nop the encoding of the nop without prefixes
/// @param nop_len the length of that encoding
/// @return the address of the add
static uint8_t *write_code(uint8_t *end, size_t len, const uint8_t *nop, size_t nop_len) {
    const uint8_t add[] = {ADD_EAX_1};
    uint8_t *insn = end - len;
    uint8_t *start = insn - sizeof(add);

    start[-1] = RET;
    memcpy(start, add, sizeof(add));
    memset(insn, DS_PREFIX, len - nop_len);
    memcpy(insn + len - nop_len, nop, nop_len);
    if (((uintptr_t) end & (PAGE_SIZE - 1)) != 0) {
        *end = RET;
    }

    g_resume_pc = (uintptr_t) start - 1;
    return start;
}

/// Calls the code at the given address with eax set to 0.
///
/// @param code the code to call
/// @param sym the value of esi during the call. The code does not use it, and a
/// symbolic value makes S2E run the code in KLEE.
/// @return the value of eax after the call
static uint32_t run(const uint8_t *code, uint32_t sym) {
    uint32_t ret;
    __asm__ __volatile__("call *%[code]" : "=a"(ret) : [code] "r"(code), "a"(0), "S"(sym) : "cc", "memory");
    return ret;
}

/// Runs an instruction of the given length in a new mapping of two pages, and
/// checks how it ends. The second page cannot be read while the code runs.
///
/// @param name the name of the case
/// @param mode "native" or "klee"
/// @param end_offset the offset in the mapping after the last byte of the
/// instruction
/// @param len the length of the instruction
/// @param nop the encoding of the instruction without prefixes
/// @param nop_len the length of that encoding
/// @param sym the symbolic value in KLEE
/// @param expected the fault that the instruction must raise
static void check_case(const char *name, const char *mode, size_t end_offset, size_t len, const uint8_t *nop,
                       size_t nop_len, uint32_t sym, enum fault expected) {
    uint8_t *buf = alloc_code();
    uint8_t *code = write_code(buf + end_offset, len, nop, nop_len);
    uintptr_t insn = (uintptr_t) buf + end_offset - len;

    if (mprotect(buf + PAGE_SIZE, PAGE_SIZE, PROT_NONE) < 0) {
        s2e_kill_state(1, "mprotect failed");
    }

    g_fault = FAULT_NONE;
    uint32_t eax = run(code, sym);

    if (g_fault != expected) {
        s2e_printf("FAILED: %s (%s): %s, expected %s\n", name, mode, s_fault_names[g_fault], s_fault_names[expected]);
        ++g_failures;
    } else if (eax != 1) {
        s2e_printf("FAILED: %s (%s): eax is %#x, expected 1\n", name, mode, eax);
        ++g_failures;
    } else if (expected != FAULT_NONE && g_fault_pc != insn) {
        s2e_printf("FAILED: %s (%s): fault at %p, expected %p\n", name, mode, (void *) g_fault_pc, (void *) insn);
        ++g_failures;
    } else {
        s2e_printf("passed: %s (%s)\n", name, mode);
    }
}

static void run_all(const char *mode, uint32_t sym) {
    const uint8_t nop[] = {NOP};
    const uint8_t nop_disp32[] = {NOP_DISP32};

    check_case("15 bytes", mode, 64, 15, nop, sizeof(nop), sym, FAULT_NONE);
    check_case("16 bytes", mode, 64, 16, nop, sizeof(nop), sym, FAULT_GP);
    // The decoder must not read past the 16th byte, which ends the first page.
    check_case("16 bytes before an unreadable page", mode, PAGE_SIZE, 16, nop, sizeof(nop), sym, FAULT_GP);
    check_case("15-byte multi-byte nop", mode, 64, 15, nop_disp32, sizeof(nop_disp32), sym, FAULT_NONE);
    check_case("17-byte multi-byte nop", mode, 64, 17, nop_disp32, sizeof(nop_disp32), sym, FAULT_GP);
}

int main(int argc, char **argv) {
    uint32_t sym = 0;
    struct sigaction sa;

    memset(&sa, 0, sizeof(sa));
    sa.sa_sigaction = on_segv;
    sa.sa_flags = SA_SIGINFO;
    sigaction(SIGSEGV, &sa, NULL);

    run_all("native", sym);

    s2e_make_symbolic(&sym, sizeof(sym), "sym");
    run_all("klee", sym);

    if (g_failures == 0) {
        s2e_printf("All good\n");
    }

    return 0;
}
