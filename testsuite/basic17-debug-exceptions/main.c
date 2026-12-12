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
/// Checks debug exceptions and data breakpoints, starting with the ones that the
/// Windows 10 kernel relies on when it checks the processor at run time. The
/// kernel sets a two-byte data breakpoint at an odd
/// address, loads SS from that address, executes syscall, and expects the debug
/// exception (#DB) to arrive after syscall. It also executes icebp (opcode 0xf1,
/// also called int1) and expects a #DB. When the emulated processor gets either
/// one wrong, the kernel runs with an IDT that cannot handle the resulting fault,
/// and the guest triple faults.
///
/// The test runs these cases in user mode:
///
///  - unaligned: a two-byte data breakpoint at an odd address traps the load of a
///    word at that address. Linux refuses unaligned breakpoints, so only the
///    Windows targets run this case.
///  - mov ss: a data breakpoint that a load of SS hits traps after the instruction
///    that follows the load. Loading SS delays the #DB until the next instruction
///    completes, so that a stack switch made of mov ss and mov esp cannot be
///    interrupted.
///  - unaligned mov ss: both of the above, which is what the Windows kernel does.
///    Windows targets only.
///  - icebp: the instruction raises a #DB that traps after it, not an invalid
///    opcode exception.
///  - exec breakpoint: an instruction breakpoint traps before the instruction.
///  - fork in access: a data breakpoint hit by bsf traps after it. In KLEE, the
///    program forks inside bsf, after the access (see scan_word()).
///  - io sync: a data breakpoint hit by insl, which reads the I/O port of the
///    QEMU vmport device, traps after it. QEMU writes the debug registers while
///    it handles that port, in the middle of the instruction (see
///    read_io_port()). Linux targets only, because the port needs root access.
///  - step over breakpoint: after an instruction breakpoint traps, the parent
///    single-steps the instruction with the breakpoint still armed. The step
///    traps after the instruction, because the resume flag (RF) that the kernel
///    sets suppresses the breakpoint. Linux targets only, because the parent
///    single-steps the child with ptrace().
///  - breakpoint on the second page: an instruction breakpoint on the first
///    instruction of a page traps, when the code reaches it from the end of the
///    previous page without a jump, which a TB may cover.
///
/// Each case runs natively and then in KLEE, which S2E uses while a register is
/// symbolic. In KLEE, the mov ss, exec breakpoint and fork in access cases fork
/// the program while DR0 is armed, each on a different bit of a symbolic value,
/// which gives eight paths. S2E runs each path in its own state. The states start
/// with the same breakpoints, and the state that runs first changes the debug
/// registers before the others resume. Every path must pass all the cases.
///
/// On Linux, a parent process sets the debug registers of the child with
/// ptrace() and observes the traps. On Windows, the process sets its own debug
/// registers with SetThreadContext() and catches the traps with a vectored
/// exception handler.

#include <s2e/s2e.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>

#ifdef _WIN32
#include <windows.h>
#else
#include <signal.h>
#include <stdlib.h>
#include <sys/io.h>
#include <sys/ptrace.h>
#include <sys/user.h>
#include <sys/wait.h>
#include <unistd.h>
#endif

// 32-bit Windows prefixes C symbols with an underscore.
#if defined(_WIN32) && !defined(_WIN64)
#define ASM_NAME(name) "_" #name
#else
#define ASM_NAME(name) #name
#endif

// Defines a global label at the current position of an asm block.
#define ASM_LABEL(name) ".globl " ASM_NAME(name) "\n" ASM_NAME(name) ":\n"

// DR7: local enable of DR0, break on reads and writes, 2 bytes long. This is the
// value that the Windows kernel uses.
#define DR7_DR0_RW_2_BYTES ((1UL << 0) | (3UL << 16) | (1UL << 18))
// DR7: local enable of DR0, break on execution.
#define DR7_DR0_EXEC 1UL
// DR6: DR0 was hit.
#define DR6_DR0_HIT 1UL

// The I/O port of the QEMU vmport device.
#define VMPORT 0x5658

enum test_case {
    CASE_UNALIGNED,
    CASE_MOV_SS,
    CASE_UNALIGNED_MOV_SS,
    CASE_ICEBP,
    CASE_EXEC_BREAKPOINT,
    CASE_FORK_IN_ACCESS,
    CASE_IO_SYNC,
    CASE_STEP_OVER_BREAKPOINT,
    CASE_SECOND_PAGE_BREAKPOINT,
    CASE_COUNT
};

static const char *const s_case_names[CASE_COUNT] = {
    [CASE_UNALIGNED] = "unaligned",
    [CASE_MOV_SS] = "mov ss",
    [CASE_UNALIGNED_MOV_SS] = "unaligned mov ss",
    [CASE_ICEBP] = "icebp",
    [CASE_EXEC_BREAKPOINT] = "exec breakpoint",
    [CASE_FORK_IN_ACCESS] = "fork in access",
    [CASE_IO_SYNC] = "io sync",
    [CASE_STEP_OVER_BREAKPOINT] = "step over breakpoint",
    [CASE_SECOND_PAGE_BREAKPOINT] = "breakpoint on the second page",
};

static const char *const s_mode_names[] = {"native", "klee"};

// The data that the breakpoints watch. g_aligned_ss holds an SS selector at offset 0,
// and g_unaligned_ss at offset 1.
static volatile uint8_t g_aligned_ss[4] __attribute__((aligned(8)));
static volatile uint8_t g_unaligned_ss[4] __attribute__((aligned(8)));
// The value that bsf scans in the fork in access case.
static volatile uint32_t g_bsf_data __attribute__((aligned(8)));
// The buffer that insl writes in the io sync case.
static volatile uint32_t g_io_buffer __attribute__((aligned(8)));

// The addresses at which the cases must trap. Each one follows the instruction after
// which the processor delivers the #DB.
extern const char unaligned_trap_pc[];
extern const char mov_ss_trap_pc[];
extern const char icebp_trap_pc[];
extern const char exec_bp_pc[];
extern const char bsf_trap_pc[];
extern const char io_trap_pc[];
extern const char step_bp_pc[];
// Where the single step of the step over breakpoint case must trap.
extern const char step_next_pc[];
extern const char second_page_bp_pc[];

static int g_failures;

/// Loads a word with a plain mov.
///
/// @param ptr the address of the word
/// @param sym the value of edx during the load. The code does not use it, and a
/// symbolic value makes S2E run the code in KLEE.
static __attribute__((noinline)) void load_word(const volatile void *ptr, uint32_t sym) {
    __asm__ __volatile__("movw (%[ptr]), %%ax\n" ASM_LABEL(unaligned_trap_pc) "nop\n"
                         : /* no outputs */
                         : [ptr] "r"(ptr), "d"(sym)
                         : "eax", "memory");
}

/// Loads SS with the selector that it already holds.
///
/// @param ptr the address of the selector
/// @param sym the value of edx during the load, see load_word()
static __attribute__((noinline)) void load_ss(const volatile void *ptr, uint32_t sym) {
    __asm__ __volatile__("mov (%[ptr]), %%ss\n"
                         // The #DB of the load waits until this nop completes.
                         "nop\n" ASM_LABEL(mov_ss_trap_pc) "nop\n"
                         : /* no outputs */
                         : [ptr] "r"(ptr), "d"(sym)
                         : "memory");
}

/// Executes icebp.
///
/// @param sym the value of edx during icebp, see load_word()
static __attribute__((noinline)) void run_icebp(uint32_t sym) {
    __asm__ __volatile__(".byte 0xf1\n" ASM_LABEL(icebp_trap_pc) "nop\n"
                         : /* no outputs */
                         : "d"(sym)
                         : "memory");
}

/// Executes the instruction on which the exec breakpoint case sets DR0.
///
/// @param sym the value of edx, see load_word()
static __attribute__((noinline)) void run_exec_breakpoint(uint32_t sym) {
    __asm__ __volatile__(ASM_LABEL(exec_bp_pc) "nop\n"
                         : /* no outputs */
                         : "d"(sym)
                         : "memory");
}

/// Executes the instruction on which the step over breakpoint case sets DR0, and
/// the one where its single step traps.
///
/// @param sym the value of edx, see load_word()
static __attribute__((noinline)) void run_step_over_breakpoint(uint32_t sym) {
    __asm__ __volatile__(ASM_LABEL(step_bp_pc) "nop\n" ASM_LABEL(step_next_pc) "nop\n"
                         : /* no outputs */
                         : "d"(sym)
                         : "memory");
}

// A function that starts 4 bytes before the end of a page, so that its fifth
// instruction starts the next page. The code before it on its page never runs.
__asm__(".text\n"
        ".balign 4096\n"
        ".skip 4092, 0xcc\n"
        ".globl " ASM_NAME(second_page_fn) "\n" ASM_NAME(second_page_fn) ":\n"
                                                                         "nop\n"
                                                                         "nop\n"
                                                                         "nop\n"
                                                                         "nop\n" ASM_LABEL(second_page_bp_pc) "nop\n"
                                                                                                              "ret\n");

/// Calls second_page_fn(), on whose second page the breakpoint on the second page
/// case sets DR0.
///
/// @param sym the value of edx, see load_word()
static __attribute__((noinline)) void run_second_page_breakpoint(uint32_t sym) {
    __asm__ __volatile__("call " ASM_NAME(second_page_fn) "\n"
                         : /* no outputs */
                         : "d"(sym)
                         : "memory");
}

/// Scans a dword in memory with bsf. libcpu translates bsf into a load followed by
/// a branch on whether the loaded value is zero, so a symbolic value makes KLEE
/// fork inside the instruction, after the access.
///
/// @param ptr the address of the dword
/// @param sym the value of edx, see load_word()
static __attribute__((noinline)) void scan_word(const volatile void *ptr, uint32_t sym) {
    __asm__ __volatile__("bsfl (%[ptr]), %%eax\n" ASM_LABEL(bsf_trap_pc) "nop\n"
                         : /* no outputs */
                         : [ptr] "r"(ptr), "d"(sym)
                         : "eax", "cc", "memory");
}

/// Reads a dword from the vmport I/O port into memory with insl. QEMU calls
/// cpu_synchronize_state() when it handles that port, so it writes the registers
/// back, the debug registers included, before insl completes.
///
/// @param ptr the address that insl writes
/// @param sym the value of esi, which has the purpose of edx in load_word(),
/// because edx holds the port
static __attribute__((noinline)) void read_io_port(volatile void *ptr, uint32_t sym) {
    __asm__ __volatile__("insl\n" ASM_LABEL(io_trap_pc) "nop\n" : "+D"(ptr) : "d"(VMPORT), "S"(sym) : "eax", "memory");
}

/// @return true if the target can run the case.
static int is_supported(enum test_case c) {
#ifdef _WIN32
    // User mode cannot access I/O ports on Windows, and the process does not
    // single-step itself.
    return c != CASE_IO_SYNC && c != CASE_STEP_OVER_BREAKPOINT;
#else
    // Linux refuses unaligned breakpoints.
    return c != CASE_UNALIGNED && c != CASE_UNALIGNED_MOV_SS;
#endif
}

/// @return the address that DR0 holds during the case, or 0 when the case
/// sets no breakpoint.
static uintptr_t case_dr0(enum test_case c) {
    switch (c) {
        case CASE_UNALIGNED:
        case CASE_UNALIGNED_MOV_SS:
            return (uintptr_t) &g_unaligned_ss[1];
        case CASE_MOV_SS:
            return (uintptr_t) &g_aligned_ss[0];
        case CASE_EXEC_BREAKPOINT:
            return (uintptr_t) exec_bp_pc;
        case CASE_FORK_IN_ACCESS:
            return (uintptr_t) &g_bsf_data;
        case CASE_IO_SYNC:
            return (uintptr_t) &g_io_buffer;
        case CASE_STEP_OVER_BREAKPOINT:
            return (uintptr_t) step_bp_pc;
        case CASE_SECOND_PAGE_BREAKPOINT:
            return (uintptr_t) second_page_bp_pc;
        default:
            return 0;
    }
}

/// @return the value of DR7 during the case.
static uintptr_t case_dr7(enum test_case c) {
    if (!case_dr0(c)) {
        return 0;
    }
    switch (c) {
        case CASE_EXEC_BREAKPOINT:
        case CASE_STEP_OVER_BREAKPOINT:
        case CASE_SECOND_PAGE_BREAKPOINT:
            return DR7_DR0_EXEC;
        default:
            return DR7_DR0_RW_2_BYTES;
    }
}

/// @return the address at which the case must trap.
static uintptr_t case_trap_pc(enum test_case c) {
    switch (c) {
        case CASE_UNALIGNED:
            return (uintptr_t) unaligned_trap_pc;
        case CASE_MOV_SS:
        case CASE_UNALIGNED_MOV_SS:
            return (uintptr_t) mov_ss_trap_pc;
        case CASE_EXEC_BREAKPOINT:
            return (uintptr_t) exec_bp_pc;
        case CASE_FORK_IN_ACCESS:
            return (uintptr_t) bsf_trap_pc;
        case CASE_IO_SYNC:
            return (uintptr_t) io_trap_pc;
        case CASE_STEP_OVER_BREAKPOINT:
            return (uintptr_t) step_bp_pc;
        case CASE_SECOND_PAGE_BREAKPOINT:
            return (uintptr_t) second_page_bp_pc;
        default:
            return (uintptr_t) icebp_trap_pc;
    }
}

/// Forks the program into two paths when sym is symbolic.
///
/// @param sym the value to branch on
/// @param mask the bit of sym that selects the path
static __attribute__((noinline)) void fork_paths(uint32_t sym, uint32_t mask) {
    if (sym & mask) {
        s2e_printf("path: sym & %#x is set\n", (unsigned) mask);
    } else {
        s2e_printf("path: sym & %#x is clear\n", (unsigned) mask);
    }
}

/// Prepares the data of a case before the debug registers are set, because these
/// stores would hit the breakpoint.
///
/// @param c the case
/// @param sym the symbolic value in KLEE
static void prepare_case(enum test_case c, uint32_t sym) {
    if (c == CASE_FORK_IN_ACCESS) {
        // In KLEE, the value is symbolic, and scan_word() forks on whether it is zero.
        g_bsf_data = sym & 4;
    }
}

static void run_case(enum test_case c, uint32_t sym) {
    switch (c) {
        case CASE_UNALIGNED:
            load_word(&g_unaligned_ss[1], sym);
            break;
        case CASE_MOV_SS:
            // DR0 already watches the selector here.
            fork_paths(sym, 1);
            load_ss(&g_aligned_ss[0], sym);
            break;
        case CASE_UNALIGNED_MOV_SS:
            load_ss(&g_unaligned_ss[1], sym);
            break;
        case CASE_ICEBP:
            run_icebp(sym);
            break;
        case CASE_EXEC_BREAKPOINT:
            // DR0 already holds an instruction breakpoint here.
            fork_paths(sym, 2);
            run_exec_breakpoint(sym);
            break;
        case CASE_FORK_IN_ACCESS:
            scan_word(&g_bsf_data, sym);
            break;
        case CASE_STEP_OVER_BREAKPOINT:
            run_step_over_breakpoint(sym);
            break;
        case CASE_SECOND_PAGE_BREAKPOINT:
            run_second_page_breakpoint(sym);
            break;
        default:
            read_io_port(&g_io_buffer, sym);
            break;
    }
}

/// Stores the current SS selector at the given address, which may be odd.
static void store_ss(volatile uint8_t *ptr) {
    uint16_t ss;

    __asm__ __volatile__("mov %%ss, %[ss]" : [ss] "=r"(ss));
    ptr[0] = ss & 0xff;
    ptr[1] = ss >> 8;
}

/// Reports the outcome of a case.
///
/// @param mode "native" or "klee"
/// @param c the case
/// @param trapped true if the case raised an exception
/// @param is_db true if that exception was a #DB
/// @param pc the program counter at the exception
/// @param dr6 the value of DR6 at the exception
static void check_trap(const char *mode, enum test_case c, int trapped, int is_db, uintptr_t pc, uintptr_t dr6) {
    const char *name = s_case_names[c];

    if (!trapped) {
        s2e_printf("FAILED: %s (%s): no exception\n", name, mode);
        ++g_failures;
    } else if (!is_db) {
        s2e_printf("FAILED: %s (%s): exception other than #DB at %p\n", name, mode, (void *) pc);
        ++g_failures;
    } else if (pc != case_trap_pc(c)) {
        s2e_printf("FAILED: %s (%s): #DB at %p, expected %p\n", name, mode, (void *) pc, (void *) case_trap_pc(c));
        ++g_failures;
    } else if (case_dr0(c) && !(dr6 & DR6_DR0_HIT)) {
        s2e_printf("FAILED: %s (%s): DR6 is %p\n", name, mode, (void *) dr6);
        ++g_failures;
    } else {
        s2e_printf("passed: %s (%s)\n", name, mode);
    }
}

#ifdef _WIN32

#ifdef _WIN64
#define CONTEXT_PC(ctx) ((ctx)->Rip)
#else
#define CONTEXT_PC(ctx) ((ctx)->Eip)
#endif

static volatile int g_trapped;
static volatile DWORD g_trap_code;
static volatile uintptr_t g_trap_pc;
static volatile uintptr_t g_trap_dr6;
// Where the handler resumes the program after an exception other than #DB.
static volatile uintptr_t g_resume_pc;

/// Records the first exception that a case raises and resumes the program after
/// the instruction that raised it.
static LONG CALLBACK on_exception(PEXCEPTION_POINTERS info) {
    PCONTEXT ctx = info->ContextRecord;
    DWORD code = info->ExceptionRecord->ExceptionCode;

    if (code != EXCEPTION_SINGLE_STEP && code != EXCEPTION_ILLEGAL_INSTRUCTION) {
        return EXCEPTION_CONTINUE_SEARCH;
    }

    if (!g_trapped) {
        g_trapped = 1;
        g_trap_code = code;
        g_trap_pc = CONTEXT_PC(ctx);
        g_trap_dr6 = ctx->Dr6;
    }

    // A failing icebp raises an invalid opcode exception, and running it again would
    // raise the same exception forever.
    if (code == EXCEPTION_ILLEGAL_INSTRUCTION) {
        CONTEXT_PC(ctx) = g_resume_pc;
    }

    // A late #DB must not trap again in the code that follows the case.
    ctx->Dr6 = 0;
    ctx->Dr7 = 0;

    // The resume flag (RF) lets the instruction that hit an instruction breakpoint
    // run once. Clearing Dr7 alone is not enough, because the 64-bit Windows 7
    // RtlRestoreContext() restores the context in user mode and ignores the debug
    // registers.
    ctx->EFlags |= 0x10000;
    return EXCEPTION_CONTINUE_EXECUTION;
}

static int set_debug_registers(uintptr_t dr0, uintptr_t dr7) {
    CONTEXT ctx;

    memset(&ctx, 0, sizeof(ctx));
    ctx.ContextFlags = CONTEXT_DEBUG_REGISTERS;
    ctx.Dr0 = dr0;
    ctx.Dr7 = dr7;
    return SetThreadContext(GetCurrentThread(), &ctx) ? 0 : -1;
}

static void run_all(const char *mode, uint32_t sym) {
    for (int i = 0; i < CASE_COUNT; ++i) {
        enum test_case c = (enum test_case) i;

        if (!is_supported(c)) {
            continue;
        }

        g_trapped = 0;
        g_resume_pc = case_trap_pc(c);
        prepare_case(c, sym);
        if (set_debug_registers(case_dr0(c), case_dr7(c)) < 0) {
            s2e_printf("FAILED: %s (%s): could not set the debug registers\n", s_case_names[c], mode);
            ++g_failures;
            continue;
        }

        run_case(c, sym);
        set_debug_registers(0, 0);

        check_trap(mode, c, g_trapped, g_trap_code == EXCEPTION_SINGLE_STEP, g_trap_pc, g_trap_dr6);
    }
}

int main(int argc, char **argv) {
    uint32_t sym = 0;

    store_ss(&g_aligned_ss[0]);
    store_ss(&g_unaligned_ss[1]);

    if (!AddVectoredExceptionHandler(1, on_exception)) {
        s2e_printf("FAILED: could not add the exception handler\n");
        return 1;
    }

    run_all(s_mode_names[0], sym);

    s2e_make_symbolic(&sym, sizeof(sym), "sym");
    run_all(s_mode_names[1], sym);

    if (g_failures == 0) {
        s2e_printf("All good\n");
    }

    return 0;
}

#else

#ifdef __x86_64__
#define PC_OFFSET offsetof(struct user, regs.rip)
#else
#define PC_OFFSET offsetof(struct user, regs.eip)
#endif

#define DEBUG_REG_OFFSET(i) (offsetof(struct user, u_debugreg) + (i) * sizeof(long))

// The case that the child runs after its next stop, and whether it runs it in KLEE.
// The parent reads both while the child is stopped.
static volatile int g_case;
static volatile int g_mode;

/// Stops before each case so that the parent can set the debug registers for it.
static void child(void) {
    uint32_t sym = 0;

    ptrace(PTRACE_TRACEME, 0, NULL, NULL);

    for (int mode = 0; mode < 2; ++mode) {
        if (mode == 1) {
            s2e_make_symbolic(&sym, sizeof(sym), "sym");
        }

        for (int i = 0; i < CASE_COUNT; ++i) {
            if (!is_supported((enum test_case) i)) {
                continue;
            }

            g_mode = mode;
            g_case = i;
            prepare_case((enum test_case) i, sym);
            raise(SIGSTOP);
            run_case((enum test_case) i, sym);
        }
    }

    _exit(0);
}

static long peek_user(pid_t pid, size_t offset) {
    return ptrace(PTRACE_PEEKUSER, pid, (void *) offset, NULL);
}

static int poke_user(pid_t pid, size_t offset, uintptr_t value) {
    return (int) ptrace(PTRACE_POKEUSER, pid, (void *) offset, (void *) value);
}

/// Single-steps the child, which stopped at the instruction breakpoint of the step
/// over breakpoint case, with the breakpoint still armed. The step must trap after
/// that instruction.
///
/// @param pid the child
/// @param mode "native" or "klee"
/// @param status receives the status of the stop after the step
/// @return true if the child is stopped after the step
static int check_single_step(pid_t pid, const char *mode, int *status) {
    const char *name = s_case_names[CASE_STEP_OVER_BREAKPOINT];

    ptrace(PTRACE_SINGLESTEP, pid, NULL, NULL);
    waitpid(pid, status, 0);

    if (!WIFSTOPPED(*status)) {
        s2e_printf("FAILED: %s (%s): child ended during the single step\n", name, mode);
        ++g_failures;
        return 0;
    }

    uintptr_t pc = (uintptr_t) peek_user(pid, PC_OFFSET);
    if (WSTOPSIG(*status) != SIGTRAP) {
        s2e_printf("FAILED: %s (%s): single step stopped with signal %d\n", name, mode, WSTOPSIG(*status));
        ++g_failures;
        // The resumed child does not receive the signal, and the faulting
        // instruction would run again forever.
        poke_user(pid, PC_OFFSET, (uintptr_t) step_next_pc);
    } else if (pc != (uintptr_t) step_next_pc) {
        s2e_printf("FAILED: %s (%s): single step trapped at %p, expected %p\n", name, mode, (void *) pc,
                   (void *) step_next_pc);
        ++g_failures;
    } else {
        s2e_printf("passed: %s (%s): single step\n", name, mode);
    }
    return 1;
}

/// Resumes the child for one case and checks how it stops.
///
/// @param pid the child, stopped before the case
/// @param status receives the status of the next stop that does not belong to the
/// case, which is the stop before the next case or the exit of the child
/// @return 0 on success, -1 if the child could not be controlled
static int run_child_case(pid_t pid, int *status) {
    enum test_case c = (enum test_case)(int) ptrace(PTRACE_PEEKDATA, pid, (void *) &g_case, NULL);
    int mode = (int) ptrace(PTRACE_PEEKDATA, pid, (void *) &g_mode, NULL);
    uintptr_t dr0 = case_dr0(c);

    if (dr0 && (poke_user(pid, DEBUG_REG_OFFSET(0), dr0) < 0 || poke_user(pid, DEBUG_REG_OFFSET(7), case_dr7(c)) < 0)) {
        s2e_printf("FAILED: %s (%s): could not set the debug registers\n", s_case_names[c], s_mode_names[mode]);
        return -1;
    }

    ptrace(PTRACE_CONT, pid, NULL, NULL);
    waitpid(pid, status, 0);

    int trapped = WIFSTOPPED(*status) && WSTOPSIG(*status) != SIGSTOP;
    int is_db = trapped && WSTOPSIG(*status) == SIGTRAP;
    uintptr_t pc = trapped ? (uintptr_t) peek_user(pid, PC_OFFSET) : 0;
    uintptr_t dr6 = trapped ? (uintptr_t) peek_user(pid, DEBUG_REG_OFFSET(6)) : 0;

    check_trap(s_mode_names[mode], c, trapped, is_db, pc, dr6);

    if (c == CASE_STEP_OVER_BREAKPOINT && is_db && pc == (uintptr_t) step_bp_pc) {
        poke_user(pid, DEBUG_REG_OFFSET(6), 0);
        if (!check_single_step(pid, s_mode_names[mode], status)) {
            return 0;
        }
    }

    poke_user(pid, DEBUG_REG_OFFSET(7), 0);
    poke_user(pid, DEBUG_REG_OFFSET(6), 0);

    if (trapped) {
        // The resumed child does not receive the signal. A failing icebp stops with
        // SIGILL before the instruction, which would run again forever.
        if (!is_db) {
            poke_user(pid, PC_OFFSET, case_trap_pc(c));
        }
        ptrace(PTRACE_CONT, pid, NULL, NULL);
        waitpid(pid, status, 0);
    }

    return 0;
}

int main(int argc, char **argv) {
    int status;

    store_ss(&g_aligned_ss[0]);
    store_ss(&g_unaligned_ss[1]);

    // The child inherits the access to the port. The target runs as root, see
    // fix-config.sh.
    if (ioperm(VMPORT, 4, 1) < 0) {
        s2e_printf("FAILED: could not get access to I/O port %#x\n", VMPORT);
        ++g_failures;
    }

    pid_t pid = fork();
    if (pid == 0) {
        child();
    }

    waitpid(pid, &status, 0);
    while (WIFSTOPPED(status) && WSTOPSIG(status) == SIGSTOP) {
        if (run_child_case(pid, &status) < 0) {
            kill(pid, SIGKILL);
            return 1;
        }
    }

    if (!WIFEXITED(status) || WEXITSTATUS(status) != 0) {
        s2e_printf("FAILED: child ended with status %#x\n", status);
        ++g_failures;
    }

    if (g_failures == 0) {
        s2e_printf("All good\n");
    }

    return 0;
}

#endif
