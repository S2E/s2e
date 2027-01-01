///
/// Copyright (C) 2026, Vitaly Chipounov
///
/// Permission is hereby granted, free of charge, to any person obtaining a copy
/// of this software and associated documentation files (the "Software"), to deal
/// in the Software without restriction, including without limitation the rights
/// to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
/// copies of the Software, and to permit persons to whom the Software is
/// furnished to do so, subject to the following conditions:
///
/// The above copyright notice and this permission notice shall be included in all
/// copies or substantial portions of the Software.
///
/// THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
/// IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
/// FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
/// AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
/// LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
/// OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
/// SOFTWARE.
///

/// @file
/// The LLVM interpreter of S2E: symbols of the bitcode, function handlers and tracing.

#include <s2e/S2ELLVMInterpreter.h>

#include <s2e/ExprInterface.h>
#include <s2e/S2E.h>
#include <s2e/S2EExecutionState.h>
#include <s2e/cpu.h>
#include <s2e/s2e_config.h>
#include <s2e/s2e_libcpu.h>

#include <cpu/se_softmmu.h>

#include <klee/Memory/ObjectState.h>

#include <llvm/IR/DataLayout.h>
#include <llvm/IR/Function.h>
#include <llvm/IR/Instructions.h>
#include <llvm/IR/Module.h>
#include <llvm/Support/CommandLine.h>
#include <llvm/Support/DynamicLibrary.h>
#include <llvm/Support/raw_ostream.h>

#include <tcg/tcg-llvm.h>

using namespace llvm;
using namespace klee;

// clang-format off
namespace {
    cl::opt<bool>
    PrintLLVMInstructions("print-llvm-instructions",
            cl::desc("Traces all LLVM instructions sent to KLEE"),
            cl::init(false));

    cl::opt<bool> NoTruncateSourceLines("no-truncate-source-lines",
                                    cl::desc("Don't truncate long lines in the output source"));

    cl::opt<bool> OutputSource("output-source", cl::desc("Write the assembly for the final transformed source"),
                            cl::init(true));

    cl::opt<bool> OutputModule("output-module", cl::desc("Write the bitcode for the final transformed module"),
                            cl::init(false));
}

cl::opt<bool>
UseFastHelpers("use-fast-helpers",
        cl::desc("Replaces LLVM bitcode with fast symbolic-aware equivalent native helpers"),
        cl::init(false));

// clang-format on

namespace s2e {

S2ELLVMInterpreter::S2ELLVMInterpreter(S2E *s2e, TCGLLVMTranslator *translator, IStateForker &forker,
                                       ExternalDispatcher &dispatcher)
    : LLVMInterpreter(forker, dispatcher), m_s2e(s2e) {
/* Define globally accessible functions */
#define __DEFINE_EXT_FUNCTION(name) llvm::sys::DynamicLibrary::AddSymbol(#name, (void *) name);

#define __DEFINE_EXT_VARIABLE(name) llvm::sys::DynamicLibrary::AddSymbol(#name, (void *) &name);

    helper_register_symbols();

    __DEFINE_EXT_VARIABLE(g_s2e_concretize_io_addresses)
    __DEFINE_EXT_VARIABLE(g_s2e_concretize_io_writes)
    __DEFINE_EXT_VARIABLE(g_s2e_fork_on_symbolic_address)

    __DEFINE_EXT_VARIABLE(g_s2e_before_memory_access_signals_count)
    __DEFINE_EXT_VARIABLE(g_s2e_after_memory_access_signals_count)
    __DEFINE_EXT_VARIABLE(g_s2e_on_translate_block_start_signals_count)
    __DEFINE_EXT_VARIABLE(g_s2e_on_translate_block_end_signals_count)
    __DEFINE_EXT_VARIABLE(g_s2e_on_translate_instruction_start_signals_count)
    __DEFINE_EXT_VARIABLE(g_s2e_on_translate_jump_start_signals_count)
    __DEFINE_EXT_VARIABLE(g_s2e_on_translate_lea_rip_relative_signals_count)
    __DEFINE_EXT_VARIABLE(g_s2e_on_translate_instruction_end_signals_count)
    __DEFINE_EXT_VARIABLE(g_s2e_on_translate_register_access_signals_count)
    __DEFINE_EXT_VARIABLE(g_s2e_on_exception_signals_count)
    __DEFINE_EXT_VARIABLE(g_s2e_on_page_fault_signals_count)
    __DEFINE_EXT_VARIABLE(g_s2e_on_tlb_miss_signals_count)
    __DEFINE_EXT_VARIABLE(g_s2e_on_port_access_signals_count)
    __DEFINE_EXT_VARIABLE(g_s2e_on_privilege_change_signals_count)
    __DEFINE_EXT_VARIABLE(g_s2e_on_page_directory_change_signals_count)

    __DEFINE_EXT_VARIABLE(g_s2e_enable_mmio_checks)

    __DEFINE_EXT_VARIABLE(s2e_kill_state)

    __DEFINE_EXT_FUNCTION(exit)
    __DEFINE_EXT_FUNCTION(fprintf)
    __DEFINE_EXT_FUNCTION(sprintf)
    __DEFINE_EXT_FUNCTION(fputc)
    __DEFINE_EXT_FUNCTION(fwrite)
    __DEFINE_EXT_FUNCTION(memset)
    __DEFINE_EXT_FUNCTION(memcpy)
    __DEFINE_EXT_FUNCTION(memmove)

    __DEFINE_EXT_FUNCTION(floatx80_to_float64)
    __DEFINE_EXT_FUNCTION(float64_to_floatx80)
    __DEFINE_EXT_FUNCTION(int32_to_floatx80)
    __DEFINE_EXT_FUNCTION(int64_to_floatx80)
    __DEFINE_EXT_FUNCTION(floatx80_mul)
    __DEFINE_EXT_FUNCTION(floatx80_add)
    __DEFINE_EXT_FUNCTION(floatx80_compare_quiet)
    __DEFINE_EXT_FUNCTION(set_float_rounding_mode)

    __DEFINE_EXT_FUNCTION(se_x86_tlb_fill)
    __DEFINE_EXT_FUNCTION(cpu_x86_update_cr0)
    __DEFINE_EXT_FUNCTION(cpu_x86_update_cr3)
    __DEFINE_EXT_FUNCTION(cpu_x86_update_cr4)
    __DEFINE_EXT_FUNCTION(cpu_load_efer)
    __DEFINE_EXT_FUNCTION(cpu_sync_avx_hflag)
    __DEFINE_EXT_FUNCTION(cpu_sync_bndcs_hflags)
    __DEFINE_EXT_FUNCTION(se_cpuid_eax_ebx)
    __DEFINE_EXT_FUNCTION(se_cpuid_ecx_edx)
    __DEFINE_EXT_FUNCTION(cpu_outb)
    __DEFINE_EXT_FUNCTION(cpu_outw)
    __DEFINE_EXT_FUNCTION(cpu_outl)
    __DEFINE_EXT_FUNCTION(cpu_inb)
    __DEFINE_EXT_FUNCTION(cpu_inw)
    __DEFINE_EXT_FUNCTION(cpu_inl)
    __DEFINE_EXT_FUNCTION(cpu_apic_get_tpr)
    __DEFINE_EXT_FUNCTION(cpu_apic_set_tpr)
    __DEFINE_EXT_FUNCTION(cpu_apic_get_base)
    __DEFINE_EXT_FUNCTION(cpu_apic_set_base)
    __DEFINE_EXT_FUNCTION(cpu_restore_state)
    __DEFINE_EXT_FUNCTION(cpu_abort)
    __DEFINE_EXT_FUNCTION(cpu_loop_exit)
    __DEFINE_EXT_FUNCTION(cpu_loop_exit_restore)
    __DEFINE_EXT_FUNCTION(cpu_loop_exit_atomic)
    __DEFINE_EXT_FUNCTION(cpu_get_tsc)
    __DEFINE_EXT_FUNCTION(cpu_exit)
    __DEFINE_EXT_FUNCTION(cpu_interrupt)
    __DEFINE_EXT_FUNCTION(cpu_reset_interrupt)

    __DEFINE_EXT_FUNCTION(se_guest_random)

    __DEFINE_EXT_FUNCTION(hw_breakpoint_insert)
    __DEFINE_EXT_FUNCTION(hw_breakpoint_remove)
    __DEFINE_EXT_FUNCTION(check_hw_breakpoints)

    __DEFINE_EXT_FUNCTION(tlb_flush_page)
    __DEFINE_EXT_FUNCTION(tlb_flush)
    __DEFINE_EXT_FUNCTION(tlb_flush_by_mmuidx)

    // The native half of the softmmu, which its bitcode half calls
    // (libcpu/src/accel/cputlb.c).
    __DEFINE_EXT_FUNCTION(notdirty_write)
    __DEFINE_EXT_FUNCTION(do_ld_mmio_beN)
    __DEFINE_EXT_FUNCTION(do_st_mmio_leN)
    __DEFINE_EXT_FUNCTION(do_ld16_mmio_beN)
    __DEFINE_EXT_FUNCTION(do_st16_mmio_leN)
    __DEFINE_EXT_FUNCTION(cpu_check_watchpoint)

    __DEFINE_EXT_FUNCTION(se_ensure_symbolic)

    //__DEFINE_EXT_FUNCTION(s2e_on_tlb_miss)
    __DEFINE_EXT_FUNCTION(s2e_on_page_fault)
    __DEFINE_EXT_FUNCTION(s2e_is_port_symbolic)
    __DEFINE_EXT_FUNCTION(s2e_is_mmio_symbolic)
    __DEFINE_EXT_FUNCTION(se_is_mmio_symbolic_b)
    __DEFINE_EXT_FUNCTION(se_is_mmio_symbolic_w)
    __DEFINE_EXT_FUNCTION(se_is_mmio_symbolic_l)
    __DEFINE_EXT_FUNCTION(se_is_mmio_symbolic_q)
    __DEFINE_EXT_FUNCTION(se_is_vmem_symbolic)

    __DEFINE_EXT_FUNCTION(s2e_on_privilege_change);
    __DEFINE_EXT_FUNCTION(s2e_on_page_fault);

    __DEFINE_EXT_FUNCTION(x86_ldub_phys)
    __DEFINE_EXT_FUNCTION(x86_stb_phys)

    __DEFINE_EXT_FUNCTION(x86_lduw_phys)
    __DEFINE_EXT_FUNCTION(x86_stw_phys)

    __DEFINE_EXT_FUNCTION(x86_ldl_phys)
    __DEFINE_EXT_FUNCTION(x86_stl_phys)

    __DEFINE_EXT_FUNCTION(x86_ldq_phys)
    __DEFINE_EXT_FUNCTION(x86_stq_phys)

    /* This catches obvious LLVM misconfigurations */
    Module *M = translator->getModule();
    s2e->getDebugStream() << "Current data layout: " << M->getDataLayoutStr() << '\n';
    s2e->getDebugStream() << "Current target triple: " << M->getTargetTriple() << '\n';

    auto &td = M->getDataLayout();

    if (td.getPointerSizeInBits() != 64) {
        s2e->getWarningsStream() << "Something is broken in your LLVM build: LLVM thinks pointers are 32-bits!\n";
        exit(-1);
    }

    setModule(translator->getModule());

    if (UseFastHelpers) {
        disableConcreteLLVMHelpers();
    }

#ifdef CONFIG_SYMBEX_MP
    registerFunctionHandlers(*m_kmodule->getModule());

    if (UseFastHelpers) {
        replaceExternalFunctionsWithSpecialHandlers();
    }
#endif

    setTraceInstructions(PrintLLVMInstructions);

    if (OutputModule) {
        if (auto os = s2e->openOutputFile("module.bc")) {
            m_kmodule->outputModule(*os);
        }
    }

    if (OutputSource) {
        if (auto os = s2e->openOutputFile("assembly.ll")) {
            m_kmodule->outputSource(*os, NoTruncateSourceLines);
        }
    }
}

void S2ELLVMInterpreter::registerExternalObjects(S2EExecutionState &state) {
#define __DEFINE_EXT_OBJECT_RO(name)                                                            \
    {                                                                                           \
        m_predefinedSymbols.insert(std::make_pair(#name, (void *) &name));                      \
        auto op = state.symbolic().addExternalObject((void *) &name, sizeof(name), true, true); \
        op->setName(#name);                                                                     \
    }

    if (g_sqi.size != sizeof(g_sqi)) {
        abort();
    }

    __DEFINE_EXT_OBJECT_RO(g_sqi)
    __DEFINE_EXT_OBJECT_RO(env)
    __DEFINE_EXT_OBJECT_RO(g_s2e)
    __DEFINE_EXT_OBJECT_RO(g_s2e_state)

    __DEFINE_EXT_OBJECT_RO(loglevel)
    __DEFINE_EXT_OBJECT_RO(logfile)
}

void S2ELLVMInterpreter::traceInstruction(ExecutionState &state, KInstruction *ki) {
    m_s2e->getDebugStream(static_cast<S2EExecutionState *>(&state))
        << "executing " << ki->inst->getParent()->getParent()->getName().str() << ": " << *ki->inst << '\n';
}

} // namespace s2e
