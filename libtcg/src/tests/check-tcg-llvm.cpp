/// Copyright (c) 2026, Vitaly Chipounov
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

/// @file
/// Checks that the LLVM translator (tcg-llvm.cpp) computes the same results
/// as the host backend for the TCG ops that the i386 frontend of QEMU 11.1
/// emits.
///
/// Each test case emits a few ops that read the input globals of a TestEnv
/// and write its output globals. The test generates host code for them with
/// tcg_gen_code(), translates the resulting op list to an LLVM function, and
/// compiles that function with the LLVM JIT. It then runs both on the same
/// inputs and compares the TestEnv after each run, along with the return
/// value.
///
/// When the host backend does not accept the op of a test case, the op list
/// cannot contain it. The test case then provides a second version of its
/// ops, which emits the op directly, without the expanders of tcg-op.c. The
/// LLVM translator gets this version, without tcg_gen_code(), and the host
/// code comes from the expanded version.
///
/// The test also checks that the LLVM function contains nothing that the KLEE
/// executor cannot interpret.
///
/// The JIT checks the semantics of the LLVM code. It does not check how KLEE
/// handles symbolic values, nor the memory function handlers of libs2ecore.

// clang-format off
#include <tcg/tcg.h>
#include <tcg/tcg-has.h>
#include <tcg/tcg-internal.h>
#include <tcg/tcg-op-common.h>
#include <tcg/exec/helper-gen-common.h>
extern "C" {
#include <tcg/exec/translation-block.h>
}
// clang-format on

#include <tcg/tcg-llvm.h>

#include <llvm/ExecutionEngine/ExecutionEngine.h>
#include <llvm/ExecutionEngine/MCJIT.h>
#include <llvm/IR/InstIterator.h>
#include <llvm/IR/IntrinsicInst.h>
#include <llvm/Support/TargetSelect.h>
#include <llvm/Transforms/Utils/Cloning.h>

#include <glib.h>

#include <cinttypes>
#if defined(__x86_64__)
#include <cpuid.h>
#endif
#include <cstring>
#include <functional>
#include <memory>
#include <string>
#include <vector>

#include "check-tcg-llvm.h"

namespace {

const uint64_t TEST_PC = 0x1000;

/// The CPU state with the part that translated code reaches through negative
/// offsets from env, as in ArchCPU.
struct TestCPU {
    CPUTLBDescFast tlb;
    uint32_t se_tb_abort;
    TestEnv env;
};

/// A TLB entry that matches no address. Every guest memory access of the host
/// code takes the slow path and calls the helpers of check-tcg-llvm-helpers.c,
/// as the LLVM function does.
CPUTLBEntry s_missEntry;

TCGLLVMTranslator *s_translator;

TCGv_i32 s_in_i32[TEST_NB_REGS], s_out_i32[TEST_NB_REGS];
TCGv_i64 s_in_i64[TEST_NB_REGS], s_out_i64[TEST_NB_REGS];

/// The guest PC in a TCG global, as upstream's cpu_eip.
TCGTemp *s_eip;

/// The guest address of the memory ops, which is target_ulong wide.
TCGTemp *s_addr;
TCGType s_addrType;

TCGArg arg(TCGv_i32 v) {
    return tcgv_i32_arg(v);
}

TCGArg arg(TCGv_i64 v) {
    return tcgv_i64_arg(v);
}

TCGv_i64 addrToI64() {
    if (s_addrType == TCG_TYPE_I64) {
        return temp_tcgv_i64(s_addr);
    }
    TCGv_i64 a = tcg_temp_new_i64();
    tcg_gen_extu_i32_i64(a, temp_tcgv_i32(s_addr));
    return a;
}

struct TestCase {
    std::string name;

    /// The op that the test checks. It must be in the op list that the LLVM
    /// translator gets.
    TCGOpcode opc;
    TCGType type;

    /// Emits the ops of the test case. With raw set, it emits opc itself
    /// instead of calling the expander. Only called with raw set when
    /// hasRaw is set.
    std::function<void(bool raw)> emit;
    bool hasRaw;

    /// Optional checks of the LLVM function.
    std::function<void(llvm::Function *f)> checkFunction;

    /// Whether the host backend accepts the op, when tcg_op_supported() does
    /// not tell.
    std::function<bool()> isSupported;
};

std::vector<TestCase> s_cases;

void addCase(const std::string &name, TCGOpcode opc, TCGType type, std::function<void(bool)> emit, bool hasRaw = false,
             std::function<void(llvm::Function *)> checkFunction = nullptr,
             std::function<bool()> isSupported = nullptr) {
    s_cases.push_back({name, opc, type, emit, hasRaw, checkFunction, isSupported});
}

/*******************************************************************/
/* Translation                                                     */
/*******************************************************************/

TranslationBlock *startTb() {
    TCGContext *s = tcg_ctx;
    TranslationBlock *tb = tcg_tb_alloc(s);
    g_assert(tb);

    tb->tc.ptr = tcg_splitwx_to_rx(s->code_gen_ptr);
    tb->pc = TEST_PC;
    tb->cs_base = 0;
    tb->flags = 0;

    // CF_NOIRQ: the test does not emit the exit check of gen_tb_start(),
    // which the LLVM translator expects otherwise.
    tb->cflags = CF_NOIRQ | 1;

    s->gen_tb = tb;
    tcg_func_start(s);
    tcg_gen_insn_start(TEST_PC, 0, 0);
    return tb;
}

void endTb() {
    tcg_gen_exit_tb(NULL, 0);
}

void generateHostCode(TranslationBlock *tb) {
    TCGContext *s = tcg_ctx;
    int size = tcg_gen_code(s, tb, TEST_PC);
    g_assert_cmpint(size, >, 0);
    s->code_gen_ptr = (void *) ROUND_UP((uintptr_t) s->code_gen_ptr + size, CODE_GEN_ALIGN);
}

bool opListHas(TCGOpcode opc) {
    TCGOp *op;
    QTAILQ_FOREACH (op, &tcg_ctx->ops, link) {
        if (op->opc == opc) {
            return true;
        }
    }
    return false;
}

/// The intrinsics that Executor::executeCall() implements, and bswap, which
/// the KFunction constructor lowers to shifts.
bool isIntrinsicSupportedByKlee(llvm::Intrinsic::ID id) {
    switch (id) {
        case llvm::Intrinsic::fabs:
        case llvm::Intrinsic::fma:
        case llvm::Intrinsic::nearbyint:
        case llvm::Intrinsic::rint:
        case llvm::Intrinsic::abs:
        case llvm::Intrinsic::smax:
        case llvm::Intrinsic::smin:
        case llvm::Intrinsic::umax:
        case llvm::Intrinsic::umin:
        case llvm::Intrinsic::fshl:
        case llvm::Intrinsic::fshr:
        case llvm::Intrinsic::bswap:
            return true;
        default:
            return false;
    }
}

void checkForKlee(llvm::Function *f) {
    for (auto &inst : llvm::instructions(f)) {
        if (llvm::isa<llvm::FreezeInst>(inst)) {
            g_test_message("freeze instruction in %s", f->getName().str().c_str());
            g_test_fail();
        }

        if (auto ii = llvm::dyn_cast<llvm::IntrinsicInst>(&inst)) {
            if (!isIntrinsicSupportedByKlee(ii->getIntrinsicID())) {
                g_test_message("KLEE does not implement %s", ii->getCalledFunction()->getName().str().c_str());
                g_test_fail();
            }
        }
    }
}

unsigned countCalls(llvm::Function *f, const char *callee) {
    unsigned count = 0;
    for (auto &inst : llvm::instructions(f)) {
        if (auto call = llvm::dyn_cast<llvm::CallInst>(&inst)) {
            auto target = call->getCalledFunction();
            if (target && target->getName() == callee) {
                ++count;
            }
        }
    }
    return count;
}

/// Checks that a rotation does not use shifts. The expanders fall back to a
/// pair of shifts, and the count of one of them is out of range. The hosts mask
/// the count, so comparing the results does not find this, but it is undefined
/// in LLVM and gives 0 in KLEE.
void checkNoShifts(llvm::Function *f) {
    for (auto &inst : llvm::instructions(f)) {
        g_assert_false(inst.isShift());
    }
}

typedef uint64_t (*TbFunction)(TestEnv *env);

/// Compiles a copy of the translator's module, which holds the helpers of
/// check-tcg-llvm-helpers.c and the function of the translation block.
std::unique_ptr<llvm::ExecutionEngine> compile(llvm::Function *f, TbFunction *entry) {
    std::string error;
    auto module = llvm::CloneModule(*f->getParent());
    std::unique_ptr<llvm::ExecutionEngine> engine(
        llvm::EngineBuilder(std::move(module)).setErrorStr(&error).setEngineKind(llvm::EngineKind::JIT).create());
    if (!engine) {
        g_error("could not create the JIT: %s", error.c_str());
    }
    engine->finalizeObject();
    *entry = (TbFunction) engine->getFunctionAddress(f->getName().str());
    g_assert(*entry);
    return engine;
}

/*******************************************************************/
/* Execution                                                       */
/*******************************************************************/

const uint64_t s_values[] = {
    0,
    1,
    2,
    0x7f,
    0x80,
    0xff,
    0x7fffffff,
    0x80000000,
    0xffffffff,
    0x100000000,
    0x7fffffffffffffff,
    0x8000000000000000,
    0x8000000000000001,
    0xfffffffffffffffe,
    0xffffffffffffffff,
    0x0123456789abcdef,
    0xfedcba9876543210,
    0x00000000ffff0000,
};

const unsigned NB_VALUES = sizeof(s_values) / sizeof(s_values[0]);
const unsigned NB_RANDOM_INPUTS = 256;

/// Returns the inputs of each run. The 32-bit inputs are the low halves of
/// the 64-bit ones.
std::vector<std::vector<uint64_t>> makeInputs() {
    std::vector<std::vector<uint64_t>> inputs;
    for (unsigned i = 0; i < NB_VALUES; ++i) {
        for (unsigned j = 0; j < NB_VALUES; ++j) {
            inputs.push_back({s_values[i], s_values[j], s_values[(i + j + 1) % NB_VALUES],
                              s_values[(i * 7 + j * 3 + 2) % NB_VALUES]});
        }
    }

    // xorshift64, with a fixed seed so that a failure can be reproduced.
    uint64_t x = 0x9e3779b97f4a7c15;
    for (unsigned i = 0; i < NB_RANDOM_INPUTS; ++i) {
        std::vector<uint64_t> in;
        for (unsigned k = 0; k < TEST_NB_REGS; ++k) {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            in.push_back(x);
        }
        inputs.push_back(in);
    }
    return inputs;
}

void initCpu(TestCPU *cpu, const std::vector<uint64_t> &in) {
    memset(cpu, 0, sizeof(*cpu));
    cpu->tlb.mask = 0;
    cpu->tlb.table = &s_missEntry;
    for (unsigned k = 0; k < TEST_NB_REGS; ++k) {
        cpu->env.in64[k] = in[k];
        cpu->env.in32[k] = in[k];
    }

    // The LLVM function stores the PC of each guest instruction into eip.
    cpu->env.eip = TEST_PC;
    for (unsigned k = 0; k < TEST_MEM_SIZE; ++k) {
        cpu->env.mem[k] = k * 0x11 + 3;
    }
}

void printDifferences(const TestEnv &host, const TestEnv &llvm) {
    for (unsigned k = 0; k < TEST_NB_REGS; ++k) {
        if (host.out64[k] != llvm.out64[k]) {
            g_test_message("  out64[%u]: host %#" PRIx64 " llvm %#" PRIx64, k, host.out64[k], llvm.out64[k]);
        }
        if (host.out32[k] != llvm.out32[k]) {
            g_test_message("  out32[%u]: host %#x llvm %#x", k, host.out32[k], llvm.out32[k]);
        }
    }
    if (host.eip != llvm.eip) {
        g_test_message("  eip: host %#" PRIx64 " llvm %#" PRIx64, host.eip, llvm.eip);
    }
    if (host.cc_op != llvm.cc_op) {
        g_test_message("  cc_op: host %#x llvm %#x", host.cc_op, llvm.cc_op);
    }
    for (unsigned k = 0; k < TEST_MEM_SIZE; ++k) {
        if (host.mem[k] != llvm.mem[k]) {
            g_test_message("  mem[%u]: host %#x llvm %#x", k, host.mem[k], llvm.mem[k]);
        }
    }
}

/// Translates the op list of tb with the LLVM translator, runs the result on
/// each input and compares it with the host code of hostTb.
void compareWithHostCode(const TestCase &c, TranslationBlock *hostTb, TranslationBlock *tb) {
    auto f = (llvm::Function *) tcg_llvm_gen_code(s_translator, tcg_ctx, tb);

    checkForKlee(f);
    if (c.checkFunction) {
        c.checkFunction(f);
    }

    TbFunction entry;
    auto engine = compile(f, &entry);

    // The function is in the copy that the JIT compiled.
    f->eraseFromParent();

    static const auto inputs = makeInputs();
    TestCPU host, llvm;
    for (const auto &in : inputs) {
        initCpu(&host, in);
        initCpu(&llvm, in);

        // Hosts such as macOS on AArch64 do not allow a thread to write and execute the code at the same time
        qemu_thread_jit_execute();
        uint64_t hostRet = tcg_qemu_tb_exec((CPUArchState *) &host.env, hostTb->tc.ptr);
        qemu_thread_jit_write();
        uint64_t llvmRet = entry(&llvm.env);

        if (hostRet != llvmRet || memcmp(&host.env, &llvm.env, sizeof(TestEnv))) {
            g_test_message("inputs %#" PRIx64 " %#" PRIx64 " %#" PRIx64 " %#" PRIx64, in[0], in[1], in[2], in[3]);
            if (hostRet != llvmRet) {
                g_test_message("  return value: host %#" PRIx64 " llvm %#" PRIx64, hostRet, llvmRet);
            }
            printDifferences(host.env, llvm.env);
            g_test_fail();
            return;
        }
    }
}

void runCase(const void *data) {
    const TestCase &c = *(const TestCase *) data;
    bool supported = c.isSupported ? c.isSupported() : tcg_op_supported(c.opc, c.type, 0);

    TranslationBlock *hostTb = startTb();
    c.emit(false);
    endTb();
    generateHostCode(hostTb);

    if (supported && !opListHas(c.opc)) {
        g_test_message("%s is not in the op list after tcg_gen_code()", tcg_op_defs[c.opc].name);
        g_test_fail();
        return;
    }

    // The op list after tcg_gen_code() is what the LLVM translator gets in
    // S2E. Without backend support for the op, the expanders replaced it.
    compareWithHostCode(c, hostTb, hostTb);

    if (!supported) {
        if (!c.hasRaw) {
            g_test_skip("the host backend does not accept the op");
            return;
        }

        TranslationBlock *rawTb = startTb();
        c.emit(true);
        endTb();
        compareWithHostCode(c, hostTb, rawTb);
    }
}

/*******************************************************************/
/* Test cases                                                      */
/*******************************************************************/

const struct {
    TCGCond cond;
    const char *name;
} s_conds[] = {
    {TCG_COND_EQ, "eq"},   {TCG_COND_NE, "ne"},   {TCG_COND_LT, "lt"},       {TCG_COND_GE, "ge"},
    {TCG_COND_LE, "le"},   {TCG_COND_GT, "gt"},   {TCG_COND_LTU, "ltu"},     {TCG_COND_GEU, "geu"},
    {TCG_COND_LEU, "leu"}, {TCG_COND_GTU, "gtu"}, {TCG_COND_TSTEQ, "tsteq"}, {TCG_COND_TSTNE, "tstne"},
};

void gen_muluh_i32(TCGv_i32 d, TCGv_i32 a, TCGv_i32 b) {
    tcg_gen_mulu2_i32(tcg_temp_new_i32(), d, a, b);
}

void gen_muluh_i64(TCGv_i64 d, TCGv_i64 a, TCGv_i64 b) {
    tcg_gen_mulu2_i64(tcg_temp_new_i64(), d, a, b);
}

void gen_mulsh_i32(TCGv_i32 d, TCGv_i32 a, TCGv_i32 b) {
    tcg_gen_muls2_i32(tcg_temp_new_i32(), d, a, b);
}

void gen_mulsh_i64(TCGv_i64 d, TCGv_i64 a, TCGv_i64 b) {
    tcg_gen_muls2_i64(tcg_temp_new_i64(), d, a, b);
}

// The macros below define a test case for each of the two integer types. W is
// i32 or i64, T the matching TCGType.

/// out0 = op(in0, in1)
#define BINARY_W(NAME, OPC, EXPANDER, W, T, ...)                                            \
    addCase(                                                                                \
        NAME "_" #W, OPC, T,                                                                \
        [](bool raw) {                                                                      \
            if (raw) {                                                                      \
                tcg_gen_op3(OPC, T, arg(s_out_##W[0]), arg(s_in_##W[0]), arg(s_in_##W[1])); \
            } else {                                                                        \
                EXPANDER##_##W(s_out_##W[0], s_in_##W[0], s_in_##W[1]);                     \
            }                                                                               \
        },                                                                                  \
        true, ##__VA_ARGS__)

#define BINARY(NAME, OPC, EXPANDER, ...)                             \
    BINARY_W(NAME, OPC, EXPANDER, i32, TCG_TYPE_I32, ##__VA_ARGS__); \
    BINARY_W(NAME, OPC, EXPANDER, i64, TCG_TYPE_I64, ##__VA_ARGS__)

/// out0 = op(in0)
#define UNARY_W(NAME, OPC, EXPANDER, W, T)                                \
    addCase(                                                              \
        NAME "_" #W, OPC, T,                                              \
        [](bool raw) {                                                    \
            if (raw) {                                                    \
                tcg_gen_op2(OPC, T, arg(s_out_##W[0]), arg(s_in_##W[0])); \
            } else {                                                      \
                EXPANDER##_##W(s_out_##W[0], s_in_##W[0]);                \
            }                                                             \
        },                                                                \
        true)

/// (out1:out0) = op(in0, in1), a double-word product
#define MUL2_W(NAME, OPC, EXPANDER, W, T)                                                                      \
    addCase(                                                                                                   \
        NAME "_" #W, OPC, T,                                                                                   \
        [](bool raw) {                                                                                         \
            if (raw) {                                                                                         \
                tcg_gen_op4(OPC, T, arg(s_out_##W[0]), arg(s_out_##W[1]), arg(s_in_##W[0]), arg(s_in_##W[1])); \
            } else {                                                                                           \
                EXPANDER##_##W(s_out_##W[0], s_out_##W[1], s_in_##W[0], s_in_##W[1]);                          \
            }                                                                                                  \
        },                                                                                                     \
        true)

/// out0 = (in1:in0) >> POS
#define EXTRACT2_W(POS, W, T)                                                                                  \
    addCase(                                                                                                   \
        "extract2_" #POS "_" #W, INDEX_op_extract2, T,                                                         \
        [](bool raw) {                                                                                         \
            if (raw) {                                                                                         \
                tcg_gen_op4(INDEX_op_extract2, T, arg(s_out_##W[0]), arg(s_in_##W[0]), arg(s_in_##W[1]), POS); \
            } else {                                                                                           \
                tcg_gen_extract2_##W(s_out_##W[0], s_in_##W[0], s_in_##W[1], POS);                             \
            }                                                                                                  \
        },                                                                                                     \
        true)

/// The condition ops, for each condition. The TST conditions test
/// in0 & in1.
#define CONDITIONS_W(W, T)                                                                               \
    for (const auto &cc : s_conds) {                                                                     \
        TCGCond cond = cc.cond;                                                                          \
        std::string suffix = std::string("_") + cc.name + "_" #W;                                        \
        addCase("setcond" + suffix, INDEX_op_setcond, T,                                                 \
                [cond](bool) { tcg_gen_setcond_##W(cond, s_out_##W[0], s_in_##W[0], s_in_##W[1]); });    \
        addCase("negsetcond" + suffix, INDEX_op_negsetcond, T,                                           \
                [cond](bool) { tcg_gen_negsetcond_##W(cond, s_out_##W[0], s_in_##W[0], s_in_##W[1]); }); \
        addCase("movcond" + suffix, INDEX_op_movcond, T, [cond](bool) {                                  \
            tcg_gen_movcond_##W(cond, s_out_##W[0], s_in_##W[0], s_in_##W[1], s_in_##W[2], s_in_##W[3]); \
        });                                                                                              \
        addCase("brcond" + suffix, INDEX_op_brcond, T, [cond](bool) {                                    \
            TCGLabel *taken = gen_new_label();                                                           \
            tcg_gen_movi_##W(s_out_##W[0], 1);                                                           \
            tcg_gen_brcond_##W(cond, s_in_##W[0], s_in_##W[1], taken);                                   \
            tcg_gen_movi_##W(s_out_##W[0], 2);                                                           \
            gen_set_label(taken);                                                                        \
        });                                                                                              \
    }

/// The carry ops. They pass the carry from one op to the next in the host's
/// carry flag, so each test case emits a chain of them directly.
#define CARRY_W(W, T)                                                                                           \
    addCase("addco_addcio_addci_" #W, INDEX_op_addcio, T, [](bool) {                                            \
        tcg_gen_op3(INDEX_op_addco, T, arg(s_out_##W[0]), arg(s_in_##W[0]), arg(s_in_##W[1]));                  \
        tcg_gen_op3(INDEX_op_addcio, T, arg(s_out_##W[1]), arg(s_in_##W[2]), arg(s_in_##W[3]));                 \
        tcg_gen_op3(INDEX_op_addci, T, arg(s_out_##W[2]), arg(s_in_##W[1]), arg(s_in_##W[2]));                  \
    });                                                                                                         \
    /* The optimizer turns addcio into addc1o when the carry in is known to be 1. */                            \
    addCase("addc1o_" #W, INDEX_op_addc1o, T, [](bool) {                                                        \
        tcg_gen_op3(INDEX_op_addco, T, arg(s_out_##W[0]), arg(tcg_constant_##W(-1)), arg(tcg_constant_##W(1))); \
        tcg_gen_op3(INDEX_op_addcio, T, arg(s_out_##W[1]), arg(s_in_##W[0]), arg(s_in_##W[1]));                 \
        tcg_gen_op3(INDEX_op_addci, T, arg(s_out_##W[2]), arg(s_in_##W[2]), arg(s_in_##W[3]));                  \
    });                                                                                                         \
    addCase("subbo_subbio_subbi_" #W, INDEX_op_subbio, T, [](bool) {                                            \
        tcg_gen_op3(INDEX_op_subbo, T, arg(s_out_##W[0]), arg(s_in_##W[0]), arg(s_in_##W[1]));                  \
        tcg_gen_op3(INDEX_op_subbio, T, arg(s_out_##W[1]), arg(s_in_##W[2]), arg(s_in_##W[3]));                 \
        tcg_gen_op3(INDEX_op_subbi, T, arg(s_out_##W[2]), arg(s_in_##W[1]), arg(s_in_##W[2]));                  \
    });                                                                                                         \
    addCase("subb1o_" #W, INDEX_op_subb1o, T, [](bool) {                                                        \
        tcg_gen_op3(INDEX_op_subbo, T, arg(s_out_##W[0]), arg(tcg_constant_##W(0)), arg(tcg_constant_##W(1)));  \
        tcg_gen_op3(INDEX_op_subbio, T, arg(s_out_##W[1]), arg(s_in_##W[0]), arg(s_in_##W[1]));                 \
        tcg_gen_op3(INDEX_op_subbi, T, arg(s_out_##W[2]), arg(s_in_##W[2]), arg(s_in_##W[3]));                  \
    })

#define ALL_W(W, T)                                        \
    MUL2_W("mulu2", INDEX_op_mulu2, tcg_gen_mulu2, W, T);  \
    MUL2_W("muls2", INDEX_op_muls2, tcg_gen_muls2, W, T);  \
    UNARY_W("ctpop", INDEX_op_ctpop, tcg_gen_ctpop, W, T); \
    EXTRACT2_W(1, W, T);                                   \
    EXTRACT2_W(8, W, T);                                   \
    EXTRACT2_W(31, W, T);                                  \
    CONDITIONS_W(W, T);                                    \
    CARRY_W(W, T)

const MemOpIdx OI_128 = make_memop_idx(MO_128, 0);

/// tcg_op_supported() accepts qemu_ld2 and qemu_st2 on any x86_64 host, but
/// the expanders only emit them with this condition.
bool hasLdSt128() {
    return TCG_TARGET_HAS_qemu_ldst_i128;
}

void addMemoryCases() {
    // The 128-bit ops: one host op (qemu_ld2, qemu_st2) when the backend has
    // them, and a call to helper_ld_i128 or helper_st_i128 otherwise.
    addCase(
        "qemu_ld2", INDEX_op_qemu_ld2, TCG_TYPE_I128,
        [](bool raw) {
            if (raw) {
                tcg_gen_op4(INDEX_op_qemu_ld2, TCG_TYPE_I128, arg(s_out_i64[0]), arg(s_out_i64[1]), temp_arg(s_addr),
                            OI_128);
            } else {
                TCGv_i128 v = tcg_temp_new_i128();
                tcg_gen_qemu_ld_i128_chk(v, s_addr, 0, MO_128, s_addrType);
                tcg_gen_extr_i128_i64(s_out_i64[0], s_out_i64[1], v);
            }
        },
        true, nullptr, hasLdSt128);

    addCase(
        "qemu_st2", INDEX_op_qemu_st2, TCG_TYPE_I128,
        [](bool raw) {
            if (raw) {
                tcg_gen_op4(INDEX_op_qemu_st2, TCG_TYPE_I128, arg(s_in_i64[1]), arg(s_in_i64[2]), temp_arg(s_addr),
                            OI_128);
            } else {
                TCGv_i128 v = tcg_temp_new_i128();
                tcg_gen_concat_i64_i128(v, s_in_i64[1], s_in_i64[2]);
                tcg_gen_qemu_st_i128_chk(v, s_addr, 0, MO_128, s_addrType);
            }
        },
        true, nullptr, hasLdSt128);

    // A helper call that returns an Int128 has two outputs.
    addCase("call_ld_i128", INDEX_op_call, TCG_TYPE_I64, [](bool) {
        TCGv_i128 v = tcg_temp_new_i128();
        gen_helper_ld_i128(v, tcg_env, addrToI64(), tcg_constant_i32(OI_128));
        tcg_gen_extr_i128_i64(s_out_i64[0], s_out_i64[1], v);
    });

    addCase("call_st_i128", INDEX_op_call, TCG_TYPE_I64, [](bool) {
        TCGv_i128 v = tcg_temp_new_i128();
        tcg_gen_concat_i64_i128(v, s_in_i64[1], s_in_i64[2]);
        gen_helper_st_i128(tcg_env, addrToI64(), v, tcg_constant_i32(OI_128));
    });

    // Memory ops of up to 64 bits
    addCase("qemu_ld_sb", INDEX_op_qemu_ld, TCG_TYPE_I64,
            [](bool) { tcg_gen_qemu_ld_i64_chk(s_out_i64[0], s_addr, 0, MO_SB, s_addrType); });
    addCase("qemu_ld_uq", INDEX_op_qemu_ld, TCG_TYPE_I64,
            [](bool) { tcg_gen_qemu_ld_i64_chk(s_out_i64[0], s_addr, 0, MO_UQ, s_addrType); });
    addCase("qemu_st_uw", INDEX_op_qemu_st, TCG_TYPE_I64,
            [](bool) { tcg_gen_qemu_st_i64_chk(s_in_i64[1], s_addr, 0, MO_UW, s_addrType); });
    addCase("qemu_st_uq", INDEX_op_qemu_st, TCG_TYPE_I64,
            [](bool) { tcg_gen_qemu_st_i64_chk(s_in_i64[1], s_addr, 0, MO_UQ, s_addrType); });
}

/// Loads and stores of the CPU state whose base is not env itself. The x86
/// frontend accesses vector registers through such pointers.
void addHostPointerCases() {
    // The base is env plus a constant.
    addCase("ld_env_plus_const", INDEX_op_ld, TCG_TYPE_I64, [](bool) {
        TCGv_ptr ptr = tcg_temp_new_ptr();
        tcg_gen_addi_ptr(ptr, tcg_env, offsetof(TestEnv, in64[1]));
        tcg_gen_ld_i64(s_out_i64[0], ptr, sizeof(uint64_t));
        tcg_gen_ld32u_i64(s_out_i64[1], ptr, 4);
    });

    addCase("st_env_plus_const", INDEX_op_st, TCG_TYPE_I64, [](bool) {
        TCGv_ptr ptr = tcg_temp_new_ptr();
        tcg_gen_addi_ptr(ptr, tcg_env, offsetof(TestEnv, mem));
        tcg_gen_st_i64(s_in_i64[0], ptr, 0);
        tcg_gen_st_i32(s_in_i32[1], ptr, 8);
        tcg_gen_st8_i64(s_in_i64[2], ptr, 13);
    });

    // The base is only known at run time.
    addCase("ld_env_plus_var", INDEX_op_ld, TCG_TYPE_I64, [](bool) {
        TCGv_ptr ptr = tcg_temp_new_ptr();
        TCGv_i64 index = tcg_temp_new_i64();
        tcg_gen_andi_i64(index, s_in_i64[0], TEST_MEM_SIZE / 2 - 1);
        tcg_gen_trunc_i64_ptr(ptr, index);
        tcg_gen_add_ptr(ptr, ptr, tcg_env);
        tcg_gen_ld_i64(s_out_i64[0], ptr, offsetof(TestEnv, mem));
    });

    addCase("st_env_plus_var", INDEX_op_st, TCG_TYPE_I64, [](bool) {
        TCGv_ptr ptr = tcg_temp_new_ptr();
        TCGv_i64 index = tcg_temp_new_i64();
        tcg_gen_andi_i64(index, s_in_i64[0], TEST_MEM_SIZE / 2 - 1);
        tcg_gen_trunc_i64_ptr(ptr, index);
        tcg_gen_add_ptr(ptr, ptr, tcg_env);
        tcg_gen_st_i64(s_in_i64[1], ptr, offsetof(TestEnv, mem));
    });
}

/// A non-constant value written to the eip global must go through
/// tcg_llvm_fork_and_concretize(), as a store op to eip does. In S2E, the
/// handler of that function forks the state for each value of a symbolic PC.
void addEipCases() {
    addCase(
        "eip_global", INDEX_op_mov, TCG_TYPE_I64,
        [](bool) {
            if (s_eip->base_type == TCG_TYPE_I64) {
                tcg_gen_mov_i64(temp_tcgv_i64(s_eip), s_in_i64[0]);
            } else {
                tcg_gen_mov_i32(temp_tcgv_i32(s_eip), s_in_i32[0]);
            }
        },
        false, [](llvm::Function *f) { g_assert_cmpuint(countCalls(f, "tcg_llvm_fork_and_concretize"), ==, 1); });

    // A constant is concrete, so there is nothing to fork on.
    addCase(
        "eip_global_const", INDEX_op_mov, TCG_TYPE_I64,
        [](bool) {
            if (s_eip->base_type == TCG_TYPE_I64) {
                tcg_gen_mov_i64(temp_tcgv_i64(s_eip), tcg_constant_i64(0x1234));
            } else {
                tcg_gen_mov_i32(temp_tcgv_i32(s_eip), tcg_constant_i32(0x1234));
            }
        },
        false, [](llvm::Function *f) { g_assert_cmpuint(countCalls(f, "tcg_llvm_fork_and_concretize"), ==, 0); });
}

/// The control flow of the string instructions of the i386 frontend, which
/// loop inside a translation block.
void addControlFlowCases() {
    addCase("backward_branch", INDEX_op_brcond, TCG_TYPE_I64, [](bool) {
        TCGLabel *loop = gen_new_label();
        TCGv_i64 i = tcg_temp_new_i64();
        TCGv_i64 sum = tcg_temp_new_i64();
        tcg_gen_andi_i64(i, s_in_i64[0], 7);
        tcg_gen_movi_i64(sum, 0);
        gen_set_label(loop);
        tcg_gen_add_i64(sum, sum, s_in_i64[1]);
        tcg_gen_addi_i64(s_out_i64[0], s_out_i64[0], 3);
        tcg_gen_subi_i64(i, i, 1);
        tcg_gen_brcondi_i64(TCG_COND_GT, i, 0, loop);
        tcg_gen_mov_i64(s_out_i64[1], sum);
    });

    // The TCG optimizer removes the ops between a call that does not return
    // and the next label. The test never executes the call, because cc_op is 0
    // in all the inputs.
    addCase("call_noreturn", INDEX_op_call, TCG_TYPE_I64, [](bool) {
        TCGLabel *skip = gen_new_label();
        TCGv_i32 zero = tcg_temp_new_i32();
        tcg_gen_ld_i32(zero, tcg_env, offsetof(TestEnv, cc_op));
        tcg_gen_brcondi_i32(TCG_COND_EQ, zero, 0, skip);
        gen_helper_exit_atomic(tcg_env);
        gen_set_label(skip);
        tcg_gen_mov_i64(s_out_i64[0], s_in_i64[0]);
    });
}

void addCases() {
    BINARY("rotl", INDEX_op_rotl, tcg_gen_rotl, checkNoShifts);
    BINARY("rotr", INDEX_op_rotr, tcg_gen_rotr, checkNoShifts);
    BINARY("andc", INDEX_op_andc, tcg_gen_andc);
    BINARY("orc", INDEX_op_orc, tcg_gen_orc);
    BINARY("eqv", INDEX_op_eqv, tcg_gen_eqv);
    BINARY("nand", INDEX_op_nand, tcg_gen_nand);
    BINARY("nor", INDEX_op_nor, tcg_gen_nor);
    BINARY("clz", INDEX_op_clz, tcg_gen_clz);
    BINARY("ctz", INDEX_op_ctz, tcg_gen_ctz);
    BINARY("muluh", INDEX_op_muluh, gen_muluh);
    BINARY("mulsh", INDEX_op_mulsh, gen_mulsh);

    ALL_W(i32, TCG_TYPE_I32);
    ALL_W(i64, TCG_TYPE_I64);

    EXTRACT2_W(32, i64, TCG_TYPE_I64);
    EXTRACT2_W(63, i64, TCG_TYPE_I64);

    addCase(
        "extrh_i64_i32", INDEX_op_extrh_i64_i32, TCG_TYPE_I32,
        [](bool raw) {
            if (raw) {
                tcg_gen_op2(INDEX_op_extrh_i64_i32, TCG_TYPE_I32, arg(s_out_i32[0]), arg(s_in_i64[0]));
            } else {
                tcg_gen_extrh_i64_i32(s_out_i32[0], s_in_i64[0]);
            }
        },
        true);

    addMemoryCases();
    addHostPointerCases();
    addEipCases();
    addControlFlowCases();
}

/*******************************************************************/
/* Initialization                                                  */
/*******************************************************************/

#if defined(__x86_64__)
uint32_t xgetbvLow(uint32_t index) {
    uint32_t low, high;
    asm("xgetbv" : "=a"(low), "=d"(high) : "c"(index));
    return low;
}

/// Sets the host features that decide whether the backend accepts andc,
/// ctpop, qemu_ld2 and qemu_st2. The CPUID tests follow cpuinfo_init(),
/// which sets none of these features because libutils is built without
/// CONFIG_CPUID_H (see utils/config-host.h).
void setHostFeatures() {
    unsigned a, b, c, d, b7 = 0;
    unsigned info = CPUINFO_ALWAYS;

    unsigned max = __get_cpuid_max(0, nullptr);
    if (max >= 7) {
        __cpuid_count(7, 0, a, b7, c, d);
        info |= (b7 & bit_BMI ? CPUINFO_BMI1 : 0);
    }

    if (max >= 1) {
        __cpuid(1, a, b, c, d);
        info |= (c & bit_POPCNT ? CPUINFO_POPCNT : 0);

        if ((c & bit_AVX) && (c & bit_OSXSAVE) && (xgetbvLow(0) & 6) == 6) {
            info |= CPUINFO_AVX1;

            // Intel and AMD guarantee that aligned 16-byte VMOVDQA accesses
            // are atomic on processors with AVX.
            __cpuid(0, a, b, c, d);
            if (c == signature_INTEL_ecx || c == signature_AMD_ecx) {
                info |= CPUINFO_ATOMIC_VMOVDQA;
            }
        }
    }

    if (__get_cpuid_max(0x80000000, nullptr) >= 0x80000001) {
        __cpuid(0x80000001, a, b, c, d);
        info |= (c & bit_LZCNT ? CPUINFO_LZCNT : 0);
    }

    cpuinfo = info;
}
#else
/// libutils already detects the features of the other hosts
void setHostFeatures() {
}
#endif

void initTcg() {
    tcg_init(0, 0, 1);

    TCGContext *s = tcg_ctx;

    s->addr_type = TARGET_LONG_BITS == 32 ? TCG_TYPE_I32 : TCG_TYPE_I64;
    s->page_bits = 12;
    s->page_mask = -(1 << s->page_bits);
    s->tlb_dyn_max_bits = 8;
    s->tlb_fast_offset = (int) offsetof(TestCPU, tlb) - (int) offsetof(TestCPU, env);
    s->env_offset_se_tb_abort = (int) offsetof(TestCPU, se_tb_abort) - (int) offsetof(TestCPU, env);
    s->env_offset_eip = offsetof(TestEnv, eip);
    s->env_sizeof_eip = TARGET_LONG_BITS / 8;
    s->env_offset_ccop = offsetof(TestEnv, cc_op);
    s->env_sizeof_ccop = sizeof(uint32_t);
    s->cc_op_dynamic = 0;
    s->guest_mo = TCG_MO_ALL;

    tcg_prologue_init(s);

    for (unsigned k = 0; k < TEST_NB_REGS; ++k) {
        char name[16];
        snprintf(name, sizeof(name), "in32_%u", k);
        s_in_i32[k] = tcg_global_mem_new_i32(tcg_env, offsetof(TestEnv, in32[k]), g_strdup(name));
        snprintf(name, sizeof(name), "out32_%u", k);
        s_out_i32[k] = tcg_global_mem_new_i32(tcg_env, offsetof(TestEnv, out32[k]), g_strdup(name));
        snprintf(name, sizeof(name), "in64_%u", k);
        s_in_i64[k] = tcg_global_mem_new_i64(tcg_env, offsetof(TestEnv, in64[k]), g_strdup(name));
        snprintf(name, sizeof(name), "out64_%u", k);
        s_out_i64[k] = tcg_global_mem_new_i64(tcg_env, offsetof(TestEnv, out64[k]), g_strdup(name));
    }

#if TARGET_LONG_BITS == 32
    s_eip = tcgv_i32_temp(tcg_global_mem_new_i32(tcg_env, offsetof(TestEnv, eip), "eip"));
    s_addr = tcgv_i32_temp(s_in_i32[0]);
    s_addrType = TCG_TYPE_I32;
#else
    s_eip = tcgv_i64_temp(tcg_global_mem_new_i64(tcg_env, offsetof(TestEnv, eip), "eip"));
    s_addr = tcgv_i64_temp(s_in_i64[0]);
    s_addrType = TCG_TYPE_I64;
#endif

    memset(&s_missEntry, 0xff, sizeof(s_missEntry));
}

} // namespace

/// Usage: check-tcg-llvm [--host-features] [glib test options]
///
/// By default the backend sees no host features, as in libs2e. With
/// --host-features, it uses those of the host, so that the ops that depend on
/// them are in the op list.
int main(int argc, char **argv) {
    g_test_init(&argc, &argv, NULL);

    if (argc > 1 && !strcmp(argv[1], "--host-features")) {
        setHostFeatures();
    }
    g_test_message("cpuinfo: %#x", cpuinfo);

    llvm::InitializeNativeTarget();
    llvm::InitializeNativeTargetAsmPrinter();

    initTcg();

    s_translator = TCGLLVMTranslator::create(TEST_BITCODE_LIBRARY);
    g_assert(s_translator);

    addCases();
    for (const auto &c : s_cases) {
        g_test_add_data_func(("/tcg-llvm/" + c.name).c_str(), &c, runCase);
    }

    return g_test_run();
}
