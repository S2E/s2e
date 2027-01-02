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

#include <bit>
#include <cmath>
#include <functional>
#include <memory>

#include "gmock/gmock.h"
#include "gtest/gtest.h"

#include "llvm/Bitcode/BitcodeReader.h"
#include "llvm/IR/IRBuilder.h"
#include "llvm/IR/Instructions.h"
#include "llvm/IR/Intrinsics.h"
#include "llvm/IR/LLVMContext.h"
#include "llvm/IR/Module.h"
#include "llvm/Support/DynamicLibrary.h"
#include "llvm/Support/Error.h"
#include "llvm/Support/MemoryBuffer.h"

#include <klee/Expr.h>
#include <klee/Interpreter/ExternalDispatcher.h>
#include <klee/Interpreter/LLVMInterpreter.h>
#include <klee/Interpreter/LLVMInterpreterState.h>
#include <klee/Module/KInstruction.h>
#include <klee/Module/KModule.h>
#include <klee/State/ExecutionState.h>
#include <klee/Stats/CoreStats.h>

using namespace klee;
using namespace llvm;

/// Native helper used as a concrete function pointer in FunctionPointerIndirectCall.
///
/// Must live outside the anonymous namespace and carry C linkage so that its
/// address is a callable symbol the external dispatcher can invoke directly.
extern "C" int native_triple(int x) {
    return x * 3;
}

/// Native function that takes and returns 128-bit integers. Like native_triple(),
/// it is called by the external dispatcher.
extern "C" unsigned __int128 native_add128(unsigned __int128 a, unsigned __int128 b) {
    return a + b;
}

/// Native function with arguments before and after a 128-bit integer.
extern "C" uint64_t native_mix128(uint64_t a, uint64_t b, unsigned __int128 c, uint64_t d, uint32_t e) {
    return a + 2 * b + 3 * (uint64_t) c + 5 * (uint64_t) (c >> 64) + 7 * d + 11 * e;
}

namespace {

/// The exception that TestInterpreter::fork() throws after interruptNextFork().
class ForkInterrupted {};

/// The state of CallerInterpreter, which calls an LLVM function.
class CallerState : public IInterpreterState {
    Interpreter &m_interpreter;

public:
    llvm::Function *function = nullptr;
    ref<Expr> argument;
    ref<Expr> result;
    bool called = false;

    explicit CallerState(Interpreter &interpreter) : m_interpreter(interpreter) {
    }

    Interpreter &interpreter() const override {
        return m_interpreter;
    }

    void setResult(const ref<Expr> &r) override {
        result = r;
    }

    void restartInstruction() override {
        called = false;
    }

    void reset() override {
        function = nullptr;
        argument = nullptr;
        result = nullptr;
        called = false;
    }

    void printInstruction(llvm::raw_ostream &os) const override {
        os << "caller";
    }

    bool mergeable(const IInterpreterState &b) const override {
        const auto &other = static_cast<const CallerState &>(b);
        return function == other.function && called == other.called;
    }

    void printStack(llvm::raw_ostream &os) const override {
        os << "caller\n";
    }

    void merge(const IInterpreterState &b, const ref<Expr> &inA) override {
        argument = SelectExpr::create(inA, argument, static_cast<const CallerState &>(b).argument);
    }
};

/// A state that has what the interpreter of LLVM code and CallerInterpreter need.
class TestExecutionState : public ExecutionState, private IAddressSpaceListener, private IConcretizationListener {
    SymbolicState m_symbolic;

public:
    LLVMInterpreterState m_llvm;
    CallerState m_caller;

private:
    InterpreterStack m_interpreters;

    void addressSpaceChange(const ObjectKey &key, const ObjectStateConstPtr &oldState,
                            const ObjectStatePtr &newState) override {
    }

    void addressSpaceObjectSplit(const ObjectStateConstPtr &oldObject,
                                 const std::vector<ObjectStatePtr> &newObjects) override {
    }

    void addressSpaceSymbolicStatusChange(const ObjectStatePtr &object, bool becameConcrete) override {
    }

    void onConcretize(const ref<Expr> &e, const ref<klee::ConstantExpr> &value, const std::string &reason) override {
    }

public:
    TestExecutionState(LLVMInterpreter &interpreter, Interpreter &callerInterpreter)
        : m_symbolic(*this, *this), m_llvm(m_symbolic, interpreter), m_caller(callerInterpreter),
          m_interpreters({&m_llvm, &m_caller}) {
    }

    TestExecutionState(const TestExecutionState &o)
        : m_symbolic(o.m_symbolic, Assignment::create(o.m_symbolic.concolics()), *this, *this),
          m_llvm(o.m_llvm, m_symbolic), m_caller(o.m_caller), m_interpreters(o.m_interpreters, {&m_llvm, &m_caller}) {
    }

    SymbolicState &symbolic() override {
        return m_symbolic;
    }

    const SymbolicState &symbolic() const override {
        return m_symbolic;
    }

    InterpreterStack &interpreters() override {
        return m_interpreters;
    }

    const InterpreterStack &interpreters() const override {
        return m_interpreters;
    }
};

using TestExecutionStatePtr = boost::intrusive_ptr<TestExecutionState>;

/// Minimal LLVMInterpreter subclass for unit testing.
///
/// Implements fork() without creating new states.
///
/// The constructor either creates an empty module (with a standard x86-64 data
/// layout) or loads one from a bitcode file.  In both cases the module is owned
/// by the interpreter and activated automatically; callers cannot replace it.
class TestInterpreter : public IStateForker, public LLVMInterpreter {
    ExternalDispatcher m_dispatcher;
    bool m_interruptNextFork = false;
    unsigned m_forkCount = 0;

    llvm::LLVMContext &m_ctx;
    std::unique_ptr<llvm::Module> m_ownedModule;

    static constexpr const char *kStdLayout = "e-m:e-p270:32:32-p271:32:32-p272:64:64-i64:64-f80:128-n8:16:32:64-S128";

    void initEmpty() {
        m_ownedModule = std::make_unique<llvm::Module>("", m_ctx);
        m_ownedModule->setDataLayout(kStdLayout);
        setModule(m_ownedModule.get());
    }

    void initFromBitcode(const char *path) {
        auto bufOrErr = llvm::MemoryBuffer::getFile(path);
        assert(bufOrErr && "failed to open bitcode file");
        auto modOrErr = llvm::parseBitcodeFile(bufOrErr.get()->getMemBufferRef(), m_ctx);
        assert(modOrErr && "failed to parse bitcode file");
        m_ownedModule = std::move(modOrErr.get());
        setModule(m_ownedModule.get());
    }

public:
    /// Construct an interpreter backed by an empty module (no bitcodeFile) or by
    /// the module loaded from \p bitcodeFile.  The module is owned and
    /// activated by the constructor; setModule() is not accessible to callers.
    explicit TestInterpreter(llvm::LLVMContext &ctx, const char *bitcodeFile = nullptr)
        : LLVMInterpreter(*this, m_dispatcher), m_ctx(ctx) {
        if (bitcodeFile) {
            initFromBitcode(bitcodeFile);
        } else {
            initEmpty();
        }
    }

    /// Makes the next fork on a symbolic condition throw ForkInterrupted, as if a
    /// plugin interrupted the fork.
    void interruptNextFork() {
        m_interruptNextFork = true;
    }

    /// Returns the number of forks on a symbolic condition.
    unsigned getForkCount() const {
        return m_forkCount;
    }

    /// Does not create a new state. On a symbolic condition, the current state gets
    /// the condition as a constraint.
    StatePair fork(ExecutionState &current, const ref<Expr> &condition, bool keepConditionTrueInCurrentState,
                   ForkCallback onBeforeNotify) override {
        StatePair sp;
        if (auto *ce = dyn_cast<klee::ConstantExpr>(condition)) {
            sp = ce->isTrue() ? StatePair(&current, nullptr) : StatePair(nullptr, &current);
        } else {
            ++m_forkCount;
            if (!current.symbolic().addConstraint(condition)) {
                abort();
            }
            sp = StatePair(&current, nullptr);
        }
        onBeforeNotify(&current, sp);

        if (m_interruptNextFork && !isa<klee::ConstantExpr>(condition)) {
            m_interruptNextFork = false;
            throw ForkInterrupted();
        }
        return sp;
    }

    /// Return the underlying LLVM module.
    ///
    /// Tests that build IR programmatically use this to add functions before
    /// passing them to runFunction().
    llvm::Module *getLLVMModule() {
        return m_ownedModule.get();
    }

    /// Create an execution state that runs no code.
    ///
    /// Globals are initialized and module constants bound before returning.
    ///
    /// \p callerInterpreter runs the CallerState of the state. Tests that do not use it
    /// can leave it out.
    TestExecutionStatePtr createState(Interpreter *callerInterpreter = nullptr) {
        auto state =
            TestExecutionStatePtr(new TestExecutionState(*this, callerInterpreter ? *callerInterpreter : *this));
        initializeGlobals(*state);
        return state;
    }

    /// Run \p fn and return its return-value expression.  nullptr is returned for
    /// void functions.
    ref<Expr> runFunction(TestExecutionState &state, llvm::Function *fn, const std::vector<ref<Expr>> &args) {
        pushFunction(state, state.m_llvm, fn, args);
        return runStack(state);
    }

    /// Run the interpreters of the state until none is active, and return the result
    /// of the last one.
    ref<Expr> runStack(ExecutionState &state) {
        while (!state.interpreters().empty()) {
            state.interpreters().top().interpreter().run(state);
        }
        return state.interpreters().takeResult();
    }

    /// Build the KFunction for \p fn without running it.
    ///
    /// Constructing a KFunction is what walks the operands of every
    /// instruction and interns the constant ones, so this is enough to
    /// exercise the operand classification on its own.
    KFunction *bindFunction(llvm::Function *fn) {
        return m_kmodule->bindFunctionConstants(m_globalAddresses, fn);
    }
};

/// An interpreter with a single instruction. It calls the LLVM function of the
/// CallerState and returns the result plus 1000.
class CallerInterpreter : public Interpreter {
    LLVMInterpreter &m_llvmInterpreter;

public:
    CallerInterpreter(IStateForker &forker, ExternalDispatcher &dispatcher, LLVMInterpreter &llvmInterpreter)
        : Interpreter(forker, dispatcher), m_llvmInterpreter(llvmInterpreter) {
    }

    void run(ExecutionState &s) override {
        auto &state = static_cast<TestExecutionState &>(s);
        auto &caller = state.m_caller;
        ASSERT_EQ(&state.interpreters().top(), &caller);

        if (caller.called) {
            state.interpreters().finish(AddExpr::create(caller.result, klee::ConstantExpr::create(1000, Expr::Int32)));
            return;
        }

        caller.called = true;
        m_llvmInterpreter.pushFunction(state, state.m_llvm, caller.function, {caller.argument});
    }
};

// ============================================================
// Test: add(int, int) - simple two-value addition
// ============================================================

TEST(InterpreterTest, ConcreteAddReturnsCorrectValue) {
    llvm::LLVMContext ctx;
    TestInterpreter interpreter(ctx, ADD_BC_PATH);

    llvm::Function *fn = interpreter.getLLVMModule()->getFunction("add");
    ASSERT_NE(fn, nullptr) << "Function 'add' not found in module";

    auto state = interpreter.createState();

    auto result = interpreter.runFunction(
        *state, fn, {klee::ConstantExpr::create(5, Expr::Int32), klee::ConstantExpr::create(3, Expr::Int32)});

    ASSERT_NE(result.get(), nullptr);
    auto *ce = dyn_cast<klee::ConstantExpr>(result);
    ASSERT_NE(ce, nullptr) << "Expected a constant (concrete) expression";
    EXPECT_EQ(ce->getZExtValue(), 8u);
}

/// Checks that the statistics count each instruction once. The two functions differ
/// by three instructions.
TEST(InterpreterTest, InstructionsAreCountedOnce) {
    llvm::LLVMContext ctx;
    TestInterpreter interpreter(ctx);
    auto i32 = llvm::Type::getInt32Ty(ctx);

    auto countInstructions = [&](const char *name, unsigned addCount) {
        auto fn = llvm::Function::Create(llvm::FunctionType::get(i32, {i32}, false), llvm::Function::ExternalLinkage,
                                         name, interpreter.getLLVMModule());
        llvm::IRBuilder<> builder(llvm::BasicBlock::Create(ctx, "entry", fn));
        llvm::Value *value = fn->getArg(0);
        for (unsigned i = 0; i < addCount; ++i) {
            value = builder.CreateAdd(value, builder.getInt32(1));
        }
        builder.CreateRet(value);

        auto state = interpreter.createState();
        auto before = klee::stats::instructions->getValue();
        interpreter.runFunction(*state, fn, {klee::ConstantExpr::create(5, Expr::Int32)});
        return klee::stats::instructions->getValue() - before;
    };

    EXPECT_EQ(countInstructions("add4", 4) - countInstructions("add1", 1), 3u);
}

// ============================================================
// Test: GEP struct field offset
//
// Builds the following IR programmatically and executes it:
//
//   %S = type { [8 x i32], i32, i32 }
//   define ptr @gep_field(ptr %p) {
//     %r = getelementptr inbounds %S, ptr %p, i32 0, i32 1
//     ret ptr %r
//   }
//
// Field 1 of { [8 x i32], i32, i32 } is at byte offset 32.
// The test asserts that the returned address equals the base + 32.
// ============================================================

TEST(InterpreterTest, GEPStructFieldReturnsCorrectOffset) {
    llvm::LLVMContext ctx;

    auto *i32Ty = llvm::Type::getInt32Ty(ctx);
    auto *arrTy = llvm::ArrayType::get(i32Ty, 8);
    auto *structTy = llvm::StructType::create(ctx, {arrTy, i32Ty, i32Ty}, "S");

    auto *ptrTy = llvm::PointerType::getUnqual(ctx);
    auto *fnTy = llvm::FunctionType::get(ptrTy, {ptrTy}, /*isVarArg=*/false);

    TestInterpreter interpreter(ctx);
    auto *mod = interpreter.getLLVMModule();

    auto *fn = llvm::Function::Create(fnTy, llvm::Function::ExternalLinkage, "gep_field", mod);
    auto *bb = llvm::BasicBlock::Create(ctx, "entry", fn);
    llvm::IRBuilder<> builder(bb);
    auto *gep = builder.CreateStructGEP(structTy, fn->getArg(0), 1);
    builder.CreateRet(gep);

    auto state = interpreter.createState();

    constexpr uint64_t fakeBase = 0x1000;
    unsigned ptrWidth = interpreter.getModule()->getDataLayout()->getPointerSizeInBits();
    auto result = interpreter.runFunction(*state, fn, {klee::ConstantExpr::create(fakeBase, ptrWidth)});

    ASSERT_NE(result.get(), nullptr);
    auto *ce = dyn_cast<klee::ConstantExpr>(result);
    ASSERT_NE(ce, nullptr) << "Expected a concrete pointer expression";
    // { [8 x i32], i32, i32 }: field 1 starts after 8*4 = 32 bytes.
    EXPECT_EQ(ce->getZExtValue(), fakeBase + 32u);
}

// ============================================================
// Test: compute(Input*, Output*) - aggregate statistics
// ============================================================

/// Must match the layout declared in compute.c exactly.
struct Input {
    int values[8];
    int n;
    unsigned flags;
};

struct Output {
    int sum;
    int min_val;
    int max_val;
    unsigned xor_all;
    unsigned and_masked;
    int alternating;
    int dot_self;
};

TEST(InterpreterTest, ComputeAggregateStatistics) {
    llvm::LLVMContext ctx;
    TestInterpreter interpreter(ctx, COMPUTE_BC_PATH);

    llvm::Function *fn = interpreter.getLLVMModule()->getFunction("compute");
    ASSERT_NE(fn, nullptr) << "Function 'compute' not found in module";

    // Set up concrete input/output in host memory and expose them to KLEE.
    Input in = {};
    in.values[0] = 1;
    in.values[1] = -2;
    in.values[2] = 3;
    in.values[3] = -4;
    in.values[4] = 5;
    in.n = 5;
    in.flags = 0xFFFFFFFFu;

    Output out = {};

    auto state = interpreter.createState();

    // Register host structs in the KLEE address space.
    // isSharedConcrete=false: KLEE copies `in` into its own concrete buffer
    // (reads will be served from that buffer) and writes to `out` go into
    // KLEE's buffer (read back via the address space after execution).
    state->symbolic().addExternalObject(&in, sizeof(in), /*isReadOnly=*/true, /*isSharedConcrete=*/false);
    state->symbolic().addExternalObject(&out, sizeof(out), /*isReadOnly=*/false, /*isSharedConcrete=*/false);

    // Pass pointer arguments as concrete addresses matching the host addresses
    // that were registered with the address space above.
    unsigned ptrWidth = interpreter.getModule()->getDataLayout()->getPointerSizeInBits();
    interpreter.runFunction(
        *state, fn,
        {klee::ConstantExpr::create((uint64_t) &in, ptrWidth), klee::ConstantExpr::create((uint64_t) &out, ptrWidth)});

    // Read output fields back from the KLEE address space.
    auto readI32 = [&](uint64_t addr) -> int32_t {
        auto e = state->symbolic().addressSpace().read(addr, klee::Expr::Int32);
        auto *ce = dyn_cast<klee::ConstantExpr>(e);
        return ce ? (int32_t) ce->getZExtValue() : 0;
    };
    auto readU32 = [&](uint64_t addr) -> uint32_t {
        auto e = state->symbolic().addressSpace().read(addr, klee::Expr::Int32);
        auto *ce = dyn_cast<klee::ConstantExpr>(e);
        return ce ? (uint32_t) ce->getZExtValue() : 0;
    };

    uint64_t outAddr = (uint64_t) &out;

    // Compute expected values for {1, -2, 3, -4, 5}, flags=0xFFFFFFFF.
    // sum          = 1 + (-2) + 3 + (-4) + 5 = 3
    // min_val      = -4
    // max_val      = 5
    // xor_all      = 1 ^ (-2) ^ 3 ^ (-4) ^ 5  (unsigned bitwise)
    // and_masked   = 0xFFFFFFFF & 1 & (-2) & 3 & (-4) & 5
    // alternating  = 1 - (-2) + 3 - (-4) + 5 = 15
    // dot_self     = 1 + 4 + 9 + 16 + 25 = 55

    unsigned xor_expected = 1u ^ (unsigned) -2 ^ 3u ^ (unsigned) -4 ^ 5u;
    unsigned and_expected = 0xFFFFFFFFu & 1u & (unsigned) -2 & 3u & (unsigned) -4 & 5u;

    EXPECT_EQ(readI32(outAddr + offsetof(Output, sum)), 3);
    EXPECT_EQ(readI32(outAddr + offsetof(Output, min_val)), -4);
    EXPECT_EQ(readI32(outAddr + offsetof(Output, max_val)), 5);
    EXPECT_EQ(readU32(outAddr + offsetof(Output, xor_all)), xor_expected);
    EXPECT_EQ(readU32(outAddr + offsetof(Output, and_masked)), and_expected);
    EXPECT_EQ(readI32(outAddr + offsetof(Output, alternating)), 15);
    EXPECT_EQ(readI32(outAddr + offsetof(Output, dot_self)), 55);
}

// ============================================================
// ExtractValue tests
//
// Struct { i32, i32 } bitvector layout (64-bit, little-endian):
//   bits [ 0,32) = field 0
//   bits [32,64) = field 1
// ============================================================

TEST(InterpreterTest, ExtractValueStructFirstField) {
    llvm::LLVMContext ctx;

    auto *i32Ty = llvm::Type::getInt32Ty(ctx);
    auto *structTy = llvm::StructType::get(ctx, {i32Ty, i32Ty});

    TestInterpreter interpreter(ctx);
    auto *mod = interpreter.getLLVMModule();
    auto *fn = llvm::Function::Create(llvm::FunctionType::get(i32Ty, {structTy}, false),
                                      llvm::Function::ExternalLinkage, "f", mod);
    llvm::IRBuilder<> b(llvm::BasicBlock::Create(ctx, "entry", fn));
    b.CreateRet(b.CreateExtractValue(fn->getArg(0), {0u}));

    auto state = interpreter.createState();

    // { field0=0x1234, field1=0x5678 } packed little-endian into 64 bits.
    uint64_t agg = (0x5678ULL << 32) | 0x1234ULL;
    auto result = interpreter.runFunction(*state, fn, {klee::ConstantExpr::create(agg, Expr::Int64)});

    ASSERT_NE(result.get(), nullptr);
    auto *ce = dyn_cast<klee::ConstantExpr>(result);
    ASSERT_NE(ce, nullptr);
    EXPECT_EQ(ce->getZExtValue(), 0x1234u);
}

TEST(InterpreterTest, ExtractValueStructSecondField) {
    llvm::LLVMContext ctx;

    auto *i32Ty = llvm::Type::getInt32Ty(ctx);
    auto *structTy = llvm::StructType::get(ctx, {i32Ty, i32Ty});

    TestInterpreter interpreter(ctx);
    auto *mod = interpreter.getLLVMModule();
    auto *fn = llvm::Function::Create(llvm::FunctionType::get(i32Ty, {structTy}, false),
                                      llvm::Function::ExternalLinkage, "f", mod);
    llvm::IRBuilder<> b(llvm::BasicBlock::Create(ctx, "entry", fn));
    b.CreateRet(b.CreateExtractValue(fn->getArg(0), {1u}));

    auto state = interpreter.createState();

    // Field 1 is at byte offset 4 → bits [32,64). Expected: 0x5678.
    uint64_t agg = (0x5678ULL << 32) | 0x1234ULL;
    auto result = interpreter.runFunction(*state, fn, {klee::ConstantExpr::create(agg, Expr::Int64)});

    ASSERT_NE(result.get(), nullptr);
    auto *ce = dyn_cast<klee::ConstantExpr>(result);
    ASSERT_NE(ce, nullptr);
    EXPECT_EQ(ce->getZExtValue(), 0x5678u);
}

TEST(InterpreterTest, ExtractValueArrayElement) {
    llvm::LLVMContext ctx;

    // [4 x i8] bitvector (32-bit): bits [16,24) = element 2.
    auto *i8Ty = llvm::Type::getInt8Ty(ctx);
    auto *arrTy = llvm::ArrayType::get(i8Ty, 4);

    TestInterpreter interpreter(ctx);
    auto *mod = interpreter.getLLVMModule();
    auto *fn = llvm::Function::Create(llvm::FunctionType::get(i8Ty, {arrTy}, false), llvm::Function::ExternalLinkage,
                                      "f", mod);
    llvm::IRBuilder<> b(llvm::BasicBlock::Create(ctx, "entry", fn));
    b.CreateRet(b.CreateExtractValue(fn->getArg(0), {2u}));

    auto state = interpreter.createState();

    // [0x01, 0x02, 0x03, 0x04] packed little-endian into 32 bits.
    uint64_t arr = (0x04u << 24) | (0x03u << 16) | (0x02u << 8) | 0x01u;
    auto result = interpreter.runFunction(*state, fn, {klee::ConstantExpr::create(arr, Expr::Int32)});

    ASSERT_NE(result.get(), nullptr);
    auto *ce = dyn_cast<klee::ConstantExpr>(result);
    ASSERT_NE(ce, nullptr);
    EXPECT_EQ(ce->getZExtValue(), 0x03u);
}

// ============================================================
// InsertValue tests
//
// Four code paths inside executeInstruction:
//   1. only field  → result = val              (no l, no r)
//   2. first field → result = concat(r, val)   (no l, r exists)
//   3. last field  → result = concat(val, l)   (l exists, no r)
//   4. middle field→ result = concat(r, val, l)(both l and r exist)
// ============================================================

// Path 1: only field – { i32 }. Entire aggregate is replaced.
TEST(InterpreterTest, InsertValueOnlyField) {
    llvm::LLVMContext ctx;

    auto *i32Ty = llvm::Type::getInt32Ty(ctx);
    auto *structTy = llvm::StructType::get(ctx, llvm::ArrayRef<llvm::Type *>({i32Ty}));

    TestInterpreter interpreter(ctx);
    auto *mod = interpreter.getLLVMModule();
    auto *fn = llvm::Function::Create(llvm::FunctionType::get(structTy, {structTy, i32Ty}, false),
                                      llvm::Function::ExternalLinkage, "f", mod);
    llvm::IRBuilder<> b(llvm::BasicBlock::Create(ctx, "entry", fn));
    b.CreateRet(b.CreateInsertValue(fn->getArg(0), fn->getArg(1), {0u}));

    auto state = interpreter.createState();

    auto result = interpreter.runFunction(
        *state, fn,
        {klee::ConstantExpr::create(0xDEADBEEFu, Expr::Int32), klee::ConstantExpr::create(0xCAFEBABEu, Expr::Int32)});

    ASSERT_NE(result.get(), nullptr);
    auto *ce = dyn_cast<klee::ConstantExpr>(result);
    ASSERT_NE(ce, nullptr);
    EXPECT_EQ(ce->getZExtValue(), 0xCAFEBABEu);
}

// Path 2: first field of { i32, i32 } – right remainder (field1) preserved.
TEST(InterpreterTest, InsertValueFirstField) {
    llvm::LLVMContext ctx;

    auto *i32Ty = llvm::Type::getInt32Ty(ctx);
    auto *structTy = llvm::StructType::get(ctx, {i32Ty, i32Ty});

    TestInterpreter interpreter(ctx);
    auto *mod = interpreter.getLLVMModule();
    auto *fn = llvm::Function::Create(llvm::FunctionType::get(structTy, {structTy, i32Ty}, false),
                                      llvm::Function::ExternalLinkage, "f", mod);
    llvm::IRBuilder<> b(llvm::BasicBlock::Create(ctx, "entry", fn));
    b.CreateRet(b.CreateInsertValue(fn->getArg(0), fn->getArg(1), {0u}));

    auto state = interpreter.createState();

    // agg = { field0=0xAAAA, field1=0xBBBB }, replace field0 with 0x1234.
    uint64_t agg = (0xBBBBULL << 32) | 0xAAAAULL;
    auto result = interpreter.runFunction(
        *state, fn, {klee::ConstantExpr::create(agg, Expr::Int64), klee::ConstantExpr::create(0x1234u, Expr::Int32)});

    ASSERT_NE(result.get(), nullptr);
    auto *ce = dyn_cast<klee::ConstantExpr>(result);
    ASSERT_NE(ce, nullptr);
    EXPECT_EQ(ce->getZExtValue(), (0xBBBBULL << 32) | 0x1234ULL);
}

// Path 3: last field of { i32, i32 } – left remainder (field0) preserved.
TEST(InterpreterTest, InsertValueLastField) {
    llvm::LLVMContext ctx;

    auto *i32Ty = llvm::Type::getInt32Ty(ctx);
    auto *structTy = llvm::StructType::get(ctx, {i32Ty, i32Ty});

    TestInterpreter interpreter(ctx);
    auto *mod = interpreter.getLLVMModule();
    auto *fn = llvm::Function::Create(llvm::FunctionType::get(structTy, {structTy, i32Ty}, false),
                                      llvm::Function::ExternalLinkage, "f", mod);
    llvm::IRBuilder<> b(llvm::BasicBlock::Create(ctx, "entry", fn));
    b.CreateRet(b.CreateInsertValue(fn->getArg(0), fn->getArg(1), {1u}));

    auto state = interpreter.createState();

    // agg = { field0=0xAAAA, field1=0xBBBB }, replace field1 with 0x5678.
    uint64_t agg = (0xBBBBULL << 32) | 0xAAAAULL;
    auto result = interpreter.runFunction(
        *state, fn, {klee::ConstantExpr::create(agg, Expr::Int64), klee::ConstantExpr::create(0x5678u, Expr::Int32)});

    ASSERT_NE(result.get(), nullptr);
    auto *ce = dyn_cast<klee::ConstantExpr>(result);
    ASSERT_NE(ce, nullptr);
    EXPECT_EQ(ce->getZExtValue(), (0x5678ULL << 32) | 0xAAAAULL);
}

// Path 4: middle field of { i16, i16, i16, i16 } – both left and right remainders exist.
//
// { i16, i16, i16, i16 } bitvector (64-bit, little-endian):
//   bits [ 0,16) = field0, [16,32) = field1, [32,48) = field2, [48,64) = field3
// Insert field1 (byte offset 2): lOffset=16, rOffset=32.
//   l = bits [0,16), r = bits [32,64)
TEST(InterpreterTest, InsertValueMiddleField) {
    llvm::LLVMContext ctx;

    auto *i16Ty = llvm::Type::getInt16Ty(ctx);
    auto *structTy = llvm::StructType::get(ctx, {i16Ty, i16Ty, i16Ty, i16Ty});

    TestInterpreter interpreter(ctx);
    auto *mod = interpreter.getLLVMModule();
    auto *fn = llvm::Function::Create(llvm::FunctionType::get(structTy, {structTy, i16Ty}, false),
                                      llvm::Function::ExternalLinkage, "f", mod);
    llvm::IRBuilder<> b(llvm::BasicBlock::Create(ctx, "entry", fn));
    b.CreateRet(b.CreateInsertValue(fn->getArg(0), fn->getArg(1), {1u}));

    auto state = interpreter.createState();

    // { 0x1111, 0x2222, 0x3333, 0x4444 } packed little-endian into 64 bits.
    uint64_t agg = (0x4444ULL << 48) | (0x3333ULL << 32) | (0x2222ULL << 16) | 0x1111ULL;
    auto result = interpreter.runFunction(
        *state, fn, {klee::ConstantExpr::create(agg, Expr::Int64), klee::ConstantExpr::create(0xBBBBu, Expr::Int16)});

    ASSERT_NE(result.get(), nullptr);
    auto *ce = dyn_cast<klee::ConstantExpr>(result);
    ASSERT_NE(ce, nullptr);
    // field1 replaced, fields 0/2/3 preserved.
    uint64_t expected = (0x4444ULL << 48) | (0x3333ULL << 32) | (0xBBBBULL << 16) | 0x1111ULL;
    EXPECT_EQ(ce->getZExtValue(), expected);
}

// ============================================================
// ExtractElement tests
//
// Vector bitvector layout (little-endian):
//   element i occupies bits [i*EltBits, (i+1)*EltBits)
//
// <2 x i32> [0x1234, 0x5678] packed as a 64-bit integer:
//   bits [ 0,32) = 0x1234  (element 0)
//   bits [32,64) = 0x5678  (element 1)
// ============================================================

// Extract element 0 from <2 x i32> → bits [0,32) = 0x1234.
TEST(InterpreterTest, ExtractElementFirstElement) {
    llvm::LLVMContext ctx;

    auto *i32Ty = llvm::Type::getInt32Ty(ctx);
    auto *vecTy = llvm::FixedVectorType::get(i32Ty, 2);

    TestInterpreter interpreter(ctx);
    auto *mod = interpreter.getLLVMModule();
    auto *fn = llvm::Function::Create(llvm::FunctionType::get(i32Ty, {vecTy}, false), llvm::Function::ExternalLinkage,
                                      "f", mod);
    llvm::IRBuilder<> b(llvm::BasicBlock::Create(ctx, "entry", fn));
    b.CreateRet(b.CreateExtractElement(fn->getArg(0), b.getInt32(0)));

    auto state = interpreter.createState();

    // <2 x i32> [0x1234, 0x5678] packed little-endian into 64 bits.
    uint64_t vec = (0x5678ULL << 32) | 0x1234ULL;
    auto result = interpreter.runFunction(*state, fn, {klee::ConstantExpr::create(vec, Expr::Int64)});

    ASSERT_NE(result.get(), nullptr);
    auto *ce = dyn_cast<klee::ConstantExpr>(result);
    ASSERT_NE(ce, nullptr);
    EXPECT_EQ(ce->getZExtValue(), 0x1234u);
}

// Extract element 1 from <2 x i32> → bits [32,64) = 0x5678.
TEST(InterpreterTest, ExtractElementLastElement) {
    llvm::LLVMContext ctx;

    auto *i32Ty = llvm::Type::getInt32Ty(ctx);
    auto *vecTy = llvm::FixedVectorType::get(i32Ty, 2);

    TestInterpreter interpreter(ctx);
    auto *mod = interpreter.getLLVMModule();
    auto *fn = llvm::Function::Create(llvm::FunctionType::get(i32Ty, {vecTy}, false), llvm::Function::ExternalLinkage,
                                      "f", mod);
    llvm::IRBuilder<> b(llvm::BasicBlock::Create(ctx, "entry", fn));
    b.CreateRet(b.CreateExtractElement(fn->getArg(0), b.getInt32(1)));

    auto state = interpreter.createState();

    // <2 x i32> [0x1234, 0x5678] packed little-endian into 64 bits.
    uint64_t vec = (0x5678ULL << 32) | 0x1234ULL;
    auto result = interpreter.runFunction(*state, fn, {klee::ConstantExpr::create(vec, Expr::Int64)});

    ASSERT_NE(result.get(), nullptr);
    auto *ce = dyn_cast<klee::ConstantExpr>(result);
    ASSERT_NE(ce, nullptr);
    EXPECT_EQ(ce->getZExtValue(), 0x5678u);
}

// Extract element 2 from <4 x i8> → bits [16,24) = 0x03.
//
// <4 x i8> [0x01, 0x02, 0x03, 0x04] packed as a 32-bit integer:
//   bits [ 0, 8) = 0x01, [8,16) = 0x02, [16,24) = 0x03, [24,32) = 0x04
TEST(InterpreterTest, ExtractElementMiddleElement) {
    llvm::LLVMContext ctx;

    auto *i8Ty = llvm::Type::getInt8Ty(ctx);
    auto *vecTy = llvm::FixedVectorType::get(i8Ty, 4);

    TestInterpreter interpreter(ctx);
    auto *mod = interpreter.getLLVMModule();
    auto *fn = llvm::Function::Create(llvm::FunctionType::get(i8Ty, {vecTy}, false), llvm::Function::ExternalLinkage,
                                      "f", mod);
    llvm::IRBuilder<> b(llvm::BasicBlock::Create(ctx, "entry", fn));
    b.CreateRet(b.CreateExtractElement(fn->getArg(0), b.getInt32(2)));

    auto state = interpreter.createState();

    // <4 x i8> [0x01, 0x02, 0x03, 0x04] packed little-endian into 32 bits.
    uint32_t vec = (0x04u << 24) | (0x03u << 16) | (0x02u << 8) | 0x01u;
    auto result = interpreter.runFunction(*state, fn, {klee::ConstantExpr::create(vec, Expr::Int32)});

    ASSERT_NE(result.get(), nullptr);
    auto *ce = dyn_cast<klee::ConstantExpr>(result);
    ASSERT_NE(ce, nullptr);
    EXPECT_EQ(ce->getZExtValue(), 0x03u);
}

// ============================================================
// InsertElement tests
//
// Four code paths (mirroring InsertValue, but over vector lanes):
//   1. single-element vector → result = newElt
//   2. first element         → l absent, r = remaining high lanes
//   3. last element          → l = remaining low lanes, r absent
//   4. middle element        → both l and r exist
// ============================================================

// Path 1: single-element <1 x i32>. Entire vector is replaced.
TEST(InterpreterTest, InsertElementOnlyElement) {
    llvm::LLVMContext ctx;

    auto *i32Ty = llvm::Type::getInt32Ty(ctx);
    auto *vecTy = llvm::FixedVectorType::get(i32Ty, 1);

    TestInterpreter interpreter(ctx);
    auto *mod = interpreter.getLLVMModule();
    auto *fn = llvm::Function::Create(llvm::FunctionType::get(vecTy, {vecTy, i32Ty}, false),
                                      llvm::Function::ExternalLinkage, "f", mod);
    llvm::IRBuilder<> b(llvm::BasicBlock::Create(ctx, "entry", fn));
    b.CreateRet(b.CreateInsertElement(fn->getArg(0), fn->getArg(1), b.getInt32(0)));

    auto state = interpreter.createState();

    auto result = interpreter.runFunction(
        *state, fn,
        {klee::ConstantExpr::create(0xDEADBEEFu, Expr::Int32), klee::ConstantExpr::create(0xCAFEBABEu, Expr::Int32)});

    ASSERT_NE(result.get(), nullptr);
    auto *ce = dyn_cast<klee::ConstantExpr>(result);
    ASSERT_NE(ce, nullptr);
    EXPECT_EQ(ce->getZExtValue(), 0xCAFEBABEu);
}

// Path 2: insert element 0 of <2 x i32> – high lane (element 1) preserved.
TEST(InterpreterTest, InsertElementFirstElement) {
    llvm::LLVMContext ctx;

    auto *i32Ty = llvm::Type::getInt32Ty(ctx);
    auto *vecTy = llvm::FixedVectorType::get(i32Ty, 2);

    TestInterpreter interpreter(ctx);
    auto *mod = interpreter.getLLVMModule();
    auto *fn = llvm::Function::Create(llvm::FunctionType::get(vecTy, {vecTy, i32Ty}, false),
                                      llvm::Function::ExternalLinkage, "f", mod);
    llvm::IRBuilder<> b(llvm::BasicBlock::Create(ctx, "entry", fn));
    b.CreateRet(b.CreateInsertElement(fn->getArg(0), fn->getArg(1), b.getInt32(0)));

    auto state = interpreter.createState();

    // vec = [0xAAAA, 0xBBBB]; replace element 0 with 0x1234.
    uint64_t vec = (0xBBBBULL << 32) | 0xAAAAULL;
    auto result = interpreter.runFunction(
        *state, fn, {klee::ConstantExpr::create(vec, Expr::Int64), klee::ConstantExpr::create(0x1234u, Expr::Int32)});

    ASSERT_NE(result.get(), nullptr);
    auto *ce = dyn_cast<klee::ConstantExpr>(result);
    ASSERT_NE(ce, nullptr);
    EXPECT_EQ(ce->getZExtValue(), (0xBBBBULL << 32) | 0x1234ULL);
}

// Path 3: insert element 1 of <2 x i32> – low lane (element 0) preserved.
TEST(InterpreterTest, InsertElementLastElement) {
    llvm::LLVMContext ctx;

    auto *i32Ty = llvm::Type::getInt32Ty(ctx);
    auto *vecTy = llvm::FixedVectorType::get(i32Ty, 2);

    TestInterpreter interpreter(ctx);
    auto *mod = interpreter.getLLVMModule();
    auto *fn = llvm::Function::Create(llvm::FunctionType::get(vecTy, {vecTy, i32Ty}, false),
                                      llvm::Function::ExternalLinkage, "f", mod);
    llvm::IRBuilder<> b(llvm::BasicBlock::Create(ctx, "entry", fn));
    b.CreateRet(b.CreateInsertElement(fn->getArg(0), fn->getArg(1), b.getInt32(1)));

    auto state = interpreter.createState();

    // vec = [0xAAAA, 0xBBBB]; replace element 1 with 0x5678.
    uint64_t vec = (0xBBBBULL << 32) | 0xAAAAULL;
    auto result = interpreter.runFunction(
        *state, fn, {klee::ConstantExpr::create(vec, Expr::Int64), klee::ConstantExpr::create(0x5678u, Expr::Int32)});

    ASSERT_NE(result.get(), nullptr);
    auto *ce = dyn_cast<klee::ConstantExpr>(result);
    ASSERT_NE(ce, nullptr);
    EXPECT_EQ(ce->getZExtValue(), (0x5678ULL << 32) | 0xAAAAULL);
}

// Path 4: insert element 2 of <4 x i8> – lanes 0/1 (l) and lane 3 (r) preserved.
//
// <4 x i8> [0x01, 0x02, 0x03, 0x04] packed as 32-bit little-endian integer.
// Replace element 2 (bits [16,24)) with 0xFF.
TEST(InterpreterTest, InsertElementMiddleElement) {
    llvm::LLVMContext ctx;

    auto *i8Ty = llvm::Type::getInt8Ty(ctx);
    auto *vecTy = llvm::FixedVectorType::get(i8Ty, 4);

    TestInterpreter interpreter(ctx);
    auto *mod = interpreter.getLLVMModule();
    auto *fn = llvm::Function::Create(llvm::FunctionType::get(vecTy, {vecTy, i8Ty}, false),
                                      llvm::Function::ExternalLinkage, "f", mod);
    llvm::IRBuilder<> b(llvm::BasicBlock::Create(ctx, "entry", fn));
    b.CreateRet(b.CreateInsertElement(fn->getArg(0), fn->getArg(1), b.getInt32(2)));

    auto state = interpreter.createState();

    // vec = [0x01, 0x02, 0x03, 0x04]; replace element 2 with 0xFF.
    uint32_t vec = (0x04u << 24) | (0x03u << 16) | (0x02u << 8) | 0x01u;
    auto result = interpreter.runFunction(
        *state, fn, {klee::ConstantExpr::create(vec, Expr::Int32), klee::ConstantExpr::create(0xFFu, Expr::Int8)});

    ASSERT_NE(result.get(), nullptr);
    auto *ce = dyn_cast<klee::ConstantExpr>(result);
    ASSERT_NE(ce, nullptr);
    // Elements 0/1/3 unchanged; element 2 = 0xFF.
    uint32_t expected = (0x04u << 24) | (0xFFu << 16) | (0x02u << 8) | 0x01u;
    EXPECT_EQ(ce->getZExtValue(), expected);
}

// ============================================================
// function.bc tests: call, switch, trunc, ptr conversions
// ============================================================

// ── helper ──────────────────────────────────────────────────
// Load function.bc once per test, look up a named function, run it with
// one i32 argument, and return the i32 result.
static uint64_t evalFunctionI32(const char *name, uint32_t arg) {
    llvm::LLVMContext ctx;
    TestInterpreter interpreter(ctx, FUNCTION_BC_PATH);
    llvm::Function *fn = interpreter.getLLVMModule()->getFunction(name);
    assert(fn && "function not found in function.bc");
    auto s = interpreter.createState();
    auto r = interpreter.runFunction(*s, fn, {klee::ConstantExpr::create(arg, Expr::Int32)});
    return dyn_cast<klee::ConstantExpr>(r)->getZExtValue();
}

// ── call + return ────────────────────────────────────────────
// call_chain(x) = double_it(x) + 1 = 2*x + 1
TEST(InterpreterTest, FunctionCallChain) {
    EXPECT_EQ(evalFunctionI32("call_chain", 5), 11u);                           // 2*5 + 1
    EXPECT_EQ(evalFunctionI32("call_chain", 0), 1u);                            // 2*0 + 1
    EXPECT_EQ(evalFunctionI32("call_chain", -1u), (uint64_t) (uint32_t) (-1u)); // wraps
}

// ── switch ───────────────────────────────────────────────────
// classify: 0→10, 1→20, 2→30, else→-1
TEST(InterpreterTest, SwitchStatement) {
    EXPECT_EQ(evalFunctionI32("classify", 0), 10u);
    EXPECT_EQ(evalFunctionI32("classify", 1), 20u);
    EXPECT_EQ(evalFunctionI32("classify", 2), 30u);
    EXPECT_EQ(evalFunctionI32("classify", 99), 0xFFFFFFFFu); // -1 zero-extended
}

// ── truncation ───────────────────────────────────────────────
// Trunc drops high bits: only the low N bits survive.
TEST(InterpreterTest, TruncToU8) {
    EXPECT_EQ(evalFunctionI32("trunc_to_u8", 0x12345678u), 0x78u);
    EXPECT_EQ(evalFunctionI32("trunc_to_u8", 0x00000100u), 0x00u); // high byte only
}

TEST(InterpreterTest, TruncToU16) {
    EXPECT_EQ(evalFunctionI32("trunc_to_u16", 0x12345678u), 0x5678u);
    EXPECT_EQ(evalFunctionI32("trunc_to_u16", 0xFFFF0000u), 0x0000u);
}

// ── pointer conversions ──────────────────────────────────────
// PtrToInt: the pointer value passes through as an integer of pointer width.
TEST(InterpreterTest, PtrToInt) {
    llvm::LLVMContext ctx;
    TestInterpreter interpreter(ctx, FUNCTION_BC_PATH);
    llvm::Function *fn = interpreter.getLLVMModule()->getFunction("ptr_to_int");
    ASSERT_NE(fn, nullptr);

    unsigned ptrWidth = interpreter.getModule()->getDataLayout()->getPointerSizeInBits();
    constexpr uint64_t fakePtr = 0xDEADBEEFCAFE0000ULL;

    auto s = interpreter.createState();
    auto r = interpreter.runFunction(*s, fn, {klee::ConstantExpr::create(fakePtr, ptrWidth)});
    auto *ce = dyn_cast<klee::ConstantExpr>(r);
    ASSERT_NE(ce, nullptr);
    EXPECT_EQ(ce->getZExtValue(), fakePtr);
}

// IntToPtr: the integer value passes through as a pointer-width expression.
TEST(InterpreterTest, IntToPtr) {
    llvm::LLVMContext ctx;
    TestInterpreter interpreter(ctx, FUNCTION_BC_PATH);
    llvm::Function *fn = interpreter.getLLVMModule()->getFunction("int_to_ptr");
    ASSERT_NE(fn, nullptr);

    unsigned ptrWidth = interpreter.getModule()->getDataLayout()->getPointerSizeInBits();
    constexpr uint64_t fakeAddr = 0x00007FFF12345678ULL;

    auto s = interpreter.createState();
    auto r = interpreter.runFunction(*s, fn, {klee::ConstantExpr::create(fakeAddr, Expr::Int64)});
    auto *ce = dyn_cast<klee::ConstantExpr>(r);
    ASSERT_NE(ce, nullptr);
    EXPECT_EQ(ce->getZExtValue(), fakeAddr);
    EXPECT_EQ(ce->getWidth(), ptrWidth);
}

// ── function pointer (indirect call) ────────────────────────
//
// apply(fn, x) calls fn(x) through a non-constant SSA value, which forces
// the interpreter down the indirect-call path (getTargetFunction returns null).
// The interpreter evaluates the concrete pointer, creates an external stub via
// DynamicLibrary::AddSymbol, and dispatches the call natively.
//
// native_triple (defined above the anonymous namespace with C linkage) is a
// real callable function; passing its host address as the fn argument gives
// the external dispatcher a valid target to call.
TEST(InterpreterTest, FunctionPointerIndirectCall) {
    llvm::LLVMContext ctx;
    TestInterpreter interpreter(ctx, FUNCTION_BC_PATH);
    llvm::Function *fn = interpreter.getLLVMModule()->getFunction("apply");
    ASSERT_NE(fn, nullptr);

    unsigned ptrWidth = interpreter.getModule()->getDataLayout()->getPointerSizeInBits();

    auto s = interpreter.createState();
    auto r = interpreter.runFunction(*s, fn,
                                     {klee::ConstantExpr::create((uint64_t) (void *) native_triple, ptrWidth),
                                      klee::ConstantExpr::create(7u, Expr::Int32)});
    auto *ce = dyn_cast<klee::ConstantExpr>(r);
    ASSERT_NE(ce, nullptr);
    EXPECT_EQ(ce->getZExtValue(), 21u); // native_triple(7) = 3*7 = 21
}

// ============================================================
// Arithmetic and logic binary-op tests
//
// SDiv/SRem use -7 (= 0xFFFFFFF9) to verify signed semantics diverge
// from unsigned: -7 /u 2 = 0x7FFFFFFC, -7 /s 2 = -3 = 0xFFFFFFFD.
// AShr uses 0x80000008 to verify sign-extension: logical shift gives
// 0x40000004, arithmetic shift gives 0xC0000004.
// ============================================================

/// Build `i32 f(i32 %a, i32 %b) { ret i32 (op %a, %b) }`, run it with
/// concrete operands, and return the i32 result.
static uint64_t evalBinop(llvm::Instruction::BinaryOps op, uint32_t a, uint32_t b) {
    llvm::LLVMContext ctx;
    auto *i32Ty = llvm::Type::getInt32Ty(ctx);
    TestInterpreter interpreter(ctx);
    auto *fn = llvm::Function::Create(llvm::FunctionType::get(i32Ty, {i32Ty, i32Ty}, false),
                                      llvm::Function::ExternalLinkage, "f", interpreter.getLLVMModule());
    llvm::IRBuilder<> builder(llvm::BasicBlock::Create(ctx, "entry", fn));
    builder.CreateRet(builder.CreateBinOp(op, fn->getArg(0), fn->getArg(1)));
    auto s = interpreter.createState();
    auto r = interpreter.runFunction(
        *s, fn, {klee::ConstantExpr::create(a, Expr::Int32), klee::ConstantExpr::create(b, Expr::Int32)});
    return dyn_cast<klee::ConstantExpr>(r)->getZExtValue();
}

TEST(InterpreterTest, Add) {
    EXPECT_EQ(evalBinop(Instruction::Add, 5, 3), 8u);
    EXPECT_EQ(evalBinop(Instruction::Add, 0xFFFFFFFFu, 1), 0u); // wraps
}

TEST(InterpreterTest, Sub) {
    EXPECT_EQ(evalBinop(Instruction::Sub, 5, 3), 2u);
    EXPECT_EQ(evalBinop(Instruction::Sub, 0u, 1u), 0xFFFFFFFFu); // wraps
}

TEST(InterpreterTest, Mul) {
    EXPECT_EQ(evalBinop(Instruction::Mul, 6, 7), 42u);
    EXPECT_EQ(evalBinop(Instruction::Mul, 0x80000000u, 2), 0u); // wraps
}

TEST(InterpreterTest, UDiv) {
    EXPECT_EQ(evalBinop(Instruction::UDiv, 7, 2), 3u);
    // 0xFFFFFFF9 (= -7 as signed) /u 2 = 0x7FFFFFFCu  (unsigned semantics)
    EXPECT_EQ(evalBinop(Instruction::UDiv, 0xFFFFFFF9u, 2), 0x7FFFFFFCu);
}

TEST(InterpreterTest, SDiv) {
    EXPECT_EQ(evalBinop(Instruction::SDiv, 7, 2), 3u);
    // -7 /s 2 = -3 = 0xFFFFFFFD  (signed semantics, truncates toward zero)
    EXPECT_EQ(evalBinop(Instruction::SDiv, 0xFFFFFFF9u, 2), 0xFFFFFFFDu);
}

TEST(InterpreterTest, URem) {
    EXPECT_EQ(evalBinop(Instruction::URem, 7, 3), 1u);
    // 0xFFFFFFF9u % 3 = 0xFFFFFFF9u - 3*(0xFFFFFFF9u/3)
    EXPECT_EQ(evalBinop(Instruction::URem, 0xFFFFFFF9u, 3), 0xFFFFFFF9u % 3u);
}

TEST(InterpreterTest, SRem) {
    EXPECT_EQ(evalBinop(Instruction::SRem, 7, 3), 1u);
    // -7 %s 3 = -1 = 0xFFFFFFFF  (sign follows dividend)
    EXPECT_EQ(evalBinop(Instruction::SRem, 0xFFFFFFF9u, 3), 0xFFFFFFFFu);
}

TEST(InterpreterTest, And) {
    EXPECT_EQ(evalBinop(Instruction::And, 0xF0F0F0F0u, 0x0F0F0F0Fu), 0u);
    EXPECT_EQ(evalBinop(Instruction::And, 0xFFFF0000u, 0xFFFFFFFFu), 0xFFFF0000u);
}

TEST(InterpreterTest, Or) {
    EXPECT_EQ(evalBinop(Instruction::Or, 0xF0F0F0F0u, 0x0F0F0F0Fu), 0xFFFFFFFFu);
    EXPECT_EQ(evalBinop(Instruction::Or, 0u, 0u), 0u);
}

TEST(InterpreterTest, Xor) {
    EXPECT_EQ(evalBinop(Instruction::Xor, 0xFFFFFFFFu, 0xFFFFFFFFu), 0u);
    EXPECT_EQ(evalBinop(Instruction::Xor, 0xF0F0F0F0u, 0x0F0F0F0Fu), 0xFFFFFFFFu);
}

TEST(InterpreterTest, Shl) {
    EXPECT_EQ(evalBinop(Instruction::Shl, 1, 4), 16u);
    EXPECT_EQ(evalBinop(Instruction::Shl, 0xFFFFFFFFu, 1), 0xFFFFFFFEu); // high bit shifted out
}

TEST(InterpreterTest, LShr) {
    EXPECT_EQ(evalBinop(Instruction::LShr, 0x80000008u, 1), 0x40000004u); // zero-fills high bit
    EXPECT_EQ(evalBinop(Instruction::LShr, 16, 4), 1u);
}

TEST(InterpreterTest, AShr) {
    EXPECT_EQ(evalBinop(Instruction::AShr, 0x80000008u, 1), 0xC0000004u); // sign-extends high bit
    EXPECT_EQ(evalBinop(Instruction::AShr, 16, 4), 1u);                   // positive: same as LShr
}

// ============================================================
// Floating-point instruction tests
//
// All operations use f32 (32 bits) unless the instruction requires two
// precisions (FPTrunc: f64→f32, FPExt: f32→f64).
//
// Key bit patterns (IEEE 754):
//   f32:  1.0=0x3F800000  1.5=0x3FC00000  2.0=0x40000000
//         3.0=0x40400000  3.5=0x40600000  -2.0=0xC0000000
//         qNaN=0x7FC00000
//   f64:  3.0=0x4008000000000000
//
// FCmp predicates are exercised in ordered/unordered pairs; a NaN operand
// distinguishes the two (O* returns false when NaN is present; U* returns true).
// ============================================================

/// Build `f32 f(f32, f32) { ret op(%a, %b) }` and run with f32 bit patterns.
static uint32_t evalFBinop(llvm::Instruction::BinaryOps op, uint32_t a, uint32_t b) {
    llvm::LLVMContext ctx;
    auto *f32Ty = llvm::Type::getFloatTy(ctx);
    TestInterpreter interpreter(ctx);
    auto *fn = llvm::Function::Create(llvm::FunctionType::get(f32Ty, {f32Ty, f32Ty}, false),
                                      llvm::Function::ExternalLinkage, "f", interpreter.getLLVMModule());
    llvm::IRBuilder<> builder(llvm::BasicBlock::Create(ctx, "entry", fn));
    builder.CreateRet(builder.CreateBinOp(op, fn->getArg(0), fn->getArg(1)));
    auto s = interpreter.createState();
    auto r = interpreter.runFunction(
        *s, fn, {klee::ConstantExpr::create(a, Expr::Int32), klee::ConstantExpr::create(b, Expr::Int32)});
    return (uint32_t) dyn_cast<klee::ConstantExpr>(r)->getZExtValue();
}

/// Build `i1 f(f32, f32) { ret fcmp <pred> %a, %b }` and run with f32 bit patterns.
static uint64_t evalFCmp(llvm::FCmpInst::Predicate pred, uint32_t a, uint32_t b) {
    llvm::LLVMContext ctx;
    auto *f32Ty = llvm::Type::getFloatTy(ctx);
    TestInterpreter interpreter(ctx);
    auto *fn = llvm::Function::Create(llvm::FunctionType::get(llvm::Type::getInt1Ty(ctx), {f32Ty, f32Ty}, false),
                                      llvm::Function::ExternalLinkage, "f", interpreter.getLLVMModule());
    llvm::IRBuilder<> builder(llvm::BasicBlock::Create(ctx, "entry", fn));
    builder.CreateRet(builder.CreateFCmp(pred, fn->getArg(0), fn->getArg(1)));
    auto s = interpreter.createState();
    auto r = interpreter.runFunction(
        *s, fn, {klee::ConstantExpr::create(a, Expr::Int32), klee::ConstantExpr::create(b, Expr::Int32)});
    return dyn_cast<klee::ConstantExpr>(r)->getZExtValue();
}

/// FPTrunc: f64 → f32 (narrowing conversion).
static uint32_t evalFPTrunc(uint64_t f64bits) {
    llvm::LLVMContext ctx;
    auto *f64Ty = llvm::Type::getDoubleTy(ctx), *f32Ty = llvm::Type::getFloatTy(ctx);
    TestInterpreter interpreter(ctx);
    auto *fn = llvm::Function::Create(llvm::FunctionType::get(f32Ty, {f64Ty}, false), llvm::Function::ExternalLinkage,
                                      "f", interpreter.getLLVMModule());
    llvm::IRBuilder<> builder(llvm::BasicBlock::Create(ctx, "entry", fn));
    builder.CreateRet(builder.CreateFPTrunc(fn->getArg(0), f32Ty));
    auto s = interpreter.createState();
    auto r = interpreter.runFunction(*s, fn, {klee::ConstantExpr::create(f64bits, Expr::Int64)});
    return (uint32_t) dyn_cast<klee::ConstantExpr>(r)->getZExtValue();
}

/// FPExt: f32 → f64 (widening conversion).
static uint64_t evalFPExt(uint32_t f32bits) {
    llvm::LLVMContext ctx;
    auto *f32Ty = llvm::Type::getFloatTy(ctx), *f64Ty = llvm::Type::getDoubleTy(ctx);
    TestInterpreter interpreter(ctx);
    auto *fn = llvm::Function::Create(llvm::FunctionType::get(f64Ty, {f32Ty}, false), llvm::Function::ExternalLinkage,
                                      "f", interpreter.getLLVMModule());
    llvm::IRBuilder<> builder(llvm::BasicBlock::Create(ctx, "entry", fn));
    builder.CreateRet(builder.CreateFPExt(fn->getArg(0), f64Ty));
    auto s = interpreter.createState();
    auto r = interpreter.runFunction(*s, fn, {klee::ConstantExpr::create(f32bits, Expr::Int32)});
    return dyn_cast<klee::ConstantExpr>(r)->getZExtValue();
}

/// FPToUI: f32 → u32 (truncation toward zero).
static uint32_t evalFPToUI(uint32_t f32bits) {
    llvm::LLVMContext ctx;
    auto *f32Ty = llvm::Type::getFloatTy(ctx);
    auto *i32Ty = llvm::Type::getInt32Ty(ctx);
    TestInterpreter interpreter(ctx);
    auto *fn = llvm::Function::Create(llvm::FunctionType::get(i32Ty, {f32Ty}, false), llvm::Function::ExternalLinkage,
                                      "f", interpreter.getLLVMModule());
    llvm::IRBuilder<> builder(llvm::BasicBlock::Create(ctx, "entry", fn));
    builder.CreateRet(builder.CreateFPToUI(fn->getArg(0), i32Ty));
    auto s = interpreter.createState();
    auto r = interpreter.runFunction(*s, fn, {klee::ConstantExpr::create(f32bits, Expr::Int32)});
    return (uint32_t) dyn_cast<klee::ConstantExpr>(r)->getZExtValue();
}

/// FPToSI: f32 → i32 (truncation toward zero, signed).
static uint32_t evalFPToSI(uint32_t f32bits) {
    llvm::LLVMContext ctx;
    auto *f32Ty = llvm::Type::getFloatTy(ctx);
    auto *i32Ty = llvm::Type::getInt32Ty(ctx);
    TestInterpreter interpreter(ctx);
    auto *fn = llvm::Function::Create(llvm::FunctionType::get(i32Ty, {f32Ty}, false), llvm::Function::ExternalLinkage,
                                      "f", interpreter.getLLVMModule());
    llvm::IRBuilder<> builder(llvm::BasicBlock::Create(ctx, "entry", fn));
    builder.CreateRet(builder.CreateFPToSI(fn->getArg(0), i32Ty));
    auto s = interpreter.createState();
    auto r = interpreter.runFunction(*s, fn, {klee::ConstantExpr::create(f32bits, Expr::Int32)});
    return (uint32_t) dyn_cast<klee::ConstantExpr>(r)->getZExtValue();
}

/// UIToFP: u32 → f32.
static uint32_t evalUIToFP(uint32_t val) {
    llvm::LLVMContext ctx;
    auto *i32Ty = llvm::Type::getInt32Ty(ctx);
    auto *f32Ty = llvm::Type::getFloatTy(ctx);
    TestInterpreter interpreter(ctx);
    auto *fn = llvm::Function::Create(llvm::FunctionType::get(f32Ty, {i32Ty}, false), llvm::Function::ExternalLinkage,
                                      "f", interpreter.getLLVMModule());
    llvm::IRBuilder<> builder(llvm::BasicBlock::Create(ctx, "entry", fn));
    builder.CreateRet(builder.CreateUIToFP(fn->getArg(0), f32Ty));
    auto s = interpreter.createState();
    auto r = interpreter.runFunction(*s, fn, {klee::ConstantExpr::create(val, Expr::Int32)});
    return (uint32_t) dyn_cast<klee::ConstantExpr>(r)->getZExtValue();
}

/// SIToFP: i32 → f32.
static uint32_t evalSIToFP(uint32_t val) {
    llvm::LLVMContext ctx;
    auto *i32Ty = llvm::Type::getInt32Ty(ctx);
    auto *f32Ty = llvm::Type::getFloatTy(ctx);
    TestInterpreter interpreter(ctx);
    auto *fn = llvm::Function::Create(llvm::FunctionType::get(f32Ty, {i32Ty}, false), llvm::Function::ExternalLinkage,
                                      "f", interpreter.getLLVMModule());
    llvm::IRBuilder<> builder(llvm::BasicBlock::Create(ctx, "entry", fn));
    builder.CreateRet(builder.CreateSIToFP(fn->getArg(0), f32Ty));
    auto s = interpreter.createState();
    auto r = interpreter.runFunction(*s, fn, {klee::ConstantExpr::create(val, Expr::Int32)});
    return (uint32_t) dyn_cast<klee::ConstantExpr>(r)->getZExtValue();
}

/// FNeg: f64 → f64.
static klee::ref<klee::Expr> evalFNeg(const klee::ref<klee::Expr> &value) {
    llvm::LLVMContext ctx;
    auto *f64Ty = llvm::Type::getDoubleTy(ctx);
    TestInterpreter interpreter(ctx);
    auto *fn = llvm::Function::Create(llvm::FunctionType::get(f64Ty, {f64Ty}, false), llvm::Function::ExternalLinkage,
                                      "f", interpreter.getLLVMModule());
    llvm::IRBuilder<> builder(llvm::BasicBlock::Create(ctx, "entry", fn));
    builder.CreateRet(builder.CreateFNeg(fn->getArg(0)));
    auto s = interpreter.createState();
    return interpreter.runFunction(*s, fn, {value});
}

// ── binary arithmetic ────────────────────────────────────────

TEST(InterpreterTest, FNeg) {
    auto neg = [](uint64_t v) {
        return dyn_cast<klee::ConstantExpr>(evalFNeg(klee::ConstantExpr::create(v, Expr::Int64)))->getZExtValue();
    };
    EXPECT_EQ(neg(0x3FF0000000000000u), 0xBFF0000000000000u); // -(1) = -1
    EXPECT_EQ(neg(0x0000000000000000u), 0x8000000000000000u); // -(+0) = -0
    EXPECT_EQ(neg(0xFFF8000000000001u), 0x7FF8000000000001u); // only the sign of a NaN changes
}

TEST(InterpreterTest, FAdd) {
    EXPECT_EQ(evalFBinop(Instruction::FAdd, 0x3F800000u, 0x40000000u), 0x40400000u); // 1+2=3
    EXPECT_EQ(evalFBinop(Instruction::FAdd, 0x00000000u, 0x3F800000u), 0x3F800000u); // 0+1=1
}

TEST(InterpreterTest, FSub) {
    EXPECT_EQ(evalFBinop(Instruction::FSub, 0x40400000u, 0x3F800000u), 0x40000000u); // 3-1=2
    EXPECT_EQ(evalFBinop(Instruction::FSub, 0x3F800000u, 0x3F800000u), 0x00000000u); // 1-1=0
}

TEST(InterpreterTest, FMul) {
    EXPECT_EQ(evalFBinop(Instruction::FMul, 0x40000000u, 0x3FC00000u), 0x40400000u); // 2*1.5=3
    EXPECT_EQ(evalFBinop(Instruction::FMul, 0x3F800000u, 0x00000000u), 0x00000000u); // 1*0=0
}

TEST(InterpreterTest, FDiv) {
    EXPECT_EQ(evalFBinop(Instruction::FDiv, 0x40400000u, 0x40000000u), 0x3FC00000u); // 3/2=1.5
    EXPECT_EQ(evalFBinop(Instruction::FDiv, 0x3F800000u, 0x3F800000u), 0x3F800000u); // 1/1=1
}

TEST(InterpreterTest, FRem) {
    EXPECT_EQ(evalFBinop(Instruction::FRem, 0x40600000u, 0x40000000u), 0x3FC00000u); // 3.5%2=1.5
    EXPECT_EQ(evalFBinop(Instruction::FRem, 0x40000000u, 0x3F800000u), 0x00000000u); // 2%1=0
}

// ── conversions ──────────────────────────────────────────────

TEST(InterpreterTest, FPTrunc) {
    // 3.0 (f64=0x4008000000000000) → 3.0f (f32=0x40400000)
    EXPECT_EQ(evalFPTrunc(0x4008000000000000ULL), 0x40400000u);
    // 1.0 (f64=0x3FF0000000000000) → 1.0f (f32=0x3F800000)
    EXPECT_EQ(evalFPTrunc(0x3FF0000000000000ULL), 0x3F800000u);
}

TEST(InterpreterTest, FPExt) {
    // 3.0f → 3.0
    EXPECT_EQ(evalFPExt(0x40400000u), 0x4008000000000000ULL);
    // 1.0f → 1.0
    EXPECT_EQ(evalFPExt(0x3F800000u), 0x3FF0000000000000ULL);
}

TEST(InterpreterTest, FPToUI) {
    EXPECT_EQ(evalFPToUI(0x40400000u), 3u); // 3.0f → 3
    EXPECT_EQ(evalFPToUI(0x00000000u), 0u); // 0.0f → 0
}

TEST(InterpreterTest, FPToSI) {
    EXPECT_EQ(evalFPToSI(0x40400000u), 3u);          // 3.0f  → 3
    EXPECT_EQ(evalFPToSI(0xC0000000u), 0xFFFFFFFEu); // -2.0f → -2
}

TEST(InterpreterTest, UIToFP) {
    EXPECT_EQ(evalUIToFP(3u), 0x40400000u); // 3 → 3.0f
    EXPECT_EQ(evalUIToFP(0u), 0x00000000u); // 0 → 0.0f
}

TEST(InterpreterTest, SIToFP) {
    EXPECT_EQ(evalSIToFP(3u), 0x40400000u);          // 3  → 3.0f
    EXPECT_EQ(evalSIToFP(0xFFFFFFFEu), 0xC0000000u); // -2 → -2.0f
}

// ── FCmp predicates ──────────────────────────────────────────
//
// Operand constants:
//   lo = 1.0f = 0x3F800000
//   hi = 2.0f = 0x40000000
//   nan = quiet NaN = 0x7FC00000
//
// Each test covers the ordered (O*) and unordered (U*) twin predicates.
// The NaN case is always included because that is the only input that
// distinguishes O* (returns false) from U* (returns true).

static constexpr uint32_t kFCmpLo = 0x3F800000u;  // 1.0f
static constexpr uint32_t kFCmpHi = 0x40000000u;  // 2.0f
static constexpr uint32_t kFCmpNaN = 0x7FC00000u; // quiet NaN

TEST(InterpreterTest, FCmpFalseTrue) {
    using P = llvm::FCmpInst;
    EXPECT_EQ(evalFCmp(P::FCMP_FALSE, kFCmpLo, kFCmpHi), 0u); // always false
    EXPECT_EQ(evalFCmp(P::FCMP_FALSE, kFCmpLo, kFCmpLo), 0u);
    EXPECT_EQ(evalFCmp(P::FCMP_FALSE, kFCmpNaN, kFCmpLo), 0u);
    EXPECT_EQ(evalFCmp(P::FCMP_TRUE, kFCmpLo, kFCmpHi), 1u); // always true
    EXPECT_EQ(evalFCmp(P::FCMP_TRUE, kFCmpLo, kFCmpLo), 1u);
    EXPECT_EQ(evalFCmp(P::FCMP_TRUE, kFCmpNaN, kFCmpLo), 1u);
}

TEST(InterpreterTest, FCmpOrdUno) {
    using P = llvm::FCmpInst;
    // ORD: true iff neither operand is NaN
    EXPECT_EQ(evalFCmp(P::FCMP_ORD, kFCmpLo, kFCmpHi), 1u);  // no NaN
    EXPECT_EQ(evalFCmp(P::FCMP_ORD, kFCmpNaN, kFCmpLo), 0u); // NaN present
    // UNO: true iff at least one operand is NaN
    EXPECT_EQ(evalFCmp(P::FCMP_UNO, kFCmpLo, kFCmpHi), 0u);  // no NaN
    EXPECT_EQ(evalFCmp(P::FCMP_UNO, kFCmpNaN, kFCmpLo), 1u); // NaN present
}

TEST(InterpreterTest, FCmpOeqUeq) {
    using P = llvm::FCmpInst;
    EXPECT_EQ(evalFCmp(P::FCMP_OEQ, kFCmpLo, kFCmpLo), 1u);  // equal, ordered
    EXPECT_EQ(evalFCmp(P::FCMP_OEQ, kFCmpLo, kFCmpHi), 0u);  // unequal
    EXPECT_EQ(evalFCmp(P::FCMP_OEQ, kFCmpNaN, kFCmpLo), 0u); // NaN → false
    EXPECT_EQ(evalFCmp(P::FCMP_UEQ, kFCmpLo, kFCmpLo), 1u);  // equal
    EXPECT_EQ(evalFCmp(P::FCMP_UEQ, kFCmpLo, kFCmpHi), 0u);  // unequal, ordered
    EXPECT_EQ(evalFCmp(P::FCMP_UEQ, kFCmpNaN, kFCmpLo), 1u); // NaN → true
}

TEST(InterpreterTest, FCmpOgtUgt) {
    using P = llvm::FCmpInst;
    EXPECT_EQ(evalFCmp(P::FCMP_OGT, kFCmpHi, kFCmpLo), 1u);  // 2 > 1
    EXPECT_EQ(evalFCmp(P::FCMP_OGT, kFCmpLo, kFCmpHi), 0u);  // 1 > 2 → false
    EXPECT_EQ(evalFCmp(P::FCMP_OGT, kFCmpLo, kFCmpLo), 0u);  // equal → false
    EXPECT_EQ(evalFCmp(P::FCMP_OGT, kFCmpNaN, kFCmpLo), 0u); // NaN → false
    EXPECT_EQ(evalFCmp(P::FCMP_UGT, kFCmpHi, kFCmpLo), 1u);  // 2 > 1
    EXPECT_EQ(evalFCmp(P::FCMP_UGT, kFCmpLo, kFCmpHi), 0u);
    EXPECT_EQ(evalFCmp(P::FCMP_UGT, kFCmpNaN, kFCmpLo), 1u); // NaN → true
}

TEST(InterpreterTest, FCmpOgeUge) {
    using P = llvm::FCmpInst;
    EXPECT_EQ(evalFCmp(P::FCMP_OGE, kFCmpHi, kFCmpLo), 1u);
    EXPECT_EQ(evalFCmp(P::FCMP_OGE, kFCmpLo, kFCmpLo), 1u); // equal counts
    EXPECT_EQ(evalFCmp(P::FCMP_OGE, kFCmpLo, kFCmpHi), 0u);
    EXPECT_EQ(evalFCmp(P::FCMP_OGE, kFCmpNaN, kFCmpLo), 0u);
    EXPECT_EQ(evalFCmp(P::FCMP_UGE, kFCmpHi, kFCmpLo), 1u);
    EXPECT_EQ(evalFCmp(P::FCMP_UGE, kFCmpLo, kFCmpLo), 1u);
    EXPECT_EQ(evalFCmp(P::FCMP_UGE, kFCmpLo, kFCmpHi), 0u);
    EXPECT_EQ(evalFCmp(P::FCMP_UGE, kFCmpNaN, kFCmpLo), 1u);
}

TEST(InterpreterTest, FCmpOltUlt) {
    using P = llvm::FCmpInst;
    EXPECT_EQ(evalFCmp(P::FCMP_OLT, kFCmpLo, kFCmpHi), 1u);
    EXPECT_EQ(evalFCmp(P::FCMP_OLT, kFCmpHi, kFCmpLo), 0u);
    EXPECT_EQ(evalFCmp(P::FCMP_OLT, kFCmpLo, kFCmpLo), 0u);
    EXPECT_EQ(evalFCmp(P::FCMP_OLT, kFCmpNaN, kFCmpLo), 0u);
    EXPECT_EQ(evalFCmp(P::FCMP_ULT, kFCmpLo, kFCmpHi), 1u);
    EXPECT_EQ(evalFCmp(P::FCMP_ULT, kFCmpHi, kFCmpLo), 0u);
    EXPECT_EQ(evalFCmp(P::FCMP_ULT, kFCmpNaN, kFCmpLo), 1u);
}

TEST(InterpreterTest, FCmpOleUle) {
    using P = llvm::FCmpInst;
    EXPECT_EQ(evalFCmp(P::FCMP_OLE, kFCmpLo, kFCmpHi), 1u);
    EXPECT_EQ(evalFCmp(P::FCMP_OLE, kFCmpLo, kFCmpLo), 1u);
    EXPECT_EQ(evalFCmp(P::FCMP_OLE, kFCmpHi, kFCmpLo), 0u);
    EXPECT_EQ(evalFCmp(P::FCMP_OLE, kFCmpNaN, kFCmpLo), 0u);
    EXPECT_EQ(evalFCmp(P::FCMP_ULE, kFCmpLo, kFCmpHi), 1u);
    EXPECT_EQ(evalFCmp(P::FCMP_ULE, kFCmpLo, kFCmpLo), 1u);
    EXPECT_EQ(evalFCmp(P::FCMP_ULE, kFCmpHi, kFCmpLo), 0u);
    EXPECT_EQ(evalFCmp(P::FCMP_ULE, kFCmpNaN, kFCmpLo), 1u);
}

TEST(InterpreterTest, FCmpOneUne) {
    using P = llvm::FCmpInst;
    EXPECT_EQ(evalFCmp(P::FCMP_ONE, kFCmpLo, kFCmpHi), 1u);  // ordered not-equal
    EXPECT_EQ(evalFCmp(P::FCMP_ONE, kFCmpLo, kFCmpLo), 0u);  // equal → false
    EXPECT_EQ(evalFCmp(P::FCMP_ONE, kFCmpNaN, kFCmpLo), 0u); // NaN → false (not ordered)
    EXPECT_EQ(evalFCmp(P::FCMP_UNE, kFCmpLo, kFCmpHi), 1u);  // unordered not-equal
    EXPECT_EQ(evalFCmp(P::FCMP_UNE, kFCmpLo, kFCmpLo), 0u);  // equal → false
    EXPECT_EQ(evalFCmp(P::FCMP_UNE, kFCmpNaN, kFCmpLo), 1u); // NaN → true
}

// ============================================================
// Intrinsic tests
//
// Covered: llvm.fabs (f32/f64), llvm.abs (i32), llvm.smax, llvm.smin,
//          llvm.umax, llvm.umin, llvm.fshl, llvm.fshr.
// Skipped: llvm.vastart / llvm.vaend (require a varargs function setup).
//
// Float values are passed and returned as their IEEE 754 bit patterns:
//   -3.0f = 0xC0400000,  3.0f = 0x40400000,  -0.0f = 0x80000000
//   -1.0  = 0xBFF0000000000000, 1.0 = 0x3FF0000000000000
//
// fshl(a, b, amt): concat [a:b] (a in high bits), shift left  by amt%w, take high w bits.
// fshr(a, b, amt): concat [a:b] (a in high bits), shift right by amt%w, take low  w bits.
// ============================================================

/// Build `i32 f(i32) { ret llvm.abs.i32(arg, <poison>) }` and run it.
static uint64_t evalAbs(uint32_t x, bool poison) {
    llvm::LLVMContext ctx;
    auto *i32Ty = llvm::Type::getInt32Ty(ctx);
    TestInterpreter interpreter(ctx);
    auto *mod = interpreter.getLLVMModule();
    auto *intrFn = llvm::Intrinsic::getDeclaration(mod, llvm::Intrinsic::abs, {i32Ty});
    auto *fn = llvm::Function::Create(llvm::FunctionType::get(i32Ty, {i32Ty}, false), llvm::Function::ExternalLinkage,
                                      "f", mod);
    llvm::IRBuilder<> b(llvm::BasicBlock::Create(ctx, "entry", fn));
    b.CreateRet(b.CreateCall(intrFn, {fn->getArg(0), llvm::ConstantInt::get(llvm::Type::getInt1Ty(ctx), poison)}));
    auto s = interpreter.createState();
    auto r = interpreter.runFunction(*s, fn, {klee::ConstantExpr::create(x, Expr::Int32)});
    return dyn_cast<klee::ConstantExpr>(r)->getZExtValue();
}

/// Build `i32 f(i32, i32) { ret llvm.<id>.i32(a, b) }` for smax/smin/umax/umin and run it.
static uint64_t evalMinMax(llvm::Intrinsic::ID id, uint32_t a, uint32_t b) {
    llvm::LLVMContext ctx;
    auto *i32Ty = llvm::Type::getInt32Ty(ctx);
    TestInterpreter interpreter(ctx);
    auto *mod = interpreter.getLLVMModule();
    auto *intrFn = llvm::Intrinsic::getDeclaration(mod, id, {i32Ty});
    auto *fn = llvm::Function::Create(llvm::FunctionType::get(i32Ty, {i32Ty, i32Ty}, false),
                                      llvm::Function::ExternalLinkage, "f", mod);
    llvm::IRBuilder<> builder(llvm::BasicBlock::Create(ctx, "entry", fn));
    builder.CreateRet(builder.CreateCall(intrFn, {fn->getArg(0), fn->getArg(1)}));
    auto s = interpreter.createState();
    auto r = interpreter.runFunction(
        *s, fn, {klee::ConstantExpr::create(a, Expr::Int32), klee::ConstantExpr::create(b, Expr::Int32)});
    return dyn_cast<klee::ConstantExpr>(r)->getZExtValue();
}

/// Build `i32 f(i32, i32, i32) { ret llvm.<id>.i32(a, b, amt) }` for fshl/fshr and run it.
static uint64_t evalFunnel(llvm::Intrinsic::ID id, uint32_t a, uint32_t b, uint32_t amt) {
    llvm::LLVMContext ctx;
    auto *i32Ty = llvm::Type::getInt32Ty(ctx);
    TestInterpreter interpreter(ctx);
    auto *mod = interpreter.getLLVMModule();
    auto *intrFn = llvm::Intrinsic::getDeclaration(mod, id, {i32Ty});
    auto *fn = llvm::Function::Create(llvm::FunctionType::get(i32Ty, {i32Ty, i32Ty, i32Ty}, false),
                                      llvm::Function::ExternalLinkage, "f", mod);
    llvm::IRBuilder<> builder(llvm::BasicBlock::Create(ctx, "entry", fn));
    builder.CreateRet(builder.CreateCall(intrFn, {fn->getArg(0), fn->getArg(1), fn->getArg(2)}));
    auto s = interpreter.createState();
    auto r =
        interpreter.runFunction(*s, fn,
                                {klee::ConstantExpr::create(a, Expr::Int32), klee::ConstantExpr::create(b, Expr::Int32),
                                 klee::ConstantExpr::create(amt, Expr::Int32)});
    return dyn_cast<klee::ConstantExpr>(r)->getZExtValue();
}

/// Build `fN f(fN) { ret llvm.fabs.fN(arg) }` and run it with the given bit pattern.
/// width must be 32 (float) or 64 (double).
static uint64_t evalFabs(unsigned width, uint64_t bits) {
    llvm::LLVMContext ctx;
    llvm::Type *fTy = width == 32 ? llvm::Type::getFloatTy(ctx) : llvm::Type::getDoubleTy(ctx);
    TestInterpreter interpreter(ctx);
    auto *mod = interpreter.getLLVMModule();
    auto *intrFn = llvm::Intrinsic::getDeclaration(mod, llvm::Intrinsic::fabs, {fTy});
    auto *fn =
        llvm::Function::Create(llvm::FunctionType::get(fTy, {fTy}, false), llvm::Function::ExternalLinkage, "f", mod);
    llvm::IRBuilder<> b(llvm::BasicBlock::Create(ctx, "entry", fn));
    b.CreateRet(b.CreateCall(intrFn, {fn->getArg(0)}));
    auto s = interpreter.createState();
    auto r = interpreter.runFunction(*s, fn, {klee::ConstantExpr::create(bits, width)});
    return dyn_cast<klee::ConstantExpr>(r)->getZExtValue();
}

// fabs f32: negative → positive; positive unchanged; -0.0 → 0.0.
TEST(InterpreterTest, IntrinsicFabsF32) {
    EXPECT_EQ(evalFabs(32, 0xC0400000u), 0x40400000u); // -3.0f → 3.0f
    EXPECT_EQ(evalFabs(32, 0x40400000u), 0x40400000u); //  3.0f unchanged
    EXPECT_EQ(evalFabs(32, 0x80000000u), 0x00000000u); // -0.0f → 0.0f
}

// fabs f64: same semantics as f32 but 64-bit.
TEST(InterpreterTest, IntrinsicFabsF64) {
    EXPECT_EQ(evalFabs(64, 0xBFF0000000000000ULL), 0x3FF0000000000000ULL); // -1.0 → 1.0
    EXPECT_EQ(evalFabs(64, 0x3FF0000000000000ULL), 0x3FF0000000000000ULL); //  1.0 unchanged
    EXPECT_EQ(evalFabs(64, 0x8000000000000000ULL), 0x0000000000000000ULL); // -0.0 → 0.0
}

// abs i32: positive unchanged; negative flipped; INT_MIN with poison=false stays as INT_MIN.
TEST(InterpreterTest, IntrinsicAbs) {
    EXPECT_EQ(evalAbs(5, false), 5u);
    EXPECT_EQ(evalAbs((uint32_t) -3, false), 3u);
    EXPECT_EQ(evalAbs(0, false), 0u);
    // abs(INT_MIN, poison=false): notsmin=false → cond=false → result = op = INT_MIN
    EXPECT_EQ(evalAbs(0x80000000u, false), 0x80000000u);
}

// smax: signed greatest of two i32s (-1 = 0xFFFFFFFF is less than 1 in signed).
TEST(InterpreterTest, IntrinsicSmax) {
    EXPECT_EQ(evalMinMax(Intrinsic::smax, 5, 3), 5u);
    EXPECT_EQ(evalMinMax(Intrinsic::smax, 3, 5), 5u);
    EXPECT_EQ(evalMinMax(Intrinsic::smax, 5, 5), 5u);
    EXPECT_EQ(evalMinMax(Intrinsic::smax, 1, 0xFFFFFFFFu), 1u); // 1 >s -1
    EXPECT_EQ(evalMinMax(Intrinsic::smax, 0xFFFFFFFFu, 1), 1u);
}

// smin: signed least of two i32s.
TEST(InterpreterTest, IntrinsicSmin) {
    EXPECT_EQ(evalMinMax(Intrinsic::smin, 5, 3), 3u);
    EXPECT_EQ(evalMinMax(Intrinsic::smin, 3, 5), 3u);
    EXPECT_EQ(evalMinMax(Intrinsic::smin, 5, 5), 5u);
    EXPECT_EQ(evalMinMax(Intrinsic::smin, 0xFFFFFFFFu, 1), 0xFFFFFFFFu); // -1 <s 1
    EXPECT_EQ(evalMinMax(Intrinsic::smin, 1, 0xFFFFFFFFu), 0xFFFFFFFFu);
}

// umax: unsigned greatest (0xFFFFFFFF >u 1, opposite of signed).
TEST(InterpreterTest, IntrinsicUmax) {
    EXPECT_EQ(evalMinMax(Intrinsic::umax, 5, 3), 5u);
    EXPECT_EQ(evalMinMax(Intrinsic::umax, 3, 5), 5u);
    EXPECT_EQ(evalMinMax(Intrinsic::umax, 5, 5), 5u);
    EXPECT_EQ(evalMinMax(Intrinsic::umax, 0xFFFFFFFFu, 1), 0xFFFFFFFFu); // 0xFFFF… >u 1
    EXPECT_EQ(evalMinMax(Intrinsic::umax, 1, 0xFFFFFFFFu), 0xFFFFFFFFu);
}

// umin: unsigned least.
TEST(InterpreterTest, IntrinsicUmin) {
    EXPECT_EQ(evalMinMax(Intrinsic::umin, 5, 3), 3u);
    EXPECT_EQ(evalMinMax(Intrinsic::umin, 3, 5), 3u);
    EXPECT_EQ(evalMinMax(Intrinsic::umin, 5, 5), 5u);
    EXPECT_EQ(evalMinMax(Intrinsic::umin, 0xFFFFFFFFu, 1), 1u); // 1 <u 0xFFFF…
    EXPECT_EQ(evalMinMax(Intrinsic::umin, 1, 0xFFFFFFFFu), 1u);
}

// fshl(a, b, amt): concat [a:b], shift left by amt%32, return high 32 bits.
TEST(InterpreterTest, IntrinsicFshl) {
    // concat=0x12345678_ABCDEF00, <<8 → hi32=0x345678AB
    EXPECT_EQ(evalFunnel(Intrinsic::fshl, 0x12345678u, 0xABCDEF00u, 8), 0x345678ABu);
    // shift by 0: hi32 = a (unchanged)
    EXPECT_EQ(evalFunnel(Intrinsic::fshl, 0xAAAAAAAAu, 0xBBBBBBBBu, 0), 0xAAAAAAAAu);
    // shift by 32 ≡ 0 mod 32: same as shift by 0
    EXPECT_EQ(evalFunnel(Intrinsic::fshl, 0xAAAAAAAAu, 0xBBBBBBBBu, 32), 0xAAAAAAAAu);
    // shift by 1: high bit of b feeds into low bit of result
    // concat=0x00000001_80000000, <<1 → 0x00000003_00000000, hi32=0x00000003
    EXPECT_EQ(evalFunnel(Intrinsic::fshl, 0x00000001u, 0x80000000u, 1), 0x00000003u);
}

// fshr(a, b, amt): concat [a:b], shift right by amt%32, return low 32 bits.
TEST(InterpreterTest, IntrinsicFshr) {
    // concat=0x12345678_ABCDEF00, >>8 → lo32=0x78ABCDEF
    EXPECT_EQ(evalFunnel(Intrinsic::fshr, 0x12345678u, 0xABCDEF00u, 8), 0x78ABCDEFu);
    // shift by 0: lo32 = b (unchanged)
    EXPECT_EQ(evalFunnel(Intrinsic::fshr, 0xAAAAAAAAu, 0xBBBBBBBBu, 0), 0xBBBBBBBBu);
    // shift by 32 ≡ 0 mod 32: same as shift by 0
    EXPECT_EQ(evalFunnel(Intrinsic::fshr, 0xAAAAAAAAu, 0xBBBBBBBBu, 32), 0xBBBBBBBBu);
    // shift by 1: low bit of a feeds into high bit of result
    // concat=0x00000001_00000000, >>1 → 0x00000000_80000000, lo32=0x80000000
    EXPECT_EQ(evalFunnel(Intrinsic::fshr, 0x00000001u, 0x00000000u, 1), 0x80000000u);
}

// ============================================================
// ICmp tests
//
// Signed-comparison cases use -1 (= 0xFFFFFFFF) to verify that signed
// and unsigned orderings diverge: 0xFFFFFFFF >u 1 but -1 <s 1.
// ============================================================

/// Build `i1 f(i32 %a, i32 %b) { ret i1 (icmp <pred> %a, %b) }`, execute it
/// with concrete operands, and return the 1-bit result as 0 or 1.
static uint64_t evalICmp(llvm::CmpInst::Predicate pred, uint32_t a, uint32_t b) {
    llvm::LLVMContext ctx;
    auto *i32Ty = llvm::Type::getInt32Ty(ctx);
    TestInterpreter interpreter(ctx);
    auto *fn = llvm::Function::Create(llvm::FunctionType::get(llvm::Type::getInt1Ty(ctx), {i32Ty, i32Ty}, false),
                                      llvm::Function::ExternalLinkage, "f", interpreter.getLLVMModule());
    llvm::IRBuilder<> builder(llvm::BasicBlock::Create(ctx, "entry", fn));
    builder.CreateRet(builder.CreateICmp(pred, fn->getArg(0), fn->getArg(1)));
    auto s = interpreter.createState();
    auto r = interpreter.runFunction(
        *s, fn, {klee::ConstantExpr::create(a, Expr::Int32), klee::ConstantExpr::create(b, Expr::Int32)});
    return dyn_cast<klee::ConstantExpr>(r)->getZExtValue();
}

TEST(InterpreterTest, ICmpEQ) {
    EXPECT_EQ(evalICmp(ICmpInst::ICMP_EQ, 5, 5), 1u); // equal → true
    EXPECT_EQ(evalICmp(ICmpInst::ICMP_EQ, 5, 3), 0u); // unequal → false
}

TEST(InterpreterTest, ICmpNE) {
    EXPECT_EQ(evalICmp(ICmpInst::ICMP_NE, 5, 3), 1u); // unequal → true
    EXPECT_EQ(evalICmp(ICmpInst::ICMP_NE, 5, 5), 0u); // equal → false
}

TEST(InterpreterTest, ICmpUGT) {
    EXPECT_EQ(evalICmp(ICmpInst::ICMP_UGT, 5, 3), 1u);           // 5 >u 3 → true
    EXPECT_EQ(evalICmp(ICmpInst::ICMP_UGT, 3, 5), 0u);           // 3 >u 5 → false
    EXPECT_EQ(evalICmp(ICmpInst::ICMP_UGT, 5, 5), 0u);           // equal → false
    EXPECT_EQ(evalICmp(ICmpInst::ICMP_UGT, 0xFFFFFFFFu, 1), 1u); // 0xFFFF… >u 1 → true (differs from signed)
}

TEST(InterpreterTest, ICmpUGE) {
    EXPECT_EQ(evalICmp(ICmpInst::ICMP_UGE, 5, 3), 1u); // 5 >=u 3 → true
    EXPECT_EQ(evalICmp(ICmpInst::ICMP_UGE, 5, 5), 1u); // equal → true
    EXPECT_EQ(evalICmp(ICmpInst::ICMP_UGE, 3, 5), 0u); // 3 >=u 5 → false
}

TEST(InterpreterTest, ICmpULT) {
    EXPECT_EQ(evalICmp(ICmpInst::ICMP_ULT, 3, 5), 1u);           // 3 <u 5 → true
    EXPECT_EQ(evalICmp(ICmpInst::ICMP_ULT, 5, 3), 0u);           // 5 <u 3 → false
    EXPECT_EQ(evalICmp(ICmpInst::ICMP_ULT, 5, 5), 0u);           // equal → false
    EXPECT_EQ(evalICmp(ICmpInst::ICMP_ULT, 1, 0xFFFFFFFFu), 1u); // 1 <u 0xFFFF… → true (differs from signed)
}

TEST(InterpreterTest, ICmpULE) {
    EXPECT_EQ(evalICmp(ICmpInst::ICMP_ULE, 3, 5), 1u); // 3 <=u 5 → true
    EXPECT_EQ(evalICmp(ICmpInst::ICMP_ULE, 5, 5), 1u); // equal → true
    EXPECT_EQ(evalICmp(ICmpInst::ICMP_ULE, 5, 3), 0u); // 5 <=u 3 → false
}

TEST(InterpreterTest, ICmpSGT) {
    EXPECT_EQ(evalICmp(ICmpInst::ICMP_SGT, 5, 3), 1u);           // 5 >s 3 → true
    EXPECT_EQ(evalICmp(ICmpInst::ICMP_SGT, 3, 5), 0u);           // 3 >s 5 → false
    EXPECT_EQ(evalICmp(ICmpInst::ICMP_SGT, 5, 5), 0u);           // equal → false
    EXPECT_EQ(evalICmp(ICmpInst::ICMP_SGT, 1, 0xFFFFFFFFu), 1u); // 1 >s -1 → true (differs from unsigned)
    EXPECT_EQ(evalICmp(ICmpInst::ICMP_SGT, 0xFFFFFFFFu, 1), 0u); // -1 >s 1 → false
}

TEST(InterpreterTest, ICmpSGE) {
    EXPECT_EQ(evalICmp(ICmpInst::ICMP_SGE, 5, 3), 1u);                     // 5 >=s 3 → true
    EXPECT_EQ(evalICmp(ICmpInst::ICMP_SGE, 5, 5), 1u);                     // equal → true
    EXPECT_EQ(evalICmp(ICmpInst::ICMP_SGE, 3, 5), 0u);                     // 3 >=s 5 → false
    EXPECT_EQ(evalICmp(ICmpInst::ICMP_SGE, 1, 0xFFFFFFFFu), 1u);           // 1 >=s -1 → true
    EXPECT_EQ(evalICmp(ICmpInst::ICMP_SGE, 0xFFFFFFFFu, 0xFFFFFFFFu), 1u); // -1 >=s -1 → true (equal)
    EXPECT_EQ(evalICmp(ICmpInst::ICMP_SGE, 0xFFFFFFFFu, 1), 0u);           // -1 >=s 1 → false
}

TEST(InterpreterTest, ICmpSLT) {
    EXPECT_EQ(evalICmp(ICmpInst::ICMP_SLT, 3, 5), 1u);           // 3 <s 5 → true
    EXPECT_EQ(evalICmp(ICmpInst::ICMP_SLT, 5, 3), 0u);           // 5 <s 3 → false
    EXPECT_EQ(evalICmp(ICmpInst::ICMP_SLT, 5, 5), 0u);           // equal → false
    EXPECT_EQ(evalICmp(ICmpInst::ICMP_SLT, 0xFFFFFFFFu, 1), 1u); // -1 <s 1 → true (differs from unsigned)
    EXPECT_EQ(evalICmp(ICmpInst::ICMP_SLT, 1, 0xFFFFFFFFu), 0u); // 1 <s -1 → false
}

TEST(InterpreterTest, ICmpSLE) {
    EXPECT_EQ(evalICmp(ICmpInst::ICMP_SLE, 3, 5), 1u);                     // 3 <=s 5 → true
    EXPECT_EQ(evalICmp(ICmpInst::ICMP_SLE, 5, 5), 1u);                     // equal → true
    EXPECT_EQ(evalICmp(ICmpInst::ICMP_SLE, 5, 3), 0u);                     // 5 <=s 3 → false
    EXPECT_EQ(evalICmp(ICmpInst::ICMP_SLE, 0xFFFFFFFFu, 1), 1u);           // -1 <=s 1 → true
    EXPECT_EQ(evalICmp(ICmpInst::ICMP_SLE, 0xFFFFFFFFu, 0xFFFFFFFFu), 1u); // -1 <=s -1 → true (equal)
    EXPECT_EQ(evalICmp(ICmpInst::ICMP_SLE, 1, 0xFFFFFFFFu), 0u);           // 1 <=s -1 → false
}

// ============================================================
// Intrinsics emitted by softfloat's hard float fast paths
//
// fpintrinsics.bc holds one function per intrinsic (see LLVM/fpintrinsics.c).
// llvm.is.fpclass and llvm.fmuladd are expanded by IntrinsicCleaner, llvm.fma
// and llvm.rint are evaluated by the Interpreter itself.
// ============================================================

// ── helpers ─────────────────────────────────────────────────

/// Run a function from fpintrinsics.bc and return the raw bits of its result.
static uint64_t evalFPIntrinsic(const char *name, const std::vector<ref<Expr>> &args) {
    llvm::LLVMContext ctx;
    TestInterpreter interpreter(ctx, FPINTRINSICS_BC_PATH);
    llvm::Function *fn = interpreter.getLLVMModule()->getFunction(name);
    assert(fn && "function not found in fpintrinsics.bc");
    auto s = interpreter.createState();
    auto r = interpreter.runFunction(*s, fn, args);
    return dyn_cast<klee::ConstantExpr>(r)->getZExtValue();
}

/// A double operand given by its raw encoding.
static ref<Expr> f64Bits(uint64_t bits) {
    return klee::ConstantExpr::create(bits, Expr::Int64);
}

/// A float operand given by its raw encoding.
static ref<Expr> f32Bits(uint32_t bits) {
    return klee::ConstantExpr::create(bits, Expr::Int32);
}

/// Run one of the double class predicates on \p bits.
static uint64_t evalFPClass(const char *name, uint64_t bits) {
    return evalFPIntrinsic(name, {f64Bits(bits)});
}

// Representative encodings, one per class and sign.
static const uint64_t kQNaN = 0x7FF8000000000000ULL;
static const uint64_t kSNaN = 0x7FF0000000000001ULL;
static const uint64_t kPosInf = 0x7FF0000000000000ULL;
static const uint64_t kNegInf = 0xFFF0000000000000ULL;
static const uint64_t kPosNormal = 0x3FF0000000000000ULL;    // 1.0
static const uint64_t kNegNormal = 0xC004000000000000ULL;    // -2.5
static const uint64_t kPosSubnormal = 0x0000000000000001ULL; // smallest denormal
static const uint64_t kNegSubnormal = 0x8000000000000001ULL;
static const uint64_t kPosZero = 0x0000000000000000ULL;
static const uint64_t kNegZero = 0x8000000000000000ULL;

// ── llvm.is.fpclass ─────────────────────────────────────────
//
// Every predicate is checked against every class so that a wrong bit in the
// expansion shows up as a mismatch somewhere in the matrix rather than
// cancelling out.

namespace {
struct FPClassCase {
    const char *what;
    uint64_t bits;
    bool signaling;
    bool nan;
    bool inf;
    bool finite;
    bool normal;
    bool subnormal;
    bool zero;
};
} // namespace

TEST(InterpreterTest, IsFPClassPredicates) {
    static const FPClassCase cases[] = {
        //  what            bits            sig    nan    inf    fin    norm   subn   zero
        {"quiet nan", kQNaN, false, true, false, false, false, false, false},
        {"signaling nan", kSNaN, true, true, false, false, false, false, false},
        {"+inf", kPosInf, false, false, true, false, false, false, false},
        {"-inf", kNegInf, false, false, true, false, false, false, false},
        {"+normal", kPosNormal, false, false, false, true, true, false, false},
        {"-normal", kNegNormal, false, false, false, true, true, false, false},
        {"+subnormal", kPosSubnormal, false, false, false, true, false, true, false},
        {"-subnormal", kNegSubnormal, false, false, false, true, false, true, false},
        {"+zero", kPosZero, false, false, false, true, false, false, true},
        {"-zero", kNegZero, false, false, false, true, false, false, true},
    };

    for (const auto &c : cases) {
        SCOPED_TRACE(c.what);
        EXPECT_EQ(evalFPClass("is_signaling_d", c.bits), c.signaling ? 1u : 0u);
        EXPECT_EQ(evalFPClass("is_nan_d", c.bits), c.nan ? 1u : 0u);
        EXPECT_EQ(evalFPClass("is_inf_d", c.bits), c.inf ? 1u : 0u);
        EXPECT_EQ(evalFPClass("is_finite_d", c.bits), c.finite ? 1u : 0u);
        EXPECT_EQ(evalFPClass("is_normal_d", c.bits), c.normal ? 1u : 0u);
        EXPECT_EQ(evalFPClass("is_subnormal_d", c.bits), c.subnormal ? 1u : 0u);
        EXPECT_EQ(evalFPClass("is_zero_d", c.bits), c.zero ? 1u : 0u);
    }
}

TEST(InterpreterTest, IsFPClassOnFloats) {
    // The expansion derives the exponent and mantissa widths from the type,
    // so the single precision variant needs its own check.
    EXPECT_EQ(evalFPIntrinsic("is_normal_f", {f32Bits(0x3F800000u)}), 1u); // 1.0f
    EXPECT_EQ(evalFPIntrinsic("is_normal_f", {f32Bits(0x00000001u)}), 0u); // smallest denormal
    EXPECT_EQ(evalFPIntrinsic("is_normal_f", {f32Bits(0x00000000u)}), 0u); // +0.0f
    EXPECT_EQ(evalFPIntrinsic("is_normal_f", {f32Bits(0x7F800000u)}), 0u); // +inf
    EXPECT_EQ(evalFPIntrinsic("is_normal_f", {f32Bits(0x7FC00000u)}), 0u); // nan
}

// ── llvm.fma ────────────────────────────────────────────────

TEST(InterpreterTest, FmaRoundsOnlyOnce) {
    // (1 + 2^-52)^2 - (1 + 2^-51) is exactly 2^-104. Rounding the product
    // first loses that term and yields zero, so the result tells the fused
    // form apart from a plain multiply followed by an add.
    EXPECT_EQ(evalFPIntrinsic("fma_d", {f64Bits(0x3FF0000000000001ULL), f64Bits(0x3FF0000000000001ULL),
                                        f64Bits(0xBFF0000000000002ULL)}),
              0x3970000000000000ULL); // 2^-104

    // (1 + 2^-23)^2 - (1 + 2^-22) = 2^-46 for the single precision variant.
    EXPECT_EQ(evalFPIntrinsic("fma_f", {f32Bits(0x3F800001u), f32Bits(0x3F800001u), f32Bits(0xBF800002u)}),
              0x28800000u); // 2^-46

    // 2.0 * 1.5 + 1.0 = 4.0, no rounding involved.
    EXPECT_EQ(evalFPIntrinsic("fma_d", {f64Bits(0x4000000000000000ULL), f64Bits(0x3FF8000000000000ULL),
                                        f64Bits(0x3FF0000000000000ULL)}),
              0x4010000000000000ULL);
}

// ── llvm.rint ───────────────────────────────────────────────

TEST(InterpreterTest, RintRoundsToNearestEven) {
    auto rint = [](uint64_t bits) { return evalFPIntrinsic("rint_d", {f64Bits(bits)}); };

    EXPECT_EQ(rint(0x4004000000000000ULL), 0x4000000000000000ULL); // 2.5 → 2.0, ties to even
    EXPECT_EQ(rint(0x400C000000000000ULL), 0x4010000000000000ULL); // 3.5 → 4.0, ties to even
    EXPECT_EQ(rint(0xC004000000000000ULL), 0xC000000000000000ULL); // -2.5 → -2.0
    EXPECT_EQ(rint(0x3FF6666666666666ULL), 0x3FF0000000000000ULL); // 1.4 → 1.0
    EXPECT_EQ(rint(0xBFE0000000000000ULL), 0x8000000000000000ULL); // -0.5 → -0.0, keeps the sign
}

// ── llvm.fmuladd ────────────────────────────────────────────

TEST(InterpreterTest, FMulAddIsUnfused) {
    // 2.0 * 3.0 + 4.0 = 10.0
    EXPECT_EQ(evalFPIntrinsic("muladd_d", {f64Bits(0x4000000000000000ULL), f64Bits(0x4008000000000000ULL),
                                           f64Bits(0x4010000000000000ULL)}),
              0x4024000000000000ULL);

    // Contraction is optional and the expansion does not fuse, so the input
    // that yields 2^-104 through llvm.fma cancels to zero here.
    EXPECT_EQ(evalFPIntrinsic("muladd_d", {f64Bits(0x3FF0000000000001ULL), f64Bits(0x3FF0000000000001ULL),
                                           f64Bits(0xBFF0000000000002ULL)}),
              0x0ULL);
}

// ── the fixture itself ──────────────────────────────────────

TEST(InterpreterTest, FPIntrinsicsAreCleanedUpAsExpected) {
    llvm::LLVMContext ctx;

    // Guard against a compiler that stops emitting the intrinsics: without
    // them in the bitcode the tests above would pass without proving anything.
    auto buf = llvm::MemoryBuffer::getFile(FPINTRINSICS_BC_PATH);
    ASSERT_TRUE(!!buf);
    auto raw = llvm::parseBitcodeFile(buf.get()->getMemBufferRef(), ctx);
    ASSERT_TRUE(!!raw);
    for (const char *name : {"llvm.is.fpclass.f64", "llvm.is.fpclass.f32", "llvm.fma.f64", "llvm.fma.f32",
                             "llvm.rint.f64", "llvm.fmuladd.f64"}) {
        EXPECT_NE(raw.get()->getFunction(name), nullptr) << name << " is missing from the fixture";
    }

    // After the prepare passes the expanded ones are gone, while the two the
    // Interpreter evaluates natively are still there.
    llvm::LLVMContext execCtx;
    TestInterpreter interpreter(execCtx, FPINTRINSICS_BC_PATH);
    auto *m = interpreter.getLLVMModule();

    for (const char *name : {"llvm.is.fpclass.f64", "llvm.is.fpclass.f32", "llvm.fmuladd.f64"}) {
        auto *fn = m->getFunction(name);
        EXPECT_TRUE(fn == nullptr || fn->use_empty()) << name << " should have been expanded";
    }

    for (const char *name : {"llvm.fma.f64", "llvm.rint.f64"}) {
        auto *fn = m->getFunction(name);
        ASSERT_NE(fn, nullptr) << name << " should have been left for the Interpreter";
        EXPECT_FALSE(fn->use_empty()) << name << " should have been left for the Interpreter";
    }
}

// ============================================================
// llvm.experimental.noalias.scope.decl
//
// Its only operand is metadata, which has no value to read at run time.
// Leaving the call in place used to abort the engine while interning the
// constants of the enclosing function.
// ============================================================

TEST(InterpreterTest, NoAliasScopeDeclDoesNotBreakThePreparePasses) {
    llvm::LLVMContext ctx;

    // The hints must be in the fixture, otherwise the test proves nothing.
    auto buf = llvm::MemoryBuffer::getFile(NOALIAS_BC_PATH);
    ASSERT_TRUE(!!buf);
    auto raw = llvm::parseBitcodeFile(buf.get()->getMemBufferRef(), ctx);
    ASSERT_TRUE(!!raw);
    ASSERT_NE(raw.get()->getFunction("llvm.experimental.noalias.scope.decl"), nullptr)
        << "the fixture no longer contains any aliasing hint";

    llvm::LLVMContext execCtx;
    TestInterpreter interpreter(execCtx, NOALIAS_BC_PATH);
    auto *m = interpreter.getLLVMModule();

    auto *hint = m->getFunction("llvm.experimental.noalias.scope.decl");
    EXPECT_TRUE(hint == nullptr || hint->use_empty()) << "the aliasing hints should have been stripped";

    llvm::Function *fn = m->getFunction("noalias_dot2");
    ASSERT_NE(fn, nullptr);

    double a[2] = {1.5, 2.5};
    double b[2] = {3.0, 4.0};

    auto state = interpreter.createState();
    state->symbolic().addExternalObject(a, sizeof(a), /*isReadOnly=*/true, /*isSharedConcrete=*/false);
    state->symbolic().addExternalObject(b, sizeof(b), /*isReadOnly=*/true, /*isSharedConcrete=*/false);

    unsigned ptrWidth = interpreter.getModule()->getDataLayout()->getPointerSizeInBits();
    auto result = interpreter.runFunction(
        *state, fn,
        {klee::ConstantExpr::create((uint64_t) a, ptrWidth), klee::ConstantExpr::create((uint64_t) b, ptrWidth)});

    ASSERT_NE(result.get(), nullptr);
    auto *ce = dyn_cast<klee::ConstantExpr>(result);
    ASSERT_NE(ce, nullptr);
    // 1.5 * 3.0 + 2.5 * 4.0 = 14.5
    EXPECT_EQ(ce->getZExtValue(), 0x402D000000000000ULL);
}

// ============================================================
// Metadata operands
//
// An intrinsic that the cleaner does not know about keeps its metadata
// operand. Such an operand carries no value, so it must be classified as
// invalid instead of being interned as a constant.
// ============================================================

TEST(InterpreterTest, MetadataOperandsAreNotInterned) {
    llvm::LLVMContext ctx;
    TestInterpreter interpreter(ctx);
    auto *mod = interpreter.getLLVMModule();

    // llvm.type.test(ptr, metadata) is not handled by IntrinsicCleaner, so it
    // reaches the constant table with its metadata operand intact.
    auto *hint = llvm::Intrinsic::getDeclaration(mod, llvm::Intrinsic::type_test);

    auto *i32Ty = llvm::Type::getInt32Ty(ctx);
    auto *fn = llvm::Function::Create(llvm::FunctionType::get(i32Ty, false), llvm::Function::ExternalLinkage,
                                      "with_metadata", mod);
    llvm::IRBuilder<> builder(llvm::BasicBlock::Create(ctx, "entry", fn));
    auto *call = builder.CreateCall(hint, {llvm::ConstantPointerNull::get(llvm::PointerType::getUnqual(ctx)),
                                           llvm::MetadataAsValue::get(ctx, llvm::MDString::get(ctx, "typeid"))});
    builder.CreateRet(llvm::ConstantInt::get(i32Ty, 42));

    auto *kf = interpreter.bindFunction(fn);
    ASSERT_NE(kf, nullptr);

    auto *ki = kf->getInstruction(call);
    ASSERT_NE(ki, nullptr);
    // operands[0] is the callee, then one entry per argument.
    EXPECT_EQ(ki->operands[2], -1) << "the metadata operand must not have a constant table entry";
}

// ============================================================
// memcpy, memmove and memset
//
// IntrinsicCleaner lowers the memory intrinsics to calls to these functions.
// They must work on the local variables of the interpreted code.
// ============================================================

/// Run a function from memfuncs.bc on concrete arguments.
static uint64_t evalMemFunction(const char *name, const std::vector<ref<Expr>> &args) {
    llvm::LLVMContext ctx;
    TestInterpreter interpreter(ctx, MEMFUNCS_BC_PATH);
    llvm::Function *fn = interpreter.getLLVMModule()->getFunction(name);
    assert(fn && "function not found in memfuncs.bc");
    auto s = interpreter.createState();
    auto r = interpreter.runFunction(*s, fn, args);
    return dyn_cast<klee::ConstantExpr>(r)->getZExtValue();
}

TEST(InterpreterTest, MemcpyBetweenLocals) {
    const uint64_t a = 0x1122334455667788ull, b = 0x99aabbccddeeff00ull;
    EXPECT_EQ(evalMemFunction("copy_local", {klee::ConstantExpr::create(a, 64), klee::ConstantExpr::create(b, 64)}),
              a + 3 * b + 5 * (a ^ b));
}

TEST(InterpreterTest, MemmoveOverlapping) {
    const uint64_t a = 0x1122334455667788ull;
    EXPECT_EQ(evalMemFunction("move_overlapping", {klee::ConstantExpr::create(a, 64)}), a);
}

TEST(InterpreterTest, MemsetUsesLowByte) {
    EXPECT_EQ(evalMemFunction("set_local", {klee::ConstantExpr::create(0x12345a7, 32)}), 0xa7a7a7a7a7ull);
}

// ============================================================
// Math library functions
//
// They take their arguments in floating-point registers, which the external
// dispatcher does not set.
// ============================================================

/// Run a function from mathfuncs.bc and return the raw bits of its result.
static uint64_t evalMathFunction(const char *name, const ref<Expr> &arg) {
    llvm::LLVMContext ctx;
    TestInterpreter interpreter(ctx, MATHFUNCS_BC_PATH);
    llvm::Function *fn = interpreter.getLLVMModule()->getFunction(name);
    assert(fn && "function not found in mathfuncs.bc");
    auto s = interpreter.createState();
    auto r = interpreter.runFunction(*s, fn, {arg});
    return dyn_cast<klee::ConstantExpr>(r)->getZExtValue();
}

TEST(InterpreterTest, MathFunctions) {
    const double x = 1.25;
    auto arg = klee::ConstantExpr::create(std::bit_cast<uint64_t>(x), 64);

    EXPECT_EQ(evalMathFunction("call_sqrtf", klee::ConstantExpr::create(std::bit_cast<uint32_t>(6.25f), 32)),
              std::bit_cast<uint32_t>(2.5f));
    EXPECT_EQ(evalMathFunction("call_sqrt", arg), std::bit_cast<uint64_t>(sqrt(x)));
    EXPECT_EQ(evalMathFunction("call_sin", arg), std::bit_cast<uint64_t>(sin(x)));
    EXPECT_EQ(evalMathFunction("call_cos", arg), std::bit_cast<uint64_t>(cos(x)));
    EXPECT_EQ(evalMathFunction("call_tan", arg), std::bit_cast<uint64_t>(tan(x)));
}

// ============================================================
// External functions with 128-bit return values
// ============================================================

/// Call native_add128() from interpreted code. Clang passes a 128-bit argument
/// as two i64, low half first.
///
/// \param returnsStruct whether the declaration returns {i64, i64} or i128
static APInt evalAdd128(bool returnsStruct, const APInt &a, const APInt &b) {
    llvm::LLVMContext ctx;
    TestInterpreter interpreter(ctx);
    llvm::sys::DynamicLibrary::AddSymbol("native_add128", (void *) native_add128);

    auto i64 = llvm::Type::getInt64Ty(ctx);
    llvm::Type *retTy = llvm::Type::getInt128Ty(ctx);
    if (returnsStruct) {
        retTy = llvm::StructType::get(i64, i64);
    }

    auto fnTy = llvm::FunctionType::get(retTy, {i64, i64, i64, i64}, false);
    auto module = interpreter.getLLVMModule();
    auto callee = llvm::Function::Create(fnTy, llvm::Function::ExternalLinkage, "native_add128", module);
    auto caller = llvm::Function::Create(fnTy, llvm::Function::ExternalLinkage, "caller", module);

    llvm::IRBuilder<> builder(llvm::BasicBlock::Create(ctx, "entry", caller));
    std::vector<llvm::Value *> args;
    for (auto &arg : caller->args()) {
        args.push_back(&arg);
    }
    builder.CreateRet(builder.CreateCall(callee, args));

    auto s = interpreter.createState();
    auto r = interpreter.runFunction(*s, caller,
                                     {klee::ConstantExpr::create(a.extractBitsAsZExtValue(64, 0), 64),
                                      klee::ConstantExpr::create(a.extractBitsAsZExtValue(64, 64), 64),
                                      klee::ConstantExpr::create(b.extractBitsAsZExtValue(64, 0), 64),
                                      klee::ConstantExpr::create(b.extractBitsAsZExtValue(64, 64), 64)});
    return dyn_cast<klee::ConstantExpr>(r)->getAPValue();
}

TEST(InterpreterTest, ExternalFunctionReturns128Bits) {
    // The sum of the low halves carries into the high half.
    const APInt a(128, {0xffffffffffffff00ull, 0x1122334455667788ull});
    const APInt b(128, {0x0000000000000123ull, 0x0102030405060708ull});

    EXPECT_EQ(evalAdd128(false, a, b), a + b);
    EXPECT_EQ(evalAdd128(true, a, b), a + b);
}

/// Checks that an instruction runs again when an exception interrupts its fork.
TEST(InterpreterTest, InterruptedForkRestartsInstruction) {
    llvm::LLVMContext ctx;
    TestInterpreter interpreter(ctx);
    auto i32 = llvm::Type::getInt32Ty(ctx);
    auto ptr = llvm::PointerType::getUnqual(ctx);

    auto fn = llvm::Function::Create(llvm::FunctionType::get(i32, {ptr}, false), llvm::Function::ExternalLinkage,
                                     "load", interpreter.getLLVMModule());
    llvm::IRBuilder<> builder(llvm::BasicBlock::Create(ctx, "entry", fn));
    builder.CreateRet(builder.CreateLoad(i32, fn->getArg(0)));

    auto state = interpreter.createState();
    uint32_t table[4] = {10, 11, 12, 13};
    state->symbolic().addExternalObject(table, sizeof(table), true);

    // The address is symbolic and is &table[2] for the current concrete inputs.
    auto offset = Array::create("offset", 8, nullptr, nullptr, "offset");
    state->symbolic().concolics()->add(offset, {8, 0, 0, 0, 0, 0, 0, 0});
    auto address = AddExpr::create(klee::ConstantExpr::create((uint64_t) table, Expr::Int64),
                                   ReadExpr::createTempRead(offset, Expr::Int64));

    interpreter.interruptNextFork();
    EXPECT_THROW(interpreter.runFunction(*state, fn, {address}), ForkInterrupted);
    EXPECT_EQ(interpreter.getForkCount(), 1u);
    EXPECT_EQ(state->m_llvm.pc->inst->getOpcode(), Instruction::Load);

    auto value = interpreter.runStack(*state);
    ASSERT_NE(value.get(), nullptr);
    EXPECT_EQ(state->symbolic().concolics()->evaluate(value), klee::ConstantExpr::create(12, Expr::Int32));
}

/// Checks that two states merge only if all their frames have the same callers.
TEST(InterpreterTest, DifferentCallersPreventMerge) {
    llvm::LLVMContext ctx;
    TestInterpreter interpreter(ctx);
    auto fnTy = llvm::FunctionType::get(llvm::Type::getVoidTy(ctx), false);
    auto module = interpreter.getLLVMModule();

    auto callee = llvm::Function::Create(fnTy, llvm::Function::ExternalLinkage, "callee", module);
    llvm::ReturnInst::Create(ctx, llvm::BasicBlock::Create(ctx, "entry", callee));

    auto caller = llvm::Function::Create(fnTy, llvm::Function::ExternalLinkage, "caller", module);
    llvm::IRBuilder<> builder(llvm::BasicBlock::Create(ctx, "entry", caller));
    builder.CreateCall(callee);
    builder.CreateCall(callee);
    builder.CreateRetVoid();

    KInstIterator call = interpreter.bindFunction(caller)->getInstructions();
    auto calleeKf = interpreter.bindFunction(callee);
    auto createState = [&](KInstIterator callSite) {
        auto state = interpreter.createState();
        state->m_llvm.pushFrame(callSite, calleeKf);
        state->m_llvm.pc = calleeKf->getInstructions();
        return state;
    };

    auto a = createState(call);
    auto b = createState(call);
    auto c = createState(++call);
    EXPECT_TRUE(a->m_llvm.mergeable(b->m_llvm));
    EXPECT_FALSE(a->m_llvm.mergeable(c->m_llvm));
}

/// Copies a state that is in the middle of a function with a caller and local
/// variables, and checks that the two states do not affect each other.
TEST(InterpreterTest, CopiedStateRunsIndependently) {
    llvm::LLVMContext ctx;
    TestInterpreter interpreter(ctx);
    auto i32 = llvm::Type::getInt32Ty(ctx);
    auto ptr = llvm::PointerType::getUnqual(ctx);
    auto module = interpreter.getLLVMModule();

    // Loads the value at the address given by the first argument, stores it in a local
    // variable and returns the content of the variable.
    auto callee = llvm::Function::Create(llvm::FunctionType::get(i32, {ptr}, false), llvm::Function::ExternalLinkage,
                                         "callee", module);
    llvm::IRBuilder<> builder(llvm::BasicBlock::Create(ctx, "entry", callee));
    auto slot = builder.CreateAlloca(i32);
    builder.CreateStore(builder.CreateLoad(i32, callee->getArg(0)), slot);
    builder.CreateRet(builder.CreateLoad(i32, slot));

    // Returns the sum of the result of the callee and of a local variable.
    auto caller = llvm::Function::Create(llvm::FunctionType::get(i32, {ptr, i32}, false),
                                         llvm::Function::ExternalLinkage, "caller", module);
    builder.SetInsertPoint(llvm::BasicBlock::Create(ctx, "entry", caller));
    slot = builder.CreateAlloca(i32);
    builder.CreateStore(caller->getArg(1), slot);
    auto result = builder.CreateCall(callee, {caller->getArg(0)});
    builder.CreateRet(builder.CreateAdd(result, builder.CreateLoad(i32, slot)));

    interpreter.bindFunction(callee);
    auto state = interpreter.createState();
    uint32_t table[4] = {10, 11, 12, 13};
    state->symbolic().addExternalObject(table, sizeof(table), true);

    auto offset = Array::create("offset", 8, nullptr, nullptr, "offset");
    state->symbolic().concolics()->add(offset, {8, 0, 0, 0, 0, 0, 0, 0});
    auto address = AddExpr::create(klee::ConstantExpr::create((uint64_t) table, Expr::Int64),
                                   ReadExpr::createTempRead(offset, Expr::Int64));

    // Stop at the load in the callee.
    interpreter.interruptNextFork();
    EXPECT_THROW(interpreter.runFunction(*state, caller, {address, klee::ConstantExpr::create(100, Expr::Int32)}),
                 ForkInterrupted);
    ASSERT_EQ(state->m_llvm.stack.size(), 2u);

    auto copy = TestExecutionStatePtr(new TestExecutionState(*state));
    auto destroyed = TestExecutionStatePtr(new TestExecutionState(*state));
    EXPECT_EQ(&copy->interpreters().top(), &copy->m_llvm);

    // Destroying a state in the middle of a function does not affect the others.
    destroyed = nullptr;

    auto expected = klee::ConstantExpr::create(112, Expr::Int32);
    auto value = interpreter.runStack(*copy);
    EXPECT_EQ(copy->symbolic().concolics()->evaluate(value), expected);
    EXPECT_TRUE(copy->interpreters().empty());
    EXPECT_TRUE(copy->m_llvm.stack.empty());

    EXPECT_FALSE(state->interpreters().empty());
    ASSERT_EQ(state->m_llvm.stack.size(), 2u);
    EXPECT_EQ(state->m_llvm.pc->inst->getOpcode(), Instruction::Load);

    value = interpreter.runStack(*state);
    EXPECT_EQ(state->symbolic().concolics()->evaluate(value), expected);
}

/// Checks that an interpreter receives the result of the LLVM function that it calls,
/// also in a state that is copied while the function runs.
TEST(InterpreterTest, InterpreterCallsLLVMFunction) {
    llvm::LLVMContext ctx;
    TestInterpreter interpreter(ctx);
    ExternalDispatcher dispatcher;
    CallerInterpreter callerInterpreter(interpreter, dispatcher, interpreter);
    auto i32 = llvm::Type::getInt32Ty(ctx);
    auto ptr = llvm::PointerType::getUnqual(ctx);

    auto fn = llvm::Function::Create(llvm::FunctionType::get(i32, {ptr}, false), llvm::Function::ExternalLinkage,
                                     "load", interpreter.getLLVMModule());
    llvm::IRBuilder<> builder(llvm::BasicBlock::Create(ctx, "entry", fn));
    builder.CreateRet(builder.CreateLoad(i32, fn->getArg(0)));

    auto state = interpreter.createState(&callerInterpreter);
    uint32_t table[4] = {10, 11, 12, 13};
    state->symbolic().addExternalObject(table, sizeof(table), true);

    auto offset = Array::create("offset", 8, nullptr, nullptr, "offset");
    state->symbolic().concolics()->add(offset, {8, 0, 0, 0, 0, 0, 0, 0});

    state->m_caller.function = fn;
    state->m_caller.argument = AddExpr::create(klee::ConstantExpr::create((uint64_t) table, Expr::Int64),
                                               ReadExpr::createTempRead(offset, Expr::Int64));
    state->interpreters().push(state->m_caller);

    // Stop at the load, when both interpreters are active.
    interpreter.interruptNextFork();
    EXPECT_THROW(interpreter.runStack(*state), ForkInterrupted);
    EXPECT_EQ(&state->interpreters().top(), &state->m_llvm);

    auto copy = TestExecutionStatePtr(new TestExecutionState(*state));
    EXPECT_EQ(&copy->interpreters().top(), &copy->m_llvm);

    for (auto &s : {copy, state}) {
        EXPECT_FALSE(s->interpreters().empty());
        auto value = interpreter.runStack(*s);
        ASSERT_NE(value.get(), nullptr);
        EXPECT_EQ(s->symbolic().concolics()->evaluate(value), klee::ConstantExpr::create(1012, Expr::Int32));
        EXPECT_TRUE(s->interpreters().empty());
    }
}

/// Two states that run the same code with different arguments. The input is less than 10
/// in the first one.
class InterpreterMergeTest : public ::testing::Test {
protected:
    llvm::LLVMContext m_ctx;
    TestInterpreter m_interpreter{m_ctx};
    ExternalDispatcher m_dispatcher;
    CallerInterpreter m_callerInterpreter{m_interpreter, m_dispatcher, m_interpreter};
    llvm::Type *m_i32 = llvm::Type::getInt32Ty(m_ctx);

    ArrayPtr m_input = Array::create("input", 4, nullptr, nullptr, "input");
    ref<Expr> m_inA = UltExpr::create(ReadExpr::createTempRead(m_input, Expr::Int32), constant(10));

    TestExecutionStatePtr m_a = m_interpreter.createState(&m_callerInterpreter);
    TestExecutionStatePtr m_b = m_interpreter.createState(&m_callerInterpreter);

    static ref<Expr> constant(uint32_t value) {
        return klee::ConstantExpr::create(value, Expr::Int32);
    }

    /// Creates an empty function that takes and returns a 32-bit integer.
    llvm::Function *createFunction(const char *name, llvm::IRBuilder<> &builder) {
        auto fn = llvm::Function::Create(llvm::FunctionType::get(m_i32, {m_i32}, false),
                                         llvm::Function::ExternalLinkage, name, m_interpreter.getLLVMModule());
        builder.SetInsertPoint(llvm::BasicBlock::Create(m_ctx, "entry", fn));
        return fn;
    }

    /// Lets the caller interpreter call the function, and stops before the first
    /// instruction of the function.
    void callFunction(TestExecutionState &state, llvm::Function *fn, uint32_t argument) {
        state.m_caller.function = fn;
        state.m_caller.argument = constant(argument);
        state.interpreters().push(state.m_caller);
        m_callerInterpreter.run(state);
        ASSERT_EQ(&state.interpreters().top(), &state.m_llvm);
    }

    /// Returns the value of the expression for the given input.
    ref<Expr> evaluate(const ref<Expr> &e, uint8_t input) {
        auto concolics = Assignment::create(true);
        concolics->add(m_input, {input, 0, 0, 0});
        return concolics->evaluate(e);
    }
};

/// Merges two states in which an interpreter waits for the result of an LLVM function.
TEST_F(InterpreterMergeTest, MergeCombinesAllActiveInterpreters) {
    llvm::IRBuilder<> builder(m_ctx);
    auto fn = createFunction("increment", builder);
    builder.CreateRet(builder.CreateAdd(fn->getArg(0), builder.getInt32(1)));

    callFunction(*m_a, fn, 100);
    callFunction(*m_b, fn, 200);

    ASSERT_TRUE(m_a->interpreters().mergeable(m_b->interpreters()));
    m_a->interpreters().merge(m_b->interpreters(), m_inA);

    EXPECT_EQ(evaluate(m_a->m_caller.argument, 5), constant(100));
    EXPECT_EQ(evaluate(m_a->m_caller.argument, 20), constant(200));

    auto value = m_interpreter.runStack(*m_a);
    EXPECT_EQ(evaluate(value, 5), constant(1101));
    EXPECT_EQ(evaluate(value, 20), constant(1201));

    // The merge does not modify the other state.
    EXPECT_EQ(m_interpreter.runStack(*m_b), constant(1201));
}

/// Merges two states that are in a nested LLVM function. The merge must combine the
/// registers of all the frames, and skip those that have no value yet.
TEST_F(InterpreterMergeTest, MergeCombinesAllLLVMFrames) {
    llvm::IRBuilder<> builder(m_ctx);
    auto inner = createFunction("inner", builder);
    builder.CreateRet(builder.CreateAdd(inner->getArg(0), builder.getInt32(1)));

    // Returns inner(2 * x) + x.
    auto outer = createFunction("outer", builder);
    auto result = builder.CreateCall(inner, {builder.CreateMul(outer->getArg(0), builder.getInt32(2))});
    builder.CreateRet(builder.CreateAdd(result, outer->getArg(0)));

    KInstIterator multiply = m_interpreter.bindFunction(outer)->getInstructions();
    KInstIterator call = multiply;
    ++call;
    auto innerKf = m_interpreter.bindFunction(inner);

    auto enterInner = [&](TestExecutionState &state, uint32_t argument) {
        m_interpreter.pushFunction(state, state.m_llvm, outer, {constant(argument)});
        state.m_llvm.bindLocal(multiply, constant(2 * argument));
        state.m_llvm.pushFrame(call, innerKf);
        state.m_llvm.bindArgument(innerKf, 0, constant(2 * argument));
        state.m_llvm.pc = innerKf->getInstructions();
    };
    enterInner(*m_a, 100);
    enterInner(*m_b, 200);

    ASSERT_TRUE(m_a->m_llvm.mergeable(m_b->m_llvm));
    m_a->m_llvm.merge(m_b->m_llvm, m_inA);
    ASSERT_EQ(m_a->m_llvm.stack.size(), 2u);

    auto value = m_interpreter.runStack(*m_a);
    EXPECT_EQ(evaluate(value, 5), constant(301));
    EXPECT_EQ(evaluate(value, 20), constant(601));
    EXPECT_EQ(m_interpreter.runStack(*m_b), constant(601));
}

TEST_F(InterpreterMergeTest, DifferentStacksPreventMerge) {
    llvm::IRBuilder<> builder(m_ctx);
    auto first = createFunction("first", builder);
    builder.CreateRet(first->getArg(0));
    auto second = createFunction("second", builder);
    builder.CreateRet(second->getArg(0));

    auto &a = m_a->interpreters();
    auto &b = m_b->interpreters();
    EXPECT_TRUE(a.mergeable(b));

    callFunction(*m_a, first, 1);
    EXPECT_FALSE(a.mergeable(b));
    EXPECT_FALSE(b.mergeable(a));

    // The LLVM interpreter is active in both, but only one has a caller.
    m_interpreter.pushFunction(*m_b, m_b->m_llvm, first, {constant(1)});
    EXPECT_FALSE(a.mergeable(b));

    b.clear();
    callFunction(*m_b, second, 1);
    EXPECT_FALSE(a.mergeable(b));

    b.clear();
    callFunction(*m_b, first, 2);
    EXPECT_TRUE(a.mergeable(b));

    // All the interpreters must be mergeable, not only the top.
    m_b->m_caller.function = second;
    EXPECT_FALSE(a.mergeable(b));
}

/// Checks that clear() drops what all the interpreters were running.
TEST_F(InterpreterMergeTest, ClearResetsAllInterpreters) {
    llvm::IRBuilder<> builder(m_ctx);
    auto fn = createFunction("identity", builder);
    builder.CreateRet(fn->getArg(0));
    callFunction(*m_a, fn, 1);

    auto local = ObjectState::allocate(0, 4, false);
    auto address = local->getKey().address;
    m_a->m_llvm.bindAlloca(local);
    ASSERT_NE(m_a->symbolic().addressSpace().findObject(address).get(), nullptr);

    auto &stack = m_a->interpreters();
    stack.clear();
    EXPECT_TRUE(stack.empty());
    EXPECT_TRUE(m_a->m_llvm.stack.empty());
    EXPECT_FALSE(m_a->m_llvm.pc);
    EXPECT_EQ(m_a->m_caller.function, nullptr);
    EXPECT_FALSE(m_a->m_caller.called);
    EXPECT_EQ(m_a->symbolic().addressSpace().findObject(address).get(), nullptr);
    EXPECT_EQ(stack.takeResult().get(), nullptr);

    // The state can run code again.
    callFunction(*m_a, fn, 7);
    EXPECT_EQ(m_interpreter.runStack(*m_a), constant(1007));
}

/// Clang declares a 128-bit argument as one i128 on AArch64. The callee must get
/// both halves, and the arguments that follow must stay in place.
TEST(InterpreterTest, ExternalFunctionTakes128Bits) {
    llvm::LLVMContext ctx;
    TestInterpreter interpreter(ctx);
    llvm::sys::DynamicLibrary::AddSymbol("native_mix128", (void *) native_mix128);

    auto i32 = llvm::Type::getInt32Ty(ctx);
    auto i64 = llvm::Type::getInt64Ty(ctx);
    auto i128 = llvm::Type::getInt128Ty(ctx);
    auto fnTy = llvm::FunctionType::get(i64, {i64, i64, i128, i64, i32}, false);
    auto module = interpreter.getLLVMModule();
    auto callee = llvm::Function::Create(fnTy, llvm::Function::ExternalLinkage, "native_mix128", module);
    auto caller = llvm::Function::Create(fnTy, llvm::Function::ExternalLinkage, "caller", module);

    llvm::IRBuilder<> builder(llvm::BasicBlock::Create(ctx, "entry", caller));
    std::vector<llvm::Value *> args;
    for (auto &arg : caller->args()) {
        args.push_back(&arg);
    }
    builder.CreateRet(builder.CreateCall(callee, args));

    const uint64_t low = 0x1122334455667788ull;
    const uint64_t high = 0x99aabbccddeeff00ull;
    auto s = interpreter.createState();
    auto r = interpreter.runFunction(*s, caller,
                                     {klee::ConstantExpr::create(1, 64), klee::ConstantExpr::create(2, 64),
                                      klee::ConstantExpr::alloc(APInt(128, {low, high})),
                                      klee::ConstantExpr::create(3, 64), klee::ConstantExpr::create(4, 32)});
    EXPECT_EQ(dyn_cast<klee::ConstantExpr>(r)->getZExtValue(),
              native_mix128(1, 2, ((unsigned __int128) high << 64) | low, 3, 4));
}

// ============================================================
// Byte swaps
// ============================================================

TEST(InterpreterTest, ByteSwap) {
    const APInt value(128, {0x1122334455667788ull, 0x99aabbccddeeff00ull});

    for (unsigned width : {16, 32, 64, 128}) {
        llvm::LLVMContext ctx;
        TestInterpreter interpreter(ctx);

        auto type = llvm::Type::getIntNTy(ctx, width);
        auto fnTy = llvm::FunctionType::get(type, {type}, false);
        auto fn = llvm::Function::Create(fnTy, llvm::Function::ExternalLinkage, "swap", interpreter.getLLVMModule());

        llvm::IRBuilder<> builder(llvm::BasicBlock::Create(ctx, "entry", fn));
        builder.CreateRet(builder.CreateUnaryIntrinsic(llvm::Intrinsic::bswap, fn->getArg(0)));

        const APInt arg = value.trunc(width);
        auto s = interpreter.createState();
        auto r = interpreter.runFunction(*s, fn, {klee::ConstantExpr::alloc(arg)});
        EXPECT_EQ(dyn_cast<klee::ConstantExpr>(r)->getAPValue(), arg.byteSwap()) << "width " << width;
    }
}

// ============================================================
// Freeze
// ============================================================

TEST(InterpreterTest, FreezeReturnsItsOperand) {
    llvm::LLVMContext ctx;
    TestInterpreter interpreter(ctx);

    auto i64 = llvm::Type::getInt64Ty(ctx);
    auto fnTy = llvm::FunctionType::get(i64, {i64}, false);
    auto fn = llvm::Function::Create(fnTy, llvm::Function::ExternalLinkage, "freeze", interpreter.getLLVMModule());

    llvm::IRBuilder<> builder(llvm::BasicBlock::Create(ctx, "entry", fn));
    builder.CreateRet(builder.CreateFreeze(fn->getArg(0)));

    auto s = interpreter.createState();
    auto r = interpreter.runFunction(*s, fn, {klee::ConstantExpr::create(0x1122334455667788ull, 64)});
    EXPECT_EQ(dyn_cast<klee::ConstantExpr>(r)->getZExtValue(), 0x1122334455667788ull);
}

} // namespace
