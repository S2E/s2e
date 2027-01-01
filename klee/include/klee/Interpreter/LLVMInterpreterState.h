///
/// Copyright (C) 2010-2016, Dependable Systems Laboratory, EPFL
/// Copyright (C) 2014-2016, Cyberhaven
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

#ifndef KLEE_INTERPRETER_LLVMINTERPRETERSTATE_H
#define KLEE_INTERPRETER_LLVMINTERPRETERSTATE_H

#include "klee/Module/Cell.h"
#include "klee/Module/KInstIterator.h"
#include "klee/Module/KInstruction.h"
#include "klee/Module/KModule.h"
#include "klee/Stats/CoreStats.h"

#include "klee/Interpreter/InterpreterStack.h"
#include "klee/Memory/AddressSpace.h"
#include "klee/State/SymbolicState.h"

namespace klee {

class LLVMInterpreter;

struct StackFrame {
    KInstIterator caller;
    KFunction *kf;

    llvm::SmallVector<ObjectKey, 16> allocas;
    llvm::SmallVector<Cell, 16> locals;

    // For vararg functions: arguments not passed via parameter are
    // stored (packed tightly) in a local (alloca) memory object. This
    // is setup to match the way the front-end generates vaarg code (it
    // does not pass vaarg through as expected). VACopy is lowered inside
    // of intrinsic lowering.
    std::vector<ObjectKey> varargs;

    StackFrame(KInstIterator _caller, KFunction *_kf) : caller(_caller), kf(_kf), varargs(0) {
        locals.resize(kf->getNumRegisters());
    }
};

using stack_ty = llvm::SmallVector<StackFrame, 16>;

/// The position and the frames of the LLVM code that a path runs. There are none while
/// the path runs no LLVM code.
class LLVMInterpreterState : public IInterpreterState {
    /// The state that the LLVM code runs on.
    SymbolicState &m_symbolic;

    LLVMInterpreter &m_interpreter;

public:
    /// @param symbolic the state that the LLVM code runs on
    /// @param interpreter the interpreter that runs the LLVM code
    LLVMInterpreterState(SymbolicState &symbolic, LLVMInterpreter &interpreter)
        : m_symbolic(symbolic), m_interpreter(interpreter) {
    }

    /// The copy would run on the symbolic state of the original.
    LLVMInterpreterState(const LLVMInterpreterState &) = delete;

    /// Copies the position and the frames. The copy runs on the given symbolic state.
    LLVMInterpreterState(const LLVMInterpreterState &o, SymbolicState &symbolic);

    // pc - pointer to current instruction stream
    // Both are null while there are no frames.
    KInstIterator pc = nullptr, prevPC = nullptr;
    stack_ty stack;
    unsigned incomingBBIndex = 0;

    Cell &getArgumentCell(KFunction *kf, unsigned index);
    Cell &getDestCell(KInstruction *target);
    void stepInstruction();
    void transferToBasicBlock(llvm::BasicBlock *dst, llvm::BasicBlock *src);
    void pushFrame(KInstIterator caller, KFunction *kf);
    void popFrame();
    void bindLocal(KInstruction *target, ref<Expr> value);
    void bindArgument(KFunction *kf, unsigned index, ref<Expr> value);

    /// Adds an object to the address space until the current function returns.
    void bindAlloca(const ObjectStatePtr &os);

    /// Allocates an object.
    ///
    /// @param size the size in bytes, which must have only one possible value
    /// @param isLocal whether the object is freed when the current function returns
    /// @param target the instruction that receives the address of the object
    void executeAlloc(ref<Expr> size, bool isLocal, KInstruction *target);

    Interpreter &interpreter() const override;

    /// Must not be called, because LLVM code does not run other interpreters.
    void setResult(const ref<Expr> &result) override;

    void restartInstruction() override {
        pc = prevPC;
    }

    void reset() override;
    void printInstruction(llvm::raw_ostream &os) const override;
    void printStack(llvm::raw_ostream &os) const override;
    bool mergeable(const IInterpreterState &b) const override;
    void merge(const IInterpreterState &b, const ref<Expr> &inA) override;
};

} // namespace klee

#endif
