//===-- ExecutionState.h ----------------------------------------*- C++ -*-===//
//
//                     The KLEE Symbolic Virtual Machine
//
// This file is distributed under the University of Illinois Open Source
// License. See LICENSE.TXT for details.
//
//===----------------------------------------------------------------------===//

#ifndef KLEE_EXECUTIONSTATE_H
#define KLEE_EXECUTIONSTATE_H

#include "klee/IAddressSpaceListener.h"
#include "klee/LLVMInterpreterState.h"
#include "klee/SymbolicState.h"

#include <boost/intrusive_ptr.hpp>

#include <atomic>
#include <string>
#include <vector>

namespace klee {
llvm::raw_ostream &operator<<(llvm::raw_ostream &os, const MemoryMap &mm);

class ExecutionState;
using ExecutionStatePtr = boost::intrusive_ptr<ExecutionState>;

class ExecutionState : public IAddressSpaceListener, private IConcretizationListener {
    std::atomic<unsigned> m_refCount = 0;

    /// Must be declared before llvm, which refers to it.
    SymbolicState m_symbolic;

    /// Prints a warning with the current LLVM instruction.
    void onConcretize(const ref<Expr> &e, const ref<ConstantExpr> &value, const std::string &reason) override;

protected:
    void addressSpaceChange(const klee::ObjectKey &key, const ObjectStateConstPtr &oldState,
                            const ObjectStatePtr &newState) override;

    void addressSpaceObjectSplit(const ObjectStateConstPtr &oldObject,
                                 const std::vector<ObjectStatePtr> &newObjects) override;

    ExecutionState(const ExecutionState &state)
        : m_symbolic(state.m_symbolic, *this, *this), forkDisabled(state.forkDisabled), llvm(state.llvm, m_symbolic),
          m_interpreters(state.m_interpreters, {&llvm}) {
    }

public:
    /// Disables forking, set by user code.
    bool forkDisabled = false;
    LLVMInterpreterState llvm;

private:
    /// Must be declared after llvm, which it refers to.
    InterpreterStack m_interpreters;

public:
    /// @param executor the interpreter that runs LLVM code
    explicit ExecutionState(Executor &executor);

    virtual ~ExecutionState();

    SymbolicState &symbolic() {
        return m_symbolic;
    }

    const SymbolicState &symbolic() const {
        return m_symbolic;
    }

    InterpreterStack &interpreters() {
        return m_interpreters;
    }

    const InterpreterStack &interpreters() const {
        return m_interpreters;
    }

    // Fired whenever an object becomes all concrete or gets at least one symbolic byte.
    // Only fired in the context of a memory operation (load/store)
    void addressSpaceSymbolicStatusChange(const ObjectStatePtr &object, bool becameConcrete) override;

    virtual ExecutionStatePtr clone();

    friend void intrusive_ptr_add_ref(ExecutionState *ptr);
    friend void intrusive_ptr_release(ExecutionState *ptr);
};

inline void intrusive_ptr_add_ref(ExecutionState *ptr) {
    ++ptr->m_refCount;
}

inline void intrusive_ptr_release(ExecutionState *ptr) {
    if (--ptr->m_refCount == 0) {
        delete ptr;
    }
}

using StateSet = std::unordered_set<ExecutionStatePtr>;

} // namespace klee

#endif
