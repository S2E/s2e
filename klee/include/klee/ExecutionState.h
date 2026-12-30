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

#include "klee/Constraints.h"
#include "klee/Expr.h"

#include "klee/AddressSpace.h"
#include "klee/Internal/Module/Cell.h"
#include "klee/Internal/Module/KInstIterator.h"
#include "klee/Internal/Module/KModule.h"

#include "klee/BitfieldSimplifier.h"
#include "klee/Solver.h"
#include "klee/util/Assignment.h"
#include "IAddressSpaceListener.h"

#include "LLVMInterpreterState.h"

#include <boost/intrusive_ptr.hpp>

#include <map>
#include <set>
#include <unordered_set>
#include <vector>

namespace klee {
class Array;
struct Cell;
struct KInstruction;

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
        : m_symbolic(state.m_symbolic, *this, *this), forkDisabled(state.forkDisabled), llvm(state.llvm, m_symbolic) {
    }

public:
    /// Disables forking, set by user code.
    bool forkDisabled = false;
    LLVMInterpreterState llvm;

    ExecutionState(KFunction *kf);

    virtual ~ExecutionState();

    SymbolicState &symbolic() {
        return m_symbolic;
    }

    const SymbolicState &symbolic() const {
        return m_symbolic;
    }

    // Fired whenever an object becomes all concrete or gets at least one symbolic byte.
    // Only fired in the context of a memory operation (load/store)
    void addressSpaceSymbolicStatusChange(const ObjectStatePtr &object, bool becameConcrete) override;

    virtual ExecutionStatePtr clone();

    virtual bool merge(const ExecutionState &b);

    void bindObject(const ObjectStatePtr &os, bool isLocal);

    /// Allocate and bind a new object in a particular state. NOTE: This
    /// function may fork.
    ///
    /// \param isLocal Flag to indicate if the object should be
    /// automatically deallocated on function return (this also makes it
    /// illegal to free directly).
    ///
    /// \param target Value at which to bind the base address of the new
    /// object.
    void executeAlloc(ref<Expr> size, bool isLocal, KInstruction *target);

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
