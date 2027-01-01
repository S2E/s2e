//===-- ExecutionState.h ----------------------------------------*- C++ -*-===//
//
//                     The KLEE Symbolic Virtual Machine
//
// This file is distributed under the University of Illinois Open Source
// License. See LICENSE.TXT for details.
//
//===----------------------------------------------------------------------===//

#ifndef KLEE_STATE_EXECUTIONSTATE_H
#define KLEE_STATE_EXECUTIONSTATE_H

#include "klee/Interpreter/InterpreterStack.h"
#include "klee/State/SymbolicState.h"

#include <boost/intrusive_ptr.hpp>

#include <atomic>

namespace klee {

class ExecutionState;
using ExecutionStatePtr = boost::intrusive_ptr<ExecutionState>;

/// The complete state of one path, as the searchers and the interpreters see it.
class ExecutionState {
    std::atomic<unsigned> m_refCount = 0;

public:
    ExecutionState() = default;
    ExecutionState(const ExecutionState &) = delete;
    ExecutionState &operator=(const ExecutionState &) = delete;
    virtual ~ExecutionState() = default;

    /// Returns the data that does not depend on the kind of code that the path runs.
    virtual SymbolicState &symbolic() = 0;
    virtual const SymbolicState &symbolic() const = 0;

    /// Returns the interpreters that are running code in this path.
    virtual InterpreterStack &interpreters() = 0;
    virtual const InterpreterStack &interpreters() const = 0;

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
