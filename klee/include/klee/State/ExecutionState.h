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
