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
/// The base class of the interpreters.

#ifndef KLEE_INTERPRETER_INTERPRETER_H
#define KLEE_INTERPRETER_INTERPRETER_H

#include "klee/Interpreter/IStateForker.h"

namespace klee {

class ExternalDispatcher;

/// Runs one kind of code. An interpreter has no data about a path. Everything that a fork
/// must copy is in the state, so one interpreter serves all states.
class Interpreter {
protected:
    IStateForker &m_forker;

    /// Calls native functions.
    ExternalDispatcher &m_externalDispatcher;

public:
    Interpreter(IStateForker &forker, ExternalDispatcher &dispatcher)
        : m_forker(forker), m_externalDispatcher(dispatcher) {
    }

    Interpreter(const Interpreter &) = delete;
    virtual ~Interpreter() = default;

    /// Runs the top of the stack, which must belong to this interpreter. Returns when the
    /// code has finished or when it has pushed another interpreter.
    virtual void run(ExecutionState &state) = 0;

    /// Forks on the condition. The new state executes the current instruction again.
    ///
    /// If the fork throws an exception, the given state also executes the instruction
    /// again when it continues, because the exception interrupted the instruction. The
    /// caller must not have changed anything yet.
    StatePair forkAndRestart(ExecutionState &state, const ref<Expr> &condition);

    /// Returns a concrete value for the expression in this state. If other values are
    /// possible, forks a state that executes the current instruction again with them.
    /// The instruction must not have changed anything yet.
    ref<ConstantExpr> forkAndConcretize(ExecutionState &state, ref<Expr> value);
};

} // namespace klee

#endif // KLEE_INTERPRETER_INTERPRETER_H
