//===-- Interpreter.h ----------------------------------------------*- C++ -*-===//
//
//                     The KLEE Symbolic Virtual Machine
//
// This file is distributed under the University of Illinois Open Source
// License. See LICENSE.TXT for details.
//
//===----------------------------------------------------------------------===//

/// @file
/// The base class of the interpreters.

#ifndef KLEE_INTERPRETER_INTERPRETER_H
#define KLEE_INTERPRETER_INTERPRETER_H

#include "klee/Interpreter/IStateForker.h"

#include <stdexcept>
#include <string>

namespace klee {

class ExternalDispatcher;

/// Thrown when an interpreter cannot continue the execution of a state.
class InterpreterException : public std::runtime_error {
public:
    explicit InterpreterException(const std::string &msg) : std::runtime_error(msg) {
    }
};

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
