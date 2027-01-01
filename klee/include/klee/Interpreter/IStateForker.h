//===-- IStateForker.h ------------------------------------------*- C++ -*-===//
//
//                     The KLEE Symbolic Virtual Machine
//
// This file is distributed under the University of Illinois Open Source
// License. See LICENSE.TXT for details.
//
//===----------------------------------------------------------------------===//

/// @file
/// The interface through which the interpreters fork states.

#ifndef KLEE_INTERPRETER_ISTATEFORKER_H
#define KLEE_INTERPRETER_ISTATEFORKER_H

#include "klee/Expr.h"
#include "klee/State/ExecutionState.h"

#include <functional>
#include <utility>

namespace klee {

/// The states in which the condition of a fork holds and does not hold, in this order.
/// One of them may be null.
using StatePair = std::pair<ExecutionStatePtr, ExecutionStatePtr>;

/// Receives the state that forked and the result of the fork.
using ForkCallback = std::function<void(ExecutionStatePtr, const StatePair &)>;

/// What an interpreter needs from the owner of the states.
class IStateForker {
public:
    virtual ~IStateForker() = default;

    /// Forks the state on the condition.
    ///
    /// @param state the state to fork. It is one of the returned states.
    /// @param condition the condition of the fork
    /// @param keepConditionTrueInCurrentState makes sure that the condition holds in
    /// the given state. This is useful to fork one state with several different values.
    /// It recomputes the concolic values of the state if necessary, so do not use it
    /// for a seed state.
    /// @param onBeforeNotify is called before plugins are notified, in order to set the
    /// position at which the states continue
    virtual StatePair fork(ExecutionState &state, const ref<Expr> &condition, bool keepConditionTrueInCurrentState,
                           ForkCallback onBeforeNotify) = 0;
};

} // namespace klee

#endif // KLEE_INTERPRETER_ISTATEFORKER_H
