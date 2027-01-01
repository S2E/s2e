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
