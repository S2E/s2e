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
/// The forks that all the interpreters share.

#include "klee/Interpreter/Interpreter.h"

namespace klee {

StatePair Interpreter::forkAndRestart(ExecutionState &state, const ref<Expr> &condition) {
    auto restartNewState = [](ExecutionStatePtr state, const StatePair &sp) {
        assert(sp.first == state);
        if (sp.second) {
            sp.second->interpreters().top().restartInstruction();
        }
    };

    try {
        return m_forker.fork(state, condition, false, restartNewState);
    } catch (...) {
        state.interpreters().top().restartInstruction();
        throw;
    }
}

ref<ConstantExpr> Interpreter::forkAndConcretize(ExecutionState &state, ref<Expr> value) {
    ref<Expr> unique = state.symbolic().toUnique(value);
    if (auto ce = dyn_cast<ConstantExpr>(unique)) {
        return ce;
    }

    ref<ConstantExpr> concreteValue = dyn_cast<ConstantExpr>(state.symbolic().concolics()->evaluate(unique));
    assert(concreteValue && "Could not evaluate the expression");

    forkAndRestart(state, EqExpr::create(concreteValue, unique));
    return concreteValue;
}

} // namespace klee
