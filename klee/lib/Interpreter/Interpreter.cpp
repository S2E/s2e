//===-- Interpreter.cpp ------------------------------------------------------===//
//
//                     The KLEE Symbolic Virtual Machine
//
// This file is distributed under the University of Illinois Open Source
// License. See LICENSE.TXT for details.
//
//===----------------------------------------------------------------------===//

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
