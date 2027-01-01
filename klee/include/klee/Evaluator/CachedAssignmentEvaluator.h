//===-- CachedAssignmentEvaluator.h -----------------------------*- C++ -*-===//
//
//                     The KLEE Symbolic Virtual Machine
//
// This file is distributed under the University of Illinois Open Source
// License. See LICENSE.TXT for details.
//
//===----------------------------------------------------------------------===//

#ifndef KLEE_EVALUATOR_CACHEDASSIGNMENTEVALUATOR_H
#define KLEE_EVALUATOR_CACHEDASSIGNMENTEVALUATOR_H

#include "klee/Expr.h"

namespace klee {

class Assignment;

class CachedAssignmentEvaluator {
    const Assignment &m_assignment;

    ref<Expr> evaluateActual(const ref<Expr> &expr);
    ref<Expr> evaluateRead(const ref<ReadExpr> &expr);
    ref<Expr> evaluateSelect(const ref<SelectExpr> &expr);
    ref<Expr> evaluateAnd(const ref<AndExpr> &expr);
    ref<Expr> evaluateUSDivRem(const ref<Expr> &expr);
    UpdateListPtr rewriteUpdatesUncached(const UpdateListPtr &ul);

public:
    CachedAssignmentEvaluator(const Assignment &a) : m_assignment(a) {
    }

    ref<Expr> visit(const ref<Expr> &e);
};

} // namespace klee

#endif // KLEE_EVALUATOR_CACHEDASSIGNMENTEVALUATOR_H
