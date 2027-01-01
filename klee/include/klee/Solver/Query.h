//===-- Query.h -------------------------------------------------*- C++ -*-===//
//
//                     The KLEE Symbolic Virtual Machine
//
// This file is distributed under the University of Illinois Open Source
// License. See LICENSE.TXT for details.
//
//===----------------------------------------------------------------------===//

#ifndef KLEE_SOLVER_QUERY_H
#define KLEE_SOLVER_QUERY_H

#include "klee/Expr.h"

namespace klee {

class ConstraintManager;

struct Query {
public:
    const ConstraintManager &constraints;
    ref<Expr> expr;

    Query(const ConstraintManager &_constraints, ref<Expr> _expr) : constraints(_constraints), expr(_expr) {
    }

    /// withExpr - Return a copy of the query with the given expression.
    Query withExpr(ref<Expr> _expr) const {
        return Query(constraints, _expr);
    }

    /// withFalse - Return a copy of the query with a false expression.
    Query withFalse() const {
        return Query(constraints, ConstantExpr::alloc(0, Expr::Bool));
    }

    /// negateExpr - Return a copy of the query with the expression negated.
    Query negateExpr() const {
        return withExpr(Expr::createIsZero(expr));
    }
};

} // namespace klee

#endif // KLEE_SOLVER_QUERY_H
