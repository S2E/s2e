//===-- NonConstantExpr.h ---------------------------------------*- C++ -*-===//
//
//                     The KLEE Symbolic Virtual Machine
//
// This file is distributed under the University of Illinois Open Source
// License. See LICENSE.TXT for details.
//
//===----------------------------------------------------------------------===//

#ifndef KLEE_EXPR_NONCONSTANTEXPR_H
#define KLEE_EXPR_NONCONSTANTEXPR_H

#include "klee/Expr/Expr.h"

namespace klee {

class NonConstantExpr : public Expr {
public:
    static bool classof(const Expr *E) {
        return E->getKind() != Expr::Constant;
    }
    static bool classof(const NonConstantExpr *) {
        return true;
    }
};

} // namespace klee

#endif // KLEE_EXPR_NONCONSTANTEXPR_H
