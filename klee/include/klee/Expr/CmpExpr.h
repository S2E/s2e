//===-- CmpExpr.h -----------------------------------------------*- C++ -*-===//
//
//                     The KLEE Symbolic Virtual Machine
//
// This file is distributed under the University of Illinois Open Source
// License. See LICENSE.TXT for details.
//
//===----------------------------------------------------------------------===//

#ifndef KLEE_EXPR_CMPEXPR_H
#define KLEE_EXPR_CMPEXPR_H

#include "klee/Expr/BinaryExpr.h"

namespace klee {

class CmpExpr : public BinaryExpr {

protected:
    CmpExpr(const ref<Expr> &l, const ref<Expr> &r) : BinaryExpr(l, r) {
    }

public:
    Width getWidth() const {
        return Bool;
    }

    static bool classof(const Expr *E) {
        Kind k = E->getKind();
        return Expr::CmpKindFirst <= k && k <= Expr::CmpKindLast;
    }
    static bool classof(const CmpExpr *) {
        return true;
    }
};

} // namespace klee

#endif // KLEE_EXPR_CMPEXPR_H
