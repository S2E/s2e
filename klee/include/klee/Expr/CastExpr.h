//===-- CastExpr.h ----------------------------------------------*- C++ -*-===//
//
//                     The KLEE Symbolic Virtual Machine
//
// This file is distributed under the University of Illinois Open Source
// License. See LICENSE.TXT for details.
//
//===----------------------------------------------------------------------===//

#ifndef KLEE_EXPR_CASTEXPR_H
#define KLEE_EXPR_CASTEXPR_H

#include "klee/Expr/NonConstantExpr.h"

namespace klee {

class CastExpr : public NonConstantExpr {
private:
    ref<Expr> src;
    Width width;

    void computeHash();

protected:
    CastExpr(const ref<Expr> &e, Width w) : src(e), width(w) {
        computeHash();
    }

public:
    Width getWidth() const {
        return width;
    }

    unsigned getNumKids() const {
        return 1;
    }
    ref<Expr> getKid(unsigned i) const {
        return (i == 0) ? src : 0;
    }

    static bool needsResultType() {
        return true;
    }

    ref<Expr> getSrc() const {
        return src;
    }

    int compareContents(const Expr &b) const {
        const CastExpr &eb = static_cast<const CastExpr &>(b);
        if (width != eb.width)
            return width < eb.width ? -1 : 1;
        return 0;
    }

    static bool classof(const Expr *E) {
        Expr::Kind k = E->getKind();
        return Expr::CastKindFirst <= k && k <= Expr::CastKindLast;
    }
    static bool classof(const CastExpr *) {
        return true;
    }
};

} // namespace klee

#endif // KLEE_EXPR_CASTEXPR_H
