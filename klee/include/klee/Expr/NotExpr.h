//===-- NotExpr.h -----------------------------------------------*- C++ -*-===//
//
//                     The KLEE Symbolic Virtual Machine
//
// This file is distributed under the University of Illinois Open Source
// License. See LICENSE.TXT for details.
//
//===----------------------------------------------------------------------===//

#ifndef KLEE_EXPR_NOTEXPR_H
#define KLEE_EXPR_NOTEXPR_H

#include "klee/Expr/NonConstantExpr.h"

namespace klee {

/**
    Bitwise Not
*/
class NotExpr : public NonConstantExpr {
public:
    static const Kind kind = Not;
    static const unsigned numKids = 1;

private:
    ref<Expr> expr;

public:
    virtual ~NotExpr() {
    }

    static ref<Expr> alloc(const ref<Expr> &e) {
        return ref<Expr>(new NotExpr(e));
    }

    static ref<Expr> create(const ref<Expr> &e);

    ref<Expr> getExpr() const {
        return expr;
    }

    Width getWidth() const {
        return expr->getWidth();
    }
    Kind getKind() const {
        return Not;
    }

    unsigned getNumKids() const {
        return numKids;
    }
    ref<Expr> getKid(unsigned i) const {
        return expr;
    }

    int compareContents(const Expr &b) const {
        const NotExpr &eb = static_cast<const NotExpr &>(b);
        if (expr != eb.expr)
            return expr < eb.expr ? -1 : 1;
        return 0;
    }

    virtual ref<Expr> rebuild(ref<Expr> kids[]) const {
        return create(kids[0]);
    }

public:
    static bool classof(const Expr *E) {
        return E->getKind() == Expr::Not;
    }
    static bool classof(const NotExpr *) {
        return true;
    }

private:
    NotExpr(const ref<Expr> &e) : expr(e) {
        computeHash();
    }

    void computeHash();
};

} // namespace klee

#endif // KLEE_EXPR_NOTEXPR_H
