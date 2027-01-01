//===-- SelectExpr.h --------------------------------------------*- C++ -*-===//
//
//                     The KLEE Symbolic Virtual Machine
//
// This file is distributed under the University of Illinois Open Source
// License. See LICENSE.TXT for details.
//
//===----------------------------------------------------------------------===//

#ifndef KLEE_EXPR_SELECTEXPR_H
#define KLEE_EXPR_SELECTEXPR_H

#include "klee/Expr/ConstantExpr.h"
#include "klee/Expr/NonConstantExpr.h"

namespace klee {

/// Class representing an if-then-else expression.
class SelectExpr : public NonConstantExpr {
public:
    static const Kind kind = Select;
    static const unsigned numKids = 3;

private:
    ref<Expr> cond, trueExpr, falseExpr;

public:
    virtual ~SelectExpr() {
    }

    static ref<Expr> alloc(const ref<Expr> &c, const ref<Expr> &t, const ref<Expr> &f) {
        return ref<Expr>(new SelectExpr(c, t, f));
    }

    static ref<Expr> create(const ref<Expr> &c, const ref<Expr> &t, const ref<Expr> &f);

    Width getWidth() const {
        return trueExpr->getWidth();
    }
    Kind getKind() const {
        return Select;
    }

    ref<Expr> getCondition() const {
        return cond;
    }

    ref<Expr> getTrue() const {
        return trueExpr;
    }

    ref<Expr> getFalse() const {
        return falseExpr;
    }

    unsigned getNumKids() const {
        return numKids;
    }
    ref<Expr> getKid(unsigned i) const {
        switch (i) {
            case 0:
                return cond;
            case 1:
                return trueExpr;
            case 2:
                return falseExpr;
            default:
                return 0;
        }
    }

    static bool isValidKidWidth(unsigned kid, Width w) {
        if (kid == 0)
            return w == Bool;
        else
            return true;
    }

    virtual ref<Expr> rebuild(ref<Expr> kids[]) const {
        return create(kids[0], kids[1], kids[2]);
    }

    bool isConstantCases() const {
        bool res = true;
        if (SelectExpr *te = dyn_cast<SelectExpr>(trueExpr))
            res &= te->isConstantCases();
        else
            res &= isa<ConstantExpr>(trueExpr);
        if (SelectExpr *fe = dyn_cast<SelectExpr>(falseExpr))
            res &= fe->isConstantCases();
        else
            res &= isa<ConstantExpr>(falseExpr);
        return res;
    }

    bool hasConstantCases() const {
        if (isa<ConstantExpr>(trueExpr) || isa<ConstantExpr>(falseExpr))
            return true;
        if (SelectExpr *te = dyn_cast<SelectExpr>(trueExpr))
            if (te->hasConstantCases())
                return true;
        if (SelectExpr *fe = dyn_cast<SelectExpr>(falseExpr))
            if (fe->hasConstantCases())
                return true;
        return false;
    }

private:
    SelectExpr(const ref<Expr> &c, const ref<Expr> &t, const ref<Expr> &f) : cond(c), trueExpr(t), falseExpr(f) {
        hashValue = c->hash() ^ t->hash() ^ f->hash() ^ getKind();
    }

public:
    static bool classof(const Expr *E) {
        return E->getKind() == Expr::Select;
    }
    static bool classof(const SelectExpr *) {
        return true;
    }
};

} // namespace klee

#endif // KLEE_EXPR_SELECTEXPR_H
