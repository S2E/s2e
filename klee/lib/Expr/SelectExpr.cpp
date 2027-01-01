//===-- SelectExpr.cpp ----------------------------------------------------===//
//
//                     The KLEE Symbolic Virtual Machine
//
// This file is distributed under the University of Illinois Open Source
// License. See LICENSE.TXT for details.
//
//===----------------------------------------------------------------------===//

#include "klee/Expr.h"

using namespace klee;

ref<Expr> SelectExpr::create(const ref<Expr> &c, const ref<Expr> &t, const ref<Expr> &f) {
    Expr::Width kt = t->getWidth();

    assert(c->getWidth() == Bool && "type mismatch");
    assert(kt == f->getWidth() && "type mismatch");

    if (ConstantExpr *CE = dyn_cast<ConstantExpr>(c)) {
        return CE->isTrue() ? t : f;
    } else if (t == f) {
        return t;
    } else if (SelectExpr *se = dyn_cast<SelectExpr>(t)) {
        if (f == se->getFalse())
            return SelectExpr::create(AndExpr::create(c, se->getCondition()), se->getTrue(), f);
        else if (f == se->getTrue())
            return SelectExpr::create(AndExpr::create(c, NotExpr::create(se->getCondition())), se->getFalse(), f);
    } else if (SelectExpr *se = dyn_cast<SelectExpr>(f)) {
        if (t == se->getTrue())
            return SelectExpr::create(OrExpr::create(c, se->getCondition()), t, se->getFalse());
        else if (t == se->getFalse())
            return SelectExpr::create(OrExpr::create(c, NotExpr::create(se->getCondition())), t, se->getTrue());
    } else if (kt == Expr::Bool) { // c ? t : f  <=> (c and t) or (not c and f)
        if (ConstantExpr *CE = dyn_cast<ConstantExpr>(t)) {
            if (CE->isTrue()) {
                return OrExpr::create(c, f);
            } else {
                return AndExpr::create(Expr::createIsZero(c), f);
            }
        } else if (ConstantExpr *CE = dyn_cast<ConstantExpr>(f)) {
            if (CE->isTrue()) {
                return OrExpr::create(Expr::createIsZero(c), t);
            } else {
                return AndExpr::create(c, t);
            }
        }
    }

    return SelectExpr::alloc(c, t, f);
}
