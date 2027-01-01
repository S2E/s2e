//===-- ConcatExpr.cpp ----------------------------------------------------===//
//
//                     The KLEE Symbolic Virtual Machine
//
// This file is distributed under the University of Illinois Open Source
// License. See LICENSE.TXT for details.
//
//===----------------------------------------------------------------------===//

#include "klee/Expr.h"

using namespace klee;

ref<Expr> ConcatExpr::create(const ref<Expr> &l, const ref<Expr> &r) {
    Expr::Width w = l->getWidth() + r->getWidth();

    // Fold concatenation of constants.
    //
    if (ConstantExpr *lCE = dyn_cast<ConstantExpr>(l)) {
        if (ConstantExpr *rCE = dyn_cast<ConstantExpr>(r))
            return lCE->Concat(rCE);
        // concat 0 x -> zext x
        if (lCE->isZero()) {
            return ZExtExpr::create(r, w);
        }
    }

    // Merge contiguous Extracts
    if (ExtractExpr *ee_left = dyn_cast<ExtractExpr>(l)) {
        if (ExtractExpr *ee_right = dyn_cast<ExtractExpr>(r)) {
            if (ee_left->getExpr() == ee_right->getExpr() &&
                ee_right->getOffset() + ee_right->getWidth() == ee_left->getOffset()) {
                return ExtractExpr::create(ee_left->getExpr(), ee_right->getOffset(), w);
            }
        }
    }

    return ConcatExpr::alloc(l, r);
}

/// Shortcut to concat N kids.  The chain returned is unbalanced to the right
ref<Expr> ConcatExpr::createN(unsigned n_kids, const ref<Expr> kids[]) {
    assert(n_kids > 0);
    if (n_kids == 1)
        return kids[0];

    ref<Expr> r = ConcatExpr::create(kids[n_kids - 2], kids[n_kids - 1]);
    for (int i = n_kids - 3; i >= 0; i--)
        r = ConcatExpr::create(kids[i], r);
    return r;
}

/// Shortcut to concat 4 kids.  The chain returned is unbalanced to the right
ref<Expr> ConcatExpr::create4(const ref<Expr> &kid1, const ref<Expr> &kid2, const ref<Expr> &kid3,
                              const ref<Expr> &kid4) {
    return ConcatExpr::create(kid1, ConcatExpr::create(kid2, ConcatExpr::create(kid3, kid4)));
}

/// Shortcut to concat 8 kids.  The chain returned is unbalanced to the right
ref<Expr> ConcatExpr::create8(const ref<Expr> &kid1, const ref<Expr> &kid2, const ref<Expr> &kid3,
                              const ref<Expr> &kid4, const ref<Expr> &kid5, const ref<Expr> &kid6,
                              const ref<Expr> &kid7, const ref<Expr> &kid8) {
    return ConcatExpr::create(
        kid1,
        ConcatExpr::create(
            kid2, ConcatExpr::create(kid3, ConcatExpr::create(kid4, ConcatExpr::create4(kid5, kid6, kid7, kid8)))));
}
