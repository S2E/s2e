//===-- ConcatExpr.h --------------------------------------------*- C++ -*-===//
//
//                     The KLEE Symbolic Virtual Machine
//
// This file is distributed under the University of Illinois Open Source
// License. See LICENSE.TXT for details.
//
//===----------------------------------------------------------------------===//

#ifndef KLEE_EXPR_CONCATEXPR_H
#define KLEE_EXPR_CONCATEXPR_H

#include "klee/Expr/NonConstantExpr.h"

namespace klee {

/** Children of a concat expression can have arbitrary widths.
    Kid 0 is the left kid, kid 1 is the right kid.
*/
class ConcatExpr : public NonConstantExpr {
public:
    static const Kind kind = Concat;
    static const unsigned numKids = 2;

private:
    Width width;
    ref<Expr> left, right;

public:
    virtual ~ConcatExpr() {
    }

    static ref<Expr> alloc(const ref<Expr> &l, const ref<Expr> &r) {
        return ref<Expr>(new ConcatExpr(l, r));
    }

    static ref<Expr> create(const ref<Expr> &l, const ref<Expr> &r);

    Width getWidth() const {
        return width;
    }
    Kind getKind() const {
        return kind;
    }
    ref<Expr> getLeft() const {
        return left;
    }
    ref<Expr> getRight() const {
        return right;
    }

    unsigned getNumKids() const {
        return numKids;
    }
    ref<Expr> getKid(unsigned i) const {
        if (i == 0)
            return left;
        else if (i == 1)
            return right;
        else
            return NULL;
    }

    /// Shortcuts to create larger concats.  The chain returned is unbalanced to the right
    static ref<Expr> createN(unsigned nKids, const ref<Expr> kids[]);
    static ref<Expr> create4(const ref<Expr> &kid1, const ref<Expr> &kid2, const ref<Expr> &kid3,
                             const ref<Expr> &kid4);
    static ref<Expr> create8(const ref<Expr> &kid1, const ref<Expr> &kid2, const ref<Expr> &kid3, const ref<Expr> &kid4,
                             const ref<Expr> &kid5, const ref<Expr> &kid6, const ref<Expr> &kid7,
                             const ref<Expr> &kid8);

    virtual ref<Expr> rebuild(ref<Expr> kids[]) const {
        return create(kids[0], kids[1]);
    }

private:
    ConcatExpr(const ref<Expr> &l, const ref<Expr> &r) : left(l), right(r) {
        width = l->getWidth() + r->getWidth();
        hashValue = l->hash() ^ r->hash() ^ getKind();
    }

public:
    static bool classof(const Expr *E) {
        return E->getKind() == Expr::Concat;
    }
    static bool classof(const ConcatExpr *) {
        return true;
    }
};

} // namespace klee

#endif // KLEE_EXPR_CONCATEXPR_H
