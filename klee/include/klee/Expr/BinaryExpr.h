//===-- BinaryExpr.h --------------------------------------------*- C++ -*-===//
//
//                     The KLEE Symbolic Virtual Machine
//
// This file is distributed under the University of Illinois Open Source
// License. See LICENSE.TXT for details.
//
//===----------------------------------------------------------------------===//

#ifndef KLEE_EXPR_BINARYEXPR_H
#define KLEE_EXPR_BINARYEXPR_H

#include "klee/Expr/NonConstantExpr.h"

#include <utility>

namespace klee {

class BinaryExpr : public NonConstantExpr {
public:
    typedef std::pair<ref<Expr>, ref<Expr>> ExprPair;

    struct hash_t {
        unsigned operator()(const ExprPair &v) const {
            return v.first->hash() + v.second->hash();
        }
    };

    struct equal_t {
        bool operator()(const ExprPair &a, const ExprPair &b) const {
            return a.first == b.first && a.second == b.second;
        }
    };

public:
    unsigned getNumKids() const {
        return 2;
    }
    ref<Expr> getKid(unsigned i) const {
        if (i == 0)
            return left;
        if (i == 1)
            return right;
        return 0;
    }

protected:
    BinaryExpr(const ref<Expr> &l, const ref<Expr> &r) : left(l), right(r) {
        hashValue = (left->hash() ^ right->hash()) * MAGIC_HASH_CONSTANT;
    }

protected:
    ref<Expr> left, right;

public:
    static bool classof(const Expr *E) {
        Kind k = E->getKind();
        return Expr::BinaryKindFirst <= k && k <= Expr::BinaryKindLast;
    }
    static bool classof(const BinaryExpr *) {
        return true;
    }

    ref<Expr> getLeft() const {
        return left;
    }

    ref<Expr> getRight() const {
        return right;
    }
};

} // namespace klee

#endif // KLEE_EXPR_BINARYEXPR_H
