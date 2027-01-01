//===-- CmpExprs.h ----------------------------------------------*- C++ -*-===//
//
//                     The KLEE Symbolic Virtual Machine
//
// This file is distributed under the University of Illinois Open Source
// License. See LICENSE.TXT for details.
//
//===----------------------------------------------------------------------===//

/// @file
/// The comparisons.

#ifndef KLEE_EXPR_CMPEXPRS_H
#define KLEE_EXPR_CMPEXPRS_H

#include "klee/Expr/CmpExpr.h"

namespace klee {

#define COMPARISON_EXPR_CLASS(_class_kind)                                          \
    class _class_kind##Expr : public CmpExpr {                                      \
                                                                                    \
    public:                                                                         \
        static const Kind kind = _class_kind;                                       \
        static const unsigned numKids = 2;                                          \
                                                                                    \
    protected:                                                                      \
        _class_kind##Expr(const ref<Expr> &l, const ref<Expr> &r) : CmpExpr(l, r) { \
            hashValue ^= getKind();                                                 \
        }                                                                           \
                                                                                    \
    public:                                                                         \
        virtual ~_class_kind##Expr() {                                              \
        }                                                                           \
        static ref<Expr> alloc(const ref<Expr> &l, const ref<Expr> &r) {            \
            return ref<Expr>(new _class_kind##Expr(l, r));                          \
        }                                                                           \
        static ref<Expr> create(const ref<Expr> &l, const ref<Expr> &r);            \
        Kind getKind() const {                                                      \
            return _class_kind;                                                     \
        }                                                                           \
        virtual ref<Expr> rebuild(ref<Expr> kids[]) const {                         \
            return create(kids[0], kids[1]);                                        \
        }                                                                           \
                                                                                    \
        static bool classof(const Expr *E) {                                        \
            return E->getKind() == Expr::_class_kind;                               \
        }                                                                           \
        static bool classof(const _class_kind##Expr *) {                            \
            return true;                                                            \
        }                                                                           \
    };

COMPARISON_EXPR_CLASS(Eq)
COMPARISON_EXPR_CLASS(Ne)
COMPARISON_EXPR_CLASS(Ult)
COMPARISON_EXPR_CLASS(Ule)
COMPARISON_EXPR_CLASS(Ugt)
COMPARISON_EXPR_CLASS(Uge)
COMPARISON_EXPR_CLASS(Slt)
COMPARISON_EXPR_CLASS(Sle)
COMPARISON_EXPR_CLASS(Sgt)
COMPARISON_EXPR_CLASS(Sge)

#undef COMPARISON_EXPR_CLASS

} // namespace klee

#endif // KLEE_EXPR_CMPEXPRS_H
