//===-- CastExprs.h ---------------------------------------------*- C++ -*-===//
//
//                     The KLEE Symbolic Virtual Machine
//
// This file is distributed under the University of Illinois Open Source
// License. See LICENSE.TXT for details.
//
//===----------------------------------------------------------------------===//

/// @file
/// The expressions that change the width of a value.

#ifndef KLEE_EXPR_CASTEXPRS_H
#define KLEE_EXPR_CASTEXPRS_H

#include "klee/Expr/CastExpr.h"

namespace klee {

#define CAST_EXPR_CLASS(_class_kind)                                      \
    class _class_kind##Expr : public CastExpr {                           \
    public:                                                               \
        static const Kind kind = _class_kind;                             \
        static const unsigned numKids = 1;                                \
                                                                          \
    protected:                                                            \
        _class_kind##Expr(const ref<Expr> &e, Width w) : CastExpr(e, w) { \
            hashValue ^= getKind();                                       \
        }                                                                 \
                                                                          \
    public:                                                               \
        virtual ~_class_kind##Expr() {                                    \
        }                                                                 \
        static ref<Expr> alloc(const ref<Expr> &e, Width w) {             \
            return ref<Expr>(new _class_kind##Expr(e, w));                \
        }                                                                 \
        static ref<Expr> create(const ref<Expr> &e, Width w);             \
        Kind getKind() const {                                            \
            return _class_kind;                                           \
        }                                                                 \
        virtual ref<Expr> rebuild(ref<Expr> kids[]) const {               \
            return create(kids[0], getWidth());                           \
        }                                                                 \
                                                                          \
        static bool classof(const Expr *E) {                              \
            return E->getKind() == Expr::_class_kind;                     \
        }                                                                 \
        static bool classof(const _class_kind##Expr *) {                  \
            return true;                                                  \
        }                                                                 \
    };

CAST_EXPR_CLASS(SExt)
CAST_EXPR_CLASS(ZExt)

#undef CAST_EXPR_CLASS

} // namespace klee

#endif // KLEE_EXPR_CASTEXPRS_H
