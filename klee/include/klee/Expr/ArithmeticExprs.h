//===-- ArithmeticExprs.h ---------------------------------------*- C++ -*-===//
//
//                     The KLEE Symbolic Virtual Machine
//
// This file is distributed under the University of Illinois Open Source
// License. See LICENSE.TXT for details.
//
//===----------------------------------------------------------------------===//

/// @file
/// The arithmetic and bitwise expressions with two operands.

#ifndef KLEE_EXPR_ARITHMETICEXPRS_H
#define KLEE_EXPR_ARITHMETICEXPRS_H

#include "klee/Expr/BinaryExpr.h"

namespace klee {

#define ARITHMETIC_EXPR_CLASS(_class_kind)                                             \
    class _class_kind##Expr : public BinaryExpr {                                      \
    public:                                                                            \
        static const Kind kind = _class_kind;                                          \
        static const unsigned numKids = 2;                                             \
                                                                                       \
    protected:                                                                         \
        _class_kind##Expr(const ref<Expr> &l, const ref<Expr> &r) : BinaryExpr(l, r) { \
            hashValue ^= getKind();                                                    \
        }                                                                              \
                                                                                       \
    public:                                                                            \
        virtual ~_class_kind##Expr() {                                                 \
        }                                                                              \
                                                                                       \
        static ref<Expr> alloc(const ref<Expr> &l, const ref<Expr> &r) {               \
            return ref<Expr>(new _class_kind##Expr(l, r));                             \
        }                                                                              \
        static ref<Expr> create(const ref<Expr> &l, const ref<Expr> &r);               \
        Width getWidth() const {                                                       \
            return left->getWidth();                                                   \
        }                                                                              \
        Kind getKind() const {                                                         \
            return _class_kind;                                                        \
        }                                                                              \
        virtual ref<Expr> rebuild(ref<Expr> kids[]) const {                            \
            return create(kids[0], kids[1]);                                           \
        }                                                                              \
                                                                                       \
        static bool classof(const Expr *E) {                                           \
            return E->getKind() == Expr::_class_kind;                                  \
        }                                                                              \
        static bool classof(const _class_kind##Expr *) {                               \
            return true;                                                               \
        }                                                                              \
    };

ARITHMETIC_EXPR_CLASS(Add)
ARITHMETIC_EXPR_CLASS(Sub)
ARITHMETIC_EXPR_CLASS(Mul)
ARITHMETIC_EXPR_CLASS(UDiv)
ARITHMETIC_EXPR_CLASS(SDiv)
ARITHMETIC_EXPR_CLASS(URem)
ARITHMETIC_EXPR_CLASS(SRem)
ARITHMETIC_EXPR_CLASS(And)
ARITHMETIC_EXPR_CLASS(Or)
ARITHMETIC_EXPR_CLASS(Xor)
ARITHMETIC_EXPR_CLASS(Shl)
ARITHMETIC_EXPR_CLASS(LShr)
ARITHMETIC_EXPR_CLASS(AShr)

#undef ARITHMETIC_EXPR_CLASS

} // namespace klee

#endif // KLEE_EXPR_ARITHMETICEXPRS_H
