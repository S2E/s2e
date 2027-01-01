//===-- NotExpr.cpp -------------------------------------------------------===//
//
//                     The KLEE Symbolic Virtual Machine
//
// This file is distributed under the University of Illinois Open Source
// License. See LICENSE.TXT for details.
//
//===----------------------------------------------------------------------===//

#include "klee/Expr.h"

using namespace klee;

void NotExpr::computeHash() {
    hashValue = expr->hash() * Expr::MAGIC_HASH_CONSTANT * Expr::Not;
    hashValue ^= getKind();
}

ref<Expr> NotExpr::create(const ref<Expr> &e) {
    if (ConstantExpr *CE = dyn_cast<ConstantExpr>(e))
        return CE->Not();

    return NotExpr::alloc(e);
}
