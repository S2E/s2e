//===-- CastExpr.cpp ------------------------------------------------------===//
//
//                     The KLEE Symbolic Virtual Machine
//
// This file is distributed under the University of Illinois Open Source
// License. See LICENSE.TXT for details.
//
//===----------------------------------------------------------------------===//

#include "klee/Expr.h"

using namespace klee;

void CastExpr::computeHash() {
    unsigned res = getWidth() * Expr::MAGIC_HASH_CONSTANT;
    hashValue = res ^ src->hash() * Expr::MAGIC_HASH_CONSTANT;
}
