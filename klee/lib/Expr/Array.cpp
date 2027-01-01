//===-- Array.cpp ---------------------------------------------------------===//
//
//                     The KLEE Symbolic Virtual Machine
//
// This file is distributed under the University of Illinois Open Source
// License. See LICENSE.TXT for details.
//
//===----------------------------------------------------------------------===//

#include "klee/Expr.h"

using namespace klee;

uint64_t Array::aggregatedSize = 0;

Array::~Array() {
    // FIXME: This shouldn't be necessary.
    aggregatedSize -= size;
}
