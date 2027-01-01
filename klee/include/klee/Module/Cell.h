//===-- Cell.h --------------------------------------------------*- C++ -*-===//
//
//                     The KLEE Symbolic Virtual Machine
//
// This file is distributed under the University of Illinois Open Source
// License. See LICENSE.TXT for details.
//
//===----------------------------------------------------------------------===//

#ifndef KLEE_MODULE_CELL_H
#define KLEE_MODULE_CELL_H

#include <klee/Expr.h>

namespace klee {
struct Cell {
    ref<Expr> value;
};
} // namespace klee

#endif
