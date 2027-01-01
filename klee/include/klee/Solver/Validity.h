//===-- Validity.h ----------------------------------------------*- C++ -*-===//
//
//                     The KLEE Symbolic Virtual Machine
//
// This file is distributed under the University of Illinois Open Source
// License. See LICENSE.TXT for details.
//
//===----------------------------------------------------------------------===//

#ifndef KLEE_SOLVER_VALIDITY_H
#define KLEE_SOLVER_VALIDITY_H

namespace klee {

/// The result of a query for all the values that satisfy the constraints.
enum Validity { True = 1, False = -1, Unknown = 0 };

} // namespace klee

#endif // KLEE_SOLVER_VALIDITY_H
