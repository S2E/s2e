//===-- Time.h --------------------------------------------------*- C++ -*-===//
//
//                     The KLEE Symbolic Virtual Machine
//
// This file is distributed under the University of Illinois Open Source
// License. See LICENSE.TXT for details.
//
//===----------------------------------------------------------------------===//

#ifndef KLEE_SUPPORT_TIME_H
#define KLEE_SUPPORT_TIME_H

namespace klee {
namespace util {
double getUserTime();
double getWallTime();
} // namespace util
} // namespace klee

#endif
