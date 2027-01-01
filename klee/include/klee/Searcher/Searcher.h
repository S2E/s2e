//===-- Searcher.h ----------------------------------------------*- C++ -*-===//
//
//                     The KLEE Symbolic Virtual Machine
//
// This file is distributed under the University of Illinois Open Source
// License. See LICENSE.TXT for details.
//
//===----------------------------------------------------------------------===//

#ifndef KLEE_SEARCHER_SEARCHER_H
#define KLEE_SEARCHER_SEARCHER_H

#include "klee/State/ExecutionState.h"

namespace klee {
class Searcher {
public:
    virtual ~Searcher();

    virtual ExecutionStatePtr selectState() = 0;

    virtual bool empty() = 0;

    virtual void addState(klee::ExecutionStatePtr state) = 0;
    virtual void removeState(klee::ExecutionStatePtr state) = 0;
};

/// Creates the searcher that the command line options select.
Searcher *constructUserSearcher();

} // namespace klee

#endif
