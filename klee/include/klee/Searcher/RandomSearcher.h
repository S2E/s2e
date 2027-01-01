//===-- RandomSearcher.h ----------------------------------------*- C++ -*-===//
//
//                     The KLEE Symbolic Virtual Machine
//
// This file is distributed under the University of Illinois Open Source
// License. See LICENSE.TXT for details.
//
//===----------------------------------------------------------------------===//

#ifndef KLEE_SEARCHER_RANDOMSEARCHER_H
#define KLEE_SEARCHER_RANDOMSEARCHER_H

#include "klee/Searcher/Searcher.h"
#include "klee/State/ExecutionState.h"

#include <vector>

namespace klee {

class RandomSearcher : public Searcher {
    std::vector<ExecutionStatePtr> m_states;

public:
    ExecutionStatePtr selectState();
    virtual void addState(klee::ExecutionStatePtr state);
    virtual void removeState(klee::ExecutionStatePtr state);
    bool empty() {
        return m_states.empty();
    }
};

} // namespace klee

#endif // KLEE_SEARCHER_RANDOMSEARCHER_H
