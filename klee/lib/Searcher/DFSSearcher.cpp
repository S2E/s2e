//===-- DFSSearcher.cpp ---------------------------------------------------===//
//
//                     The KLEE Symbolic Virtual Machine
//
// This file is distributed under the University of Illinois Open Source
// License. See LICENSE.TXT for details.
//
//===----------------------------------------------------------------------===//

#include "klee/Searcher/DFSSearcher.h"

#include <algorithm>
#include <cassert>

namespace klee {

ExecutionStatePtr DFSSearcher::selectState() {
    assert(m_states.size() && "No states available");
    ExecutionStatePtr ret = m_states.back();

    if (m_currentState == nullptr) {
        m_currentState = ret;
    }

    return m_currentState;
}

void DFSSearcher::addState(ExecutionStatePtr state) {
    m_states.push_back(state);
}

void DFSSearcher::removeState(ExecutionStatePtr state) {
    if (m_currentState == state) {
        m_currentState = nullptr;
    }

    auto it = std::find(m_states.begin(), m_states.end(), state);
    if (it != m_states.end()) {
        m_states.erase(it);
    }
}

} // namespace klee
