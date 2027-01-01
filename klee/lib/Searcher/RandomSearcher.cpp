//===-- RandomSearcher.cpp ------------------------------------------------===//
//
//                     The KLEE Symbolic Virtual Machine
//
// This file is distributed under the University of Illinois Open Source
// License. See LICENSE.TXT for details.
//
//===----------------------------------------------------------------------===//

#include "klee/Searcher/RandomSearcher.h"

#include <algorithm>
#include <cassert>
#include <random>

namespace {
std::random_device rd;
std::mt19937 rng(rd());
std::uniform_int_distribution<uint32_t> uni(0, UINT32_MAX);
} // namespace

namespace klee {

ExecutionStatePtr RandomSearcher::selectState() {
    assert(m_states.size() && "No states available");
    auto val = uni(rng) % m_states.size();
    return m_states[val];
}

void RandomSearcher::addState(ExecutionStatePtr state) {
    m_states.push_back(state);
}

void RandomSearcher::removeState(ExecutionStatePtr state) {
    auto it = std::find(m_states.begin(), m_states.end(), state);
    if (it != m_states.end()) {
        m_states.erase(it);
    }
}

} // namespace klee
