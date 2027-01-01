///
/// Copyright (C) 2026, Vitaly Chipounov
///
/// Permission is hereby granted, free of charge, to any person obtaining a copy
/// of this software and associated documentation files (the "Software"), to deal
/// in the Software without restriction, including without limitation the rights
/// to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
/// copies of the Software, and to permit persons to whom the Software is
/// furnished to do so, subject to the following conditions:
///
/// The above copyright notice and this permission notice shall be included in all
/// copies or substantial portions of the Software.
///
/// THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
/// IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
/// FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
/// AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
/// LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
/// OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
/// SOFTWARE.
///

/// @file
/// See InterpreterStack.h.

#include "klee/Interpreter/InterpreterStack.h"

#include "klee/Common.h"

#include "llvm/Support/CommandLine.h"

#include <algorithm>
#include <cassert>

namespace klee {

extern llvm::cl::opt<bool> DebugLogStateMerge;

InterpreterStack::InterpreterStack(std::initializer_list<IInterpreterState *> states) : m_interpreters(states) {
}

InterpreterStack::InterpreterStack(const InterpreterStack &o, std::initializer_list<IInterpreterState *> states)
    : m_interpreters(states), m_activeIndexes(o.m_activeIndexes), m_result(o.m_result) {
    assert(std::equal(m_interpreters.begin(), m_interpreters.end(), o.m_interpreters.begin(), o.m_interpreters.end(),
                      [](auto a, auto b) { return &a->interpreter() == &b->interpreter(); }));
}

void InterpreterStack::push(IInterpreterState &state) {
    auto it = std::find(m_interpreters.begin(), m_interpreters.end(), &state);
    assert(it != m_interpreters.end() && "The interpreter does not belong to this state");

    uint8_t index = it - m_interpreters.begin();
    assert(std::find(m_activeIndexes.begin(), m_activeIndexes.end(), index) == m_activeIndexes.end() &&
           "The interpreter is already active");

    m_activeIndexes.push_back(index);
}

void InterpreterStack::pop() {
    IInterpreterState &state = top();
    m_activeIndexes.pop_back();
    state.reset();
}

void InterpreterStack::finish(ref<Expr> result) {
    pop();
    if (empty()) {
        m_result = result;
    } else {
        top().setResult(result);
    }
}

void InterpreterStack::clear() {
    while (!empty()) {
        pop();
    }
}

ref<Expr> InterpreterStack::takeResult() {
    assert(empty());
    ref<Expr> result = m_result;
    m_result = nullptr;
    return result;
}

void InterpreterStack::print(llvm::raw_ostream &os) const {
    for (auto it = m_activeIndexes.rbegin(); it != m_activeIndexes.rend(); ++it) {
        m_interpreters[*it]->printStack(os);
    }
}

bool InterpreterStack::mergeable(const InterpreterStack &b) const {
    if (m_activeIndexes != b.m_activeIndexes) {
        if (DebugLogStateMerge) {
            *klee_message_stream << "merge failed: different active interpreters\n";
        }
        return false;
    }

    return std::all_of(m_activeIndexes.begin(), m_activeIndexes.end(),
                       [&](auto index) { return m_interpreters[index]->mergeable(*b.m_interpreters[index]); });
}

void InterpreterStack::merge(const InterpreterStack &b, const ref<Expr> &inA) {
    for (auto index : m_activeIndexes) {
        m_interpreters[index]->merge(*b.m_interpreters[index], inA);
    }
}

} // namespace klee
