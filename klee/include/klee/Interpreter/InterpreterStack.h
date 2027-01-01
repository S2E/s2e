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
/// The stack of the interpreters that are running code in a state.

#ifndef KLEE_INTERPRETER_INTERPRETERSTACK_H
#define KLEE_INTERPRETER_INTERPRETERSTACK_H

#include "klee/Expr.h"

#include <llvm/ADT/SmallVector.h>
#include <llvm/Support/raw_ostream.h>

#include <initializer_list>
#include <stdint.h>

namespace klee {

class Interpreter;

/// The state of one interpreter, as InterpreterStack and the loop that runs the stack
/// see it.
class IInterpreterState {
public:
    virtual ~IInterpreterState() = default;

    /// Returns the interpreter that runs the code.
    virtual Interpreter &interpreter() const = 0;

    /// Receives the result of the code that this one called. The result is null if
    /// that code returns nothing.
    virtual void setResult(const ref<Expr> &result) = 0;

    /// Moves back to the start of the current instruction.
    virtual void restartInstruction() = 0;

    /// Drops the code that was running, for example its frames.
    virtual void reset() = 0;

    /// Prints the current instruction.
    virtual void printInstruction(llvm::raw_ostream &os) const = 0;

    /// Prints the functions or the blocks that are running, one per line.
    virtual void printStack(llvm::raw_ostream &os) const = 0;

    /// Checks whether merge() can combine the two states.
    virtual bool mergeable(const IInterpreterState &b) const = 0;

    /// Merges the other state into this one.
    ///
    /// @param b the state of the same interpreter in the other path
    /// @param inA the condition for the inputs of this path
    virtual void merge(const IInterpreterState &b, const ref<Expr> &inA) = 0;
};

/// Records which interpreters are running code in an execution state.
///
/// An execution state has one interpreter state for each kind of interpreter. Code
/// that runs in one interpreter can call code that runs in another one. For example,
/// an interpreter of translation blocks can call a helper that runs in the LLVM
/// interpreter. The caller then waits below the helper on the stack until the helper
/// returns its result. An interpreter state can be on the stack only once.
///
/// An entry stays on the stack while it runs, because a fork can happen at any
/// instruction and the new execution state must know what was running.
///
/// The stack is made of two lists:
/// - m_interpreters has all the interpreter states of the owner, active or not. It
///   never changes.
/// - m_activeIndexes is the actual stack. Each entry is an index in m_interpreters.
///
/// The stack has indexes instead of pointers because of forks and merges. The new
/// execution state has its own copies of the interpreter states, and a copied pointer
/// would still refer to those of the original. The same index refers to the same kind
/// of interpreter in both, so the fork can copy the indexes as they are, and a merge
/// can compare them.
class InterpreterStack {
    /// The interpreter states of the owner of the stack.
    llvm::SmallVector<IInterpreterState *, 2> m_interpreters;

    /// The active interpreters, from the bottom to the top of the stack.
    llvm::SmallVector<uint8_t, 2> m_activeIndexes;

    /// The result of the last code when the stack is empty.
    ref<Expr> m_result;

    void pop();

public:
    /// @param states the interpreter states of the owner of the stack
    explicit InterpreterStack(std::initializer_list<IInterpreterState *> states);

    /// The copy would run the interpreters of the original.
    InterpreterStack(const InterpreterStack &) = delete;
    InterpreterStack &operator=(const InterpreterStack &) = delete;

    /// Copies the active entries.
    ///
    /// @param o the original
    /// @param states the interpreter states of the new owner, in the same order as
    /// those of the original
    InterpreterStack(const InterpreterStack &o, std::initializer_list<IInterpreterState *> states);

    bool empty() const {
        return m_activeIndexes.empty();
    }

    IInterpreterState &top() const {
        return *m_interpreters[m_activeIndexes.back()];
    }

    /// Makes an interpreter active. It must have code to run, and it must not be active
    /// yet.
    void push(IInterpreterState &state);

    /// Removes and resets the top, and gives the result to the one below.
    ///
    /// @param result the result, or null. It is passed by value, because the reset can
    /// free the original.
    void finish(ref<Expr> result);

    /// Removes and resets all the entries, from the top to the bottom.
    void clear();

    /// Returns the result of the last code and forgets it. The stack must be empty.
    ref<Expr> takeResult();

    /// Prints what the active interpreters are running, from the top to the bottom.
    void print(llvm::raw_ostream &os) const;

    /// Checks whether merge() can combine the two stacks. This requires that the same
    /// interpreters are active in the same order.
    bool mergeable(const InterpreterStack &b) const;

    /// Merges the interpreters of the other stack into those of this one.
    ///
    /// @param b the other stack
    /// @param inA the condition for the inputs of the path that owns this stack
    void merge(const InterpreterStack &b, const ref<Expr> &inA);
};

} // namespace klee

#endif // KLEE_INTERPRETER_INTERPRETERSTACK_H
