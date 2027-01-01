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

#ifndef KLEE_INTERPRETER_IINTERPRETERSTATE_H
#define KLEE_INTERPRETER_IINTERPRETERSTATE_H

#include "klee/Expr.h"

#include <llvm/Support/raw_ostream.h>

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

} // namespace klee

#endif // KLEE_INTERPRETER_IINTERPRETERSTATE_H
