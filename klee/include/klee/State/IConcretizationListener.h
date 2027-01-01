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

#ifndef KLEE_STATE_ICONCRETIZATIONLISTENER_H
#define KLEE_STATE_ICONCRETIZATIONLISTENER_H

#include "klee/Expr.h"

#include <string>

namespace klee {

/// Is told about each value that SymbolicState makes concrete.
class IConcretizationListener {
public:
    virtual ~IConcretizationListener() = default;

    /// SymbolicState is about to constrain the expression to the value.
    virtual void onConcretize(const ref<Expr> &e, const ref<ConstantExpr> &value, const std::string &reason) = 0;
};

} // namespace klee

#endif // KLEE_STATE_ICONCRETIZATIONLISTENER_H
