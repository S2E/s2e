///
/// Copyright (C) 2010-2016, Dependable Systems Laboratory, EPFL
/// Copyright (C) 2014-2016, Cyberhaven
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

#ifndef KLEE_EXPRUTILS_EXPRTEMPLATES_H
#define KLEE_EXPRUTILS_EXPRTEMPLATES_H

#include "klee/Expr.h"

#define E_SUB(a, b)       klee::SubExpr::create(a, b)
#define E_ZE(a, w)        klee::ZExtExpr::create(a, w)
#define E_SUBZE(a, b, w)  E_SUB(E_ZE(a, w), E_ZE(b, w))
#define E_AND(a, b)       klee::AndExpr::create(a, b)
#define E_OR(a, b)        klee::OrExpr::create(a, b)
#define E_LE(a, b)        klee::UleExpr::create(a, b)
#define E_LT(a, b)        klee::UltExpr::create(a, b)
#define E_EQ(a, b)        klee::EqExpr::create(a, b)
#define E_GT(a, b)        klee::UgtExpr::create(a, b)
#define E_GE(a, b)        klee::UgeExpr::create(a, b)
#define E_NOT(a)          klee::NotExpr::create(a)
#define E_NEQ(a, b)       E_NOT(E_EQ(a, b))
#define E_ITE(c, t, f)    klee::SelectExpr::create(c, t, f)
#define E_CONST(v, w)     klee::ConstantExpr::create(v, w)
#define E_MIN(a, b)       E_ITE(E_LT(a, b), a, b)
#define E_EXTR(v, off, w) klee::ExtractExpr::create(v, off, w)

#endif /* KLEE_EXPRUTILS_EXPRTEMPLATES_H */
