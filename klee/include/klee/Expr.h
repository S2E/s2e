///
/// Copyright (C) 2027, Vitaly Chipounov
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
/// Includes the classes of all the expressions. Code that matches or creates
/// expressions usually needs many of them.

#ifndef KLEE_EXPR_H
#define KLEE_EXPR_H

#include "klee/Expr/ArithmeticExprs.h"
#include "klee/Expr/Array.h"
#include "klee/Expr/BinaryExpr.h"
#include "klee/Expr/CastExpr.h"
#include "klee/Expr/CastExprs.h"
#include "klee/Expr/CmpExpr.h"
#include "klee/Expr/CmpExprs.h"
#include "klee/Expr/ConcatExpr.h"
#include "klee/Expr/ConstantExpr.h"
#include "klee/Expr/Expr.h"
#include "klee/Expr/ExtractExpr.h"
#include "klee/Expr/NonConstantExpr.h"
#include "klee/Expr/NotExpr.h"
#include "klee/Expr/ReadExpr.h"
#include "klee/Expr/SelectExpr.h"
#include "klee/Expr/UpdateList.h"
#include "klee/Expr/UpdateNode.h"

#endif // KLEE_EXPR_H
