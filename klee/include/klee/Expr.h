//===-- Expr.h --------------------------------------------------*- C++ -*-===//
//
//                     The KLEE Symbolic Virtual Machine
//
// This file is distributed under the University of Illinois Open Source
// License. See LICENSE.TXT for details.
//
//===----------------------------------------------------------------------===//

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
