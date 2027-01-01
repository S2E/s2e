//===-- SolverImpl.h --------------------------------------------*- C++ -*-===//
//
//                     The KLEE Symbolic Virtual Machine
//
// This file is distributed under the University of Illinois Open Source
// License. See LICENSE.TXT for details.
//
//===----------------------------------------------------------------------===//

#ifndef KLEE_SOLVER_SOLVERIMPL_H
#define KLEE_SOLVER_SOLVERIMPL_H

#include <klee/Expr.h>
#include <memory>
#include <vector>

namespace klee {
class Array;
class ExecutionState;
class Expr;
struct Query;

enum Validity { True = 1, False = -1, Unknown = 0 };

/// SolverImpl - Abstract base clase for solver implementations.
class SolverImpl {
    // DO NOT IMPLEMENT.
    SolverImpl(const SolverImpl &);
    void operator=(const SolverImpl &);

public:
    SolverImpl() {
    }
    virtual ~SolverImpl();

    /// computeValidity - Compute a full validity result for the
    /// query.
    ///
    /// The query expression is guaranteed to be non-constant and have
    /// bool type.
    ///
    /// SolverImpl provides a default implementation which uses
    /// computeTruth. Clients should override this if a more efficient
    /// implementation is available.
    virtual bool computeValidity(const Query &query, Validity &result);

    /// computeTruth - Determine whether the given query is provable.
    ///
    /// The query expression is guaranteed to be non-constant and have
    /// bool type.
    virtual bool computeTruth(const Query &query, bool &isValid) = 0;

    /// computeValue - Compute a feasible value for the expression.
    ///
    /// The query expression is guaranteed to be non-constant.
    virtual bool computeValue(const Query &query, ref<Expr> &result) = 0;

    virtual bool computeInitialValues(const Query &query, const ArrayVec &objects,
                                      std::vector<std::vector<unsigned char>> &values, bool &hasSolution) = 0;
};

using SolverImplPtr = std::shared_ptr<SolverImpl>;

} // namespace klee

#endif
