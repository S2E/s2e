//===-- SolverBuilders.h ----------------------------------------*- C++ -*-===//
//
//                     The KLEE Symbolic Virtual Machine
//
// This file is distributed under the University of Illinois Open Source
// License. See LICENSE.TXT for details.
//
//===----------------------------------------------------------------------===//

/// @file
/// Functions that create solvers on top of other solvers.

#ifndef KLEE_SOLVER_SOLVERBUILDERS_H
#define KLEE_SOLVER_SOLVERBUILDERS_H

#include "klee/Solver/Solver.h"

#include <string>
#include <vector>

namespace klee {

/// createValidatingSolver - Create a solver which will validate all query
/// results against an oracle, used for testing that an optimized solver has
/// the same results as an unoptimized one. This solver will assert on any
/// mismatches.
///
/// \param s - The primary underlying solver to use.
/// \param oracle - The solver to check query results against.
SolverPtr createValidatingSolver(SolverPtr &s, SolverPtr &oracle);

/// createCachingSolver - Create a solver which will cache the queries in
/// memory (without eviction).
///
/// \param s - The underlying solver to use.
SolverPtr createCachingSolver(SolverPtr &s);

/// createCexCachingSolver - Create a counterexample caching solver. This is a
/// more sophisticated cache which records counterexamples for a constraint
/// set and uses subset/superset relations among constraints to try and
/// quickly find satisfying assignments.
///
/// \param s - The underlying solver to use.
SolverPtr createCexCachingSolver(SolverPtr &s);

/// createFastCexSolver - Create a "fast counterexample solver", which tries
/// to quickly compute a satisfying assignment for a constraint set using
/// value propogation and range analysis.
///
/// \param s - The underlying solver to use.
SolverPtr createFastCexSolver(SolverPtr &s);

/// createIndependentSolver - Create a solver which will eliminate any
/// unnecessary constraints before propogating the query to the underlying
/// solver.
///
/// \param s - The underlying solver to use.
SolverPtr createIndependentSolver(SolverPtr &s);
void getIndependentConstraintsForQuery(const Query &query, std::vector<ref<Expr>> &required);

/// createKQueryLoggingSolver - Create a solver which will forward all queries
/// after writing them to the given path in .kquery format.
SolverPtr createKQueryLoggingSolver(SolverPtr &s, std::string path, int minQueryTimeToLog);

/// createSMTLIBLoggingSolver - Create a solver which will forward all queries
/// after writing them to the given path in .smt2 format
SolverPtr createSMTLIBLoggingSolver(SolverPtr &s, const std::string &path, int minQueryTimeToLog);

SolverPtr createTimingSolver(SolverPtr &s);

/// createDummySolver - Create a dummy solver implementation which always
/// fails.
SolverPtr createDummySolver();

} // namespace klee

#endif // KLEE_SOLVER_SOLVERBUILDERS_H
