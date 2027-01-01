//===-- StagedSolverImpl.h --------------------------------------*- C++ -*-===//
//
//                     The KLEE Symbolic Virtual Machine
//
// This file is distributed under the University of Illinois Open Source
// License. See LICENSE.TXT for details.
//
//===----------------------------------------------------------------------===//

#ifndef KLEE_SOLVER_STAGEDSOLVERIMPL_H
#define KLEE_SOLVER_STAGEDSOLVERIMPL_H

#include "klee/Solver/IncompleteSolver.h"
#include "klee/Solver/Solver.h"
#include "klee/Solver/SolverImpl.h"

namespace klee {

/// StagedSolverImpl - Adapter class for staging an incomplete solver with
/// a complete secondary solver, to form an (optimized) complete
/// solver.
class StagedSolverImpl : public SolverImpl {
private:
    IncompleteSolverPtr primary;
    SolverPtr secondary;

    StagedSolverImpl(IncompleteSolverPtr _primary, SolverPtr _secondary);

public:
    ~StagedSolverImpl();

    bool computeTruth(const Query &, bool &isValid);
    bool computeValidity(const Query &, Validity &result);
    bool computeValue(const Query &, ref<Expr> &result);
    bool computeInitialValues(const Query &, const ArrayVec &objects, std::vector<std::vector<unsigned char>> &values,
                              bool &hasSolution);

    static SolverImplPtr create(IncompleteSolverPtr _primary, SolverPtr _secondary) {
        return SolverImplPtr(new StagedSolverImpl(_primary, _secondary));
    }
};

} // namespace klee

#endif // KLEE_SOLVER_STAGEDSOLVERIMPL_H
