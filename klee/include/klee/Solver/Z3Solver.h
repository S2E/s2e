//===-- Z3Solver.h ----------------------------------------------*- C++ -*-===//
//
//                     The KLEE Symbolic Virtual Machine
//
// This file is distributed under the University of Illinois Open Source
// License. See LICENSE.TXT for details.
//
//===----------------------------------------------------------------------===//

#ifndef KLEE_SOLVER_Z3SOLVER_H
#define KLEE_SOLVER_Z3SOLVER_H

#include "klee/Solver/Solver.h"

#include <memory>

namespace klee {

class Z3Solver;
using Z3SolverPtr = std::shared_ptr<Z3Solver>;

class Z3Solver : public Solver {
public:
    static Z3SolverPtr createResetSolver();
    static Z3SolverPtr createStackSolver();
    static Z3SolverPtr createAssumptionSolver();

private:
    Z3Solver(SolverImplPtr &impl);

public:
    static Z3SolverPtr create(SolverImplPtr impl) {
        return Z3SolverPtr(new Z3Solver(impl));
    }
};

} // namespace klee

#endif // KLEE_SOLVER_Z3SOLVER_H
