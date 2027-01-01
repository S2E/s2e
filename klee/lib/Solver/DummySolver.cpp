//===-- DummySolver.cpp ---------------------------------------------------===//
//
//                     The KLEE Symbolic Virtual Machine
//
// This file is distributed under the University of Illinois Open Source
// License. See LICENSE.TXT for details.
//
//===----------------------------------------------------------------------===//

#include "klee/Solver/Solver.h"
#include "klee/Solver/SolverBuilders.h"
#include "klee/Solver/SolverImpl.h"
#include "klee/Stats/SolverStats.h"

using namespace klee;

class DummySolverImpl : public SolverImpl {
private:
    DummySolverImpl() {
    }

public:
    bool computeValidity(const Query &, Validity &result) {
        ++*stats::queries;
        // FIXME: We should have stats::queriesFail;
        return false;
    }
    bool computeTruth(const Query &, bool &isValid) {
        ++*stats::queries;
        // FIXME: We should have stats::queriesFail;
        return false;
    }
    bool computeValue(const Query &, ref<Expr> &result) {
        ++*stats::queries;
        ++*stats::queryCounterexamples;
        return false;
    }
    bool computeInitialValues(const Query &, const ArrayVec &objects, std::vector<std::vector<unsigned char>> &values,
                              bool &hasSolution) {
        ++*stats::queries;
        ++*stats::queryCounterexamples;
        return false;
    }

    static SolverImplPtr create() {
        return SolverImplPtr(new DummySolverImpl());
    }
};

SolverPtr klee::createDummySolver() {
    return Solver::create(DummySolverImpl::create());
}
