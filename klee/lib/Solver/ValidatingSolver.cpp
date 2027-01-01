//===-- ValidatingSolver.cpp ----------------------------------------------===//
//
//                     The KLEE Symbolic Virtual Machine
//
// This file is distributed under the University of Illinois Open Source
// License. See LICENSE.TXT for details.
//
//===----------------------------------------------------------------------===//

#include "klee/Common.h"
#include "klee/Constraints/ConstraintManager.h"
#include "klee/Expr.h"
#include "klee/Solver/Solver.h"
#include "klee/Solver/SolverBuilders.h"
#include "klee/Solver/SolverImpl.h"

#include <cstdlib>
#include <vector>

using namespace klee;

class ValidatingSolver : public SolverImpl {
private:
    SolverPtr solver, oracle;

    ValidatingSolver(SolverPtr _solver, SolverPtr _oracle) : solver(_solver), oracle(_oracle) {
    }

public:
    ~ValidatingSolver() {
    }

    bool computeValidity(const Query &, Validity &result);
    bool computeTruth(const Query &, bool &isValid);
    bool computeValue(const Query &, ref<Expr> &result);
    bool computeInitialValues(const Query &, const ArrayVec &objects, std::vector<std::vector<unsigned char>> &values,
                              bool &hasSolution);

    static SolverImplPtr create(SolverPtr &_solver, SolverPtr &_oracle) {
        return SolverImplPtr(new ValidatingSolver(_solver, _oracle));
    }
};

bool ValidatingSolver::computeTruth(const Query &query, bool &isValid) {
#define VOTING_SOLVER
#define VOTE_COUNT 3
#if defined(VOTING_SOLVER)
    bool results[VOTE_COUNT];
    unsigned trueCount = 0, falseCount = 0;

    for (unsigned i = 0; i < VOTE_COUNT; ++i) {
        bool res1, res2;
        if (!oracle->impl->computeTruth(query, res1))
            return false;

        if (!solver->impl->computeTruth(query, res2))
            return false;

        if (res1 == res2)
            results[i] = res1;
        else
            results[i] = rand() & 1 ? res1 : res2;

        if (results[i])
            ++trueCount;
        else
            ++falseCount;
    }

    if (trueCount > falseCount) {
        isValid = true;
    } else {
        isValid = false;
    }
    return true;
#else
    bool answer;

    if (!solver->impl->computeTruth(query, isValid))
        return false;
    if (!oracle->impl->computeTruth(query, answer))
        return false;

    if (isValid != answer)
        pabort("invalid solver result (computeTruth)");

    return true;
#endif
}

bool ValidatingSolver::computeValidity(const Query &query, Validity &result) {
#if defined(VOTING_SOLVER)
    Validity results[VOTE_COUNT];
    unsigned trueCount = 0, falseCount = 0, unknownCount = 0;
    for (unsigned i = 0; i < VOTE_COUNT; ++i) {
        Validity res1, res2;
        if (!solver->impl->computeValidity(query, res1))
            return false;

        if (!oracle->impl->computeValidity(query, res2))
            return false;

        if (res1 == res2)
            results[i] = res1;
        else
            results[i] = res1;

        switch (results[i]) {
            case Validity::True:
                ++trueCount;
                break;
            case Validity::False:
                ++falseCount;
                break;
            case Validity::Unknown:
                ++unknownCount;
                break;
            default:
                abort();
        }
    }
    if (trueCount > falseCount && falseCount >= unknownCount)
        result = Validity::True;
    else if (trueCount > unknownCount && unknownCount >= falseCount)
        result = Validity::True;
    else if (falseCount > trueCount && trueCount >= unknownCount)
        result = Validity::False;
    else if (falseCount > unknownCount && unknownCount >= trueCount)
        result = Validity::False;
    else if (unknownCount > falseCount && falseCount >= trueCount)
        result = Validity::Unknown;
    else if (unknownCount > trueCount && trueCount >= falseCount)
        result = Validity::Unknown;
    else
        abort();
    return true;
#else
    Validity answer;

    if (!solver->impl->computeValidity(query, result))
        return false;
    if (!oracle->impl->computeValidity(query, answer))
        return false;

    if (result != answer)
        pabort("invalid solver result (computeValidity)");

    return true;
#endif
}

bool ValidatingSolver::computeValue(const Query &query, ref<Expr> &result) {
    bool answer;

    if (!solver->impl->computeValue(query, result))
        return false;
    // We don't want to compare, but just make sure this is a legal
    // solution.
    if (!oracle->impl->computeTruth(query.withExpr(NeExpr::create(query.expr, result)), answer))
        return false;

    if (answer)
        pabort("invalid solver result (computeValue)");

    return true;
}

bool ValidatingSolver::computeInitialValues(const Query &query, const ArrayVec &objects,
                                            std::vector<std::vector<unsigned char>> &values, bool &hasSolution) {
    bool answer;

    if (!solver->impl->computeInitialValues(query, objects, values, hasSolution)) {
        return false;
    }

    if (hasSolution) {
        // Assert the bindings as constraints, and verify that the
        // conjunction of the actual constraints is satisfiable.
        std::vector<ref<Expr>> bindings;
        for (unsigned i = 0; i != values.size(); ++i) {
            auto &array = objects[i];
            for (unsigned j = 0; j < array->getSize(); j++) {
                unsigned char value = values[i][j];
                bindings.push_back(
                    EqExpr::create(ReadExpr::create(UpdateList::create(array, 0), ConstantExpr::alloc(j, Expr::Int32)),
                                   ConstantExpr::alloc(value, Expr::Int8)));
            }
        }
        ConstraintManager tmp(bindings);
        ref<Expr> constraints = Expr::createIsZero(query.expr);
        for (ConstraintManager::const_iterator it = query.constraints.begin(), ie = query.constraints.end(); it != ie;
             ++it)
            constraints = AndExpr::create(constraints, query.constraints.toExpr(*it));

        if (!oracle->impl->computeTruth(Query(tmp, constraints), answer))
            return false;
        if (!answer)
            pabort("invalid solver result (computeInitialValues)");
    } else {
        if (!oracle->impl->computeTruth(query, answer))
            return false;
        if (!answer)
            pabort("invalid solver result (computeInitialValues)");
    }

    return true;
}

SolverPtr klee::createValidatingSolver(SolverPtr &s, SolverPtr &oracle) {
    return Solver::create(ValidatingSolver::create(s, oracle));
}
