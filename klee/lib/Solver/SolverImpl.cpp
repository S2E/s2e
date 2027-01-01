//===-- SolverImpl.cpp ----------------------------------------------------===//
//
//                     The KLEE Symbolic Virtual Machine
//
// This file is distributed under the University of Illinois Open Source
// License. See LICENSE.TXT for details.
//
//===----------------------------------------------------------------------===//

#include "klee/Solver/SolverImpl.h"
#include "klee/Solver/Query.h"

using namespace klee;

SolverImpl::~SolverImpl() {
}

bool SolverImpl::computeValidity(const Query &query, Validity &result) {
    bool isTrue, isFalse;
    if (!computeTruth(query, isTrue))
        return false;
    if (isTrue) {
        result = Validity::True;
    } else {
        if (!computeTruth(query.negateExpr(), isFalse))
            return false;
        result = isFalse ? Validity::False : Validity::Unknown;
    }
    return true;
}
