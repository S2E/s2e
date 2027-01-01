//===-- IncompleteSolver.cpp ----------------------------------------------===//
//
//                     The KLEE Symbolic Virtual Machine
//
// This file is distributed under the University of Illinois Open Source
// License. See LICENSE.TXT for details.
//
//===----------------------------------------------------------------------===//

#include "klee/Solver/IncompleteSolver.h"
#include <klee/Common.h>

#include "klee/Constraints/ConstraintManager.h"

using namespace klee;
using namespace llvm;

IncompleteSolver::PartialValidity IncompleteSolver::negatePartialValidity(PartialValidity pv) {
    switch (pv) {
        default:
            pabort("invalid partial validity");
        case MustBeTrue:
            return MustBeFalse;
        case MustBeFalse:
            return MustBeTrue;
        case MayBeTrue:
            return MayBeFalse;
        case MayBeFalse:
            return MayBeTrue;
        case TrueOrFalse:
            return TrueOrFalse;
    }
}

IncompleteSolver::PartialValidity IncompleteSolver::computeValidity(const Query &query) {
    PartialValidity trueResult = computeTruth(query);

    if (trueResult == MustBeTrue) {
        return MustBeTrue;
    } else {
        PartialValidity falseResult = computeTruth(query.negateExpr());

        if (falseResult == MustBeTrue) {
            return MustBeFalse;
        } else {
            bool trueCorrect = trueResult != None, falseCorrect = falseResult != None;

            if (trueCorrect && falseCorrect) {
                return TrueOrFalse;
            } else if (trueCorrect) { // ==> trueResult == MayBeFalse
                return MayBeFalse;
            } else if (falseCorrect) { // ==> falseResult == MayBeFalse
                return MayBeTrue;
            } else {
                return None;
            }
        }
    }
}
