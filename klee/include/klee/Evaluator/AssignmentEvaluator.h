//===-- AssignmentEvaluator.h -----------------------------------*- C++ -*-===//
//
//                     The KLEE Symbolic Virtual Machine
//
// This file is distributed under the University of Illinois Open Source
// License. See LICENSE.TXT for details.
//
//===----------------------------------------------------------------------===//

#ifndef KLEE_EVALUATOR_ASSIGNMENTEVALUATOR_H
#define KLEE_EVALUATOR_ASSIGNMENTEVALUATOR_H

#include "klee/Evaluator/Assignment.h"
#include "klee/Evaluator/ExprEvaluator.h"

namespace klee {

class AssignmentEvaluator : public ExprEvaluator {
    const Assignment &a;

protected:
    ref<Expr> getInitialValue(const ArrayPtr &mo, unsigned index) {
        return a.evaluate(mo, index);
    }

public:
    AssignmentEvaluator(const Assignment &_a) : a(_a) {
    }
};

} // namespace klee

#endif // KLEE_EVALUATOR_ASSIGNMENTEVALUATOR_H
