//===-- SymbolicState.cpp -------------------------------------------------===//
//
//                     The KLEE Symbolic Virtual Machine
//
// This file is distributed under the University of Illinois Open Source
// License. See LICENSE.TXT for details.
//
//===----------------------------------------------------------------------===//

///
/// Copyright (C) 2026, Vitaly Chipounov
///
/// Permission is hereby granted, free of charge, to any person obtaining a copy
/// of this software and associated documentation files (the "Software"), to deal
/// in the Software without restriction, including without limitation the rights
/// to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
/// copies of the Software, and to permit persons to whom the Software is
/// furnished to do so, subject to the following conditions:
///
/// The above copyright notice and this permission notice shall be included in all
/// copies or substantial portions of the Software.
///
/// THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
/// IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
/// FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
/// AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
/// LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
/// OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
/// SOFTWARE.
///

/// @file
/// See SymbolicState.h.

#include "klee/State/SymbolicState.h"

#include "klee/Common.h"
#include "klee/Memory/ObjectState.h"

#include "llvm/Support/CommandLine.h"

#include <algorithm>
#include <cassert>
#include <iterator>
#include <sstream>

using namespace llvm;

namespace klee {

cl::opt<bool> DebugLogStateMerge("debug-log-state-merge");

cl::opt<bool> ValidateSimplifier("validate-expr-simplifier",
                                 cl::desc("Checks that the simplification algorithm produced correct expressions"),
                                 cl::init(false));

cl::opt<bool> UseExprSimplifier("use-expr-simplifier", cl::desc("Apply expression simplifier for new expressions"),
                                cl::init(true));

BitfieldSimplifier SymbolicState::s_simplifier;
std::set<ObjectKey, ObjectKeyLTS> SymbolicState::s_ignoredMergeObjects;

SymbolicState::SymbolicState(IAddressSpaceListener &addressSpaceListener, IConcretizationListener &listener)
    : m_addressSpace(&addressSpaceListener), m_concolics(Assignment::create(true)), m_listener(listener) {
}

SymbolicState::SymbolicState(const SymbolicState &o, const AssignmentPtr &concolics,
                             IAddressSpaceListener &addressSpaceListener, IConcretizationListener &listener)
    : m_solver(o.m_solver), m_constraints(o.m_constraints), m_addressSpace(o.m_addressSpace), m_arrays(o.m_arrays),
      m_concolics(concolics), m_listener(listener) {
    m_addressSpace.setListener(&addressSpaceListener);
}

void SymbolicState::addSymbolicArray(const ArrayPtr &array, const std::vector<unsigned char> &concreteValues) {
    m_arrays.push_back(array);

    if (concreteValues.size() == array->getSize()) {
        m_concolics->add(array, concreteValues);
    }
}

uint64_t SymbolicState::concretize(ref<Expr> expression, const std::string &reason, bool silent) {
    if (auto ce = dyn_cast<ConstantExpr>(expression)) {
        return ce->getZExtValue();
    }

    auto value = silent ? toConstantSilent(expression) : toConstant(expression, reason);
    return value->getZExtValue();
}

bool SymbolicState::getSymbolicSolution(std::vector<std::pair<std::string, std::vector<unsigned char>>> &res) {
    for (unsigned i = 0; i != m_arrays.size(); ++i) {
        auto &arr = m_arrays[i];
        std::vector<unsigned char> data;
        for (unsigned s = 0; s < arr->getSize(); ++s) {
            ref<Expr> e = m_concolics->evaluate(arr, s);
            if (!isa<ConstantExpr>(e)) {
                (*klee_warning_stream) << "Failed to evaluate concrete value for " << arr->getName() << "[" << s
                                       << "]: " << e << "\n";
                (*klee_warning_stream) << "  Symbolics (" << m_arrays.size() << "):\n";
                for (auto it : m_arrays) {
                    (*klee_warning_stream) << "    " << it->getName() << "\n";
                }
                (*klee_warning_stream) << "  Assignments (" << m_concolics->bindings.size() << "):\n";
                for (auto it : m_concolics->bindings) {
                    (*klee_warning_stream) << "    " << it.first->getName() << "\n";
                }
                klee_warning_stream->flush();
                pabort("Failed to evaluate concrete value");
            }

            uint8_t val = dyn_cast<ConstantExpr>(e)->getZExtValue();
            data.push_back(val);
        }

        res.push_back(std::make_pair(arr->getName(), data));
    }

    return true;
}

ref<Expr> SymbolicState::simplifyExpr(const ref<Expr> &e) const {
    if (!UseExprSimplifier) {
        return e;
    }

    ref<Expr> simplified = s_simplifier.simplify(e);

    if (ValidateSimplifier) {
        bool isEqual;

        ref<Expr> originalConcrete = m_concolics->evaluate(e);
        ref<Expr> simplifiedConcrete = m_concolics->evaluate(simplified);
        isEqual = originalConcrete == simplifiedConcrete;

        if (!isEqual) {
            llvm::errs() << "Error in expression simplifier:" << '\n';
            e->dump();
            llvm::errs() << "!=" << '\n';
            simplified->dump();
            abort();
        }
    }

    return simplified;
}

ref<ConstantExpr> SymbolicState::toConstant(ref<Expr> e, const std::string &reason) {
    e = simplifyExpr(e);
    e = m_constraints.simplifyExpr(e);
    if (ConstantExpr *CE = dyn_cast<ConstantExpr>(e)) {
        return CE;
    }

    ref<ConstantExpr> value;

    ref<Expr> evalResult = m_concolics->evaluate(e);
    assert(isa<ConstantExpr>(evalResult) && "Must be concrete");
    value = dyn_cast<ConstantExpr>(evalResult);

    m_listener.onConcretize(e, value, reason);

    if (!addConstraint(EqExpr::create(e, value))) {
        abort();
    }

    return value;
}

uint64_t SymbolicState::toConstant(const ref<Expr> &value, const ObjectStateConstPtr &os, size_t offset) {
    std::stringstream ss;
    if (os->isSharedConcrete()) {
        ss << "write to always concrete memory ";
    }

    ss << "name:" << os->getName() << " offset=" << offset;
    auto s = ss.str();
    auto ce = toConstant(value, s.c_str());
    return ce->getZExtValue();
}

ref<ConstantExpr> SymbolicState::toConstantSilent(ref<Expr> e) {
    ref<Expr> evalResult = m_concolics->evaluate(e);
    assert(isa<ConstantExpr>(evalResult) && "Must be concrete");
    return dyn_cast<ConstantExpr>(evalResult);
}

ref<Expr> SymbolicState::toUnique(ref<Expr> &e) {
    e = simplifyExpr(e);
    ref<Expr> result = e;

    if (isa<ConstantExpr>(e)) {
        return result;
    }

    ref<ConstantExpr> value;

    ref<Expr> evalResult = m_concolics->evaluate(e);
    assert(isa<ConstantExpr>(evalResult) && "Must be concrete");
    value = dyn_cast<ConstantExpr>(evalResult);

    bool isTrue = false;
    Query q(constraints(), simplifyExpr(EqExpr::create(e, value)));
    bool success = solver()->mustBeTrue(q, isTrue);

    if (success && isTrue) {
        result = value;
    }

    return result;
}

bool SymbolicState::solve(const ConstraintManager &mgr, Assignment &assignment) {
    std::vector<std::vector<unsigned char>> concreteObjects;
    Query q(mgr, ConstantExpr::alloc(0, Expr::Bool));

    if (!solver()->getInitialValues(q, m_arrays, concreteObjects)) {
        return false;
    }

    assignment.clear();
    for (unsigned i = 0; i < m_arrays.size(); ++i) {
        assignment.add(m_arrays[i], concreteObjects[i]);
    }

    return true;
}

bool SymbolicState::addConstraint(const ref<Expr> &constraint, bool recomputeConcolics) {
    auto simplified = simplifyExpr(constraint);
    auto se = dyn_cast<ConstantExpr>(simplified);
    if (se && !se->isTrue()) {
        *klee_warning_stream << "Attempt to add invalid constraint:" << simplified << "\n";
        return false;
    }

    auto evaluated = m_concolics->evaluate(simplified);
    ConstantExpr *ce = dyn_cast<ConstantExpr>(evaluated);
    if (!ce) {
        *klee_warning_stream << "Constraint does not evaluate to a constant:" << evaluated << "\n";
        return false;
    }

    if (!ce->isTrue()) {
        if (recomputeConcolics) {
            ConstraintManager newConstraints = m_constraints;
            newConstraints.addConstraint(simplified);
            if (!solve(newConstraints, *m_concolics)) {
                *klee_warning_stream << "Could not compute concolic values for the new constraint\n";
                return false;
            }
        } else {
            *klee_warning_stream << "Attempted to add a constraint that requires recomputing concolic values\n";
            return false;
        }
    }

    // Constraint is good, add it to the actual set
    m_constraints.addConstraint(simplified);

    return true;
}

ObjectStatePtr SymbolicState::addExternalObject(void *addr, unsigned size, bool isReadOnly, bool isSharedConcrete) {
    auto ret = ObjectState::allocate((uint64_t) addr, size, true);
    m_addressSpace.bindObject(ret);
    ret->setSharedConcrete(isSharedConcrete);
    if (!isSharedConcrete) {
        memcpy(ret->getConcreteBuffer(), addr, size);
    }

    ret->setReadOnly(isReadOnly);

    return ret;
}

ref<Expr> SymbolicState::executeMemoryRead(uint64_t concreteAddress, unsigned bytes) {
    auto ret = m_addressSpace.read(concreteAddress, bytes * 8);
    if (!ret) {
        pabort("read failed");
    }
    return ret;
}

void SymbolicState::executeMemoryWrite(uint64_t concreteAddress, const ref<Expr> &value) {
    auto concretizer = [&](const ref<Expr> &value, const ObjectStateConstPtr &os, size_t offset) {
        return toConstant(value, os, offset);
    };

    if (!m_addressSpace.write(concreteAddress, value, concretizer)) {
        pabort("write failed");
    }
}

bool SymbolicState::getObjectsToMerge(const SymbolicState &b, std::vector<ObjectKey> &different) const {
    auto &m = *klee_message_stream;

    // We cannot merge if addresses would resolve differently in the
    // states. This means:
    //
    // 1. Any objects created since the branch in either object must
    // have been free'd.
    //
    // 2. We cannot have free'd any pre-existing object in one state
    // and not the other
    auto ai = m_addressSpace.objects.begin();
    auto bi = b.m_addressSpace.objects.begin();
    auto ae = m_addressSpace.objects.end();
    auto be = b.m_addressSpace.objects.end();
    for (; ai != ae && bi != be; ++ai, ++bi) {
        if (ai->first != bi->first) {
            if (DebugLogStateMerge) {
                if (ai->first < bi->first) {
                    m << "\t\tB misses binding for: " << hexval(ai->first.address) << "\n";
                } else {
                    m << "\t\tA misses binding for: " << hexval(bi->first.address) << "\n";
                }
            }
            return false;
        }

        if (ai->second == bi->second || s_ignoredMergeObjects.count(ai->first)) {
            continue;
        }

        const auto &os = ai->second;
        if (DebugLogStateMerge) {
            m << "\t\tmutated: " << hexval(ai->first.address) << " (" << os->getName() << ")\n";
        }

        if (os->isSharedConcrete()) {
            if (DebugLogStateMerge) {
                m << "merge failed: different shared-concrete objects\n";
            }
            return false;
        }

        different.push_back(ai->first);
    }

    if (ai != ae || bi != be) {
        if (DebugLogStateMerge) {
            m << "\t\tmappings differ\n";
        }
        return false;
    }

    return true;
}

/// Returns the constraints that are in a and not in b.
static std::set<ref<Expr>> getConstraintDifference(const ConstraintManager &a, const ConstraintManager &b) {
    auto aConstraints = a.getConstraintSet();
    auto bConstraints = b.getConstraintSet();

    std::set<ref<Expr>> ret;
    std::set_difference(aConstraints.begin(), aConstraints.end(), bConstraints.begin(), bConstraints.end(),
                        std::inserter(ret, ret.end()));
    return ret;
}

std::pair<ref<Expr>, ref<Expr>> SymbolicState::getMergeConditions(const SymbolicState &b) const {
    ref<Expr> inA = ConstantExpr::alloc(1, Expr::Bool);
    ref<Expr> inB = ConstantExpr::alloc(1, Expr::Bool);

    for (const auto &constraint : getConstraintDifference(m_constraints, b.m_constraints)) {
        inA = AndExpr::create(inA, constraint);
    }

    for (const auto &constraint : getConstraintDifference(b.m_constraints, m_constraints)) {
        inB = AndExpr::create(inB, constraint);
    }

    if (DebugLogStateMerge) {
        *klee_message_stream << "\tcondition of A: " << inA << "\n\tcondition of B: " << inB << "\n";
    }

    return {inA, inB};
}

ref<Expr> SymbolicState::merge(const SymbolicState &b) {
    // XXX is it even possible for these to differ? does it matter? probably
    // implies difference in object states?
    if (m_arrays != b.m_arrays) {
        if (DebugLogStateMerge) {
            auto &m = *klee_message_stream;
            m << "merge failed: different symbolics\n";

            for (const auto &it : m_arrays) {
                m << it->getName() << "\n";
            }
            m << "\n";
            for (const auto &it : b.m_arrays) {
                m << it->getName() << "\n";
            }
        }
        return nullptr;
    }

    std::vector<ObjectKey> different;
    if (!getObjectsToMerge(b, different)) {
        return nullptr;
    }

    auto [inA, inB] = getMergeConditions(b);

    unsigned selectCount = 0;
    for (const auto &mo : different) {
        auto os = m_addressSpace.findObject(mo.address);
        auto otherOS = b.m_addressSpace.findObject(mo.address);
        assert(os && !os->isReadOnly() && "objects mutated but not writable in merging state");
        assert(otherOS);

        auto wos = m_addressSpace.getWriteable(os);
        for (unsigned i = 0; i < mo.size; i++) {
            ref<Expr> av = wos->read8(i);
            ref<Expr> bv = otherOS->read8(i);
            if (av != bv) {
                wos->write(i, SelectExpr::create(inA, av, bv));
                ++selectCount;
            }
        }
    }

    if (DebugLogStateMerge) {
        *klee_message_stream << "\t\tcreated " << selectCount << " select expressions in memory\n";
    }

    // XXX: Need to roll back the state of the incremental solver to the last
    // common constraint.
    auto aConstraints = m_constraints.getConstraintSet();
    auto bConstraints = b.m_constraints.getConstraintSet();
    std::vector<ref<Expr>> common;
    std::set_intersection(aConstraints.begin(), aConstraints.end(), bConstraints.begin(), bConstraints.end(),
                          std::back_inserter(common));

    auto constraints = ConstraintManager();
    for (const auto &constraint : common) {
        constraints.addConstraint(constraint);
    }
    constraints.addConstraint(OrExpr::create(inA, inB));
    m_constraints = constraints;

    // XXX: do we need to recompute concolic values?

    return inA;
}

} // namespace klee
