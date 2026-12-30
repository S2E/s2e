//===-- ExecutionState.cpp ------------------------------------------------===//
//
//                     The KLEE Symbolic Virtual Machine
//
// This file is distributed under the University of Illinois Open Source
// License. See LICENSE.TXT for details.
//
//===----------------------------------------------------------------------===//

#include "klee/ExecutionState.h"
#include "klee/Stats/CoreStats.h"

#include "klee/Internal/Module/Cell.h"
#include "klee/Internal/Module/KInstruction.h"
#include "klee/Internal/Module/KModule.h"

#include "klee/Expr.h"

#include "klee/Memory.h"

#include "llvm/IR/Function.h"
#include "llvm/IR/Instructions.h"
#include "llvm/Support/CommandLine.h"

#include <cassert>
#include <iomanip>
#include <iostream>
#include <map>
#include <set>
#include <stdarg.h>

using namespace llvm;

namespace klee {

cl::opt<bool> DebugLogStateMerge("debug-log-state-merge");

// This is set to false in order to avoid the overhead of printing large expressions
cl::opt<bool> PrintConcretizedExpression("print-concretized-expression", cl::desc("Print concretized expression."),
                                         cl::init(false));

/***/

ExecutionState::ExecutionState(KFunction *kf) : m_symbolic(*this, *this), llvm(m_symbolic) {
    llvm.initialize(kf);
}

ExecutionState::~ExecutionState() {
}

ExecutionStatePtr ExecutionState::clone() {
    return ExecutionStatePtr(new ExecutionState(*this));
}

void ExecutionState::addressSpaceChange(const ObjectKey &key, const ObjectStateConstPtr &oldState,
                                        const ObjectStatePtr &newState) {
}

void ExecutionState::addressSpaceObjectSplit(const ObjectStateConstPtr &oldObject,
                                             const std::vector<ObjectStatePtr> &newObjects) {
}

void ExecutionState::addressSpaceSymbolicStatusChange(const ObjectStatePtr &object, bool becameConcrete) {
}

void ExecutionState::onConcretize(const ref<Expr> &e, const ref<ConstantExpr> &value, const std::string &reason) {
    std::string s;
    raw_string_ostream os(s);

    os << "silently concretizing ";

    const auto ki = llvm.prevPC;
    if (ki && ki->inst) {
        os << "(instruction: " << ki->inst->getParent()->getParent()->getName().str() << ": " << *ki->inst << ") ";
    }

    os << "(reason: " << reason << ") ";

    if (PrintConcretizedExpression) {
        os << " expression " << e;
    }

    os << " to value " << value;

    os.flush();

    klee_warning_external(reason.c_str(), "%s", s.c_str());
}

llvm::raw_ostream &operator<<(llvm::raw_ostream &os, const MemoryMap &mm) {
    os << "{";
    MemoryMap::iterator it = mm.begin();
    MemoryMap::iterator ie = mm.end();
    if (it != ie) {
        os << "MO" << it->first.address << ":" << it->second.get();
        for (++it; it != ie; ++it)
            os << ", MO" << it->first.address << ":" << it->second.get();
    }
    os << "}";
    return os;
}

bool ExecutionState::merge(const ExecutionState &b) {
    auto &m = *klee_message_stream;
    if (DebugLogStateMerge) {
        m << "-- attempting merge of A:" << this << " with B:" << &b << "--\n";
    }

    if (!llvm.mergeable(b.llvm)) {
        return false;
    }

    // XXX is it even possible for these to differ? does it matter? probably
    // implies difference in object states?
    if (m_symbolic.arrays() != b.m_symbolic.arrays()) {
        if (DebugLogStateMerge) {
            m << "merge failed: different symbolics" << '\n';

            for (auto it : m_symbolic.arrays()) {
                m << it->getName() << "\n";
            }
            m << "\n";
            for (auto it : b.m_symbolic.arrays()) {
                m << it->getName() << "\n";
            }
        }
        return false;
    }

    std::set<ref<Expr>> aConstraints = m_symbolic.constraints().getConstraintSet();
    std::set<ref<Expr>> bConstraints = b.m_symbolic.constraints().getConstraintSet();
    std::set<ref<Expr>> commonConstraints, aSuffix, bSuffix;

    std::set_intersection(aConstraints.begin(), aConstraints.end(), bConstraints.begin(), bConstraints.end(),
                          std::inserter(commonConstraints, commonConstraints.begin()));

    std::set_difference(aConstraints.begin(), aConstraints.end(), commonConstraints.begin(), commonConstraints.end(),
                        std::inserter(aSuffix, aSuffix.end()));

    std::set_difference(bConstraints.begin(), bConstraints.end(), commonConstraints.begin(), commonConstraints.end(),
                        std::inserter(bSuffix, bSuffix.end()));
    if (DebugLogStateMerge) {
        m << "\tconstraint prefix: [";
        for (std::set<ref<Expr>>::iterator it = commonConstraints.begin(), ie = commonConstraints.end(); it != ie; ++it)
            m << *it << ", ";
        m << "]\n";
        m << "\tA suffix: [";
        for (std::set<ref<Expr>>::iterator it = aSuffix.begin(), ie = aSuffix.end(); it != ie; ++it)
            m << *it << ", ";
        m << "]\n";
        m << "\tB suffix: [";
        for (std::set<ref<Expr>>::iterator it = bSuffix.begin(), ie = bSuffix.end(); it != ie; ++it)
            m << *it << ", ";
        m << "]" << '\n';
    }

    // We cannot merge if addresses would resolve differently in the
    // states. This means:
    //
    // 1. Any objects created since the branch in either object must
    // have been free'd.
    //
    // 2. We cannot have free'd any pre-existing object in one state
    // and not the other

    std::set<ObjectKey> mutated;
    MemoryMap::iterator ai = m_symbolic.addressSpace().objects.begin();
    MemoryMap::iterator bi = b.m_symbolic.addressSpace().objects.begin();
    MemoryMap::iterator ae = m_symbolic.addressSpace().objects.end();
    MemoryMap::iterator be = b.m_symbolic.addressSpace().objects.end();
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
        if (ai->second != bi->second && !SymbolicState::s_ignoredMergeObjects.count(ai->first)) {

            auto &mo = ai->first;
            auto os = ai->second;
            if (DebugLogStateMerge)
                m << "\t\tmutated: " << hexval(mo.address) << " (" << os->getName() << ")\n";
            if (os->isSharedConcrete()) {
                if (DebugLogStateMerge) {
                    m << "merge failed: different shared-concrete objects " << '\n';
                }
                return false;
            }
            mutated.insert(mo);
        }
    }
    if (ai != ae || bi != be) {
        if (DebugLogStateMerge) {
            m << "\t\tmappings differ\n";
        }
        return false;
    }

    // merge stack

    ref<Expr> inA = ConstantExpr::alloc(1, Expr::Bool);
    ref<Expr> inB = ConstantExpr::alloc(1, Expr::Bool);

    for (std::set<ref<Expr>>::iterator it = aSuffix.begin(), ie = aSuffix.end(); it != ie; ++it) {
        inA = AndExpr::create(inA, *it);
    }

    for (std::set<ref<Expr>>::iterator it = bSuffix.begin(), ie = bSuffix.end(); it != ie; ++it) {
        inB = AndExpr::create(inB, *it);
    }

    llvm.merge(b.llvm, inA);

    int selectCountMem = 0;
    for (auto mo : mutated) {
        auto os = m_symbolic.addressSpace().findObject(mo.address);
        auto otherOS = b.m_symbolic.addressSpace().findObject(mo.address);
        assert(os && !os->isReadOnly() && "objects mutated but not writable in merging state");
        assert(otherOS);

        if (DebugLogStateMerge) {
            m << "Merging object " << os->getName() << "\n";
        }

        auto wos = m_symbolic.addressSpace().getWriteable(os);
        for (unsigned i = 0; i < mo.size; i++) {
            ref<Expr> av = wos->read8(i);
            ref<Expr> bv = otherOS->read8(i);
            if (av != bv) {
                ref<Expr> e = SelectExpr::create(inA, av, bv);
                wos->write(i, e);
                selectCountMem += 1;
            }
        }
    }

    if (DebugLogStateMerge) {
        m << "\t\tcreated " << selectCountMem << " select expressions in memory\n";
    }

    // XXX: Need to roll back the state of the incremental solver to the last
    // common constraint.

    auto constraints = ConstraintManager();
    for (std::set<ref<Expr>>::iterator it = commonConstraints.begin(), ie = commonConstraints.end(); it != ie; ++it)
        constraints.addConstraint(*it);
    constraints.addConstraint(OrExpr::create(inA, inB));
    m_symbolic.setConstraints(constraints);

    // XXX: do we need to recompute concolic values?

    return true;
}

void ExecutionState::bindObject(const ObjectStatePtr &os, bool isLocal) {
    m_symbolic.addressSpace().bindObject(os);

    // Its possible that multiple bindings of the same mo in the state
    // will put multiple copies on this list, but it doesn't really
    // matter because all we use this list for is to unbind the object
    // on function return.
    if (isLocal) {
        llvm.stack.back().allocas.push_back(os->getKey());
    }
}

void ExecutionState::executeAlloc(ref<Expr> size, bool isLocal, KInstruction *target) {
    size = m_symbolic.toUnique(size);
    if (ConstantExpr *CE = dyn_cast<ConstantExpr>(size)) {
        auto mo = ObjectState::allocate(0, CE->getZExtValue(), false);
        if (!mo) {
            llvm.bindLocal(target, ConstantExpr::alloc(0, Context::get().getPointerWidth()));
        } else {
            bindObject(mo, isLocal);
            llvm.bindLocal(target, mo->getBaseExpr());
        }
    } else {
        pabort("S2E should not cause allocs with symbolic size");
        abort();
    }
}

} // namespace klee
