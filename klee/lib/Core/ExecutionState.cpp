//===-- ExecutionState.cpp ------------------------------------------------===//
//
//                     The KLEE Symbolic Virtual Machine
//
// This file is distributed under the University of Illinois Open Source
// License. See LICENSE.TXT for details.
//
//===----------------------------------------------------------------------===//

#include "klee/ExecutionState.h"
#include "klee/Common.h"
#include "klee/Memory.h"

#include "llvm/Support/CommandLine.h"

#include <string>

using namespace llvm;

namespace klee {

// This is set to false in order to avoid the overhead of printing large expressions
cl::opt<bool> PrintConcretizedExpression("print-concretized-expression", cl::desc("Print concretized expression."),
                                         cl::init(false));

/***/

ExecutionState::ExecutionState(Executor &executor)
    : m_symbolic(*this, *this), llvm(m_symbolic, executor), m_interpreters({&llvm}) {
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

    if (!m_interpreters.empty()) {
        os << "(instruction: ";
        m_interpreters.top().printInstruction(os);
        os << ") ";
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

} // namespace klee
