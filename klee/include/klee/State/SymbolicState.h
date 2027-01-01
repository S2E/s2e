//===-- SymbolicState.h -----------------------------------------*- C++ -*-===//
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
/// The data of an execution path that does not depend on the kind of code that
/// the path runs.

#ifndef KLEE_STATE_SYMBOLICSTATE_H
#define KLEE_STATE_SYMBOLICSTATE_H

#include "klee/Constraints/ConstraintManager.h"
#include "klee/Evaluator/Assignment.h"
#include "klee/Expr.h"
#include "klee/ExprUtils/BitfieldSimplifier.h"
#include "klee/Memory/AddressSpace.h"
#include "klee/Memory/IAddressSpaceListener.h"
#include "klee/Solver/Solver.h"
#include "klee/State/IConcretizationListener.h"
#include "klee/State/IConcretizer.h"

#include <set>
#include <string>
#include <utility>
#include <vector>

namespace klee {

/// The constraints, the concolic values, the symbolic arrays and the address space of
/// a path.
class SymbolicState : public IConcretizer {
    /// Simplifies expressions before they are stored.
    static BitfieldSimplifier s_simplifier;

    SolverPtr m_solver;
    ConstraintManager m_constraints;
    AddressSpace m_addressSpace;

    /// The symbolic arrays in the order of their creation. Test cases have one entry
    /// for each of them.
    std::vector<ArrayPtr> m_arrays;

    /// The concrete values of the symbolic arrays. They satisfy the constraints.
    AssignmentPtr m_concolics;

    IConcretizationListener &m_listener;

    /// Finds the objects whose content a merge must combine.
    ///
    /// @param b the other state
    /// @param different receives the keys of the objects
    /// @return false if the objects of the two states prevent a merge
    bool getObjectsToMerge(const SymbolicState &b, std::vector<ObjectKey> &different) const;

    /// Computes the conditions that tell the inputs of the two states apart.
    ///
    /// @param b the other state
    /// @return the conjunction of the constraints that only this state has, and the
    /// conjunction of the constraints that only the other state has
    std::pair<ref<Expr>, ref<Expr>> getMergeConditions(const SymbolicState &b) const;

public:
    /// Objects that a merge of two states does not handle. The owner of the state is
    /// responsible for them.
    static std::set<ObjectKey, ObjectKeyLTS> s_ignoredMergeObjects;

    SymbolicState(IAddressSpaceListener &addressSpaceListener, IConcretizationListener &listener);

    /// The copy would send its notifications to the owner of the original.
    SymbolicState(const SymbolicState &) = delete;

    /// Creates a copy with other concolic values, because they depend on the constraint
    /// that the fork adds.
    ///
    /// @param o the original
    /// @param concolics the concolic values of the copy, which must not share them with
    /// another state
    /// @param addressSpaceListener receives the notifications of the address space of the copy
    /// @param listener receives the concretizations of the copy
    SymbolicState(const SymbolicState &o, const AssignmentPtr &concolics, IAddressSpaceListener &addressSpaceListener,
                  IConcretizationListener &listener);

    const SolverPtr &solver() const {
        return m_solver;
    }

    void setSolver(const SolverPtr &solver) {
        m_solver = solver;
    }

    AddressSpace &addressSpace() {
        return m_addressSpace;
    }

    const AddressSpace &addressSpace() const {
        return m_addressSpace;
    }

    const std::vector<ArrayPtr> &arrays() const {
        return m_arrays;
    }

    /// Registers a new symbolic array.
    ///
    /// @param array the array
    /// @param concreteValues the concolic value of each byte. If it does not have the
    /// size of the array, the array gets no concolic values.
    void addSymbolicArray(const ArrayPtr &array, const std::vector<unsigned char> &concreteValues);

    const AssignmentPtr &concolics() const {
        return m_concolics;
    }

    void setConcolics(const AssignmentPtr &concolics) {
        m_concolics = concolics;
    }

    const ConstraintManager &constraints() const {
        return m_constraints;
    }

    void setConstraints(const ConstraintManager &constraints) {
        m_constraints = constraints;
    }

    ///
    /// \brief Add a constraints to the state
    ///
    /// Note: it is very important for the caller to check the return
    /// value of this function. An error while adding a constraint
    /// can lead to incorrect execution.
    ///
    /// \param e the constraint to add
    /// \param recomputeConcolics whether to compute a new set of input values if the new
    /// constraint is valid but does not evaluate to true with the current set of concolic values
    /// \return true if the constraint was successfully added, false otherwise
    ///
    bool addConstraint(const ref<Expr> &e, bool recomputeConcolics = false) __attribute__((warn_unused_result));

    ///
    /// \brief Compute a set of concrete inputs for the given constraints
    /// \param mgr the constraints
    /// \param assignment the concrete inputs
    /// \return true if computation was successful, false if there is no solution
    /// or some other error occured.
    ///
    bool solve(const ConstraintManager &mgr, Assignment &assignment);

    bool getSymbolicSolution(std::vector<std::pair<std::string, std::vector<unsigned char>>> &res);

    ref<Expr> simplifyExpr(const ref<Expr> &e) const;

    ///
    /// \brief Concretize the given expression, and return a possible constant value.
    ///
    /// This adds a constraint, which the listener is told about.
    ///
    /// \param e the expression to concretize
    /// \param reason documentation string stating the reason for concretization
    /// \return a concrete value
    ///
    ref<ConstantExpr> toConstant(ref<Expr> e, const std::string &reason);
    uint64_t toConstant(const ref<Expr> &value, const ObjectStateConstPtr &os, size_t offset);

    /// Returns the concolic value of the expression. This does not add a constraint.
    ref<ConstantExpr> toConstantSilent(ref<Expr> e);

    /// Calls toConstantSilent() if silent is set, and toConstant() otherwise.
    uint64_t concretize(ref<Expr> expression, const std::string &reason, bool silent = false) override;

    /// Return a unique constant value for the given expression in the
    /// given state, if it has one (i.e. it provably only has a single
    /// value). Otherwise return the original expression.
    ref<Expr> toUnique(ref<Expr> &e);

    // Given a concrete object in our [klee's] address space, add it to
    // objects checked code can reference.
    ObjectStatePtr addExternalObject(void *addr, unsigned size, bool isReadOnly, bool isSharedConcrete = false);

    ref<Expr> executeMemoryRead(uint64_t concreteAddress, unsigned bytes);
    void executeMemoryWrite(uint64_t concreteAddress, const ref<Expr> &value);

    /// Merges the other state into this one, if possible.
    ///
    /// @param b the other state
    /// @return the condition for the inputs of this state, or null if the states cannot
    /// be merged. In that case, this state does not change.
    ref<Expr> merge(const SymbolicState &b);
};

} // namespace klee

#endif // KLEE_STATE_SYMBOLICSTATE_H
