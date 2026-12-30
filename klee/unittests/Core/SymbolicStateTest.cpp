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
/// Tests for SymbolicState.

#include <gtest/gtest.h>

#include <klee/Context.h>
#include <klee/Memory.h>
#include <klee/SymbolicState.h>

using namespace klee;

namespace {

/// Owns a symbolic state and counts its notifications.
class TestOwner : public IAddressSpaceListener, public IConcretizationListener {
public:
    unsigned m_changeCount = 0;
    unsigned m_concretizeCount = 0;
    SymbolicState m_symbolic;

    TestOwner() : m_symbolic(*this, *this) {
    }

    TestOwner(const TestOwner &o) : m_symbolic(o.m_symbolic, *this, *this) {
        m_symbolic.setConcolics(Assignment::create(o.m_symbolic.concolics()));
    }

    void addressSpaceChange(const ObjectKey &key, const ObjectStateConstPtr &oldState,
                            const ObjectStatePtr &newState) override {
        ++m_changeCount;
    }

    void addressSpaceObjectSplit(const ObjectStateConstPtr &oldObject,
                                 const std::vector<ObjectStatePtr> &newObjects) override {
    }

    void addressSpaceSymbolicStatusChange(const ObjectStatePtr &object, bool becameConcrete) override {
    }

    void onConcretize(const ref<Expr> &e, const ref<ConstantExpr> &value, const std::string &reason) override {
        ++m_concretizeCount;
    }
};

class SymbolicStateTest : public ::testing::Test {
protected:
    uint32_t m_data = 1;
    TestOwner m_a;
    ref<Expr> m_input;

    void SetUp() override {
        Context::initialize(true, Expr::Int64);
        m_a.m_symbolic.addExternalObject(&m_data, sizeof(m_data), false);
        m_input = addArray(m_a, "input", 5);
    }

    /// Adds a symbolic 32-bit value.
    static ref<Expr> addArray(TestOwner &owner, const std::string &name, uint8_t value) {
        auto array = Array::create(name, sizeof(uint32_t), nullptr, nullptr, name);
        owner.m_symbolic.addSymbolicArray(array, {value, 0, 0, 0});
        return ReadExpr::createTempRead(array, Expr::Int32);
    }

    ref<Expr> read(TestOwner &owner) {
        return owner.m_symbolic.executeMemoryRead((uint64_t) &m_data, sizeof(m_data));
    }

    void write(TestOwner &owner, uint32_t value) {
        owner.m_symbolic.executeMemoryWrite((uint64_t) &m_data, ConstantExpr::create(value, Expr::Int32));
    }

    /// Replaces the concolic value of the input.
    void setInput(TestOwner &owner, uint8_t value) {
        auto concolics = Assignment::create(true);
        concolics->add(owner.m_symbolic.arrays()[0], {value, 0, 0, 0});
        owner.m_symbolic.setConcolics(concolics);
    }

    /// Returns the value of the data in memory for the given input.
    uint64_t evaluateData(TestOwner &owner, uint8_t input) {
        setInput(owner, input);
        return owner.m_symbolic.toConstantSilent(read(owner))->getZExtValue();
    }
};

TEST_F(SymbolicStateTest, CopyIsIndependent) {
    TestOwner b(m_a);
    ASSERT_EQ(b.m_symbolic.arrays().size(), 1u);
    ASSERT_EQ(b.m_symbolic.constraints().size(), 0u);

    m_a.m_changeCount = 0;
    write(b, 2);
    addArray(b, "input2", 6);
    EXPECT_EQ(b.m_symbolic.concretize(m_input, "test"), 5u);

    EXPECT_EQ(b.m_concretizeCount, 1u);
    EXPECT_GT(b.m_changeCount, 0u);
    EXPECT_EQ(b.m_symbolic.constraints().size(), 1u);
    EXPECT_EQ(read(b), ConstantExpr::create(2, Expr::Int32));

    EXPECT_EQ(m_a.m_concretizeCount, 0u);
    EXPECT_EQ(m_a.m_changeCount, 0u);
    EXPECT_EQ(m_a.m_symbolic.constraints().size(), 0u);
    EXPECT_EQ(m_a.m_symbolic.arrays().size(), 1u);
    EXPECT_EQ(m_a.m_symbolic.concolics()->bindings.size(), 1u);
    EXPECT_EQ(read(m_a), ConstantExpr::create(1, Expr::Int32));

    // The original must also stop writing to the object that the copy uses.
    write(m_a, 3);
    EXPECT_EQ(read(b), ConstantExpr::create(2, Expr::Int32));
}

TEST_F(SymbolicStateTest, SilentConcretizationAddsNoConstraint) {
    EXPECT_EQ(m_a.m_symbolic.concretize(m_input, "test", true), 5u);
    EXPECT_EQ(m_a.m_concretizeCount, 0u);
    EXPECT_EQ(m_a.m_symbolic.constraints().size(), 0u);
}

TEST_F(SymbolicStateTest, MergeCombinesMemoryAndConstraints) {
    auto common = UltExpr::create(m_input, ConstantExpr::create(100, Expr::Int32));
    auto condition = UltExpr::create(m_input, ConstantExpr::create(10, Expr::Int32));
    ASSERT_TRUE(m_a.m_symbolic.addConstraint(common));

    TestOwner b(m_a);
    ASSERT_TRUE(m_a.m_symbolic.addConstraint(condition));
    setInput(b, 20);
    ASSERT_TRUE(b.m_symbolic.addConstraint(Expr::createIsZero(condition)));
    write(m_a, 2);
    write(b, 3);

    auto inA = m_a.m_symbolic.merge(b.m_symbolic);
    ASSERT_NE(inA.get(), nullptr);

    EXPECT_EQ(evaluateData(m_a, 5), 2u);
    EXPECT_TRUE(m_a.m_symbolic.concolics()->evaluate(inA)->isTrue());
    EXPECT_EQ(evaluateData(m_a, 20), 3u);
    EXPECT_TRUE(m_a.m_symbolic.concolics()->evaluate(inA)->isFalse());

    // The constraints must allow the inputs of both states and no other input.
    auto isAllowed = [&](uint8_t input) {
        setInput(m_a, input);
        for (const auto &constraint : m_a.m_symbolic.constraints()) {
            if (!m_a.m_symbolic.concolics()->evaluate(constraint)->isTrue()) {
                return false;
            }
        }
        return true;
    };
    EXPECT_TRUE(isAllowed(5));
    EXPECT_TRUE(isAllowed(20));
    EXPECT_FALSE(isAllowed(100));

    // The merge does not modify the other state.
    EXPECT_EQ(read(b), ConstantExpr::create(3, Expr::Int32));
}

TEST_F(SymbolicStateTest, DifferentObjectsPreventMerge) {
    TestOwner b(m_a);
    uint32_t other = 0;
    b.m_symbolic.addExternalObject(&other, sizeof(other), false);
    write(b, 2);
    ASSERT_TRUE(m_a.m_symbolic.addConstraint(UltExpr::create(m_input, ConstantExpr::create(10, Expr::Int32))));

    EXPECT_EQ(m_a.m_symbolic.merge(b.m_symbolic).get(), nullptr);

    // A merge that fails does not change the state.
    EXPECT_EQ(read(m_a), ConstantExpr::create(1, Expr::Int32));
    EXPECT_EQ(m_a.m_symbolic.constraints().size(), 1u);
}

TEST_F(SymbolicStateTest, DifferentSymbolicArraysPreventMerge) {
    TestOwner b(m_a);
    addArray(b, "input2", 6);
    EXPECT_EQ(m_a.m_symbolic.merge(b.m_symbolic).get(), nullptr);
}

} // namespace
