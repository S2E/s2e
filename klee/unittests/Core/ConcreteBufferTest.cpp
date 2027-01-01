///
/// Copyright (c) 2026, Vitaly Chipounov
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
/// Tests for ConcreteBuffer.

#include "gtest/gtest.h"

#include <vector>

#include <klee/Memory/ConcreteBuffer.h>

using namespace klee;

namespace {

/// Checks that the last reference to a buffer gives its page back to the pool.
TEST(ConcreteBufferTest, ReleaseFreesPage) {
    auto pool = PagePool::get();
    auto poolCount = pool->getPoolCount();
    auto freePages = pool->getFreePages();

    std::vector<ConcreteBufferPtr> buffers;
    for (unsigned i = 0; i < 2 * PagePoolDesc::POOL_PAGE_COUNT; ++i) {
        buffers.push_back(ConcreteBuffer::create(ConcreteBuffer::PAGE_SIZE));
    }
    EXPECT_GT(pool->getPoolCount(), poolCount);

    // The copies share the buffers, so nothing is free yet.
    auto copies = buffers;
    auto usedPoolCount = pool->getPoolCount();
    buffers.clear();
    EXPECT_EQ(pool->getPoolCount(), usedPoolCount);

    copies.clear();
    EXPECT_EQ(pool->getPoolCount(), poolCount);
    EXPECT_EQ(pool->getFreePages(), freePages);
}

} // namespace
