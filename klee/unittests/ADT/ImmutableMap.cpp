///
/// Copyright (C) 2019, Vitaly Chipounov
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

#include <iostream>
#include "gtest/gtest.h"

#include <klee/ADT/ImmutableMap.h>

using namespace klee;

namespace {

struct Key {
    uint64_t address;
    unsigned size;

    bool operator<(const Key &a) const {
        return address + size <= a.address;
    }
};

TEST(ImmutableMapTest, Simple1) {
    typedef ImmutableMap<Key, uint64_t> MyMap;

    MyMap map;
    const unsigned MAX_COUNT = 1000000;

    for (unsigned i = 0; i < MAX_COUNT; i += 100) {
        Key key;
        key.address = i;
        key.size = 30;
        map = map.insert(std::make_pair(key, i));
    }

    for (unsigned i = 0; i < MAX_COUNT; i += 100) {
        Key key;
        key.address = i;
        key.size = 1;
        EXPECT_EQ(1ul, map.count(key));

        auto it = map.find(key);
        // EXPECT_NE(map.end(), it);
        EXPECT_EQ(i, (*it).first.address);
        EXPECT_EQ(30ul, (*it).first.size);
    }

    ASSERT_EQ(MAX_COUNT / 100, map.size());
}
} // namespace
