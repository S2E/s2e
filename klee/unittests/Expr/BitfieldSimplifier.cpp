///
/// Copyright (C) 2020, Vitaly Chipounov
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

#include <klee/ExprUtils/BitfieldSimplifier.h>

using namespace klee;

namespace {

// Checks that (x | 2) & 1 <==> x & 1
TEST(BitfieldSimplifierTest, Test1) {
    BitfieldSimplifier bfs;

    auto array = Array::create("x", 128 / 8);
    auto rd = ReadExpr::createTempRead(array, Expr::Int128);

    auto c1 = ConstantExpr::create(1, Expr::Int128);
    auto c2 = ConstantExpr::create(2, Expr::Int128);

    auto o1 = OrExpr::create(rd, c2);
    auto a1 = AndExpr::create(c1, o1);

    llvm::APInt kzb;
    auto s1 = bfs.simplify(a1, &kzb);
    EXPECT_EQ(AndExpr::create(rd, c1), s1);
}

// Checks that (x & 0xf) | 0xff <==> 0xff
TEST(BitfieldSimplifierTest, Test2) {
    BitfieldSimplifier bfs;

    auto array = Array::create("x", 128 / 8);
    auto rd = ReadExpr::createTempRead(array, Expr::Int128);

    auto c1 = ConstantExpr::create(0xf, Expr::Int128);
    auto c2 = ConstantExpr::create(0xff, Expr::Int128);

    auto o1 = AndExpr::create(rd, c1);
    auto a1 = OrExpr::create(o1, c2);

    llvm::APInt kzb;
    auto s1 = bfs.simplify(a1, &kzb);
    EXPECT_EQ(c2, dyn_cast<ConstantExpr>(s1));
}

// Checks that ((x & 0xff) | 0xff) ^ 0xff <==> 0xff
TEST(BitfieldSimplifierTest, Test3) {
    BitfieldSimplifier bfs;

    auto array = Array::create("x", 128 / 8);
    auto rd = ReadExpr::createTempRead(array, Expr::Int128);

    auto c1 = ConstantExpr::create(0xff, Expr::Int128);
    auto c2 = ConstantExpr::create(0, Expr::Int128);

    auto o1 = AndExpr::create(rd, c1);
    auto o2 = OrExpr::create(o1, c1);
    auto o3 = XorExpr::create(o2, c1);

    llvm::APInt kzb;
    auto s1 = bfs.simplify(o3, &kzb);
    llvm::outs() << s1 << "\n";
    EXPECT_EQ(c2, dyn_cast<ConstantExpr>(s1));
}

// Checks that ((x | 0xff0000) >> 16) & 0xff <==> 0xff
TEST(BitfieldSimplifierTest, Test4) {
    BitfieldSimplifier bfs;

    auto array = Array::create("x", 128 / 8);
    auto rd = ReadExpr::createTempRead(array, Expr::Int128);

    auto c1 = ConstantExpr::create(0xff0000, Expr::Int128);
    auto c2 = ConstantExpr::create(0x10, Expr::Int128);
    auto c3 = ConstantExpr::create(0xff, Expr::Int128);

    auto o1 = OrExpr::create(rd, c1);
    auto o2 = LShrExpr::create(o1, c2);
    auto o3 = AndExpr::create(o2, c3);

    llvm::APInt kzb;
    auto s1 = bfs.simplify(o3, &kzb);
    llvm::outs() << s1 << "\n";
    EXPECT_EQ(c3, dyn_cast<ConstantExpr>(s1));
}

// Checks that x >> 128 <==> 0
TEST(BitfieldSimplifierTest, Test5) {
    BitfieldSimplifier bfs;

    auto array = Array::create("x", 128 / 8);
    auto rd = ReadExpr::createTempRead(array, Expr::Int128);

    auto c1 = ConstantExpr::create(128, Expr::Int128);
    auto c2 = ConstantExpr::create(0, Expr::Int128);

    auto o1 = LShrExpr::create(rd, c1);

    llvm::APInt kzb;
    auto s1 = bfs.simplify(o1, &kzb);
    llvm::outs() << s1 << "\n";
    EXPECT_EQ(c2, dyn_cast<ConstantExpr>(s1));
}

// Checks that (x << 16) & 0xffff <==> 0x0
TEST(BitfieldSimplifierTest, Test6) {
    BitfieldSimplifier bfs;

    auto array = Array::create("x", 128 / 8);
    auto rd = ReadExpr::createTempRead(array, Expr::Int128);

    auto c1 = ConstantExpr::create(0xffff, Expr::Int128);
    auto c2 = ConstantExpr::create(0x10, Expr::Int128);
    auto c3 = ConstantExpr::create(0x0, Expr::Int128);

    auto o1 = ShlExpr::create(rd, c2);
    auto o2 = AndExpr::create(o1, c1);

    llvm::APInt kzb;
    auto s1 = bfs.simplify(o2, &kzb);
    llvm::outs() << s1 << "\n";
    EXPECT_EQ(c3, dyn_cast<ConstantExpr>(s1));
}

// Checks that x << 128 <==> 0
TEST(BitfieldSimplifierTest, Test7) {
    BitfieldSimplifier bfs;

    auto array = Array::create("x", 128 / 8);
    auto rd = ReadExpr::createTempRead(array, Expr::Int128);

    auto c1 = ConstantExpr::create(128, Expr::Int128);
    auto c2 = ConstantExpr::create(0, Expr::Int128);

    auto o1 = ShlExpr::create(rd, c1);

    llvm::APInt kzb;
    auto s1 = bfs.simplify(o1, &kzb);
    llvm::outs() << s1 << "\n";
    EXPECT_EQ(c2, dyn_cast<ConstantExpr>(s1));
}

// Checks that Extract8((x & 0xF), 8) <==> 0
TEST(BitfieldSimplifierTest, Test8) {
    BitfieldSimplifier bfs;

    auto array = Array::create("x", 128 / 8);
    auto rd = ReadExpr::createTempRead(array, Expr::Int128);

    auto c1 = ConstantExpr::create(0xf, Expr::Int128);
    auto c2 = ConstantExpr::create(0, Expr::Int8);

    auto o1 = AndExpr::create(rd, c1);
    auto o2 = ExtractExpr::create(o1, 8, Expr::Int8);

    llvm::APInt kzb;
    auto s1 = bfs.simplify(o2, &kzb);
    llvm::outs() << s1 << "\n";
    EXPECT_EQ(c2, dyn_cast<ConstantExpr>(s1));
}

// Checks that ITE((x | 1) & 1, 0x1, 0x2) <==> 0x1
TEST(BitfieldSimplifierTest, Test9) {
    BitfieldSimplifier bfs;

    auto array = Array::create("x", 128 / 8);
    auto rd = ReadExpr::createTempRead(array, Expr::Int128);

    auto c1 = ConstantExpr::create(0x1, Expr::Int128);
    auto c2 = ConstantExpr::create(0x2, Expr::Int128);

    auto cnd = ExtractExpr::create(AndExpr::create(OrExpr::create(rd, c1), c1), 0, Expr::Bool);
    auto o1 = SelectExpr::create(cnd, c1, c2);

    llvm::APInt kzb;
    auto s1 = bfs.simplify(o1, &kzb);
    llvm::outs() << s1 << "\n";
    EXPECT_EQ(c1, dyn_cast<ConstantExpr>(s1));
}

// Checks that ZExt(x) & 0xff00 <==> 0x0
TEST(BitfieldSimplifierTest, Test10) {
    BitfieldSimplifier bfs;

    auto array = Array::create("x", 8);
    auto rd = ReadExpr::createTempRead(array, Expr::Int8);

    auto c1 = ConstantExpr::create(0xff00, Expr::Int128);
    auto c2 = ConstantExpr::create(0x0, Expr::Int128);

    auto o1 = ZExtExpr::create(rd, Expr::Int128);
    auto o2 = AndExpr::create(o1, c1);

    llvm::APInt kzb;
    auto s1 = bfs.simplify(o2, &kzb);
    llvm::outs() << s1 << "\n";
    EXPECT_EQ(c2, dyn_cast<ConstantExpr>(s1));
}

// Checks that Not(SExt(x | 0x80) >> 15) <==> 0xfffe
TEST(BitfieldSimplifierTest, Test11) {
    BitfieldSimplifier bfs;

    auto array = Array::create("x", 8);
    auto rd = ReadExpr::createTempRead(array, Expr::Int8);

    auto c1 = ConstantExpr::create(0x80, Expr::Int8);
    auto c2 = ConstantExpr::create(0xf, Expr::Int16);
    auto c3 = ConstantExpr::create(0xfffe, Expr::Int16);

    auto o1 = OrExpr::create(rd, c1);
    auto o2 = SExtExpr::create(o1, Expr::Int16);
    auto o3 = LShrExpr::create(o2, c2);
    auto o4 = NotExpr::create(o3);

    llvm::APInt kzb;
    auto s1 = bfs.simplify(o4, &kzb);
    llvm::outs() << s1 << "\n";
    EXPECT_EQ(c3, dyn_cast<ConstantExpr>(s1));
}

// Checks that ((x & 0x800) + (y & 0x11)) + (z & 0x84) has no bit set in 0x20000. The CPU flags
// are computed this way.
TEST(BitfieldSimplifierTest, AddOfMaskedValues) {
    BitfieldSimplifier bfs;

    auto x = ReadExpr::createTempRead(Array::create("x", 4), Expr::Int32);
    auto y = ReadExpr::createTempRead(Array::create("y", 4), Expr::Int32);
    auto z = ReadExpr::createTempRead(Array::create("z", 4), Expr::Int32);

    auto a1 = AndExpr::create(x, ConstantExpr::create(0x800, Expr::Int32));
    auto a2 = AndExpr::create(y, ConstantExpr::create(0x11, Expr::Int32));
    auto a3 = AndExpr::create(z, ConstantExpr::create(0x84, Expr::Int32));
    auto flags = AddExpr::create(AddExpr::create(a1, a2), a3);
    auto bit = AndExpr::create(flags, ConstantExpr::create(0x20000, Expr::Int32));

    auto s1 = bfs.simplify(bit);
    EXPECT_EQ(ConstantExpr::create(0, Expr::Int32), dyn_cast<ConstantExpr>(s1));
}

// Checks that a carry from unknown bits keeps the upper bits unknown: (x & 0xf) + (y & 0xf) can
// set bit 4, but not bit 5.
TEST(BitfieldSimplifierTest, AddCarry) {
    BitfieldSimplifier bfs;

    auto x = ReadExpr::createTempRead(Array::create("x", 4), Expr::Int32);
    auto y = ReadExpr::createTempRead(Array::create("y", 4), Expr::Int32);

    auto mask = ConstantExpr::create(0xf, Expr::Int32);
    auto sum = AddExpr::create(AndExpr::create(x, mask), AndExpr::create(y, mask));

    auto bit4 = bfs.simplify(AndExpr::create(sum, ConstantExpr::create(0x10, Expr::Int32)));
    EXPECT_FALSE(isa<ConstantExpr>(bit4));

    auto bit5 = bfs.simplify(AndExpr::create(sum, ConstantExpr::create(0x20, Expr::Int32)));
    EXPECT_EQ(ConstantExpr::create(0, Expr::Int32), dyn_cast<ConstantExpr>(bit5));
}

// Compares the known bits of all sums of two 3-bit values, with every combination of known and
// unknown bits, against the results of all possible additions.
TEST(BitfieldSimplifierTest, AddExhaustive) {
    const unsigned width = 3;
    const unsigned mask = (1 << width) - 1;

    auto x = ExtractExpr::create(ReadExpr::createTempRead(Array::create("x", 1), Expr::Int8), 0, width);
    auto y = ExtractExpr::create(ReadExpr::createTempRead(Array::create("y", 1), Expr::Int8), 0, width);

    // (v & unknown) | one has the known one bits "one" and the unknown bits "unknown"
    auto partial = [&](const ref<Expr> &v, unsigned unknown, unsigned one) {
        return OrExpr::create(AndExpr::create(v, ConstantExpr::create(unknown, width)),
                              ConstantExpr::create(one, width));
    };

    for (unsigned u0 = 0; u0 <= mask; ++u0) {
        for (unsigned o0 = 0; o0 <= mask; ++o0) {
            for (unsigned u1 = 0; u1 <= mask; ++u1) {
                for (unsigned o1 = 0; o1 <= mask; ++o1) {
                    if ((u0 & o0) || (u1 & o1)) {
                        continue;
                    }

                    unsigned alwaysOne = mask, everOne = 0;
                    for (unsigned a = 0; a <= mask; ++a) {
                        for (unsigned b = 0; b <= mask; ++b) {
                            unsigned sum = (((a & u0) | o0) + ((b & u1) | o1)) & mask;
                            alwaysOne &= sum;
                            everOne |= sum;
                        }
                    }

                    auto sum = AddExpr::create(partial(x, u0, o0), partial(y, u1, o1));
                    for (unsigned i = 0; i < width; ++i) {
                        BitfieldSimplifier bfs;
                        auto bit = bfs.simplify(ExtractExpr::create(sum, i, 1));
                        bool known = ((alwaysOne >> i) & 1) || !((everOne >> i) & 1);
                        ASSERT_EQ(known, isa<ConstantExpr>(bit));
                        if (known) {
                            ASSERT_EQ(ConstantExpr::create((alwaysOne >> i) & 1, 1), dyn_cast<ConstantExpr>(bit));
                        }
                    }
                }
            }
        }
    }
}

} // namespace
