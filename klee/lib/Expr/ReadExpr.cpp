//===-- ReadExpr.cpp ------------------------------------------------------===//
//
//                     The KLEE Symbolic Virtual Machine
//
// This file is distributed under the University of Illinois Open Source
// License. See LICENSE.TXT for details.
//
//===----------------------------------------------------------------------===//

#include "klee/Common.h"
#include "klee/Expr.h"

#include <vector>

using namespace klee;

void ReadExpr::computeHash() {
    unsigned res = index->hash() * Expr::MAGIC_HASH_CONSTANT;
    res ^= updates->hash();
    res ^= getKind();
    hashValue = res;
}

ref<Expr> ReadExpr::create(const UpdateListPtr &ul, ref<Expr> index) {
    if (const SelectExpr *se = dyn_cast<SelectExpr>(index))
        if (se->hasConstantCases())
            return SelectExpr::create(se->getCondition(), ReadExpr::create(ul, se->getTrue()),
                                      ReadExpr::create(ul, se->getFalse()));

    // rollback index when possible...

    // XXX this doesn't really belong here... there are basically two
    // cases, one is rebuild, where we want to optimistically try various
    // optimizations when the index has changed, and the other is
    // initial creation, where we expect the ObjectState to have constructed
    // a smart UpdateList so it is not worth rescanning.

    auto un = ul->head;
    for (; un; un = un->getNext()) {
        ref<Expr> cond = EqExpr::create(index, un->getIndex());

        if (ConstantExpr *CE = dyn_cast<ConstantExpr>(cond)) {
            if (CE->isTrue())
                return un->getValue();
        } else {
            break;
        }
    }

    return ReadExpr::alloc(ul, index);
}

ref<Expr> ReadExpr::createTempRead(const ArrayPtr &array, Expr::Width w) {
    auto ul = UpdateList::create(array, 0);

    switch (w) {
        default:
            pabort("invalid width");
        case Expr::Bool:
            return ZExtExpr::create(ReadExpr::create(ul, ConstantExpr::alloc(0, Expr::Int32)), Expr::Bool);
        case Expr::Int8:
            return ReadExpr::create(ul, ConstantExpr::alloc(0, Expr::Int32));
        case Expr::Int16:
            return ConcatExpr::create(ReadExpr::create(ul, ConstantExpr::alloc(1, Expr::Int32)),
                                      ReadExpr::create(ul, ConstantExpr::alloc(0, Expr::Int32)));
        case Expr::Int32:
            return ConcatExpr::create4(ReadExpr::create(ul, ConstantExpr::alloc(3, Expr::Int32)),
                                       ReadExpr::create(ul, ConstantExpr::alloc(2, Expr::Int32)),
                                       ReadExpr::create(ul, ConstantExpr::alloc(1, Expr::Int32)),
                                       ReadExpr::create(ul, ConstantExpr::alloc(0, Expr::Int32)));
        case Expr::Int64:
            return ConcatExpr::create8(ReadExpr::create(ul, ConstantExpr::alloc(7, Expr::Int32)),
                                       ReadExpr::create(ul, ConstantExpr::alloc(6, Expr::Int32)),
                                       ReadExpr::create(ul, ConstantExpr::alloc(5, Expr::Int32)),
                                       ReadExpr::create(ul, ConstantExpr::alloc(4, Expr::Int32)),
                                       ReadExpr::create(ul, ConstantExpr::alloc(3, Expr::Int32)),
                                       ReadExpr::create(ul, ConstantExpr::alloc(2, Expr::Int32)),
                                       ReadExpr::create(ul, ConstantExpr::alloc(1, Expr::Int32)),
                                       ReadExpr::create(ul, ConstantExpr::alloc(0, Expr::Int32)));
        case Expr::Int128: {
            std::vector<ref<Expr>> en;
            for (auto i = 15; i >= 0; --i) {
                auto e = ReadExpr::create(ul, ConstantExpr::alloc(i, Expr::Int32));
                en.push_back(e);
            }
            return ConcatExpr::createN(en.size(), &en[0]);
        }
    }
}

int ReadExpr::compareContents(const Expr &b) const {
    return updates->compare(static_cast<const ReadExpr &>(b).updates);
}
