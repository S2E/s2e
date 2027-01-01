//===-- UpdateNode.cpp ----------------------------------------------------===//
//
//                     The KLEE Symbolic Virtual Machine
//
// This file is distributed under the University of Illinois Open Source
// License. See LICENSE.TXT for details.
//
//===----------------------------------------------------------------------===//

#include "klee/Expr.h"

#include <cassert>

using namespace klee;

UpdateNode::UpdateNode(const UpdateNodePtr &_next, const ref<Expr> &_index, const ref<Expr> &_value)
    : m_refCount(0), next(_next), index(_index), value(_value) {
    assert(_value->getWidth() == Expr::Int8 && "Update value should be 8-bit wide.");
    computeHash();
    if (next) {
        size = 1 + next->size;
    } else {
        size = 1;
    }
}

UpdateNode::~UpdateNode() {
}

int UpdateNode::compare(const UpdateNodePtr &b) const {
    if (int i = index.compare(b->index)) {
        return i;
    }
    return value.compare(b->value);
}

void UpdateNode::computeHash() {
    hashValue = index->hash() ^ value->hash();
    if (next) {
        hashValue ^= next->hash();
    }
}
