//===-- UpdateNode.h --------------------------------------------*- C++ -*-===//
//
//                     The KLEE Symbolic Virtual Machine
//
// This file is distributed under the University of Illinois Open Source
// License. See LICENSE.TXT for details.
//
//===----------------------------------------------------------------------===//

#ifndef KLEE_EXPR_UPDATENODE_H
#define KLEE_EXPR_UPDATENODE_H

#include "klee/Expr/Expr.h"

#include <boost/intrusive_ptr.hpp>

#include <atomic>

namespace klee {

class UpdateNode;
typedef boost::intrusive_ptr<UpdateNode> UpdateNodePtr;

/// Class representing a byte update of an array.
class UpdateNode {
    std::atomic<unsigned> m_refCount;
    // cache instead of recalc
    unsigned hashValue;

private:
    UpdateNodePtr next;
    ref<Expr> index, value;

    /// size of this update sequence, including this update
    unsigned size;

public:
    static UpdateNodePtr create(const UpdateNodePtr &_next, const ref<Expr> &_index, const ref<Expr> &_value) {
        return UpdateNodePtr(new UpdateNode(_next, _index, _value));
    }

    unsigned getSize() const {
        return size;
    }

    int compare(const UpdateNodePtr &b) const;
    unsigned hash() const {
        return hashValue;
    }

    ref<Expr> getIndex() const {
        return index;
    }

    ref<Expr> getValue() const {
        return value;
    }

    UpdateNodePtr getNext() const {
        return next;
    }

private:
    UpdateNode(const UpdateNodePtr &_next, const ref<Expr> &_index, const ref<Expr> &_value);

    UpdateNode() : m_refCount(0), hashValue(0) {
    }

    ~UpdateNode();

    void computeHash();

    friend void intrusive_ptr_add_ref(UpdateNode *ptr);
    friend void intrusive_ptr_release(UpdateNode *ptr);
};

inline void intrusive_ptr_add_ref(UpdateNode *ptr) {
    ++ptr->m_refCount;
}

inline void intrusive_ptr_release(UpdateNode *ptr) {
    if (--ptr->m_refCount == 0) {
        delete ptr;
    }
}

} // namespace klee

#endif // KLEE_EXPR_UPDATENODE_H
