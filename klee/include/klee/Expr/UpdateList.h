//===-- UpdateList.h --------------------------------------------*- C++ -*-===//
//
//                     The KLEE Symbolic Virtual Machine
//
// This file is distributed under the University of Illinois Open Source
// License. See LICENSE.TXT for details.
//
//===----------------------------------------------------------------------===//

#ifndef KLEE_EXPR_UPDATELIST_H
#define KLEE_EXPR_UPDATELIST_H

#include "klee/Expr/Array.h"
#include "klee/Expr/UpdateNode.h"

#include <boost/intrusive_ptr.hpp>

#include <atomic>

namespace klee {

class UpdateList;
typedef boost::intrusive_ptr<UpdateList> UpdateListPtr;

/// Class representing a complete list of updates into an array.
// TODO: make this class immutable
class UpdateList {
    friend class ReadExpr; // for default constructor
    static uint64_t count;

private:
    ArrayPtr root;

    /// pointer to the most recent update node
    UpdateNodePtr head;

    std::atomic<unsigned> m_refCount;

    unsigned m_hashValue;

    UpdateList(ArrayPtr _root, UpdateNodePtr _head);

    void computeHash();

public:
    static UpdateListPtr create(ArrayPtr _root, UpdateNodePtr _head) {
        return UpdateListPtr(new UpdateList(_root, _head));
    }

    /// size of this update list
    unsigned getSize() const {
        return (head ? head->getSize() : 0);
    }

    void extend(const ref<Expr> &index, const ref<Expr> &value);

    int compare(const UpdateListPtr &b) const;
    unsigned hash() const {
        return m_hashValue;
    }

    const ArrayPtr &getRoot() const {
        return root;
    }

    const UpdateNodePtr &getHead() const {
        return head;
    }

    friend void intrusive_ptr_add_ref(UpdateList *ptr);
    friend void intrusive_ptr_release(UpdateList *ptr);
};

inline void intrusive_ptr_add_ref(UpdateList *ptr) {
    ++ptr->m_refCount;
}

inline void intrusive_ptr_release(UpdateList *ptr) {
    if (--ptr->m_refCount == 0) {
        delete ptr;
    }
}

} // namespace klee

#endif // KLEE_EXPR_UPDATELIST_H
