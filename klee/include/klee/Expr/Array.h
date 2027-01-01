//===-- Array.h -------------------------------------------------*- C++ -*-===//
//
//                     The KLEE Symbolic Virtual Machine
//
// This file is distributed under the University of Illinois Open Source
// License. See LICENSE.TXT for details.
//
//===----------------------------------------------------------------------===//

#ifndef KLEE_EXPR_ARRAY_H
#define KLEE_EXPR_ARRAY_H

#include "klee/Expr/ConstantExpr.h"

#include <boost/intrusive_ptr.hpp>

#include <atomic>
#include <cassert>
#include <string>
#include <vector>

namespace klee {

class Array;
typedef boost::intrusive_ptr<Array> ArrayPtr;

// This is immutable
class Array {
private:
    // The user name, before it was stripped and made unique
    const std::string rawName;

    // Name of the array
    const std::string name;

    // FIXME: Not 64-bit clean.
    const unsigned size;

    /// constantValues - The constant initial values for this array, or empty for
    /// a symbolic array. If non-empty, this size of this array is equivalent to
    /// the array size.
    const std::vector<ref<ConstantExpr>> constantValues;

    std::atomic<unsigned> m_refCount;

    /// Array - Construct a new array object.
    ///
    /// \param _name - The name for this array. Names should generally be unique
    /// across an application, but this is not necessary for correctness, except
    /// when printing expressions. When expressions are printed the output will
    /// not parse correctly since two arrays with the same name cannot be
    /// distinguished once printed.
    Array(const std::string &_name, uint64_t _size, const ref<ConstantExpr> *constantValuesBegin = 0,
          const ref<ConstantExpr> *constantValuesEnd = 0, const std::string _rawName = "")
        : rawName(_rawName), name(_name), size(_size), constantValues(constantValuesBegin, constantValuesEnd),
          m_refCount(0) {
        aggregatedSize += _size;
        assert((isSymbolicArray() || constantValues.size() == size) && "Invalid size for constant array!");
#ifdef NDEBUG
        for (const ref<ConstantExpr> *it = constantValuesBegin; it != constantValuesEnd; ++it)
            assert(it->getWidth() == getRange() && "Invalid initial constant value!");
#endif
    }

public:
    // FIXME: This does not belong here.
    static uint64_t aggregatedSize;

    ~Array();

    static ArrayPtr create(const std::string &_name, uint64_t _size, const ref<ConstantExpr> *constantValuesBegin = 0,
                           const ref<ConstantExpr> *constantValuesEnd = 0, const std::string _rawName = "") {
        return ArrayPtr(new Array(_name, _size, constantValuesBegin, constantValuesEnd, _rawName));
    }

    bool isSymbolicArray() const {
        return constantValues.empty();
    }
    bool isConstantArray() const {
        return !isSymbolicArray();
    }

    Expr::Width getDomain() const {
        return Expr::Int32;
    }
    Expr::Width getRange() const {
        return Expr::Int8;
    }

    const std::string &getName() const {
        return name;
    }

    const std::string &getRawName() const {
        return rawName;
    }

    unsigned getSize() const {
        return size;
    }

    const std::vector<ref<ConstantExpr>> &getConstantValues() const {
        return constantValues;
    }

    friend void intrusive_ptr_add_ref(Array *ptr);
    friend void intrusive_ptr_release(Array *ptr);
};

inline void intrusive_ptr_add_ref(Array *ptr) {
    ++ptr->m_refCount;
}

inline void intrusive_ptr_release(Array *ptr) {
    if (--ptr->m_refCount == 0) {
        delete ptr;
    }
}

struct ArrayHash {
    size_t operator()(const ArrayPtr &x) const {
        return (size_t) x.get();
    }
};

struct ArrayLt {
    bool operator()(const ArrayPtr &x, const ArrayPtr &y) const {
        return x.get() < y.get();
    }
};

typedef std::vector<ArrayPtr> ArrayVec;
typedef std::vector<ArrayPtr>::const_iterator ArrayIt;

} // namespace klee

#endif // KLEE_EXPR_ARRAY_H
