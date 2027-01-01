//===-- ObjectKey.h ---------------------------------------------*- C++ -*-===//
//
//                     The KLEE Symbolic Virtual Machine
//
// This file is distributed under the University of Illinois Open Source
// License. See LICENSE.TXT for details.
//
//===----------------------------------------------------------------------===//

#ifndef KLEE_MEMORY_OBJECTKEY_H
#define KLEE_MEMORY_OBJECTKEY_H

#include "klee/Context.h"
#include "klee/Expr.h"

#include <stdint.h>

namespace klee {

struct ObjectKey {
    uint64_t address;
    unsigned size;

    ObjectKey() : address(0), size(0) {
    }

    ref<ConstantExpr> getBaseExpr() const {
        return ConstantExpr::create(address, Context::get().getPointerWidth());
    }

    bool operator==(const ObjectKey &a) const {
        return a.address == address && a.size == size;
    }

    bool operator!=(const ObjectKey &a) const {
        return !(*this == a);
    }

    bool operator<(const ObjectKey &a) const {
        return address + size <= a.address;
    }
};

/// Function object ordering ObjectKey's by address and size.
struct ObjectKeyLTS {
    bool operator()(const ObjectKey &a, const ObjectKey &b) const {
        return a.address + a.size <= b.address;
    }
};

} // namespace klee

#endif // KLEE_MEMORY_OBJECTKEY_H
