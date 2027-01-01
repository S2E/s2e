//===-- ReadExpr.h ----------------------------------------------*- C++ -*-===//
//
//                     The KLEE Symbolic Virtual Machine
//
// This file is distributed under the University of Illinois Open Source
// License. See LICENSE.TXT for details.
//
//===----------------------------------------------------------------------===//

#ifndef KLEE_EXPR_READEXPR_H
#define KLEE_EXPR_READEXPR_H

#include "klee/Expr/NonConstantExpr.h"
#include "klee/Expr/UpdateList.h"

namespace klee {

/// Class representing a one byte read from an array.
class ReadExpr : public NonConstantExpr {
public:
    static const Kind kind = Read;
    static const unsigned numKids = 1;

private:
    UpdateListPtr updates;
    ref<Expr> index;

    ReadExpr(const UpdateListPtr &_updates, const ref<Expr> &_index) : updates(_updates), index(_index) {
        computeHash();
    }

    void computeHash();

public:
    virtual ~ReadExpr() {
    }

    static ref<ReadExpr> alloc(const UpdateListPtr &updates, const ref<Expr> &index) {
        return ref<ReadExpr>(new ReadExpr(updates, index));
    }

    static ref<Expr> create(const UpdateListPtr &updates, ref<Expr> i);

    /// Create a little endian read of the given type at offset 0 of the
    /// given object.
    static ref<Expr> createTempRead(const ArrayPtr &array, Expr::Width w);

    Width getWidth() const {
        return Expr::Int8;
    }
    Kind getKind() const {
        return Read;
    }

    unsigned getNumKids() const {
        return numKids;
    }
    ref<Expr> getKid(unsigned i) const {
        return !i ? index : 0;
    }

    int compareContents(const Expr &b) const;

    ref<Expr> getIndex() const {
        return index;
    }

    const UpdateListPtr &getUpdates() const {
        return updates;
    }

    virtual ref<Expr> rebuild(ref<Expr> kids[]) const {
        return create(updates, kids[0]);
    }

    static bool classof(const Expr *E) {
        return E->getKind() == Expr::Read;
    }
    static bool classof(const ReadExpr *) {
        return true;
    }
};

} // namespace klee

#endif // KLEE_EXPR_READEXPR_H
