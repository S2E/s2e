//===-- ExtractExpr.h -------------------------------------------*- C++ -*-===//
//
//                     The KLEE Symbolic Virtual Machine
//
// This file is distributed under the University of Illinois Open Source
// License. See LICENSE.TXT for details.
//
//===----------------------------------------------------------------------===//

#ifndef KLEE_EXPR_EXTRACTEXPR_H
#define KLEE_EXPR_EXTRACTEXPR_H

#include "klee/Expr/NonConstantExpr.h"

namespace klee {

/** This class represents an extract from expression {\tt expr}, at
    bit offset {\tt offset} of width {\tt width}.  Bit 0 is the right most
    bit of the expression.
 */
class ExtractExpr : public NonConstantExpr {
public:
    static const Kind kind = Extract;
    static const unsigned numKids = 1;

private:
    ref<Expr> expr;
    unsigned offset;
    Width width;

public:
    virtual ~ExtractExpr() {
    }

    static ref<Expr> alloc(const ref<Expr> &e, unsigned o, Width w) {
        return ref<Expr>(new ExtractExpr(e, o, w));
    }

    /// Creates an ExtractExpr with the given bit offset and width
    static ref<Expr> create(const ref<Expr> &e, unsigned bitOff, Width w);

    Width getWidth() const {
        return width;
    }
    Kind getKind() const {
        return Extract;
    }

    unsigned getOffset() const {
        return offset;
    }

    ref<Expr> getExpr() const {
        return expr;
    }

    unsigned getNumKids() const {
        return numKids;
    }
    ref<Expr> getKid(unsigned i) const {
        return expr;
    }

    int compareContents(const Expr &b) const {
        const ExtractExpr &eb = static_cast<const ExtractExpr &>(b);
        if (offset != eb.offset)
            return offset < eb.offset ? -1 : 1;
        if (width != eb.width)
            return width < eb.width ? -1 : 1;
        return 0;
    }

    virtual ref<Expr> rebuild(ref<Expr> kids[]) const {
        return create(kids[0], offset, width);
    }

private:
    ExtractExpr(const ref<Expr> &e, unsigned b, Width w) : expr(e), offset(b), width(w) {
        computeHash();
    }

    void computeHash();

public:
    static bool classof(const Expr *E) {
        return E->getKind() == Expr::Extract;
    }
    static bool classof(const ExtractExpr *) {
        return true;
    }
};

} // namespace klee

#endif // KLEE_EXPR_EXTRACTEXPR_H
