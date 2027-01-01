//===-- ConstantExpr.h ------------------------------------------*- C++ -*-===//
//
//                     The KLEE Symbolic Virtual Machine
//
// This file is distributed under the University of Illinois Open Source
// License. See LICENSE.TXT for details.
//
//===----------------------------------------------------------------------===//

#ifndef KLEE_EXPR_CONSTANTEXPR_H
#define KLEE_EXPR_CONSTANTEXPR_H

#include "klee/ADT/Bits.h"
#include "klee/Expr/Expr.h"

#include <llvm/ADT/APInt.h>

#include <cassert>
#include <string>

namespace klee {

class ConstantExpr : public Expr {
public:
    static const Kind kind = Constant;
    static const unsigned numKids = 0;

private:
    llvm::APInt value;
    static const unsigned CET_MAX_VALUE = 4096;
    static const unsigned CET_MAX_BITS = 65;

    class Table {
    public:
        Table() {
            for (uint64_t i = 1; i < CET_MAX_BITS; ++i) {
                uint64_t max = 1ll << (i - 1);
                if (max > CET_MAX_VALUE) {
                    max = CET_MAX_VALUE;
                }

                for (uint64_t j = 0; j < max; ++j) {
                    ref<ConstantExpr> r(new ConstantExpr(llvm::APInt(i, j)));
                    _const_table[i][j] = r;
                }
            }
        }

        ref<ConstantExpr> lookup(const llvm::APInt &v) {
            const unsigned width = v.getBitWidth();
            if (width && width < CET_MAX_BITS && !v.isNegative()) {
                const uint64_t value = v.getZExtValue();
                if (value < CET_MAX_VALUE) {
                    assert(_const_table[width][value]);
                    return _const_table[width][value];
                }
            }

            ref<ConstantExpr> r(new ConstantExpr(v));
            return r;
        }

    private:
        ref<ConstantExpr> _const_table[CET_MAX_BITS][CET_MAX_VALUE];
    };

    ConstantExpr(const llvm::APInt &v) : Expr(), value(v) {
        if (v.getBitWidth() <= 64) {
            hashValue = v.getZExtValue();
        } else {
            hashValue = *v.getRawData();
        }
    }

public:
    /**
     * Custom allocation for constants.
     * There is a huge amount of churn going on with constants,
     * but the overall number of allocated constants is limited.
     */
    virtual ~ConstantExpr() {
    }

    Width getWidth() const {
        return value.getBitWidth();
    }

    Kind getKind() const {
        return Constant;
    }

    unsigned getNumKids() const {
        return 0;
    }

    ref<Expr> getKid(unsigned i) const {
        return 0;
    }

    /// getAPValue - Return the arbitrary precision value directly.
    ///
    /// Clients should generally not use the APInt value directly and instead use
    /// native ConstantExpr APIs.
    const llvm::APInt &getAPValue() const {
        return value;
    }

    /// getZExtValue - Return the constant value for a limited number of bits.
    ///
    /// This routine should be used in situations where the width of the constant
    /// is known to be limited to a certain number of bits.
    uint64_t getZExtValue(unsigned bits = 64) const {
        assert(getWidth() <= bits && "Value may be out of range!");
        return value.getZExtValue();
    }

    /// getLimitedValue - If this value is smaller than the specified limit,
    /// return it, otherwise return the limit value.
    uint64_t getLimitedValue(uint64_t Limit = ~0ULL) const {
        return value.getLimitedValue(Limit);
    }

    /// toString - Return the constant value as a decimal string.
    void toString(std::string &Res, unsigned radix = 10) const;

    int compareContents(const Expr &b) const {
        const ConstantExpr &cb = static_cast<const ConstantExpr &>(b);
        if (getWidth() != cb.getWidth())
            return getWidth() < cb.getWidth() ? -1 : 1;
        if (value == cb.value)
            return 0;
        return value.ult(cb.value) ? -1 : 1;
    }

    virtual ref<Expr> rebuild(ref<Expr> kids[]) const {
        assert(0 && "rebuild() on ConstantExpr");
        return (Expr *) this;
    }

    virtual unsigned computeHash();

    static ref<Expr> fromMemory(void *address, Width w);
    void toMemory(void *address);

    static ref<ConstantExpr> alloc(const llvm::APInt &v) {
        static Table table;
        return table.lookup(v);
    }

    static ref<ConstantExpr> alloc(uint64_t v, Width w) {
        return alloc(llvm::APInt(w, v));
    }

    static ref<ConstantExpr> create(uint64_t v, Width w) {
        assert(v == bits64::truncateToNBits(v, w) && "invalid constant");
        return alloc(v, w);
    }

    static bool classof(const Expr *E) {
        return E->getKind() == Expr::Constant;
    }
    static bool classof(const ConstantExpr *) {
        return true;
    }

    /* Utility Functions */

    /// isZero - Is this a constant zero.
    bool isZero() const {
        return getAPValue().isMinValue();
    }

    /// isOne - Is this a constant one.
    bool isOne() const {
        return getLimitedValue() == 1;
    }

    /// isTrue - Is this the true expression.
    bool isTrue() const {
        return (getWidth() == Expr::Bool && value.getBoolValue() == true);
    }

    /// isFalse - Is this the false expression.
    bool isFalse() const {
        return (getWidth() == Expr::Bool && value.getBoolValue() == false);
    }

    /// isAllOnes - Is this constant all ones.
    bool isAllOnes() const {
        return getAPValue().isAllOnes();
    }

    /* Constant Operations */

    ref<ConstantExpr> Concat(const ref<ConstantExpr> &RHS);
    ref<ConstantExpr> Extract(unsigned offset, Width W);
    ref<ConstantExpr> ZExt(Width W);
    ref<ConstantExpr> SExt(Width W);
    ref<ConstantExpr> Add(const ref<ConstantExpr> &RHS);
    ref<ConstantExpr> Sub(const ref<ConstantExpr> &RHS);
    ref<ConstantExpr> Mul(const ref<ConstantExpr> &RHS);
    ref<ConstantExpr> UDiv(const ref<ConstantExpr> &RHS);
    ref<ConstantExpr> SDiv(const ref<ConstantExpr> &RHS);
    ref<ConstantExpr> URem(const ref<ConstantExpr> &RHS);
    ref<ConstantExpr> SRem(const ref<ConstantExpr> &RHS);
    ref<ConstantExpr> And(const ref<ConstantExpr> &RHS);
    ref<ConstantExpr> Or(const ref<ConstantExpr> &RHS);
    ref<ConstantExpr> Xor(const ref<ConstantExpr> &RHS);
    ref<ConstantExpr> Shl(const ref<ConstantExpr> &RHS);
    ref<ConstantExpr> LShr(const ref<ConstantExpr> &RHS);
    ref<ConstantExpr> AShr(const ref<ConstantExpr> &RHS);

    // Comparisons return a constant expression of width 1.

    ref<ConstantExpr> Eq(const ref<ConstantExpr> &RHS);
    ref<ConstantExpr> Ne(const ref<ConstantExpr> &RHS);
    ref<ConstantExpr> Ult(const ref<ConstantExpr> &RHS);
    ref<ConstantExpr> Ule(const ref<ConstantExpr> &RHS);
    ref<ConstantExpr> Ugt(const ref<ConstantExpr> &RHS);
    ref<ConstantExpr> Uge(const ref<ConstantExpr> &RHS);
    ref<ConstantExpr> Slt(const ref<ConstantExpr> &RHS);
    ref<ConstantExpr> Sle(const ref<ConstantExpr> &RHS);
    ref<ConstantExpr> Sgt(const ref<ConstantExpr> &RHS);
    ref<ConstantExpr> Sge(const ref<ConstantExpr> &RHS);

    ref<ConstantExpr> Neg();
    ref<ConstantExpr> Not();
};

inline bool Expr::isZero() const {
    if (const ConstantExpr *CE = dyn_cast<ConstantExpr>(this))
        return CE->isZero();
    return false;
}

inline bool Expr::isTrue() const {
    assert(getWidth() == Expr::Bool && "Invalid isTrue() call!");
    if (const ConstantExpr *CE = dyn_cast<ConstantExpr>(this))
        return CE->isTrue();
    return false;
}

inline bool Expr::isFalse() const {
    assert(getWidth() == Expr::Bool && "Invalid isFalse() call!");
    if (const ConstantExpr *CE = dyn_cast<ConstantExpr>(this))
        return CE->isFalse();
    return false;
}

} // namespace klee

#endif // KLEE_EXPR_CONSTANTEXPR_H
