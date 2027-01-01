//===-- Expr.h --------------------------------------------------*- C++ -*-===//
//
//                     The KLEE Symbolic Virtual Machine
//
// This file is distributed under the University of Illinois Open Source
// License. See LICENSE.TXT for details.
//
//===----------------------------------------------------------------------===//

#ifndef KLEE_EXPR_EXPR_H
#define KLEE_EXPR_EXPR_H

#include "klee/ADT/Ref.h"

#include <llvm/Support/raw_ostream.h>

#include <inttypes.h>
#include <ostream>
#include <set>
#include <string>
#include <utility>
#include <vector>

namespace klee {

class ConstantExpr;

template <typename T> struct hash_ptr_t {
    unsigned operator()(const T *expr) const {
        return expr->hash();
    }
};

template <typename T> struct equal_ptr_t {
    unsigned operator()(const T *a, const T *b) const {
        return *a == *b;
    }
};

/// Class representing symbolic expressions.
/**

<b>Expression canonicalization</b>: we define certain rules for
canonicalization rules for Exprs in order to simplify code that
pattern matches Exprs (since the number of forms are reduced), to open
up further chances for optimization, and to increase similarity for
caching and other purposes.

The general rules are:
<ol>
<li> No Expr has all constant arguments.</li>

<li> Booleans:
    <ol type="a">
     <li> \c Ne, \c Ugt, \c Uge, \c Sgt, \c Sge are not used </li>
     <li> The only acceptable operations with boolean arguments are
          \c Not \c And, \c Or, \c Xor, \c Eq,
      as well as \c SExt, \c ZExt,
          \c Select and \c NotOptimized. </li>
     <li> The only boolean operation which may involve a constant is boolean not (<tt>== false</tt>). </li>
     </ol>
</li>

<li> Linear Formulas:
   <ol type="a">
   <li> For any subtree representing a linear formula, a constant
   term must be on the LHS of the root node of the subtree.  In particular,
   in a BinaryExpr a constant must always be on the LHS.  For example, subtraction
   by a constant c is written as <tt>add(-c, ?)</tt>.  </li>
    </ol>
</li>


<li> Chains are unbalanced to the right </li>

</ol>


<b>Steps required for adding an expr</b>:
   -# Add case to printKind
   -# Add to ExprVisitor
   -# Add to IVC (implied value concretization) if possible

Todo: Shouldn't bool \c Xor just be written as not equal?

*/

class Expr {
public:
    static const unsigned MAGIC_HASH_CONSTANT = 39;

    /// The type of an expression is simply its width, in bits.
    typedef unsigned Width;

    static const Width InvalidWidth = 0;
    static const Width Bool = 1;
    static const Width Int8 = 8;
    static const Width Int16 = 16;
    static const Width Int32 = 32;
    static const Width Int64 = 64;
    static const Width Int128 = 128;

    enum Kind {
        InvalidKind = -1,

        // Primitive

        Constant = 0,

        //// Skip old varexpr, just for deserialization, purge at some point
        Read,
        Select,
        Concat,
        Extract,

        Not,

        // Casting,
        ZExt,
        SExt,

        // All subsequent kinds are binary.

        // Arithmetic
        Add,
        Sub,
        Mul,
        UDiv,
        SDiv,
        URem,
        SRem,

        // Bit
        And,
        Or,
        Xor,
        Shl,
        LShr,
        AShr,

        // Compare
        Eq,
        Ne, ///< Not used in canonical form
        Ult,
        Ule,
        Ugt, ///< Not used in canonical form
        Uge, ///< Not used in canonical form
        Slt,
        Sle,
        Sgt, ///< Not used in canonical form
        Sge, ///< Not used in canonical form

        LastKind = Sge,

        CastKindFirst = ZExt,
        CastKindLast = SExt,
        BinaryKindFirst = Add,
        BinaryKindLast = Sge,
        CmpKindFirst = Eq,
        CmpKindLast = Sge
    };

    unsigned refCount;

    /// Pairs of expressions that were found to be structurally equivalent.
    using EqualExprs = std::set<std::pair<const Expr *, const Expr *>>;

    int compare(const Expr &b, EqualExprs &equal) const;

protected:
    unsigned hashValue;

    Expr() : refCount(0), hashValue(0) {
    }

public:
    virtual ~Expr() {
    }

    virtual Kind getKind() const = 0;
    virtual Width getWidth() const = 0;

    virtual unsigned getNumKids() const = 0;
    virtual ref<Expr> getKid(unsigned i) const = 0;

    virtual void print(llvm::raw_ostream &os) const;

    /// dump - Print the expression to stderr.
    void dump() const;

    /// Returns the pre-computed hash of the current expression
    virtual unsigned hash() const {
        return hashValue;
    }

    /// Compares `b` to `this` Expr for structural equivalence.
    ///
    /// This method effectively defines a total order over all Expr.
    ///
    /// \param [in] b Expr to compare `this` to.
    ///
    /// \return One of the following values:
    ///
    /// * -1 iff `this` is `<` `b`
    /// * 0 iff `this` is structurally equivalent to `b`
    /// * 1 iff `this` is `>` `b`
    ///
    /// `<` and `>` are binary relations that express the total order.
    int compare(const Expr &b) const;
    virtual int compareContents(const Expr &b) const {
        return 0;
    }

    // Given an array of new kids return a copy of the expression
    // but using those children.
    virtual ref<Expr> rebuild(ref<Expr> kids[/* getNumKids() */]) const = 0;

    /// isZero - Is this a constant zero.
    bool isZero() const;

    /// isTrue - Is this the true expression.
    bool isTrue() const;

    /// isFalse - Is this the false expression.
    bool isFalse() const;

    /// isIsZero - Is this expression Eq(0, e)
    bool isIsZeroOf(const ref<Expr> &e) const;

    bool isNegationOf(const ref<Expr> &e) const;

    /* Static utility methods */

    static void printKind(llvm::raw_ostream &os, Kind k);
    static void printWidth(llvm::raw_ostream &os, Expr::Width w);

    /// returns the smallest number of bytes in which the given width fits
    static inline unsigned getMinBytesForWidth(Width w) {
        return (w + 7) / 8;
    }

    /* Kind utilities */

    /* Utility creation functions */
    static ref<Expr> createCoerceToPointerType(const ref<Expr> &e);
    static ref<Expr> createImplies(const ref<Expr> &hyp, const ref<Expr> &conc);
    static ref<Expr> createIsZero(const ref<Expr> &e);

    static ref<ConstantExpr> createPointer(uint64_t v);

    static bool isValidKidWidth(unsigned kid, Width w) {
        return true;
    }
    static bool needsResultType() {
        return false;
    }

    static bool classof(const Expr *) {
        return true;
    }
};

// Comparison operators

inline bool operator==(const Expr &lhs, const Expr &rhs) {
    return lhs.compare(rhs) == 0;
}

inline bool operator<(const Expr &lhs, const Expr &rhs) {
    return lhs.compare(rhs) < 0;
}

inline bool operator!=(const Expr &lhs, const Expr &rhs) {
    return !(lhs == rhs);
}

inline bool operator>(const Expr &lhs, const Expr &rhs) {
    return rhs < lhs;
}

inline bool operator<=(const Expr &lhs, const Expr &rhs) {
    return !(lhs > rhs);
}

inline bool operator>=(const Expr &lhs, const Expr &rhs) {
    return !(lhs < rhs);
}

// Printing operators

inline llvm::raw_ostream &operator<<(llvm::raw_ostream &os, const Expr &e) {
    e.print(os);
    return os;
}

inline llvm::raw_ostream &operator<<(llvm::raw_ostream &os, const Expr::Kind kind) {
    Expr::printKind(os, kind);
    return os;
}

inline std::ostream &operator<<(std::ostream &out, const Expr::Kind kind) {
    std::string ss;
    llvm::raw_string_ostream ros(ss);
    Expr::printKind(ros, kind);
    ros.flush();
    out << ss;
    return out;
}

inline std::ostream &operator<<(std::ostream &out, const klee::ref<klee::Expr> &expr) {
    std::string ss;
    llvm::raw_string_ostream ros(ss);
    ros << expr;
    ros.flush();
    out << ss;
    return out;
}

inline llvm::raw_ostream &operator<<(llvm::raw_ostream &out, const klee::ref<klee::Expr> &expr) {
    klee::Expr *e = expr.get();
    if (e) {
        e->print(out);
    } else {
        out << "NULL";
    }
    return out;
}

typedef std::vector<ref<Expr>>::const_iterator ExprIt;

} // namespace klee

#endif // KLEE_EXPR_EXPR_H
