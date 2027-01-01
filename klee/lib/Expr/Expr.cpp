//===-- Expr.cpp ----------------------------------------------------------===//
//
//                     The KLEE Symbolic Virtual Machine
//
// This file is distributed under the University of Illinois Open Source
// License. See LICENSE.TXT for details.
//
//===----------------------------------------------------------------------===//

#include "klee/Expr.h"
#include "klee/Common.h"
#include "klee/Printer/ExprPPrinter.h"

#include <llvm/Support/raw_os_ostream.h>

#include <iostream>

using namespace klee;

const Expr::Width Expr::InvalidWidth;
const Expr::Width Expr::Bool;
const Expr::Width Expr::Int8;
const Expr::Width Expr::Int16;
const Expr::Width Expr::Int32;
const Expr::Width Expr::Int64;
const Expr::Width Expr::Int128;

// returns 0 if b is structurally equal to *this
int Expr::compare(const Expr &b) const {
    if (this == &b) {
        return 0;
    }

    EqualExprs equal;
    return compare(b, equal);
}

/// An expression is a DAG. Without \p equal, comparing two equal expressions
/// that share no nodes with each other would visit a shared node once per path
/// that leads to it, and the number of paths can grow exponentially with depth.
int Expr::compare(const Expr &b, EqualExprs &equal) const {
    if (this == &b) {
        return 0;
    }

    Kind ak = getKind(), bk = b.getKind();
    if (ak != bk) {
        return (ak < bk) ? -1 : 1;
    }

    if (hashValue != b.hashValue) {
        return (hashValue < b.hashValue) ? -1 : 1;
    }

    // The same pair can only come up again if both nodes have several parents.
    // One reference is from a parent and one from the caller, see getKid().
    unsigned aN = getNumKids();
    bool shared = aN && refCount > 2 && b.refCount > 2;
    if (shared && equal.contains({this, &b})) {
        return 0;
    }

    if (int res = compareContents(b)) {
        return res;
    }

    for (unsigned i = 0; i < aN; i++) {
        if (int res = getKid(i)->compare(*b.getKid(i), equal)) {
            return res;
        }
    }

    if (shared) {
        equal.insert({this, &b});
    }

    return 0;
}

void Expr::printKind(llvm::raw_ostream &os, Kind k) {
    switch (k) {
#define X(C)      \
    case C:       \
        os << #C; \
        break
        X(Constant);
        X(Read);
        X(Select);
        X(Concat);
        X(Extract);
        X(ZExt);
        X(SExt);
        X(Add);
        X(Sub);
        X(Mul);
        X(UDiv);
        X(SDiv);
        X(URem);
        X(SRem);
        X(Not);
        X(And);
        X(Or);
        X(Xor);
        X(Shl);
        X(LShr);
        X(AShr);
        X(Eq);
        X(Ne);
        X(Ult);
        X(Ule);
        X(Ugt);
        X(Uge);
        X(Slt);
        X(Sle);
        X(Sgt);
        X(Sge);
#undef X
        default:
            pabort("invalid kind");
    }
}

void Expr::printWidth(llvm::raw_ostream &os, Width width) {
    switch (width) {
        case Expr::Bool:
            os << "Expr::Bool";
            break;
        case Expr::Int8:
            os << "Expr::Int8";
            break;
        case Expr::Int16:
            os << "Expr::Int16";
            break;
        case Expr::Int32:
            os << "Expr::Int32";
            break;
        case Expr::Int64:
            os << "Expr::Int64";
            break;
        default:
            os << "<invalid type: " << (unsigned) width << ">";
    }
}

ref<Expr> Expr::createImplies(const ref<Expr> &hyp, const ref<Expr> &conc) {
    return OrExpr::create(Expr::createIsZero(hyp), conc);
}

ref<Expr> Expr::createIsZero(const ref<Expr> &e) {
    return EqExpr::create(e, ConstantExpr::create(0, e->getWidth()));
}

bool Expr::isIsZeroOf(const ref<Expr> &e) const {
    if (const EqExpr *ee = dyn_cast<const EqExpr>(this))
        if (ee->getLeft()->isZero() && ee->getRight() == e)
            return true;
    return false;
}

bool Expr::isNegationOf(const ref<Expr> &e) const {
    return isIsZeroOf(e) || e->isIsZeroOf(ref<Expr>(const_cast<Expr *>(this)));
}

void Expr::print(llvm::raw_ostream &os) const {
    ExprPPrinter::printSingleExpr(os, const_cast<Expr *>(this));
}

void Expr::dump() const {
    llvm::raw_os_ostream os(std::cerr);
    this->print(os);
    os << '\n';
}
