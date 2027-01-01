//===-- ArithmeticExprs.cpp -----------------------------------------------===//
//
//                     The KLEE Symbolic Virtual Machine
//
// This file is distributed under the University of Illinois Open Source
// License. See LICENSE.TXT for details.
//
//===----------------------------------------------------------------------===//

#include "klee/Expr.h"

#include <algorithm>
#include <utility>
#include <vector>

using namespace klee;

static ref<Expr> AndExpr_create(Expr *l, Expr *r);
static ref<Expr> XorExpr_create(Expr *l, Expr *r);

static ref<Expr> AndExpr_createPartialR(const ref<ConstantExpr> &cl, Expr *r);
static ref<Expr> SubExpr_createPartialR(const ref<ConstantExpr> &cl, Expr *r);
static ref<Expr> XorExpr_createPartialR(const ref<ConstantExpr> &cl, Expr *r);

static ref<Expr> AddExpr_createPartialR(const ref<ConstantExpr> &cl, Expr *r) {
    Expr::Width type = cl->getWidth();

    if (type == Expr::Bool) {
        return XorExpr_createPartialR(cl, r);
    } else if (cl->isZero()) {
        return r;
    } else {
        Expr::Kind rk = r->getKind();
        if (rk == Expr::Add && isa<ConstantExpr>(r->getKid(0))) { // A + (B+c) == (A+B) + c
            return AddExpr::create(AddExpr::create(cl, r->getKid(0)), r->getKid(1));
        } else if (rk == Expr::Sub && isa<ConstantExpr>(r->getKid(0))) { // A + (B-c) == (A+B) - c
            return SubExpr::create(AddExpr::create(cl, r->getKid(0)), r->getKid(1));
        } else {
            return AddExpr::alloc(cl, r);
        }
    }
}
static ref<Expr> AddExpr_createPartial(Expr *l, const ref<ConstantExpr> &cr) {
    return AddExpr_createPartialR(cr, l);
}
static ref<Expr> AddExpr_create(Expr *l, Expr *r) {
    Expr::Width type = l->getWidth();

    if (type == Expr::Bool) {
        return XorExpr_create(l, r);
    } else {
        Expr::Kind lk = l->getKind(), rk = r->getKind();
        if (lk == Expr::Add && isa<ConstantExpr>(l->getKid(0))) { // (k+a)+b = k+(a+b)
            return AddExpr::create(l->getKid(0), AddExpr::create(l->getKid(1), r));
        } else if (lk == Expr::Sub && isa<ConstantExpr>(l->getKid(0))) { // (k-a)+b = k+(b-a)
            return AddExpr::create(l->getKid(0), SubExpr::create(r, l->getKid(1)));
        } else if (rk == Expr::Add && isa<ConstantExpr>(r->getKid(0))) { // a + (k+b) = k+(a+b)
            return AddExpr::create(r->getKid(0), AddExpr::create(l, r->getKid(1)));
        } else if (rk == Expr::Sub && isa<ConstantExpr>(r->getKid(0))) { // a + (k-b) = k+(a-b)
            return AddExpr::create(r->getKid(0), SubExpr::create(l, r->getKid(1)));
        } else {
            return AddExpr::alloc(l, r);
        }
    }
}

static ref<Expr> SubExpr_createPartialR(const ref<ConstantExpr> &cl, Expr *r) {
    Expr::Width type = cl->getWidth();

    if (type == Expr::Bool) {
        return XorExpr_createPartialR(cl, r);
    } else {
        Expr::Kind rk = r->getKind();
        if (rk == Expr::Add && isa<ConstantExpr>(r->getKid(0))) { // A - (B+c) == (A-B) - c
            return SubExpr::create(SubExpr::create(cl, r->getKid(0)), r->getKid(1));
        } else if (rk == Expr::Sub && isa<ConstantExpr>(r->getKid(0))) { // A - (B-c) == (A-B) + c
            return AddExpr::create(SubExpr::create(cl, r->getKid(0)), r->getKid(1));
        } else {
            return SubExpr::alloc(cl, r);
        }
    }
}
static ref<Expr> SubExpr_createPartial(Expr *l, const ref<ConstantExpr> &cr) {
    // l - c => l + (-c)
    return AddExpr_createPartial(l, ConstantExpr::alloc(0, cr->getWidth())->Sub(cr));
}
static ref<Expr> SubExpr_create(Expr *l, Expr *r) {
    Expr::Width type = l->getWidth();

    if (type == Expr::Bool) {
        return XorExpr_create(l, r);
    } else if (*l == *r) {
        return ConstantExpr::alloc(0, type);
    } else {
        Expr::Kind lk = l->getKind(), rk = r->getKind();
        if (lk == Expr::Add && isa<ConstantExpr>(l->getKid(0))) { // (k+a)-b = k+(a-b)
            return AddExpr::create(l->getKid(0), SubExpr::create(l->getKid(1), r));
        } else if (lk == Expr::Sub && isa<ConstantExpr>(l->getKid(0))) { // (k-a)-b = k-(a+b)
            return SubExpr::create(l->getKid(0), AddExpr::create(l->getKid(1), r));
        } else if (rk == Expr::Add && isa<ConstantExpr>(r->getKid(0))) { // a - (k+b) = (a-c) - k
            return SubExpr::create(SubExpr::create(l, r->getKid(1)), r->getKid(0));
        } else if (rk == Expr::Sub && isa<ConstantExpr>(r->getKid(0))) { // a - (k-b) = (a+b) - k
            return SubExpr::create(AddExpr::create(l, r->getKid(1)), r->getKid(0));
        } else {
            return SubExpr::alloc(l, r);
        }
    }
}

static ref<Expr> MulExpr_createPartialR(const ref<ConstantExpr> &cl, Expr *r) {
    Expr::Width type = cl->getWidth();

    if (type == Expr::Bool) {
        return AndExpr_createPartialR(cl, r);
    } else if (cl->isOne()) {
        return r;
    } else if (cl->isZero()) {
        return cl;
    } else {
        return MulExpr::alloc(cl, r);
    }
}
static ref<Expr> MulExpr_createPartial(Expr *l, const ref<ConstantExpr> &cr) {
    return MulExpr_createPartialR(cr, l);
}
static ref<Expr> MulExpr_create(Expr *l, Expr *r) {
    Expr::Width type = l->getWidth();

    if (type == Expr::Bool) {
        return AndExpr::alloc(l, r);
    } else {
        return MulExpr::alloc(l, r);
    }
}

static ref<Expr> AndExpr_createPartial(Expr *l, const ref<ConstantExpr> &cr) {
    if (cr->isAllOnes()) {
        return l;
    } else if (cr->isZero()) {
        return cr;
    } else if (OrExpr *ol = dyn_cast<OrExpr>(l)) {
        // b and c are const =>
        // (a or b) and c => (a and c) or (b and c) => (a and c) or const
        // This is useful in case (b and c) evaluate to 0.
        const ref<ConstantExpr> &c = cr;
        const ref<Expr> a = ol->getKid(0);
        const ref<ConstantExpr> b = dyn_cast<ConstantExpr>(ol->getKid(1));
        if (b && !(c->getAPValue() & b->getAPValue())) {
            return AndExpr::create(a, c);
        }
    } else if (AndExpr *al = dyn_cast<AndExpr>(l)) {
        // (a and const 1) and const2 => a and (const1 and const2)
        const ref<Expr> a = al->getKid(0);
        const ref<ConstantExpr> c1 = cr;
        const ref<ConstantExpr> c2 = dyn_cast<ConstantExpr>(al->getKid(1));
        if (c2) {
            return AndExpr::create(a, AndExpr::create(c1, c2));
        }
    } else if (const ZExtExpr *ze = dyn_cast<ZExtExpr>(l)) {
        // And wN (ZExt wN X_M) mask where mask == 2^M-1 => ZExt wN X_M
        // ZExt already zeros bits above M, so masking by the inner width is redundant.
        auto innerW = ze->getKid(0)->getWidth();
        if (innerW <= 64 && cr->getWidth() <= 64 && cr->getZExtValue() == bitmask<uint64_t>(innerW)) {
            return l;
        }
    }

    return AndExpr::alloc(l, cr);
}

static ref<Expr> AndExpr_createPartialR(const ref<ConstantExpr> &cl, Expr *r) {
    return AndExpr_createPartial(r, cl);
}

static ref<Expr> AndExpr_create(Expr *l, Expr *r) {
    if (l->isNegationOf(r))
        return ConstantExpr::create(0, Expr::Bool);
    // And wN (ZExt wN X_M) (ZExt wN Y_M) => ZExt wN (And wM X_M Y_M)
    if (const ZExtExpr *lz = dyn_cast<ZExtExpr>(l)) {
        if (const ZExtExpr *rz = dyn_cast<ZExtExpr>(r)) {
            ref<Expr> lx = lz->getKid(0);
            ref<Expr> rx = rz->getKid(0);
            if (lx->getWidth() == rx->getWidth()) {
                return ZExtExpr::create(AndExpr::create(lx, rx), l->getWidth());
            }
        }
    }
    if (OrExpr *ae = dyn_cast<OrExpr>(l)) {
        // (!r || b) && r == b && r
        if (ae->getLeft()->isNegationOf(r))
            return AndExpr::create(ae->getRight(), r);
        if (ae->getRight()->isNegationOf(r))
            return AndExpr::create(ae->getLeft(), r);
    }
    if (OrExpr *ae = dyn_cast<OrExpr>(r)) {
        // l && (!l || b) == l && b
        if (ae->getLeft()->isNegationOf(l))
            return AndExpr::create(l, ae->getRight());
        if (ae->getRight()->isNegationOf(l))
            return AndExpr::create(l, ae->getLeft());
    }
    return AndExpr::alloc(l, r);
}

/// Rewrites an Or that puts two values side by side as a Concat, so that
/// extracting one of them gives back the original expression:
///
///   Or (Shl (ZExt high) shift) (ZExt low) => Concat high low
///
/// Either value can also be a constant. This is how 128-bit loads and stores
/// combine two 64-bit halves. Narrower expressions are left alone.
///
/// \return null if the expression does not have this form
static ref<Expr> SimplifyOrToConcat(const ref<Expr> &l, const ref<Expr> &r) {
    Expr::Width width = l->getWidth();
    if (width <= Expr::Int64) {
        return nullptr;
    }

    // Returns the number of low bits that the value may use
    auto getLowWidth = [](const ref<Expr> &e) -> Expr::Width {
        if (const ZExtExpr *ze = dyn_cast<ZExtExpr>(e)) {
            return ze->getSrc()->getWidth();
        } else if (const ConstantExpr *ce = dyn_cast<ConstantExpr>(e)) {
            return std::max(1u, ce->getAPValue().getActiveBits());
        }
        return e->getWidth();
    };

    for (const auto &[high, low] : {std::make_pair(l, r), std::make_pair(r, l)}) {
        Expr::Width lowWidth = getLowWidth(low);
        if (lowWidth >= width) {
            continue;
        }

        if (const ConstantExpr *ce = dyn_cast<ConstantExpr>(high)) {
            if (ce->getAPValue().countr_zero() >= lowWidth) {
                return ConcatExpr::create(ExtractExpr::create(high, lowWidth, width - lowWidth),
                                          ExtractExpr::create(low, 0, lowWidth));
            }
        } else if (const ShlExpr *shl = dyn_cast<ShlExpr>(high)) {
            const ConstantExpr *amount = dyn_cast<ConstantExpr>(shl->getRight());
            if (amount && amount->getLimitedValue() >= lowWidth && amount->getLimitedValue() < width) {
                Expr::Width shift = amount->getLimitedValue();
                return ConcatExpr::create(ExtractExpr::create(shl->getLeft(), 0, width - shift),
                                          ExtractExpr::create(low, 0, shift));
            }
        }
    }

    return nullptr;
}

static ref<Expr> OrExpr_createPartial(Expr *l, const ref<ConstantExpr> &cr) {
    if (cr->isAllOnes()) {
        return cr;
    } else if (cr->isZero()) {
        return l;
    } else if (const OrExpr *ol = dyn_cast<OrExpr>(l)) {
        // Compact or(or(a, const1), const2) => or(a, const1 | const2)
        ref<ConstantExpr> const2 = dyn_cast<ConstantExpr>(ol->getKid(1));
        if (const2) {
            return OrExpr::create(ol->getKid(0), OrExpr::create(cr, const2));
        }
        return OrExpr::alloc(l, cr);
    } else if (auto concat = SimplifyOrToConcat(l, cr)) {
        return concat;
    } else {
        return OrExpr::alloc(l, cr);
    }
}

static ref<Expr> OrExpr_createPartialR(const ref<ConstantExpr> &cl, Expr *r) {
    return OrExpr_createPartial(r, cl);
}

///
/// \brief Simplify the pattern that results from an unaligned read to memory.
///
/// An unaligned read is a read whose start address is not a multiple of the access size.
/// Unaligned reads are broken down into two aligned reads which are then
/// shifted and merged, which results in an expression that looks like this:
///
/// (v7 v6 v5 v4) << 0x18 || (v3 v2 v1 v0) >> 0x8)
///
/// v0..v7 represent byte-sized variables that are concatenated with ConcatExpr.
/// This function will simplify the expression above to v4 v3 v2 v1.
///
/// \param unalignedRead the expression to simplify
/// \return the simplified expression if successful, the original one otherwise
///
static ref<Expr> SimplifyUnalignedReadPattern(const ref<Expr> &unalignedRead) {
    // Check the shape of the expression, which must look like this:
    // or(shl(a, b), lshr(c, d))
    const OrExpr *ore = dyn_cast<const OrExpr>(unalignedRead);
    if (!ore) {
        return unalignedRead;
    }

    const ShlExpr *shle = dyn_cast<const ShlExpr>(ore->getLeft());
    const LShrExpr *lshre = dyn_cast<const LShrExpr>(ore->getRight());
    if (!shle || !lshre) {
        shle = dyn_cast<const ShlExpr>(ore->getRight());
        lshre = dyn_cast<const LShrExpr>(ore->getLeft());
        if (!shle || !lshre) {
            return unalignedRead;
        }
    }

    const ConstantExpr *s1 = dyn_cast<const ConstantExpr>(shle->getRight());
    const ConstantExpr *s2 = dyn_cast<const ConstantExpr>(lshre->getRight());
    if (!s1 || !s2) {
        return unalignedRead;
    }

    auto s11 = s1->getZExtValue();
    auto s22 = s2->getZExtValue();

    if (s11 % 8 || s22 % 8) {
        return unalignedRead;
    }

    auto w = unalignedRead->getWidth();
    if ((s11 + s22) != w) {
        return unalignedRead;
    }

    std::vector<ref<Expr>> bytes;

    for (unsigned i = 0; i < w - s11; i += 8) {
        auto e = ExtractExpr::create(shle->getLeft(), w - 8 - s11 - i, Expr::Int8);
        bytes.push_back(e);
    }

    for (int i = w - 8; i >= (int) s22; i -= 8) {
        auto e = ExtractExpr::create(lshre->getLeft(), i, Expr::Int8);
        bytes.push_back(e);
    }

    assert(bytes.size() == w / 8);

    return ConcatExpr::createN(bytes.size(), &bytes[0]);
}

static ref<Expr> OrExpr_create(Expr *l, Expr *r) {
    if (l->isNegationOf(r))
        return ConstantExpr::create(1, Expr::Bool);
    if (auto concat = SimplifyOrToConcat(l, r)) {
        return concat;
    }
    // Or wN (ZExt wN X_M) (ZExt wN Y_M) => ZExt wN (Or wM X_M Y_M)
    if (const ZExtExpr *lz = dyn_cast<ZExtExpr>(l)) {
        if (const ZExtExpr *rz = dyn_cast<ZExtExpr>(r)) {
            ref<Expr> lx = lz->getKid(0);
            ref<Expr> rx = rz->getKid(0);
            if (lx->getWidth() == rx->getWidth()) {
                return ZExtExpr::create(OrExpr::create(lx, rx), l->getWidth());
            }
        }
    }
    /*
  if (EqExpr *e = dyn_cast<EqExpr>(l)) {
    if (e->getLeft()->isZero() && *r == *e->getRight()) {
      return ConstantExpr::create(1, Expr::Bool);
    }
  }
  if (EqExpr *e = dyn_cast<EqExpr>(r)) {
    if (e->getLeft()->isZero() && *l == *e->getRight()) {
      return ConstantExpr::create(1, Expr::Bool);
    }
  }*/
    if (AndExpr *ae = dyn_cast<AndExpr>(l)) {
        // (!r && b) || r == b || r
        if (ae->getLeft()->isNegationOf(r))
            return OrExpr::create(ae->getRight(), r);
        if (ae->getRight()->isNegationOf(r))
            return OrExpr::create(ae->getLeft(), r);
    }
    if (AndExpr *ae = dyn_cast<AndExpr>(r)) {
        // l || (!l && b) == l || b
        if (ae->getLeft()->isNegationOf(l))
            return OrExpr::create(l, ae->getRight());
        if (ae->getRight()->isNegationOf(l))
            return OrExpr::create(l, ae->getLeft());
    }
    auto ret = OrExpr::alloc(l, r);
    return SimplifyUnalignedReadPattern(ret);
}

static ref<Expr> XorExpr_createPartialR(const ref<ConstantExpr> &cl, Expr *r) {
    if (cl->isZero()) {
        return r;
    } else if (cl->getWidth() == Expr::Bool) {
        return Expr::createIsZero(r);
    } else {
        return XorExpr::alloc(cl, r);
    }
}

static ref<Expr> XorExpr_createPartial(Expr *l, const ref<ConstantExpr> &cr) {
    return XorExpr_createPartialR(cr, l);
}
static ref<Expr> XorExpr_create(Expr *l, Expr *r) {
    if (l == r)
        return ConstantExpr::alloc(0, l->getWidth());
    if (l->isNegationOf(r))
        return ConstantExpr::alloc(1, Expr::Bool);
    // Xor wN (ZExt wN X_M) (ZExt wN Y_M) => ZExt wN (Xor wM X_M Y_M)
    if (const ZExtExpr *lz = dyn_cast<ZExtExpr>(l)) {
        if (const ZExtExpr *rz = dyn_cast<ZExtExpr>(r)) {
            ref<Expr> lx = lz->getKid(0);
            ref<Expr> rx = rz->getKid(0);
            if (lx->getWidth() == rx->getWidth()) {
                return ZExtExpr::create(XorExpr::create(lx, rx), l->getWidth());
            }
        }
    }
    return XorExpr::alloc(l, r);
}

static ref<Expr> UDivExpr_create(const ref<Expr> &l, const ref<Expr> &r) {
    if (l->getWidth() == Expr::Bool) { // r must be 1
        return l;
    } else {
        return UDivExpr::alloc(l, r);
    }
}

static ref<Expr> SDivExpr_create(const ref<Expr> &l, const ref<Expr> &r) {
    if (l->getWidth() == Expr::Bool) { // r must be 1
        return l;
    } else {
        return SDivExpr::alloc(l, r);
    }
}

static ref<Expr> URemExpr_create(const ref<Expr> &l, const ref<Expr> &r) {
    if (l->getWidth() == Expr::Bool) { // r must be 1
        return ConstantExpr::create(0, Expr::Bool);
    } else {
        return URemExpr::alloc(l, r);
    }
}

static ref<Expr> SRemExpr_create(const ref<Expr> &l, const ref<Expr> &r) {
    if (l->getWidth() == Expr::Bool) { // r must be 1
        return ConstantExpr::create(0, Expr::Bool);
    } else {
        return SRemExpr::alloc(l, r);
    }
}

static ref<Expr> ShlExpr_create(const ref<Expr> &l, const ref<Expr> &r) {
    if (l->getWidth() == Expr::Bool) { // l & !r
        return AndExpr::create(l, Expr::createIsZero(r));
    } else {
        // Shifting by 0 is a no-op
        ConstantExpr *ce = dyn_cast<ConstantExpr>(r);
        if (ce && ce->getAPValue() == 0) {
            return l;
        }
        return ShlExpr::alloc(l, r);
    }
}

static ref<Expr> LShrExpr_create(const ref<Expr> &l, const ref<Expr> &r) {
    if (l->getWidth() == Expr::Bool) { // l & !r
        return AndExpr::create(l, Expr::createIsZero(r));
    } else {
        // Shifting by 0 is a no-op
        ConstantExpr *ce = dyn_cast<ConstantExpr>(r);
        if (ce && ce->getAPValue() == 0) {
            return l;
        }
        return LShrExpr::alloc(l, r);
    }
}

static ref<Expr> AShrExpr_create(const ref<Expr> &l, const ref<Expr> &r) {
    if (l->getWidth() == Expr::Bool) { // l
        return l;
    } else {
        // Shifting by 0 is a no-op
        ConstantExpr *ce = dyn_cast<ConstantExpr>(r);
        if (ce && ce->getAPValue() == 0) {
            return l;
        }
        return AShrExpr::alloc(l, r);
    }
}

#define BCREATE_R(_e_op, _op, partialL, partialR)                     \
    ref<Expr> _e_op::create(const ref<Expr> &l, const ref<Expr> &r) { \
        assert(l->getWidth() == r->getWidth() && "type mismatch");    \
        if (ConstantExpr *cl = dyn_cast<ConstantExpr>(l)) {           \
            if (ConstantExpr *cr = dyn_cast<ConstantExpr>(r))         \
                return cl->_op(cr);                                   \
            return _e_op##_createPartialR(cl, r.get());               \
        } else if (ConstantExpr *cr = dyn_cast<ConstantExpr>(r)) {    \
            return _e_op##_createPartial(l.get(), cr);                \
        }                                                             \
        return _e_op##_create(l.get(), r.get());                      \
    }

#define BCREATE(_e_op, _op)                                           \
    ref<Expr> _e_op::create(const ref<Expr> &l, const ref<Expr> &r) { \
        assert(l->getWidth() == r->getWidth() && "type mismatch");    \
        if (ConstantExpr *cl = dyn_cast<ConstantExpr>(l))             \
            if (ConstantExpr *cr = dyn_cast<ConstantExpr>(r))         \
                return cl->_op(cr);                                   \
        return _e_op##_create(l, r);                                  \
    }

BCREATE_R(AddExpr, Add, AddExpr_createPartial, AddExpr_createPartialR)
BCREATE_R(SubExpr, Sub, SubExpr_createPartial, SubExpr_createPartialR)
BCREATE_R(MulExpr, Mul, MulExpr_createPartial, MulExpr_createPartialR)
BCREATE_R(AndExpr, And, AndExpr_createPartial, AndExpr_createPartialR)
BCREATE_R(OrExpr, Or, OrExpr_createPartial, OrExpr_createPartialR)
BCREATE_R(XorExpr, Xor, XorExpr_createPartial, XorExpr_createPartialR)
BCREATE(UDivExpr, UDiv)
BCREATE(SDivExpr, SDiv)
BCREATE(URemExpr, URem)
BCREATE(SRemExpr, SRem)
BCREATE(ShlExpr, Shl)
BCREATE(LShrExpr, LShr)
BCREATE(AShrExpr, AShr)
