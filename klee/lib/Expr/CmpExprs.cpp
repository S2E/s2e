//===-- CmpExprs.cpp ------------------------------------------------------===//
//
//                     The KLEE Symbolic Virtual Machine
//
// This file is distributed under the University of Illinois Open Source
// License. See LICENSE.TXT for details.
//
//===----------------------------------------------------------------------===//

#include "klee/ADT/Bits.h"
#include "klee/Expr.h"

#include <llvm/Support/CommandLine.h>

#include <algorithm>

using namespace klee;
using namespace llvm;

namespace {
cl::opt<bool> ConstArrayOpt("const-array-opt", cl::init(true),
                            cl::desc("Enable various optimizations involving all-constant arrays."));
}

#define CMPCREATE(_e_op, _op)                                         \
    ref<Expr> _e_op::create(const ref<Expr> &l, const ref<Expr> &r) { \
        assert(l->getWidth() == r->getWidth() && "type mismatch");    \
        if (ConstantExpr *cl = dyn_cast<ConstantExpr>(l))             \
            if (ConstantExpr *cr = dyn_cast<ConstantExpr>(r))         \
                return cl->_op(cr);                                   \
        return _e_op##_create(l, r);                                  \
    }

#define CMPCREATE_T(_e_op, _op, _reflexive_e_op, partialL, partialR)  \
    ref<Expr> _e_op::create(const ref<Expr> &l, const ref<Expr> &r) { \
        assert(l->getWidth() == r->getWidth() && "type mismatch");    \
        if (ConstantExpr *cl = dyn_cast<ConstantExpr>(l)) {           \
            if (ConstantExpr *cr = dyn_cast<ConstantExpr>(r))         \
                return cl->_op(cr);                                   \
            return partialR(cl, r.get());                             \
        } else if (ConstantExpr *cr = dyn_cast<ConstantExpr>(r)) {    \
            return partialL(l.get(), cr);                             \
        } else {                                                      \
            return _e_op##_create(l.get(), r.get());                  \
        }                                                             \
    }

static ref<Expr> EqExpr_create(const ref<Expr> &l, const ref<Expr> &r) {
    if (l == r) {
        return ConstantExpr::alloc(1, Expr::Bool);
    } else {
        return EqExpr::alloc(l, r);
    }
}

/// Tries to optimize EqExpr cl == rd, where cl is a ConstantExpr and
/// rd a ReadExpr.  If rd is a read into an all-constant array,
/// returns a disjunction of equalities on the index.  Otherwise,
/// returns the initial equality expression.
static ref<Expr> TryConstArrayOpt(const ref<ConstantExpr> &cl, ReadExpr *rd) {
    if (rd->getUpdates()->getRoot()->isSymbolicArray() || rd->getUpdates()->getSize())
        return EqExpr_create(cl, rd);

    // Number of positions in the array that contain value ct.
    unsigned numMatches = 0;

    // for now, just assume standard "flushing" of a concrete array,
    // where the concrete array has one update for each index, in order
    ref<Expr> res = ConstantExpr::alloc(0, Expr::Bool);
    for (unsigned i = 0, e = rd->getUpdates()->getRoot()->getSize(); i != e; ++i) {
        if (cl == rd->getUpdates()->getRoot()->getConstantValues()[i]) {
            // Arbitrary maximum on the size of disjunction.
            if (++numMatches > 100)
                return EqExpr_create(cl, rd);

            ref<Expr> mayBe = EqExpr::create(rd->getIndex(), ConstantExpr::alloc(i, rd->getIndex()->getWidth()));
            res = OrExpr::create(res, mayBe);
        }
    }

    return res;
}

static ref<Expr> EqExpr_createPartialR(const ref<ConstantExpr> &cl, Expr *r) {
    Expr::Width width = cl->getWidth();

    Expr::Kind rk = r->getKind();
    if (width == Expr::Bool) {
        if (cl->isTrue()) {
            return r;
        } else {
            // 0 == ...

            if (rk == Expr::Eq) {
                const EqExpr *ree = cast<EqExpr>(r);

                // eliminate double negation
                if (ConstantExpr *CE = dyn_cast<ConstantExpr>(ree->getLeft())) {
                    // 0 == (0 == A) => A
                    if (CE->getWidth() == Expr::Bool && CE->isFalse())
                        return ree->getRight();
                }
            } else if (rk == Expr::Or) {
                const OrExpr *roe = cast<OrExpr>(r);

                // transform not(or(a,b)) to and(not a, not b)
                return AndExpr::create(Expr::createIsZero(roe->getLeft()), Expr::createIsZero(roe->getRight()));
            }
        }
    } else if (rk == Expr::SExt) {
        // (sext(a,T)==c) == (a==c)
        const SExtExpr *see = cast<SExtExpr>(r);
        Expr::Width fromBits = see->getSrc()->getWidth();
        ref<ConstantExpr> trunc = cl->ZExt(fromBits);

        // pathological check, make sure it is possible to
        // sext to this value *from any value*
        if (cl == trunc->SExt(width)) {
            return EqExpr::create(see->getSrc(), trunc);
        } else {
            return ConstantExpr::create(0, Expr::Bool);
        }
    } else if (rk == Expr::ZExt) {
        // (zext(a,T)==c) == (a==c)
        const ZExtExpr *zee = cast<ZExtExpr>(r);
        Expr::Width fromBits = zee->getSrc()->getWidth();
        ref<ConstantExpr> trunc = cl->ZExt(fromBits);

        // pathological check, make sure it is possible to
        // zext to this value *from any value*
        if (cl == trunc->ZExt(width)) {
            return EqExpr::create(zee->getSrc(), trunc);
        } else {
            return ConstantExpr::create(0, Expr::Bool);
        }
    } else if (rk == Expr::Add) {
        const AddExpr *ae = cast<AddExpr>(r);
        if (isa<ConstantExpr>(ae->getLeft())) {
            // c0 = c1 + b => c0 - c1 = b
            return EqExpr_createPartialR(cast<ConstantExpr>(SubExpr::create(cl, ae->getLeft())), ae->getRight().get());
        }
    } else if (rk == Expr::Sub) {
        const SubExpr *se = cast<SubExpr>(r);
        if (isa<ConstantExpr>(se->getLeft())) {
            // c0 = c1 - b => c1 - c0 = b
            return EqExpr_createPartialR(cast<ConstantExpr>(SubExpr::create(se->getLeft(), cl)), se->getRight().get());
        }
    } else if (rk == Expr::Read && ConstArrayOpt) {
        return TryConstArrayOpt(cl, static_cast<ReadExpr *>(r));
    }

    return EqExpr_create(cl, r);
}

static ref<Expr> EqExpr_createPartial(Expr *l, const ref<ConstantExpr> &cr) {
    return EqExpr_createPartialR(cr, l);
}

ref<Expr> NeExpr::create(const ref<Expr> &l, const ref<Expr> &r) {
    return EqExpr::create(ConstantExpr::create(0, Expr::Bool), EqExpr::create(l, r));
}

ref<Expr> UgtExpr::create(const ref<Expr> &l, const ref<Expr> &r) {
    return UltExpr::create(r, l);
}
ref<Expr> UgeExpr::create(const ref<Expr> &l, const ref<Expr> &r) {
    return UleExpr::create(r, l);
}

ref<Expr> SgtExpr::create(const ref<Expr> &l, const ref<Expr> &r) {
    return SltExpr::create(r, l);
}
ref<Expr> SgeExpr::create(const ref<Expr> &l, const ref<Expr> &r) {
    return SleExpr::create(r, l);
}

static ref<Expr> UltExpr_create(const ref<Expr> &l, const ref<Expr> &r) {
    Expr::Width t = l->getWidth();
    if (t == Expr::Bool) { // !l && r
        return AndExpr::create(Expr::createIsZero(l), r);
    }
    // Ult l l => false
    if (l == r) {
        return ConstantExpr::create(0, Expr::Bool);
    }
    return UltExpr::alloc(l, r);
}

/// Returns the unsigned upper bound of \p e (the maximum value it can take),
/// or UINT64_MAX if unknown. Handles constants, ZExt, and And-with-constant-mask.
/// Recurses one level into ZExt to propagate inner And-mask bounds.
static uint64_t get_unsigned_upper_bound(const ref<Expr> &e) {
    if (e->getWidth() > 64) {
        return UINT64_MAX;
    }

    if (const ConstantExpr *ce = dyn_cast<ConstantExpr>(e)) {
        return ce->getZExtValue();
    }

    if (const ZExtExpr *ze = dyn_cast<ZExtExpr>(e)) {
        unsigned innerW = ze->getSrc()->getWidth();
        uint64_t widthMax = (innerW < 64) ? bitmask<uint64_t>(innerW) : UINT64_MAX;
        // Recurse to pick up a tighter inner bound (e.g. And-mask inside ZExt).
        uint64_t srcBound = get_unsigned_upper_bound(ze->getSrc());
        return std::min(widthMax, srcBound);
    }

    if (const AndExpr *ae = dyn_cast<AndExpr>(e)) {
        if (const ConstantExpr *mask = dyn_cast<ConstantExpr>(ae->getRight())) {
            return mask->getZExtValue();
        }
        if (const ConstantExpr *mask = dyn_cast<ConstantExpr>(ae->getLeft())) {
            return mask->getZExtValue();
        }
    }

    return UINT64_MAX;
}

static ref<Expr> UleExpr_create(const ref<Expr> &l, const ref<Expr> &r) {
    Expr::Width t = l->getWidth();

    if (t == Expr::Bool) { // !(l && !r)
        return OrExpr::create(Expr::createIsZero(l), r);
    }

    // Ule l l => true
    if (l == r) {
        return ConstantExpr::create(1, Expr::Bool);
    }

    // Patterns only reliable for widths that fit in uint64_t.
    if (t <= 64) {
        uint64_t maxVal = bitmask<uint64_t>(t); // UINT_t_MAX

        // Pattern: Ule C (Add C (ZExt x)) => true when C + max(ZExt) doesn't overflow.
        // Rationale: ZExt is non-negative, so the minimum of (Add C ZExt) is C (when
        // ZExt == 0), making C <= C + ZExt trivially true as long as there is no wraparound.
        if (const ConstantExpr *cl = dyn_cast<ConstantExpr>(l)) {
            if (const AddExpr *addR = dyn_cast<AddExpr>(r)) {
                if (const ConstantExpr *addConst = dyn_cast<ConstantExpr>(addR->getLeft())) {
                    if (addConst->getAPValue() == cl->getAPValue()) {
                        uint64_t clVal = cl->getZExtValue();
                        uint64_t maxAdd = get_unsigned_upper_bound(addR->getRight());
                        // No overflow: clVal + maxAdd <= maxVal
                        if (maxAdd != UINT64_MAX && clVal <= maxVal - maxAdd) {
                            return ConstantExpr::create(1, Expr::Bool);
                        }
                    }
                }
            }
        }

        // Pattern: Ule (Add C (ZExt inner)) D => true when C + max(inner) <= D.
        if (const ConstantExpr *cr = dyn_cast<ConstantExpr>(r)) {
            if (const AddExpr *addL = dyn_cast<AddExpr>(l)) {
                if (const ConstantExpr *addConst = dyn_cast<ConstantExpr>(addL->getLeft())) {
                    uint64_t cVal = addConst->getZExtValue();
                    uint64_t maxRhs = get_unsigned_upper_bound(addL->getRight());
                    uint64_t dVal = cr->getZExtValue();
                    // C + max(rhs) <= D, with overflow guard.
                    if (maxRhs != UINT64_MAX && cVal <= maxVal - maxRhs && cVal + maxRhs <= dVal) {
                        return ConstantExpr::create(1, Expr::Bool);
                    }
                }
            }
        }
    }

    return UleExpr::alloc(l, r);
}

static ref<Expr> SltExpr_create(const ref<Expr> &l, const ref<Expr> &r) {
    if (l->getWidth() == Expr::Bool) { // l && !r
        return AndExpr::create(l, Expr::createIsZero(r));
    }
    // Slt l l => false
    if (l == r) {
        return ConstantExpr::create(0, Expr::Bool);
    }
    return SltExpr::alloc(l, r);
}

static ref<Expr> SleExpr_create(const ref<Expr> &l, const ref<Expr> &r) {
    if (l->getWidth() == Expr::Bool) { // !(!l && r)
        return OrExpr::create(l, Expr::createIsZero(r));
    }
    // Sle l l => true
    if (l == r) {
        return ConstantExpr::create(1, Expr::Bool);
    }
    return SleExpr::alloc(l, r);
}

CMPCREATE_T(EqExpr, Eq, EqExpr, EqExpr_createPartial, EqExpr_createPartialR)
CMPCREATE(UltExpr, Ult)
CMPCREATE(UleExpr, Ule)
CMPCREATE(SltExpr, Slt)
CMPCREATE(SleExpr, Sle)
