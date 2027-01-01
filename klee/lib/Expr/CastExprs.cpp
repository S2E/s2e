//===-- CastExprs.cpp -----------------------------------------------------===//
//
//                     The KLEE Symbolic Virtual Machine
//
// This file is distributed under the University of Illinois Open Source
// License. See LICENSE.TXT for details.
//
//===----------------------------------------------------------------------===//

#include "klee/ADT/Bits.h"
#include "klee/Expr.h"

using namespace klee;

ref<Expr> ZExtExpr::create(const ref<Expr> &e, Width w) {
    unsigned kBits = e->getWidth();
    if (w == kBits) {
        return e;
    } else if (w < kBits) { // trunc
        return ExtractExpr::create(e, 0, w);
    } else if (ConstantExpr *CE = dyn_cast<ConstantExpr>(e)) {
        return CE->ZExt(w);
    } else if (ZExtExpr *ZE = dyn_cast<ZExtExpr>(e)) {
        if (ZE->getWidth() < w) {
            return ZExtExpr::alloc(ZE->getKid(0), w);
        } else {
            return ZExtExpr::alloc(e, w);
        }
    } else {
        // ZExt wN (Extract wM 0 (And wN X mask)) where mask == 2^M-1 => And wN X mask
        // The And already zeros all bits above M, so the Extract+ZExt roundtrip is redundant.
        if (const ExtractExpr *ext = dyn_cast<ExtractExpr>(e)) {
            if (ext->getOffset() == 0) {
                if (const AndExpr *andx = dyn_cast<AndExpr>(ext->getExpr())) {
                    if (andx->getWidth() == w) {
                        if (const ConstantExpr *mask = dyn_cast<ConstantExpr>(andx->getKid(1))) {
                            if (kBits <= 64 && mask->getWidth() <= 64 &&
                                mask->getZExtValue() == bitmask<uint64_t>(kBits)) {
                                return ext->getExpr();
                            }
                        }
                    }
                }
            }
        }
        return ZExtExpr::alloc(e, w);
    }
}

ref<Expr> SExtExpr::create(const ref<Expr> &e, Width w) {
    unsigned kBits = e->getWidth();
    if (w == kBits) {
        return e;
    } else if (w < kBits) { // trunc
        return ExtractExpr::create(e, 0, w);
    } else if (ConstantExpr *CE = dyn_cast<ConstantExpr>(e)) {
        return CE->SExt(w);
    } else {
        return SExtExpr::alloc(e, w);
    }
}
