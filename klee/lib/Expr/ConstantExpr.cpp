//===-- ConstantExpr.cpp --------------------------------------------------===//
//
//                     The KLEE Symbolic Virtual Machine
//
// This file is distributed under the University of Illinois Open Source
// License. See LICENSE.TXT for details.
//
//===----------------------------------------------------------------------===//

#include "klee/Common.h"
#include "klee/Expr.h"

#include <llvm/ADT/Hashing.h>
#include <llvm/ADT/StringExtras.h>

using namespace klee;
using namespace llvm;

unsigned ConstantExpr::computeHash() {
    hashValue = hash_value(value) ^ (getWidth() * MAGIC_HASH_CONSTANT);
    return hashValue;
}

ref<Expr> ConstantExpr::fromMemory(void *address, Width width) {
    switch (width) {
        default:
            pabort("invalid type");
        case Expr::Bool:
            return ConstantExpr::create(*((uint8_t *) address), width);
        case Expr::Int8:
            return ConstantExpr::create(*((uint8_t *) address), width);
        case Expr::Int16:
            return ConstantExpr::create(*((uint16_t *) address), width);
        case Expr::Int32:
            return ConstantExpr::create(*((uint32_t *) address), width);
        case Expr::Int64:
            return ConstantExpr::create(*((uint64_t *) address), width);
        case Expr::Int128:
            return ConstantExpr::create(*((__uint128_t *) address), width);
            // FIXME: Should support long double, at least.
    }
}

void ConstantExpr::toMemory(void *address) {
    switch (getWidth()) {
        default:
            pabort("invalid type");
        case Expr::Bool:
            *((uint8_t *) address) = getZExtValue(1);
            break;
        case Expr::Int8:
            *((uint8_t *) address) = getZExtValue(8);
            break;
        case Expr::Int16:
            *((uint16_t *) address) = getZExtValue(16);
            break;
        case Expr::Int32:
            *((uint32_t *) address) = getZExtValue(32);
            break;
        case Expr::Int64:
            *((uint64_t *) address) = getZExtValue(64);
            break;
        case Expr::Int128:
            *((__uint128_t *) address) = getZExtValue(128);
            break;
            // FIXME: Should support long double, at least.
    }
}

void ConstantExpr::toString(std::string &Res, unsigned radix) const {

    Res = llvm::toString(value, radix, false);
}

ref<ConstantExpr> ConstantExpr::Concat(const ref<ConstantExpr> &RHS) {
    Expr::Width W = getWidth() + RHS->getWidth();
    APInt Tmp(value);
    Tmp = Tmp.zext(W);
    Tmp <<= RHS->getWidth();
    Tmp |= APInt(RHS->value).zext(W);

    return ConstantExpr::alloc(Tmp);
}

ref<ConstantExpr> ConstantExpr::Extract(unsigned Offset, Width W) {
    return ConstantExpr::alloc(APInt(value.ashr(Offset)).zextOrTrunc(W));
}

ref<ConstantExpr> ConstantExpr::ZExt(Width W) {
    return ConstantExpr::alloc(APInt(value).zextOrTrunc(W));
}

ref<ConstantExpr> ConstantExpr::SExt(Width W) {
    return ConstantExpr::alloc(APInt(value).sextOrTrunc(W));
}

ref<ConstantExpr> ConstantExpr::Add(const ref<ConstantExpr> &RHS) {
    return ConstantExpr::alloc(value + RHS->value);
}

ref<ConstantExpr> ConstantExpr::Neg() {
    return ConstantExpr::alloc(-value);
}

ref<ConstantExpr> ConstantExpr::Sub(const ref<ConstantExpr> &RHS) {
    return ConstantExpr::alloc(value - RHS->value);
}

ref<ConstantExpr> ConstantExpr::Mul(const ref<ConstantExpr> &RHS) {
    return ConstantExpr::alloc(value * RHS->value);
}

ref<ConstantExpr> ConstantExpr::UDiv(const ref<ConstantExpr> &RHS) {
    return ConstantExpr::alloc(value.udiv(RHS->value));
}

ref<ConstantExpr> ConstantExpr::SDiv(const ref<ConstantExpr> &RHS) {
    return ConstantExpr::alloc(value.sdiv(RHS->value));
}

ref<ConstantExpr> ConstantExpr::URem(const ref<ConstantExpr> &RHS) {
    return ConstantExpr::alloc(value.urem(RHS->value));
}

ref<ConstantExpr> ConstantExpr::SRem(const ref<ConstantExpr> &RHS) {
    return ConstantExpr::alloc(value.srem(RHS->value));
}

ref<ConstantExpr> ConstantExpr::And(const ref<ConstantExpr> &RHS) {
    return ConstantExpr::alloc(value & RHS->value);
}

ref<ConstantExpr> ConstantExpr::Or(const ref<ConstantExpr> &RHS) {
    return ConstantExpr::alloc(value | RHS->value);
}

ref<ConstantExpr> ConstantExpr::Xor(const ref<ConstantExpr> &RHS) {
    return ConstantExpr::alloc(value ^ RHS->value);
}

ref<ConstantExpr> ConstantExpr::Shl(const ref<ConstantExpr> &RHS) {
    return ConstantExpr::alloc(value.shl(RHS->value));
}

ref<ConstantExpr> ConstantExpr::LShr(const ref<ConstantExpr> &RHS) {
    return ConstantExpr::alloc(value.lshr(RHS->value));
}

ref<ConstantExpr> ConstantExpr::AShr(const ref<ConstantExpr> &RHS) {
    return ConstantExpr::alloc(value.ashr(RHS->value));
}

ref<ConstantExpr> ConstantExpr::Not() {
    return ConstantExpr::alloc(~value);
}

ref<ConstantExpr> ConstantExpr::Eq(const ref<ConstantExpr> &RHS) {
    return ConstantExpr::alloc(value == RHS->value, Expr::Bool);
}

ref<ConstantExpr> ConstantExpr::Ne(const ref<ConstantExpr> &RHS) {
    return ConstantExpr::alloc(value != RHS->value, Expr::Bool);
}

ref<ConstantExpr> ConstantExpr::Ult(const ref<ConstantExpr> &RHS) {
    return ConstantExpr::alloc(value.ult(RHS->value), Expr::Bool);
}

ref<ConstantExpr> ConstantExpr::Ule(const ref<ConstantExpr> &RHS) {
    return ConstantExpr::alloc(value.ule(RHS->value), Expr::Bool);
}

ref<ConstantExpr> ConstantExpr::Ugt(const ref<ConstantExpr> &RHS) {
    return ConstantExpr::alloc(value.ugt(RHS->value), Expr::Bool);
}

ref<ConstantExpr> ConstantExpr::Uge(const ref<ConstantExpr> &RHS) {
    return ConstantExpr::alloc(value.uge(RHS->value), Expr::Bool);
}

ref<ConstantExpr> ConstantExpr::Slt(const ref<ConstantExpr> &RHS) {
    return ConstantExpr::alloc(value.slt(RHS->value), Expr::Bool);
}

ref<ConstantExpr> ConstantExpr::Sle(const ref<ConstantExpr> &RHS) {
    return ConstantExpr::alloc(value.sle(RHS->value), Expr::Bool);
}

ref<ConstantExpr> ConstantExpr::Sgt(const ref<ConstantExpr> &RHS) {
    return ConstantExpr::alloc(value.sgt(RHS->value), Expr::Bool);
}

ref<ConstantExpr> ConstantExpr::Sge(const ref<ConstantExpr> &RHS) {
    return ConstantExpr::alloc(value.sge(RHS->value), Expr::Bool);
}
