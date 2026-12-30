//===-- Executor.cpp ------------------------------------------------------===//
//
//                     The KLEE Symbolic Virtual Machine
//
// This file is distributed under the University of Illinois Open Source
// License. See LICENSE.TXT for details.
//
//===----------------------------------------------------------------------===//

#include "klee/Common.h"

#include "klee/Executor.h"

#include "klee/BitfieldSimplifier.h"
#include "klee/Context.h"
#include "klee/ExternalDispatcher.h"
#include "klee/Memory.h"
#include "klee/Searcher.h"
#include "klee/SolverFactory.h"
#include "klee/Stats/SolverStats.h"
#include "klee/Stats/TimerStatIncrementer.h"
#include "klee/TimingSolver.h"
#include "SpecialFunctionHandler.h"

#include "klee/Config/config.h"
#include "klee/ExecutionState.h"
#include "klee/Expr.h"
#include "klee/Internal/Module/Cell.h"
#include "klee/Internal/Module/KInstruction.h"
#include "klee/Internal/Module/KModule.h"
#include "klee/Internal/Support/FloatEvaluation.h"
#include "klee/Internal/System/Time.h"
#include "klee/util/Assignment.h"
#include "klee/util/ExprPPrinter.h"
#include "klee/util/ExprUtil.h"

#include "llvm/ADT/StringExtras.h"
#include "llvm/IR/Attributes.h"
#include "llvm/IR/BasicBlock.h"
#include "llvm/IR/Constants.h"
#include "llvm/IR/DataLayout.h"
#include "llvm/IR/Function.h"
#include "llvm/IR/GetElementPtrTypeIterator.h"
#include "llvm/IR/InlineAsm.h"
#include "llvm/IR/Instructions.h"
#include "llvm/IR/IntrinsicInst.h"
#include "llvm/IR/Module.h"
#include "llvm/Support/CommandLine.h"
#include "llvm/Support/DynamicLibrary.h"
#include "llvm/Support/Process.h"
#include "llvm/Support/raw_ostream.h"

#include <algorithm>
#include <cassert>
#include <fstream>
#include <iomanip>
#include <iostream>
#include <sstream>
#include <stdlib.h>
#include <string>
#include <vector>

#include <sys/mman.h>

#include <errno.h>
#include <inttypes.h>

using namespace llvm;
using namespace klee;

namespace {
cl::opt<bool> SimplifySymIndices("simplify-sym-indices", cl::init(true));

cl::opt<bool> SuppressExternalWarnings("suppress-external-warnings", cl::init(true));

} // namespace

namespace klee {
extern cl::opt<bool> UseExprSimplifier;
} // namespace klee

Executor::Executor(LLVMContext &context) : m_kmodule(0), m_externalDispatcher(std::make_unique<ExternalDispatcher>()) {
}

const Module *Executor::setModule(llvm::Module *module) {
    assert(!m_kmodule && module && "can only register one module"); // XXX gross

    m_kmodule = KModule::create(module);

    // Initialize the context.
    auto TD = m_kmodule->getDataLayout();
    Context::initialize(TD->isLittleEndian(), (Expr::Width) TD->getPointerSizeInBits());

    m_specialFunctionHandler = std::make_unique<SpecialFunctionHandler>(*this);

    m_specialFunctionHandler->prepare(*module);

    m_kmodule->prepare();

    m_specialFunctionHandler->bind(*module);

    return module;
}

Executor::~Executor() {
}

/***/

void Executor::initializeGlobalObject(ExecutionState &state, const ObjectStatePtr &os, const Constant *c,
                                      unsigned offset) {
    auto targetData = m_kmodule->getDataLayout();
    if (const ConstantVector *cp = dyn_cast<ConstantVector>(c)) {
        unsigned elementSize = targetData->getTypeStoreSize(cp->getType()->getElementType());
        for (unsigned i = 0, e = cp->getNumOperands(); i != e; ++i)
            initializeGlobalObject(state, os, cp->getOperand(i), offset + i * elementSize);
    } else if (isa<ConstantAggregateZero>(c)) {
        unsigned i, size = targetData->getTypeStoreSize(c->getType());
        for (i = 0; i < size; i++)
            os->write(offset + i, (uint8_t) 0);
    } else if (const ConstantArray *ca = dyn_cast<ConstantArray>(c)) {
        unsigned elementSize = targetData->getTypeStoreSize(ca->getType()->getElementType());
        for (unsigned i = 0, e = ca->getNumOperands(); i != e; ++i)
            initializeGlobalObject(state, os, ca->getOperand(i), offset + i * elementSize);
    } else if (const ConstantStruct *cs = dyn_cast<ConstantStruct>(c)) {
        const StructLayout *sl = targetData->getStructLayout(cast<StructType>(cs->getType()));
        for (unsigned i = 0, e = cs->getNumOperands(); i != e; ++i)
            initializeGlobalObject(state, os, cs->getOperand(i), offset + sl->getElementOffset(i));
    } else if (const ConstantDataSequential *cds = dyn_cast<ConstantDataSequential>(c)) {
        unsigned elementSize = targetData->getTypeStoreSize(cds->getElementType());
        for (unsigned i = 0, e = cds->getNumElements(); i != e; ++i)
            initializeGlobalObject(state, os, cds->getElementAsConstant(i), offset + i * elementSize);
    } else if (!isa<UndefValue>(c) && !isa<MetadataAsValue>(c)) {
        unsigned StoreBits = targetData->getTypeStoreSizeInBits(c->getType());
        ref<ConstantExpr> C = m_kmodule->evalConstant(m_globalAddresses, c);

        // Extend the constant if necessary;
        assert(StoreBits >= C->getWidth() && "Invalid store size!");
        if (StoreBits > C->getWidth())
            C = C->ZExt(StoreBits);

        os->write(offset, C);
    }
}

void Executor::initializeGlobals(ExecutionState &state) {
    auto m = m_kmodule->getModule();

    if (m->getModuleInlineAsm() != "")
        klee_warning("executable has module level assembly (ignoring)");

    // represent function globals using the address of the actual llvm function
    // object. given that we use malloc to allocate memory in states this also
    // ensures that we won't conflict. we don't need to allocate a memory object
    // since reading/writing via a function pointer is unsupported anyway.
    for (auto i = m->begin(), ie = m->end(); i != ie; ++i) {
        auto f = &*i;
        ref<ConstantExpr> addr(0);

        // If the symbol has external weak linkage then it is implicitly
        // not defined in this module; if it isn't resolvable then it
        // should be null.
        if (f->hasExternalWeakLinkage() && !m_externalDispatcher->resolveSymbol(f->getName().str())) {
            addr = Expr::createPointer(0);
        } else {
            addr = Expr::createPointer((uintptr_t) (void *) f);
        }

        m_globalAddresses.insert(std::make_pair(f, addr));
    }

// Disabled, we don't want to promote use of live externals.
#ifdef HAVE_CTYPE_EXTERNALS
#ifndef WINDOWS
#ifndef DARWIN
    /* From /usr/include/errno.h: it [errno] is a per-thread variable. */
    int *errno_addr = __errno_location();
    state.symbolic().addExternalObject((void *) errno_addr, sizeof *errno_addr, false);

    /* from /usr/include/ctype.h:
         These point into arrays of 384, so they can be indexed by any `unsigned
         char' value [0,255]; by EOF (-1); or by any `signed char' value
         [-128,-1).  ISO C requires that the ctype functions work for `unsigned */
    const uint16_t **addr = __ctype_b_loc();
    state.symbolic().addExternalObject((void *) (*addr - 128), 384 * sizeof **addr, true);
    state.symbolic().addExternalObject(addr, sizeof(*addr), true);

    const int32_t **lower_addr = __ctype_tolower_loc();
    state.symbolic().addExternalObject((void *) (*lower_addr - 128), 384 * sizeof **lower_addr, true);
    state.symbolic().addExternalObject(lower_addr, sizeof(*lower_addr), true);

    const int32_t **upper_addr = __ctype_toupper_loc();
    state.symbolic().addExternalObject((void *) (*upper_addr - 128), 384 * sizeof **upper_addr, true);
    state.symbolic().addExternalObject(upper_addr, sizeof(*upper_addr), true);
#endif
#endif
#endif

    // allocate and initialize globals, done in two passes since we may
    // need address of a global in order to initialize some other one.

    // allocate memory objects for all globals
    for (Module::const_global_iterator i = m->global_begin(), e = m->global_end(); i != e; ++i) {
        std::map<std::string, void *>::iterator po = m_predefinedSymbols.find(i->getName().str());
        if (po != m_predefinedSymbols.end()) {
            // This object was externally defined
            m_globalAddresses.insert(
                std::make_pair(&*i, ConstantExpr::create((uint64_t) po->second, sizeof(void *) * 8)));

        } else if (i->isDeclaration()) {
            // FIXME: We have no general way of handling unknown external
            // symbols. If we really cared about making external stuff work
            // better we could support user definition, or use the EXE style
            // hack where we check the object file information.

            Type *ty = i->getValueType();
            uint64_t size = m_kmodule->getDataLayout()->getTypeStoreSize(ty);

// XXX - DWD - hardcode some things until we decide how to fix.
#ifndef WINDOWS
            if (i->getName() == "_ZTVN10__cxxabiv117__class_type_infoE") {
                size = 0x2C;
            } else if (i->getName() == "_ZTVN10__cxxabiv120__si_class_type_infoE") {
                size = 0x2C;
            } else if (i->getName() == "_ZTVN10__cxxabiv121__vmi_class_type_infoE") {
                size = 0x2C;
            }
#endif

            if (size == 0) {
                llvm::errs() << "Unable to find size for global variable: " << i->getName()
                             << " (use will result in out of bounds access)\n";
            }

            auto mo = ObjectState::allocate(0, size, false);
            state.symbolic().addressSpace().bindObject(mo);
            m_globalObjects.insert(std::make_pair(&*i, mo->getKey()));
            m_globalAddresses.insert(std::make_pair(&*i, mo->getBaseExpr()));

            // Program already running = object already initialized.  Read
            // concrete value and write it to our copy.
            if (size) {
                void *addr;
                addr = m_externalDispatcher->resolveSymbol(i->getName().str());

                if (!addr)
                    klee_error("unable to load symbol(%s) while initializing globals.", i->getName().data());

                for (unsigned offset = 0; offset < mo->getSize(); offset++) {
                    mo->write(offset, ((unsigned char *) addr)[offset]);
                }
            }
        } else {
            Type *ty = i->getValueType();
            uint64_t size = m_kmodule->getDataLayout()->getTypeStoreSize(ty);
            auto mo = ObjectState::allocate(0, size, false);

            assert(mo && "out of memory");
            state.symbolic().addressSpace().bindObject(mo);
            m_globalObjects.insert(std::make_pair(&*i, mo->getKey()));
            m_globalAddresses.insert(std::make_pair(&*i, mo->getBaseExpr()));
        }
    }

    // link aliases to their definitions (if bound)
    for (auto i = m->alias_begin(), ie = m->alias_end(); i != ie; ++i) {
        // Map the alias to its aliasee's address. This works because we have
        // addresses for everything, even undefined functions.
        m_globalAddresses.insert(std::make_pair(&*i, m_kmodule->evalConstant(m_globalAddresses, i->getAliasee())));
    }

    // once all objects are allocated, do the actual initialization
    for (auto i = m->global_begin(), e = m->global_end(); i != e; ++i) {
        if (m_predefinedSymbols.find(i->getName().str()) != m_predefinedSymbols.end()) {
            continue;
        }

        if (i->hasInitializer()) {
            assert(m_globalObjects.find(&*i) != m_globalObjects.end());
            auto mo = m_globalObjects.find(&*i)->second;
            auto os = state.symbolic().addressSpace().findObject(mo.address);
            assert(os);
            auto wos = state.symbolic().addressSpace().getWriteable(os);
            initializeGlobalObject(state, wos, i->getInitializer(), 0);
            // if(i->isConstant()) os->setReadOnly(true);
        }
    }
}

const Cell &Executor::eval(KInstruction *ki, unsigned index, LLVMInterpreterState &state) const {
    assert(index < ki->inst->getNumOperands());
    int vnumber = ki->operands[index];

    assert(vnumber != -1 && "Invalid operand to eval(), not a value or constant!");

    // Determine if this is a constant or not.
    if (vnumber < 0) {
        unsigned index = -vnumber - 2;
        return m_kmodule->getConstant(index);
    } else {
        unsigned index = vnumber;
        StackFrame &sf = state.stack.back();
        //*klee_warning_stream << "op idx=" << std::dec << index << '\n';
        return sf.locals[index];
    }
}

static inline const llvm::fltSemantics *fpWidthToSemantics(unsigned width) {
    switch (width) {
        case Expr::Int32:
            return &llvm::APFloat::IEEEsingle();
        case Expr::Int64:
            return &llvm::APFloat::IEEEdouble();
        default:
            return 0;
    }
}

/// Compute the true target of a function call, resolving LLVM aliases
/// and bitcasts.
static Function *getTargetFunction(Value *calledVal) {
    SmallPtrSet<const GlobalValue *, 3> Visited;

    Constant *c = dyn_cast<Constant>(calledVal);
    if (!c) {
        return 0;
    }

    while (true) {
        if (GlobalValue *gv = dyn_cast<GlobalValue>(c)) {
            if (!Visited.insert(gv).second) {
                return 0;
            }

            if (Function *f = dyn_cast<Function>(gv)) {
                return f;
            } else if (GlobalAlias *ga = dyn_cast<GlobalAlias>(gv)) {
                c = ga->getAliasee();
            } else {
                return 0;
            }
        } else if (llvm::ConstantExpr *ce = dyn_cast<llvm::ConstantExpr>(c)) {
            if (ce->getOpcode() == Instruction::BitCast) {
                c = ce->getOperand(0);
            } else {
                return 0;
            }
        } else {
            return 0;
        }
    }
}

void Executor::executeCall(ExecutionState &state, LLVMInterpreterState &llvmState, KInstruction *ki, Function *f,
                           std::vector<ref<Expr>> &arguments) {
    Instruction *i = ki->inst;

    if (f && m_overridenInternalFunctions.find(f) != m_overridenInternalFunctions.end()) {
        callExternalFunction(state, llvmState, ki, f, arguments);
    } else if (f && f->isDeclaration()) {
        switch (f->getIntrinsicID()) {
            case Intrinsic::not_intrinsic:
                // state may be destroyed by this call, cannot touch
                callExternalFunction(state, llvmState, ki, f, arguments);
                break;

            case Intrinsic::fabs: {
                ref<ConstantExpr> arg = state.symbolic().toConstant(arguments[0], "floating point");
                if (!fpWidthToSemantics(arg->getWidth())) {
                    throw LLVMExecutorException("Unsupported intrinsic llvm.fabs call");
                }

                llvm::APFloat Res(*fpWidthToSemantics(arg->getWidth()), arg->getAPValue());
                Res = llvm::abs(Res);

                llvmState.bindLocal(ki, ConstantExpr::alloc(Res.bitcastToAPInt()));
                break;
            }

            case Intrinsic::fma: {
                ref<ConstantExpr> a = state.symbolic().toConstant(arguments[0], "floating point");
                ref<ConstantExpr> b = state.symbolic().toConstant(arguments[1], "floating point");
                ref<ConstantExpr> c = state.symbolic().toConstant(arguments[2], "floating point");
                auto semantics = fpWidthToSemantics(a->getWidth());
                if (!semantics) {
                    throw LLVMExecutorException("Unsupported intrinsic llvm.fma call");
                }

                llvm::APFloat Res(*semantics, a->getAPValue());
                Res.fusedMultiplyAdd(llvm::APFloat(*semantics, b->getAPValue()),
                                     llvm::APFloat(*semantics, c->getAPValue()), llvm::APFloat::rmNearestTiesToEven);

                llvmState.bindLocal(ki, ConstantExpr::alloc(Res.bitcastToAPInt()));
                break;
            }

            case Intrinsic::nearbyint:
            case Intrinsic::rint: {
                ref<ConstantExpr> arg = state.symbolic().toConstant(arguments[0], "floating point");
                auto semantics = fpWidthToSemantics(arg->getWidth());
                if (!semantics) {
                    throw LLVMExecutorException("Unsupported intrinsic llvm.rint call");
                }

                // The guest rounding mode is emulated by softfloat, the host one
                // is left at its default of round to nearest, ties to even.
                llvm::APFloat Res(*semantics, arg->getAPValue());
                Res.roundToIntegral(llvm::APFloat::rmNearestTiesToEven);

                llvmState.bindLocal(ki, ConstantExpr::alloc(Res.bitcastToAPInt()));
                break;
            }

            case Intrinsic::abs: {
                if (isa<VectorType>(i->getOperand(0)->getType())) {
                    throw LLVMExecutorException("llvm.abs with vectors is not supported");
                }

                ref<Expr> op = eval(ki, 1, llvmState).value;
                ref<Expr> poison = eval(ki, 2, llvmState).value;

                assert(poison->getWidth() == 1 && "Second argument is not an i1");
                unsigned bw = op->getWidth();

                uint64_t moneVal = APInt(bw, -1, true).getZExtValue();
                uint64_t sminVal = APInt::getSignedMinValue(bw).getZExtValue();

                ref<ConstantExpr> zero = ConstantExpr::create(0, bw);
                ref<ConstantExpr> mone = ConstantExpr::create(moneVal, bw);
                ref<ConstantExpr> smin = ConstantExpr::create(sminVal, bw);

                if (poison->isTrue()) {
                    ref<Expr> issmin = EqExpr::create(op, smin);
                    if (issmin->isTrue()) {
                        throw LLVMExecutorException("llvm.abs called with poison and INT_MIN");
                    }
                }

                // conditions to flip the sign: INT_MIN < op < 0
                ref<Expr> negative = SltExpr::create(op, zero);
                ref<Expr> notsmin = NeExpr::create(op, smin);
                ref<Expr> cond = AndExpr::create(negative, notsmin);

                // flip and select the result
                ref<Expr> flip = MulExpr::create(op, mone);
                ref<Expr> result = SelectExpr::create(cond, flip, op);

                llvmState.bindLocal(ki, result);
                break;
            }

            case Intrinsic::smax:
            case Intrinsic::smin:
            case Intrinsic::umax:
            case Intrinsic::umin: {
                if (isa<VectorType>(i->getOperand(0)->getType()) || isa<VectorType>(i->getOperand(1)->getType())) {
                    throw LLVMExecutorException("llvm.{s,u}{max,min} with vectors is not supported");
                }

                ref<Expr> op1 = eval(ki, 1, llvmState).value;
                ref<Expr> op2 = eval(ki, 2, llvmState).value;

                ref<Expr> cond = nullptr;
                if (f->getIntrinsicID() == Intrinsic::smax)
                    cond = SgtExpr::create(op1, op2);
                else if (f->getIntrinsicID() == Intrinsic::smin)
                    cond = SltExpr::create(op1, op2);
                else if (f->getIntrinsicID() == Intrinsic::umax)
                    cond = UgtExpr::create(op1, op2);
                else // (f->getIntrinsicID() == Intrinsic::umin)
                    cond = UltExpr::create(op1, op2);

                ref<Expr> result = SelectExpr::create(cond, op1, op2);
                llvmState.bindLocal(ki, result);
                break;
            }

            case Intrinsic::fshr:
            case Intrinsic::fshl: {
                ref<Expr> op1 = eval(ki, 1, llvmState).value;
                ref<Expr> op2 = eval(ki, 2, llvmState).value;
                ref<Expr> op3 = eval(ki, 3, llvmState).value;
                unsigned w = op1->getWidth();
                assert(w == op2->getWidth() && "type mismatch");
                assert(w == op3->getWidth() && "type mismatch");
                ref<Expr> c = ConcatExpr::create(op1, op2);
                // op3 = zeroExtend(op3 % w)
                op3 = URemExpr::create(op3, ConstantExpr::create(w, w));
                op3 = ZExtExpr::create(op3, w + w);
                if (f->getIntrinsicID() == Intrinsic::fshl) {
                    // shift left and take top half
                    ref<Expr> s = ShlExpr::create(c, op3);
                    llvmState.bindLocal(ki, ExtractExpr::create(s, w, w));
                } else {
                    // shift right and take bottom half
                    // note that LShr and AShr will have same behaviour
                    ref<Expr> s = LShrExpr::create(c, op3);
                    llvmState.bindLocal(ki, ExtractExpr::create(s, 0, w));
                }
                break;
            }

            // va_arg is handled by caller and intrinsic lowering, see comment for
            // ExecutionState::varargs
            case Intrinsic::vastart: {
                StackFrame &sf = llvmState.stack.back();
                assert(sf.varargs.size() && "vastart called in function with no vararg object");

                // FIXME: This is really specific to the architecture, not the pointer
                // size. This happens to work fir x86-32 and x86-64, however.
                Expr::Width WordSize = Context::get().getPointerWidth();
                if (WordSize == Expr::Int32) {
                    executeMemoryOperation(state, llvmState, true, arguments[0], sf.varargs[0].getBaseExpr(), 0);
                } else {
                    assert(WordSize == Expr::Int64 && "Unknown word size!");

                    // X86-64 has quite complicated calling convention. However,
                    // instead of implementing it, we can do a simple hack: just
                    // make a function believe that all varargs are on stack.
                    executeMemoryOperation(state, llvmState, true, arguments[0], ConstantExpr::create(48, 32),
                                           0); // gp_offset
                    executeMemoryOperation(state, llvmState, true,
                                           AddExpr::create(arguments[0], ConstantExpr::create(4, 64)),
                                           ConstantExpr::create(304, 32), 0); // fp_offset
                    executeMemoryOperation(state, llvmState, true,
                                           AddExpr::create(arguments[0], ConstantExpr::create(8, 64)),
                                           sf.varargs[0].getBaseExpr(), 0); // overflow_arg_area
                    executeMemoryOperation(state, llvmState, true,
                                           AddExpr::create(arguments[0], ConstantExpr::create(16, 64)),
                                           ConstantExpr::create(0, 64), 0); // reg_save_area
                }
                break;
            }
            case Intrinsic::vaend:
                // va_end is a noop for the interpreter.
                //
                // FIXME: We should validate that the target didn't do something bad
                // with vaeend, however (like call it twice).
                break;

            case Intrinsic::vacopy:
            // va_copy should have been lowered.
            //
            // FIXME: It would be nice to check for errors in the usage of this as
            // well.
            default:
                klee_error("unknown intrinsic: %s", f->getName().data());
        }

        if (InvokeInst *ii = dyn_cast<InvokeInst>(i)) {
            llvmState.transferToBasicBlock(ii->getNormalDest(), i->getParent());
        }
    } else {
        // FIXME: I'm not really happy about this reliance on prevPC but it is ok, I
        // guess. This just done to avoid having to pass KInstIterator everywhere
        // instead of the actual instruction, since we can't make a KInstIterator
        // from just an instruction (unlike LLVM).
        auto kf = m_kmodule->getKFunction(f);
        llvmState.pushFrame(llvmState.prevPC, kf);
        llvmState.pc = kf->getInstructions();

        // TODO: support "byval" parameter attribute
        // TODO: support zeroext, signext, sret attributes

        unsigned callingArgs = arguments.size();
        unsigned funcArgs = f->arg_size();
        if (!f->isVarArg()) {
            if (callingArgs > funcArgs) {
                klee_warning_once(f, "calling %s with extra arguments.", f->getName().data());
            } else if (callingArgs < funcArgs) {
                throw LLVMExecutorException("calling function with too few arguments");
            }
        } else {
            if (callingArgs < funcArgs) {
                throw LLVMExecutorException("calling function with too few arguments");
            }

            StackFrame &sf = llvmState.stack.back();
            unsigned size = 0;
            for (unsigned i = funcArgs; i < callingArgs; i++) {
                // FIXME: This is really specific to the architecture, not the pointer
                // size. This happens to work fir x86-32 and x86-64, however.
                Expr::Width WordSize = Context::get().getPointerWidth();
                if (WordSize == Expr::Int32) {
                    size += Expr::getMinBytesForWidth(arguments[i]->getWidth());
                } else {
                    size += llvm::alignTo(arguments[i]->getWidth(), WordSize) / 8;
                }
            }

            auto mo = ObjectState::allocate(0, size, false);
            if (!mo) {
                throw LLVMExecutorException("out of memory (varargs)");
            }

            sf.varargs.push_back(mo->getKey());

            llvmState.bindAlloca(mo);
            unsigned offset = 0;
            for (unsigned i = funcArgs; i < callingArgs; i++) {
                // FIXME: This is really specific to the architecture, not the pointer
                // size. This happens to work for x86-32 and x86-64, however.
                Expr::Width WordSize = Context::get().getPointerWidth();
                if (WordSize == Expr::Int32) {
                    mo->write(offset, arguments[i]);
                    offset += Expr::getMinBytesForWidth(arguments[i]->getWidth());
                } else {
                    assert(WordSize == Expr::Int64 && "Unknown word size!");
                    mo->write(offset, arguments[i]);
                    offset += llvm::alignTo(arguments[i]->getWidth(), WordSize) / 8;
                }
            }
        }

        unsigned numFormals = f->arg_size();
        for (unsigned i = 0; i < numFormals; ++i) {
            llvmState.bindArgument(kf, i, arguments[i]);
        }
    }
}

Executor::StatePair Executor::forkAndRestart(ExecutionState &state, const ref<Expr> &condition) {
    try {
        return fork(state, condition, false, reexecuteCurrentInstructionInForkedState);
    } catch (...) {
        state.interpreters().top().restartInstruction();
        throw;
    }
}

void Executor::reexecuteCurrentInstructionInForkedState(ExecutionStatePtr state, const StatePair &sp) {
    assert(sp.first == state);
    if (sp.second) {
        sp.second->interpreters().top().restartInstruction();
    }
}

void Executor::skipCurrentInstructionInForkedState(ExecutionStatePtr state, const StatePair &sp) {
    // This is a noop for llvm.
}

/// Returns the LLVM state, which must be at the top of the stack.
static LLVMInterpreterState &getLLVMState(ExecutionState &state) {
    assert(dynamic_cast<LLVMInterpreterState *>(&state.interpreters().top()));
    return static_cast<LLVMInterpreterState &>(state.interpreters().top());
}

void Executor::run(ExecutionState &state) {
    auto &llvmState = getLLVMState(state);

    // The return from the first function removes the last frame.
    while (!llvmState.stack.empty()) {
        KInstruction *ki = llvmState.pc;

        if (m_traceInstructions) {
            traceInstruction(state, ki);
        }

        llvmState.stepInstruction();
        executeInstruction(state, llvmState, ki);
    }
}

void Executor::executeInstruction(ExecutionState &state, LLVMInterpreterState &llvmState, KInstruction *ki) {
    Instruction *i = ki->inst;
    switch (i->getOpcode()) {
        // Control flow
        case Instruction::Ret: {
            ReturnInst *ri = cast<ReturnInst>(i);
            KInstIterator kcaller = llvmState.stack.back().caller;
            Instruction *caller = kcaller ? kcaller->inst : nullptr;
            bool isVoidReturn = (ri->getNumOperands() == 0);
            ref<Expr> result = ConstantExpr::alloc(0, Expr::Bool);

            if (!isVoidReturn) {
                result = eval(ki, 0, llvmState).value;
            }

            if (llvmState.stack.size() == 1) {
                // This removes the frame.
                state.interpreters().finish(isVoidReturn ? nullptr : result);
                break;
            }

            llvmState.popFrame();

            if (InvokeInst *ii = dyn_cast<InvokeInst>(caller)) {
                llvmState.transferToBasicBlock(ii->getNormalDest(), caller->getParent());
            } else {
                llvmState.pc = kcaller;
                ++llvmState.pc;
            }

            if (!isVoidReturn) {
                Type *t = caller->getType();
                if (t != Type::getVoidTy(caller->getContext())) {
                    // may need to do coercion due to bitcasts
                    Expr::Width from = result->getWidth();
                    Expr::Width to = m_kmodule->getWidthForLLVMType(t);

                    if (from != to) {
                        const CallBase &cs = cast<CallBase>(*caller);

                        // XXX need to check other param attrs ?
                        if (cs.paramHasAttr(0, llvm::Attribute::SExt)) {
                            result = SExtExpr::create(result, to);
                        } else {
                            result = ZExtExpr::create(result, to);
                        }
                    }

                    llvmState.bindLocal(kcaller, result);
                }
            } else {
                // We check that the return value has no users instead of
                // checking the type, since C defaults to returning int for
                // undeclared functions.
                if (!caller->use_empty()) {
                    throw LLVMExecutorException("return void when caller expected a result");
                }
            }
            break;
        }
        case Instruction::Br: {
            BranchInst *bi = cast<BranchInst>(i);
            if (bi->isUnconditional()) {
                llvmState.transferToBasicBlock(bi->getSuccessor(0), bi->getParent());
            } else {
                // FIXME: Find a way that we don't have this hidden dependency.
                assert(bi->getCondition() == bi->getOperand(0) && "Wrong operand index!");
                ref<Expr> cond = eval(ki, 0, llvmState).value;
                fork(state, cond, false, [&](ExecutionStatePtr state, const StatePair &sp) {
                    if (sp.first) {
                        getLLVMState(*sp.first).transferToBasicBlock(bi->getSuccessor(0), bi->getParent());
                    }
                    if (sp.second) {
                        getLLVMState(*sp.second).transferToBasicBlock(bi->getSuccessor(1), bi->getParent());
                    }
                });
            }
            break;
        }
        case Instruction::Switch: {
            SwitchInst *si = cast<SwitchInst>(i);
            ref<Expr> cond = eval(ki, 0, llvmState).value;

            cond = state.symbolic().simplifyExpr(state.symbolic().toUnique(cond));

            klee::ref<klee::Expr> concreteCond = state.symbolic().concolics()->evaluate(cond);
            klee::ref<klee::Expr> condition = EqExpr::create(concreteCond, cond);
            forkAndRestart(state, condition);

            cond = concreteCond;

            if (ConstantExpr *CE = dyn_cast<ConstantExpr>(cond)) {
                // Somewhat gross to create these all the time, but fine till we
                // switch to an internal rep.
                llvm::IntegerType *Ty = cast<IntegerType>(si->getCondition()->getType());
                ConstantInt *ci = ConstantInt::get(Ty, CE->getZExtValue());
                SwitchInst::CaseIt cit = si->findCaseValue(ci);
                llvmState.transferToBasicBlock(cit->getCaseSuccessor(), si->getParent());
            } else {
                pabort("Cannot get here in concolic mode");
                abort();
            }
            break;
        }
        case Instruction::Unreachable:
            // Note that this is not necessarily an internal bug, llvm will
            // generate unreachable instructions in cases where it knows the
            // program will crash. So it is effectively a SEGV or internal
            // error.
            throw LLVMExecutorException("reached \"unreachable\" instruction");
            break;

        case Instruction::Invoke:
        case Instruction::Call: {
            // Ignore debug intrinsic calls
            if (isa<DbgInfoIntrinsic>(i)) {
                break;
            }

            const CallBase &cs = cast<CallBase>(*i);
            Value *fp = cs.getCalledOperand();

            unsigned numArgs = cs.arg_size();
            Function *f = getTargetFunction(fp);

            // evaluate arguments
            std::vector<ref<Expr>> arguments;
            arguments.reserve(numArgs);

            for (unsigned j = 0; j < numArgs; ++j) {
                arguments.push_back(eval(ki, j + 1, llvmState).value);
            }

            if (!f) {
                // special case the call with a bitcast case
                llvm::ConstantExpr *ce = dyn_cast<llvm::ConstantExpr>(fp);

                if (ce && ce->getOpcode() == Instruction::BitCast) {
                    f = dyn_cast<Function>(ce->getOperand(0));
                    assert(f && "XXX unrecognized constant expression in call");
                    const FunctionType *fType = f->getFunctionType();
                    const FunctionType *ceType = f->getFunctionType();
                    check(fType && ceType, "unable to get function type");

                    // XXX check result coercion

                    // XXX this really needs thought and validation
                    unsigned i = 0;
                    for (std::vector<ref<Expr>>::iterator ai = arguments.begin(), ie = arguments.end(); ai != ie;
                         ++ai) {
                        Expr::Width to, from = (*ai)->getWidth();

                        if (i < fType->getNumParams()) {
                            to = m_kmodule->getWidthForLLVMType(fType->getParamType(i));

                            if (from != to) {
                                // XXX need to check other param attrs ?
                                if (cs.paramHasAttr(i + 1, llvm::Attribute::SExt)) {
                                    arguments[i] = SExtExpr::create(arguments[i], to);
                                } else {
                                    arguments[i] = ZExtExpr::create(arguments[i], to);
                                }
                            }
                        }

                        i++;
                    }
                } else if (isa<InlineAsm>(fp)) {
                    throw LLVMExecutorException("inline assembly is unsupported: \"" +
                                                cast<InlineAsm>(fp)->getAsmString() + "\" in function " +
                                                i->getFunction()->getName().str());
                    break;
                }
            }

            if (f) {
                executeCall(state, llvmState, ki, f, arguments);
            } else {
                ref<Expr> v = eval(ki, 0, llvmState).value;
                ref<ConstantExpr> constantTarget = dyn_cast<ConstantExpr>(v);
                if (!constantTarget) {
                    throw LLVMExecutorException("the engine encountered a symbolic function pointer");
                }

                uint64_t addr = constantTarget->getZExtValue();
                CallInst *ci = dyn_cast<CallInst>(i);
                if (!ci) {
                    throw LLVMExecutorException("could not cast call inst");
                }

                Module *m = i->getParent()->getParent()->getParent();
                std::stringstream ss;
                ss << "ext_" << std::hex << addr;
                auto fcn = m->getOrInsertFunction(ss.str(), ci->getFunctionType());
                f = dyn_cast<Function>(fcn.getCallee());
                assert(f);

                // XXX: this is a hack caused by how klee handles external functions.
                // TODO: don't require registering external functions
                llvm::sys::DynamicLibrary::AddSymbol(ss.str(), (void *) addr);

                executeCall(state, llvmState, ki, f, arguments);
            }
            break;
        }
        case Instruction::PHI: {
            ref<Expr> result = eval(ki, llvmState.incomingBBIndex, llvmState).value;
            llvmState.bindLocal(ki, result);
            break;
        }

        // Special instructions
        case Instruction::Select: {
            SelectInst *SI = cast<SelectInst>(ki->inst);
            check(SI->getCondition() == SI->getOperand(0), "Wrong operand index!");
            ref<Expr> cond = eval(ki, 0, llvmState).value;
            ref<Expr> tExpr = eval(ki, 1, llvmState).value;
            ref<Expr> fExpr = eval(ki, 2, llvmState).value;
            ref<Expr> result = SelectExpr::create(cond, tExpr, fExpr);
            llvmState.bindLocal(ki, result);
            break;
        }

        case Instruction::VAArg:
            throw LLVMExecutorException("unexpected VAArg instruction");
            break;

            // Arithmetic / logical

        case Instruction::Add: {
            ref<Expr> left = eval(ki, 0, llvmState).value;
            ref<Expr> right = eval(ki, 1, llvmState).value;
            llvmState.bindLocal(ki, AddExpr::create(left, right));
            break;
        }

        case Instruction::Sub: {
            ref<Expr> left = eval(ki, 0, llvmState).value;
            ref<Expr> right = eval(ki, 1, llvmState).value;
            llvmState.bindLocal(ki, SubExpr::create(left, right));
            break;
        }

        case Instruction::Mul: {
            ref<Expr> left = eval(ki, 0, llvmState).value;
            ref<Expr> right = eval(ki, 1, llvmState).value;
            llvmState.bindLocal(ki, MulExpr::create(left, right));
            break;
        }

        case Instruction::UDiv: {
            ref<Expr> left = eval(ki, 0, llvmState).value;
            ref<Expr> right = eval(ki, 1, llvmState).value;
            ref<Expr> result = UDivExpr::create(left, right);
            llvmState.bindLocal(ki, result);
            break;
        }

        case Instruction::SDiv: {
            ref<Expr> left = eval(ki, 0, llvmState).value;
            ref<Expr> right = eval(ki, 1, llvmState).value;
            ref<Expr> result = SDivExpr::create(left, right);
            llvmState.bindLocal(ki, result);
            break;
        }

        case Instruction::URem: {
            ref<Expr> left = eval(ki, 0, llvmState).value;
            ref<Expr> right = eval(ki, 1, llvmState).value;
            ref<Expr> result = URemExpr::create(left, right);
            llvmState.bindLocal(ki, result);
            break;
        }

        case Instruction::SRem: {
            ref<Expr> left = eval(ki, 0, llvmState).value;
            ref<Expr> right = eval(ki, 1, llvmState).value;
            ref<Expr> result = SRemExpr::create(left, right);
            llvmState.bindLocal(ki, result);
            break;
        }

        case Instruction::And: {
            ref<Expr> left = eval(ki, 0, llvmState).value;
            ref<Expr> right = eval(ki, 1, llvmState).value;
            ref<Expr> result = AndExpr::create(left, right);
            llvmState.bindLocal(ki, result);
            break;
        }

        case Instruction::Or: {
            ref<Expr> left = eval(ki, 0, llvmState).value;
            ref<Expr> right = eval(ki, 1, llvmState).value;
            ref<Expr> result = OrExpr::create(left, right);
            llvmState.bindLocal(ki, result);
            break;
        }

        case Instruction::Xor: {
            ref<Expr> left = eval(ki, 0, llvmState).value;
            ref<Expr> right = eval(ki, 1, llvmState).value;
            ref<Expr> result = XorExpr::create(left, right);
            llvmState.bindLocal(ki, result);
            break;
        }

        case Instruction::Shl: {
            ref<Expr> left = eval(ki, 0, llvmState).value;
            ref<Expr> right = eval(ki, 1, llvmState).value;
            ref<Expr> result = ShlExpr::create(left, right);
            llvmState.bindLocal(ki, result);
            break;
        }

        case Instruction::LShr: {
            ref<Expr> left = eval(ki, 0, llvmState).value;
            ref<Expr> right = eval(ki, 1, llvmState).value;
            ref<Expr> result = LShrExpr::create(left, right);
            llvmState.bindLocal(ki, result);
            break;
        }

        case Instruction::AShr: {
            ref<Expr> left = eval(ki, 0, llvmState).value;
            ref<Expr> right = eval(ki, 1, llvmState).value;
            ref<Expr> result = AShrExpr::create(left, right);
            llvmState.bindLocal(ki, result);
            break;
        }

            // Compare

        case Instruction::ICmp: {
            CmpInst *ci = cast<CmpInst>(i);
            ICmpInst *ii = cast<ICmpInst>(ci);

            switch (ii->getPredicate()) {
                case ICmpInst::ICMP_EQ: {
                    ref<Expr> left = eval(ki, 0, llvmState).value;
                    ref<Expr> right = eval(ki, 1, llvmState).value;
                    ref<Expr> result = EqExpr::create(left, right);
                    llvmState.bindLocal(ki, result);
                    break;
                }

                case ICmpInst::ICMP_NE: {
                    ref<Expr> left = eval(ki, 0, llvmState).value;
                    ref<Expr> right = eval(ki, 1, llvmState).value;
                    ref<Expr> result = NeExpr::create(left, right);
                    llvmState.bindLocal(ki, result);
                    break;
                }

                case ICmpInst::ICMP_UGT: {
                    ref<Expr> left = eval(ki, 0, llvmState).value;
                    ref<Expr> right = eval(ki, 1, llvmState).value;
                    ref<Expr> result = UgtExpr::create(left, right);
                    llvmState.bindLocal(ki, result);
                    break;
                }

                case ICmpInst::ICMP_UGE: {
                    ref<Expr> left = eval(ki, 0, llvmState).value;
                    ref<Expr> right = eval(ki, 1, llvmState).value;
                    ref<Expr> result = UgeExpr::create(left, right);
                    llvmState.bindLocal(ki, result);
                    break;
                }

                case ICmpInst::ICMP_ULT: {
                    ref<Expr> left = eval(ki, 0, llvmState).value;
                    ref<Expr> right = eval(ki, 1, llvmState).value;
                    ref<Expr> result = UltExpr::create(left, right);
                    llvmState.bindLocal(ki, result);
                    break;
                }

                case ICmpInst::ICMP_ULE: {
                    ref<Expr> left = eval(ki, 0, llvmState).value;
                    ref<Expr> right = eval(ki, 1, llvmState).value;
                    ref<Expr> result = UleExpr::create(left, right);
                    llvmState.bindLocal(ki, result);
                    break;
                }

                case ICmpInst::ICMP_SGT: {
                    ref<Expr> left = eval(ki, 0, llvmState).value;
                    ref<Expr> right = eval(ki, 1, llvmState).value;
                    ref<Expr> result = SgtExpr::create(left, right);
                    llvmState.bindLocal(ki, result);
                    break;
                }

                case ICmpInst::ICMP_SGE: {
                    ref<Expr> left = eval(ki, 0, llvmState).value;
                    ref<Expr> right = eval(ki, 1, llvmState).value;
                    ref<Expr> result = SgeExpr::create(left, right);
                    llvmState.bindLocal(ki, result);
                    break;
                }

                case ICmpInst::ICMP_SLT: {
                    ref<Expr> left = eval(ki, 0, llvmState).value;
                    ref<Expr> right = eval(ki, 1, llvmState).value;
                    ref<Expr> result = SltExpr::create(left, right);
                    llvmState.bindLocal(ki, result);
                    break;
                }

                case ICmpInst::ICMP_SLE: {
                    ref<Expr> left = eval(ki, 0, llvmState).value;
                    ref<Expr> right = eval(ki, 1, llvmState).value;
                    ref<Expr> result = SleExpr::create(left, right);
                    llvmState.bindLocal(ki, result);
                    break;
                }

                default:
                    throw LLVMExecutorException("invalid ICmp predicate");
            }
            break;
        }

// Memory instructions...
#if (LLVM_VERSION_MAJOR == 2 && LLVM_VERSION_MINOR < 7)
        case Instruction::Malloc:
        case Instruction::Alloca: {
            AllocationInst *ai = cast<AllocationInst>(i);
#else
        case Instruction::Alloca: {
            AllocaInst *ai = cast<AllocaInst>(i);
#endif
            unsigned elementSize = m_kmodule->getDataLayout()->getTypeStoreSize(ai->getAllocatedType());
            ref<Expr> size = Expr::createPointer(elementSize);
            if (ai->isArrayAllocation()) {
                ref<Expr> count = eval(ki, 0, llvmState).value;
                count = Expr::createCoerceToPointerType(count);
                size = MulExpr::create(size, count);
            }
            bool isLocal = i->getOpcode() == Instruction::Alloca;
            llvmState.executeAlloc(size, isLocal, ki);
            break;
        }

        case Instruction::Load: {
            ref<Expr> base = eval(ki, 0, llvmState).value;
            executeMemoryOperation(state, llvmState, false, base, 0, ki);
            break;
        }
        case Instruction::Store: {
            ref<Expr> base = eval(ki, 1, llvmState).value;
            ref<Expr> value = eval(ki, 0, llvmState).value;
            executeMemoryOperation(state, llvmState, true, base, value, 0);
            break;
        }

        case Instruction::GetElementPtr: {
            KGEPInstruction *kgepi = static_cast<KGEPInstruction *>(ki);
            ref<Expr> base = eval(ki, 0, llvmState).value;

            for (auto &[operandIdx, elementSize] : kgepi->indices) {
                ref<Expr> index = eval(ki, operandIdx, llvmState).value;
                base = AddExpr::create(
                    base, MulExpr::create(Expr::createCoerceToPointerType(index), Expr::createPointer(elementSize)));
            }
            if (kgepi->offset)
                base = AddExpr::create(base, Expr::createPointer(kgepi->offset));

            llvmState.bindLocal(ki, base);
            break;
        }

        // Conversion
        case Instruction::Trunc: {
            CastInst *ci = cast<CastInst>(i);
            ref<Expr> result =
                ExtractExpr::create(eval(ki, 0, llvmState).value, 0, m_kmodule->getWidthForLLVMType(ci->getType()));
            llvmState.bindLocal(ki, result);
            break;
        }
        case Instruction::ZExt: {
            CastInst *ci = cast<CastInst>(i);
            ref<Expr> result =
                ZExtExpr::create(eval(ki, 0, llvmState).value, m_kmodule->getWidthForLLVMType(ci->getType()));
            llvmState.bindLocal(ki, result);
            break;
        }
        case Instruction::SExt: {
            CastInst *ci = cast<CastInst>(i);
            ref<Expr> result =
                SExtExpr::create(eval(ki, 0, llvmState).value, m_kmodule->getWidthForLLVMType(ci->getType()));
            llvmState.bindLocal(ki, result);
            break;
        }

        case Instruction::IntToPtr: {
            CastInst *ci = cast<CastInst>(i);
            Expr::Width pType = m_kmodule->getWidthForLLVMType(ci->getType());
            ref<Expr> arg = eval(ki, 0, llvmState).value;
            llvmState.bindLocal(ki, ZExtExpr::create(arg, pType));
            break;
        }
        case Instruction::PtrToInt: {
            CastInst *ci = cast<CastInst>(i);
            Expr::Width iType = m_kmodule->getWidthForLLVMType(ci->getType());
            ref<Expr> arg = eval(ki, 0, llvmState).value;
            llvmState.bindLocal(ki, ZExtExpr::create(arg, iType));
            break;
        }

        case Instruction::BitCast: {
            ref<Expr> result = eval(ki, 0, llvmState).value;
            llvmState.bindLocal(ki, result);
            break;
        }

            // Floating point instructions

        case Instruction::FNeg: {
            // Only flips the sign bit, also for NaNs, so the value can stay symbolic.
            ref<Expr> arg = eval(ki, 0, llvmState).value;
            Expr::Width width = arg->getWidth();
            ref<Expr> sign = ConstantExpr::alloc(llvm::APInt::getSignMask(width));
            llvmState.bindLocal(ki, XorExpr::create(sign, arg));
            break;
        }

        case Instruction::FAdd: {
            ref<ConstantExpr> left = state.symbolic().toConstant(eval(ki, 0, llvmState).value, "floating point");
            ref<ConstantExpr> right = state.symbolic().toConstant(eval(ki, 1, llvmState).value, "floating point");
            llvm::APFloat Res(*fpWidthToSemantics(left->getWidth()), left->getAPValue());
            Res.add(APFloat(*fpWidthToSemantics(right->getWidth()), right->getAPValue()), APFloat::rmNearestTiesToEven);
            llvmState.bindLocal(ki, ConstantExpr::alloc(Res.bitcastToAPInt()));
            break;
        }

        case Instruction::FSub: {
            ref<ConstantExpr> left = state.symbolic().toConstant(eval(ki, 0, llvmState).value, "floating point");
            ref<ConstantExpr> right = state.symbolic().toConstant(eval(ki, 1, llvmState).value, "floating point");
            llvm::APFloat Res(*fpWidthToSemantics(left->getWidth()), left->getAPValue());
            Res.subtract(APFloat(*fpWidthToSemantics(right->getWidth()), right->getAPValue()),
                         APFloat::rmNearestTiesToEven);
            llvmState.bindLocal(ki, ConstantExpr::alloc(Res.bitcastToAPInt()));
            break;
        }

        case Instruction::FMul: {
            ref<ConstantExpr> left = state.symbolic().toConstant(eval(ki, 0, llvmState).value, "floating point");
            ref<ConstantExpr> right = state.symbolic().toConstant(eval(ki, 1, llvmState).value, "floating point");
            llvm::APFloat Res(*fpWidthToSemantics(left->getWidth()), left->getAPValue());
            Res.multiply(APFloat(*fpWidthToSemantics(right->getWidth()), right->getAPValue()),
                         APFloat::rmNearestTiesToEven);
            llvmState.bindLocal(ki, ConstantExpr::alloc(Res.bitcastToAPInt()));
            break;
        }

        case Instruction::FDiv: {
            ref<ConstantExpr> left = state.symbolic().toConstant(eval(ki, 0, llvmState).value, "floating point");
            ref<ConstantExpr> right = state.symbolic().toConstant(eval(ki, 1, llvmState).value, "floating point");
            llvm::APFloat Res(*fpWidthToSemantics(left->getWidth()), left->getAPValue());
            Res.divide(APFloat(*fpWidthToSemantics(right->getWidth()), right->getAPValue()),
                       APFloat::rmNearestTiesToEven);
            llvmState.bindLocal(ki, ConstantExpr::alloc(Res.bitcastToAPInt()));
            break;
        }

        case Instruction::FRem: {
            ref<ConstantExpr> left = state.symbolic().toConstant(eval(ki, 0, llvmState).value, "floating point");
            ref<ConstantExpr> right = state.symbolic().toConstant(eval(ki, 1, llvmState).value, "floating point");
            llvm::APFloat Res(*fpWidthToSemantics(left->getWidth()), left->getAPValue());
            Res.mod(APFloat(*fpWidthToSemantics(right->getWidth()), right->getAPValue()));
            llvmState.bindLocal(ki, ConstantExpr::alloc(Res.bitcastToAPInt()));
            break;
        }

        case Instruction::FPTrunc: {
            FPTruncInst *fi = cast<FPTruncInst>(i);
            Expr::Width resultType = m_kmodule->getWidthForLLVMType(fi->getType());
            ref<ConstantExpr> arg = state.symbolic().toConstant(eval(ki, 0, llvmState).value, "floating point");
            if (arg->getWidth() > 64)
                throw LLVMExecutorException("Unsupported FPTrunc operation");
            uint64_t value = floats::trunc(arg->getZExtValue(), resultType, arg->getWidth());
            llvmState.bindLocal(ki, ConstantExpr::alloc(value, resultType));
            break;
        }

        case Instruction::FPExt: {
            FPExtInst *fi = cast<FPExtInst>(i);
            Expr::Width resultType = m_kmodule->getWidthForLLVMType(fi->getType());
            ref<ConstantExpr> arg = state.symbolic().toConstant(eval(ki, 0, llvmState).value, "floating point");
            if (arg->getWidth() > 64)
                throw LLVMExecutorException("Unsupported FPExt operation");
            uint64_t value = floats::ext(arg->getZExtValue(), resultType, arg->getWidth());
            llvmState.bindLocal(ki, ConstantExpr::alloc(value, resultType));
            break;
        }

        case Instruction::FPToUI: {
            FPToUIInst *fi = cast<FPToUIInst>(i);
            Expr::Width resultType = m_kmodule->getWidthForLLVMType(fi->getType());
            ref<ConstantExpr> arg = state.symbolic().toConstant(eval(ki, 0, llvmState).value, "floating point");
            if (arg->getWidth() > 64)
                throw LLVMExecutorException("Unsupported FPToUI operation");
            uint64_t value = floats::toUnsignedInt(arg->getZExtValue(), resultType, arg->getWidth());
            llvmState.bindLocal(ki, ConstantExpr::alloc(value, resultType));
            break;
        }

        case Instruction::FPToSI: {
            FPToSIInst *fi = cast<FPToSIInst>(i);
            Expr::Width resultType = m_kmodule->getWidthForLLVMType(fi->getType());
            ref<ConstantExpr> arg = state.symbolic().toConstant(eval(ki, 0, llvmState).value, "floating point");
            if (arg->getWidth() > 64)
                throw LLVMExecutorException("Unsupported FPToSI operation");
            uint64_t value = floats::toSignedInt(arg->getZExtValue(), resultType, arg->getWidth());
            llvmState.bindLocal(ki, ConstantExpr::alloc(value, resultType));
            break;
        }

        case Instruction::UIToFP: {
            UIToFPInst *fi = cast<UIToFPInst>(i);
            Expr::Width resultType = m_kmodule->getWidthForLLVMType(fi->getType());
            ref<ConstantExpr> arg = state.symbolic().toConstant(eval(ki, 0, llvmState).value, "floating point");
            if (arg->getWidth() > 64)
                throw LLVMExecutorException("Unsupported UIToFP operation");
            uint64_t value = floats::UnsignedIntToFP(arg->getZExtValue(), resultType);
            llvmState.bindLocal(ki, ConstantExpr::alloc(value, resultType));
            break;
        }

        case Instruction::SIToFP: {
            SIToFPInst *fi = cast<SIToFPInst>(i);
            Expr::Width resultType = m_kmodule->getWidthForLLVMType(fi->getType());
            ref<ConstantExpr> arg = state.symbolic().toConstant(eval(ki, 0, llvmState).value, "floating point");
            if (arg->getWidth() > 64)
                throw LLVMExecutorException("Unsupported SIToFP operation");
            uint64_t value = floats::SignedIntToFP(arg->getZExtValue(), resultType, arg->getWidth());
            llvmState.bindLocal(ki, ConstantExpr::alloc(value, resultType));
            break;
        }

        case Instruction::FCmp: {
            FCmpInst *fi = cast<FCmpInst>(i);
            ref<ConstantExpr> left = state.symbolic().toConstant(eval(ki, 0, llvmState).value, "floating point");
            ref<ConstantExpr> right = state.symbolic().toConstant(eval(ki, 1, llvmState).value, "floating point");
            APFloat LHS(*fpWidthToSemantics(left->getWidth()), left->getAPValue());
            APFloat RHS(*fpWidthToSemantics(right->getWidth()), right->getAPValue());
            APFloat::cmpResult CmpRes = LHS.compare(RHS);

            bool Result = false;

            switch (fi->getPredicate()) {
                    // Predicates which only care about whether or not the operands are NaNs.
                case FCmpInst::FCMP_ORD:
                    Result = (CmpRes != APFloat::cmpUnordered);
                    break;

                case FCmpInst::FCMP_UNO:
                    Result = (CmpRes == APFloat::cmpUnordered);
                    break;

                    // Ordered comparisons return false if either operand is NaN.  Unordered
                    // comparisons return true if either operand is NaN.
                case FCmpInst::FCMP_UEQ:
                    Result = (CmpRes == APFloat::cmpUnordered || CmpRes == APFloat::cmpEqual);
                    break;
                case FCmpInst::FCMP_OEQ:
                    Result = (CmpRes != APFloat::cmpUnordered && CmpRes == APFloat::cmpEqual);
                    break;

                case FCmpInst::FCMP_UGT:
                    Result = (CmpRes == APFloat::cmpUnordered || CmpRes == APFloat::cmpGreaterThan);
                    break;
                case FCmpInst::FCMP_OGT:
                    Result = (CmpRes != APFloat::cmpUnordered && CmpRes == APFloat::cmpGreaterThan);
                    break;

                case FCmpInst::FCMP_UGE:
                    Result = (CmpRes == APFloat::cmpUnordered ||
                              (CmpRes == APFloat::cmpGreaterThan || CmpRes == APFloat::cmpEqual));
                    break;
                case FCmpInst::FCMP_OGE:
                    Result = (CmpRes != APFloat::cmpUnordered &&
                              (CmpRes == APFloat::cmpGreaterThan || CmpRes == APFloat::cmpEqual));
                    break;

                case FCmpInst::FCMP_ULT:
                    Result = (CmpRes == APFloat::cmpUnordered || CmpRes == APFloat::cmpLessThan);
                    break;
                case FCmpInst::FCMP_OLT:
                    Result = (CmpRes != APFloat::cmpUnordered && CmpRes == APFloat::cmpLessThan);
                    break;

                case FCmpInst::FCMP_ULE:
                    Result = (CmpRes == APFloat::cmpUnordered ||
                              (CmpRes == APFloat::cmpLessThan || CmpRes == APFloat::cmpEqual));
                    break;
                case FCmpInst::FCMP_OLE:
                    Result = (CmpRes != APFloat::cmpUnordered &&
                              (CmpRes == APFloat::cmpLessThan || CmpRes == APFloat::cmpEqual));
                    break;

                case FCmpInst::FCMP_UNE:
                    Result = (CmpRes == APFloat::cmpUnordered || CmpRes != APFloat::cmpEqual);
                    break;
                case FCmpInst::FCMP_ONE:
                    Result = (CmpRes != APFloat::cmpUnordered && CmpRes != APFloat::cmpEqual);
                    break;

                default:
                    assert(0 && "Invalid FCMP predicate!");
                    break;
                case FCmpInst::FCMP_FALSE:
                    Result = false;
                    break;
                case FCmpInst::FCMP_TRUE:
                    Result = true;
                    break;
            }

            llvmState.bindLocal(ki, ConstantExpr::alloc(Result, Expr::Bool));
            break;
        }

        case Instruction::InsertValue: {
            KInsertValueInstruction *kivi = static_cast<KInsertValueInstruction *>(ki);

            ref<Expr> agg = eval(ki, 0, llvmState).value;
            ref<Expr> val = eval(ki, 1, llvmState).value;

            ref<Expr> l = NULL, r = NULL;
            unsigned lOffset = kivi->offset * 8, rOffset = kivi->offset * 8 + val->getWidth();

            if (lOffset > 0)
                l = ExtractExpr::create(agg, 0, lOffset);
            if (rOffset < agg->getWidth())
                r = ExtractExpr::create(agg, rOffset, agg->getWidth() - rOffset);

            ref<Expr> result;
            if (l && r)
                result = ConcatExpr::create(r, ConcatExpr::create(val, l));
            else if (l)
                result = ConcatExpr::create(val, l);
            else if (r)
                result = ConcatExpr::create(r, val);
            else
                result = val;

            llvmState.bindLocal(ki, result);
            break;
        }
        case Instruction::ExtractValue: {
            KExtractValueInstruction *kevi = static_cast<KExtractValueInstruction *>(ki);

            ref<Expr> agg = eval(ki, 0, llvmState).value;

            ref<Expr> result = ExtractExpr::create(agg, kevi->offset * 8, m_kmodule->getWidthForLLVMType(i->getType()));

            llvmState.bindLocal(ki, result);
            break;
        }

        case Instruction::InsertElement: {
            InsertElementInst *iei = cast<InsertElementInst>(i);
            ref<Expr> vec = eval(ki, 0, llvmState).value;
            ref<Expr> newElt = eval(ki, 1, llvmState).value;
            ref<Expr> idx = eval(ki, 2, llvmState).value;

            ConstantExpr *cIdx = dyn_cast<ConstantExpr>(idx);
            if (cIdx == NULL) {
                throw LLVMExecutorException("InsertElement, support for symbolic index not implemented");
            }
            uint64_t iIdx = cIdx->getZExtValue();
            const auto *vt = cast<llvm::FixedVectorType>(iei->getType());
            unsigned EltBits = m_kmodule->getWidthForLLVMType(vt->getElementType());

            if (iIdx >= vt->getNumElements()) {
                // Out of bounds write
                throw LLVMExecutorException("Out of bounds write when inserting element");
            }

            const unsigned elementCount = vt->getNumElements();
            llvm::SmallVector<ref<Expr>, 8> elems;
            elems.reserve(elementCount);
            for (unsigned i = elementCount; i != 0; --i) {
                auto of = i - 1;
                unsigned bitOffset = EltBits * of;
                elems.push_back(of == iIdx ? newElt : ExtractExpr::create(vec, bitOffset, EltBits));
            }

            assert(Context::get().isLittleEndian() && "FIXME:Broken for big endian");
            ref<Expr> Result = ConcatExpr::createN(elementCount, elems.data());
            llvmState.bindLocal(ki, Result);
            break;
        }
        case Instruction::ExtractElement: {
            ExtractElementInst *eei = cast<ExtractElementInst>(i);
            ref<Expr> vec = eval(ki, 0, llvmState).value;
            ref<Expr> idx = eval(ki, 1, llvmState).value;

            ConstantExpr *cIdx = dyn_cast<ConstantExpr>(idx);
            if (cIdx == NULL) {
                throw LLVMExecutorException("ExtractElement, support for symbolic index not implemented");
            }
            uint64_t iIdx = cIdx->getZExtValue();
            const auto *vt = cast<llvm::FixedVectorType>(eei->getVectorOperandType());
            unsigned EltBits = m_kmodule->getWidthForLLVMType(vt->getElementType());

            if (iIdx >= vt->getNumElements()) {
                // Out of bounds read
                throw LLVMExecutorException("Out of bounds read when extracting element");
            }

            unsigned bitOffset = EltBits * iIdx;
            ref<Expr> Result = ExtractExpr::create(vec, bitOffset, EltBits);
            llvmState.bindLocal(ki, Result);
            break;
        }
        case Instruction::ShuffleVector:
            // Should never happen due to Scalarizer pass removing ShuffleVector
            // instructions.
            throw LLVMExecutorException("Unexpected ShuffleVector instruction");
            break;

        // Other instructions...
        // Unhandled
        default: {
            std::string errstr;
            llvm::raw_string_ostream err(errstr);
            err << *i;
            throw LLVMExecutorException("illegal instruction " + errstr);
        }

        break;
    }
}

/// Returns whether the x86-64 calling convention returns a value of this type in
/// RAX and RDX. Clang lowers __int128 to a structure of two i64.
static bool isInt128(Type *type) {
    if (type->isIntegerTy(128)) {
        return true;
    }

    auto structType = dyn_cast<StructType>(type);
    return structType && structType->getNumElements() == 2 && structType->getElementType(0)->isIntegerTy(64) &&
           structType->getElementType(1)->isIntegerTy(64);
}

uint64_t Executor::concretizeArgument(ExecutionState &state, ref<Expr> argument) {
    ref<Expr> arg = state.symbolic().toUnique(argument);
    if (ConstantExpr *CE = dyn_cast<ConstantExpr>(arg)) {
        return CE->getZExtValue();
    }

    auto concreteArg = dyn_cast<ConstantExpr>(state.symbolic().concolics()->evaluate(arg));
    assert(concreteArg && "Could not evaluate argument");

    forkAndRestart(state, EqExpr::create(concreteArg, arg));
    return concreteArg->getZExtValue();
}

void Executor::callExternalFunction(ExecutionState &state, LLVMInterpreterState &llvmState, KInstruction *target,
                                    Function *function, std::vector<ref<Expr>> &arguments) {
    // check if specialFunctionHandler wants it
    if (m_specialFunctionHandler->handle(state, llvmState, function, target, arguments)) {
        return;
    }

    ExternalDispatcher::Arguments cas;

    for (const auto &argument : arguments) {
        cas.push_back(concretizeArgument(state, argument));
    }

    if (!SuppressExternalWarnings) {
        std::ostringstream os;
        os << "calling external: " << function->getName().str() << "(";
        for (unsigned i = 0; i < arguments.size(); i++) {
            os << std::hex << arguments[i];
            if (i != arguments.size() - 1)
                os << ", ";
        }
        os << ")" << std::dec;

        klee_warning_external(function, "%s", os.str().c_str());
    }

    ExternalDispatcher::result_t result;
    auto targetFunction =
        (ExternalDispatcher::external_fcn_t) m_externalDispatcher->resolveSymbol(function->getName().str());
    if (!targetFunction) {
        std::stringstream ss;
        ss << "Could not find address of external function " << function->getName().str();
        throw LLVMExecutorException(ss.str());
        return;
    }

    std::stringstream ss;
    if (!m_externalDispatcher->call(targetFunction, cas, &result, ss)) {
        ss << ": " << function->getName().str();
        throw LLVMExecutorException(ss.str());
        return;
    }

    Type *resultType = target->inst->getType();

    if (resultType != Type::getVoidTy(function->getContext())) {
        ref<Expr> resultExpr;
        auto resultWidth = m_kmodule->getWidthForLLVMType(resultType);
        switch (resultWidth) {
            case Expr::Bool:
                resultExpr = ConstantExpr::create(result & 1, resultWidth);
                break;
            case Expr::Int8:
                resultExpr = ConstantExpr::create((uint8_t) result, resultWidth);
                break;
            case Expr::Int16:
                resultExpr = ConstantExpr::create((uint16_t) result, resultWidth);
                break;
            case Expr::Int32:
                resultExpr = ConstantExpr::create((uint32_t) result, resultWidth);
                break;
            case Expr::Int64:
                resultExpr = ConstantExpr::create((uint64_t) result, resultWidth);
                break;
            default:
                if (!isInt128(resultType)) {
                    throw LLVMExecutorException("Unsupported return type of external function " +
                                                function->getName().str());
                }
                resultExpr = ConstantExpr::alloc(APInt(128, {(uint64_t) result, (uint64_t) (result >> 64)}));
                break;
        }

        llvmState.bindLocal(target, resultExpr);
    }
}

/***/

void Executor::executeMemoryOperation(ExecutionState &state, LLVMInterpreterState &llvmState, bool isWrite,
                                      ref<Expr> address, ref<Expr> value /* undef if read */,
                                      KInstruction *target /* undef if write */) {
    Expr::Width type = (isWrite ? value->getWidth() : m_kmodule->getWidthForLLVMType(target->inst->getType()));
    unsigned bytes = Expr::getMinBytesForWidth(type);

    if (SimplifySymIndices) {
        if (!isa<ConstantExpr>(address))
            address = state.symbolic().constraints().simplifyExpr(address);
        if (isWrite && !isa<ConstantExpr>(value))
            value = state.symbolic().constraints().simplifyExpr(value);
    }

    // Concrete address case.
    if (isa<ConstantExpr>(address)) {
        auto ce = dyn_cast<ConstantExpr>(address)->getZExtValue();
        if (isWrite) {
            state.symbolic().executeMemoryWrite(ce, value);
        } else {
            auto result = state.symbolic().executeMemoryRead(ce, bytes);
            llvmState.bindLocal(target, result);
        }
        return;
    }

    auto concreteAddress = dyn_cast<ConstantExpr>(state.symbolic().concolics()->evaluate(address));
    assert(concreteAddress && "Could not evaluate address");

    /////////////////////////////////////////////////////////////
    // Use the concrete address to determine which page
    // we handle in the current state.
    ObjectStateConstPtr os;
    bool fastInBounds = false;
    auto success = state.symbolic().addressSpace().findObject(concreteAddress->getZExtValue(), type, os, fastInBounds);
    if (!success) {
        pabort("could not find memory object");
    }

    // Split the object if necessary
    if (os->isSplittable()) {
        ResolutionList rl;
        success = state.symbolic().addressSpace().splitMemoryObject(os, rl);
        if (!success) {
            pabort("could not split memory object");
        }

        // Resolve again, we'll get the subpage this time
        success = state.symbolic().addressSpace().findObject(concreteAddress->getZExtValue(), type, os, fastInBounds);
        if (!success) {
            pabort("Could not resolve concrete memory address");
        }
    }

    assert(concreteAddress->getZExtValue() >= os->getAddress());

    ref<Expr> condition;
    // TODO: overflows
    if (concreteAddress->getZExtValue() + bytes <= os->getAddress() + os->getSize()) {
        condition =
            AndExpr::create(UgeExpr::create(address, os->getBaseExpr()),
                            UleExpr::create(AddExpr::create(address, ConstantExpr::create(bytes, address->getWidth())),
                                            AddExpr::create(os->getBaseExpr(), os->getSizeExpr())));

    } else {
        condition = EqExpr::create(address, concreteAddress);
        address = concreteAddress;
    }

    assert(state.symbolic().concolics()->evaluate(condition)->isTrue());

    forkAndRestart(state, condition);

    if (isa<ConstantExpr>(address)) {
        auto ce = dyn_cast<ConstantExpr>(address)->getZExtValue();
        if (isWrite) {
            state.symbolic().executeMemoryWrite(ce, value);
        } else {
            auto result = state.symbolic().executeMemoryRead(ce, bytes);
            llvmState.bindLocal(target, result);
        }
        return;
    }

    auto offset = SubExpr::create(address, os->getBaseExpr());

    if (isWrite) {
        auto wos = state.symbolic().addressSpace().getWriteable(os);
        wos->write(offset, value);
    } else {
        auto result = os->read(offset, type);
        assert(result);
        llvmState.bindLocal(target, result);
    }
}

void Executor::addSpecialFunctionHandler(Function *function, FunctionHandler handler) {
    m_specialFunctionHandler->addUHandler(function, handler);
}
