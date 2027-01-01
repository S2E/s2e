//===-- SpecialFunctionHandler.cpp ----------------------------------------===//
//
//                     The KLEE Symbolic Virtual Machine
//
// This file is distributed under the University of Illinois Open Source
// License. See LICENSE.TXT for details.
//
//===----------------------------------------------------------------------===//

#include "klee/Common.h"

#include "klee/Memory/ObjectState.h"
#include "klee/Solver/TimingSolver.h"
#include "SpecialFunctionHandler.h"

#include "klee/State/ExecutionState.h"

#include "klee/Module/KInstruction.h"
#include "klee/Module/KModule.h"

#include "klee/Interpreter/InterpreterException.h"
#include "klee/Interpreter/LLVMInterpreter.h"

#include "llvm/ADT/Twine.h"
#include "llvm/IR/Module.h"

#include <bit>
#include <cmath>
#include <errno.h>

using namespace llvm;
using namespace klee;

struct HandlerInfo {
    const char *name;
    SpecialFunctionHandler::Handler handler;
    bool doesNotReturn;  /// Intrinsic terminates the process
    bool hasReturnValue; /// Intrinsic has a return value
    bool doNotOverride;  /// Intrinsic should not be used if already defined
};

HandlerInfo handlerInfo[] = {
#define add(name, handler, ret) {name, &SpecialFunctionHandler::handler, false, ret, false}
#define addDNR(name, handler)   {name, &SpecialFunctionHandler::handler, true, false, false}
    // IntrinsicCleanerPass lowers the LLVM intrinsics to calls to these
    // functions. The native versions cannot access the memory objects of the
    // execution state, such as the local variables of the interpreted code.
    add("memcpy", handleMemMove, true),
    add("memmove", handleMemMove, true),
    add("memset", handleMemSet, true),

    // The external dispatcher passes all arguments as integers, so it cannot call
    // functions that take floating-point arguments.
    add("sqrtf", handleSqrtf, true),
    add("sqrt", handleSqrt, true),
    add("sin", handleSin, true),
    add("cos", handleCos, true),
    add("tan", handleTan, true),
#undef addDNR
#undef add
};

SpecialFunctionHandler::SpecialFunctionHandler(LLVMInterpreter &_interpreter) : interpreter(_interpreter) {
}

void SpecialFunctionHandler::prepare(const llvm::Module &mod) {
    unsigned N = sizeof(handlerInfo) / sizeof(handlerInfo[0]);

    for (unsigned i = 0; i < N; ++i) {
        HandlerInfo &hi = handlerInfo[i];
        auto f = mod.getFunction(hi.name);

        // No need to create if the function doesn't exist, since it cannot
        // be called in that case.

        if (f && (!hi.doNotOverride || f->isDeclaration())) {
            // Make sure NoReturn attribute is set, for optimization and
            // coverage counting.
            if (hi.doesNotReturn) {
                f->addFnAttr(Attribute::NoReturn);
            }

            // Change to a declaration since we handle internally (simplifies
            // module and allows deleting dead code).
            if (!f->isDeclaration()) {
                f->deleteBody();
            }
        }
    }
}

void SpecialFunctionHandler::bind(const llvm::Module &mod) {
    unsigned N = sizeof(handlerInfo) / sizeof(handlerInfo[0]);

    for (unsigned i = 0; i < N; ++i) {
        HandlerInfo &hi = handlerInfo[i];
        auto f = mod.getFunction(hi.name);

        if (f && (!hi.doNotOverride || f->isDeclaration()))
            handlers[f] = std::make_pair(hi.handler, hi.hasReturnValue);
    }
}

void SpecialFunctionHandler::addUHandler(llvm::Function *f, FunctionHandler h) {
    uhandlers[f] = std::make_pair(h, f->getReturnType()->getTypeID() != llvm::Type::VoidTyID);
}

bool SpecialFunctionHandler::handle(ExecutionState &state, LLVMInterpreterState &llvmState, Function *f,
                                    KInstruction *target, std::vector<ref<Expr>> &arguments) {
    handlers_ty::iterator it = handlers.find(f);
    if (it != handlers.end()) {
        Handler h = it->second.first;
        bool hasReturnValue = it->second.second;
        // FIXME: Check this... add test?
        if (!hasReturnValue && !target->inst->use_empty()) {
            throw InterpreterException("expected return value from void special function");
        } else {
            (this->*h)(state, llvmState, target, arguments);
        }
        return true;
    }

    uhandlers_ty::iterator uit = uhandlers.find(f);
    if (uit != uhandlers.end()) {
        FunctionHandler h = uit->second.first;
        bool hasReturnValue = uit->second.second;
        // FIXME: Check this... add test?
        if (!hasReturnValue && !target->inst->use_empty()) {
            throw InterpreterException("expected return value from void special function");
        } else {
            h(&interpreter, &state, llvmState, target, arguments);
        }
        return true;
    }

    return false;
}

void SpecialFunctionHandler::handleMemMove(ExecutionState &state, LLVMInterpreterState &llvmState, KInstruction *target,
                                           std::vector<ref<Expr>> &arguments) {
    assert(arguments.size() == 3);
    auto dst = interpreter.forkAndConcretize(state, arguments[0])->getZExtValue();
    auto src = interpreter.forkAndConcretize(state, arguments[1])->getZExtValue();
    auto size = interpreter.forkAndConcretize(state, arguments[2])->getZExtValue();

    // Read everything first, because the regions of memmove may overlap.
    std::vector<ref<Expr>> data;
    data.reserve(size);
    for (uint64_t i = 0; i < size; ++i) {
        data.push_back(state.symbolic().executeMemoryRead(src + i, 1));
    }

    for (uint64_t i = 0; i < size; ++i) {
        state.symbolic().executeMemoryWrite(dst + i, data[i]);
    }

    llvmState.bindLocal(target, ConstantExpr::create(dst, arguments[0]->getWidth()));
}

void SpecialFunctionHandler::handleMemSet(ExecutionState &state, LLVMInterpreterState &llvmState, KInstruction *target,
                                          std::vector<ref<Expr>> &arguments) {
    assert(arguments.size() == 3);
    auto dst = interpreter.forkAndConcretize(state, arguments[0])->getZExtValue();
    auto value = ExtractExpr::create(arguments[1], 0, Expr::Int8);
    auto size = interpreter.forkAndConcretize(state, arguments[2])->getZExtValue();

    for (uint64_t i = 0; i < size; ++i) {
        state.symbolic().executeMemoryWrite(dst + i, value);
    }

    llvmState.bindLocal(target, ConstantExpr::create(dst, arguments[0]->getWidth()));
}

void SpecialFunctionHandler::handleSqrtf(ExecutionState &state, LLVMInterpreterState &llvmState, KInstruction *target,
                                         std::vector<ref<Expr>> &arguments) {
    auto value = std::bit_cast<float>((uint32_t) interpreter.forkAndConcretize(state, arguments[0])->getZExtValue());
    llvmState.bindLocal(target, ConstantExpr::create(std::bit_cast<uint32_t>(sqrtf(value)), Expr::Int32));
}

void SpecialFunctionHandler::callMathFunction(double (*function)(double), ExecutionState &state,
                                              LLVMInterpreterState &llvmState, KInstruction *target,
                                              const std::vector<ref<Expr>> &arguments) {
    auto value = std::bit_cast<double>(interpreter.forkAndConcretize(state, arguments[0])->getZExtValue());
    llvmState.bindLocal(target, ConstantExpr::create(std::bit_cast<uint64_t>(function(value)), Expr::Int64));
}

void SpecialFunctionHandler::handleSqrt(ExecutionState &state, LLVMInterpreterState &llvmState, KInstruction *target,
                                        std::vector<ref<Expr>> &arguments) {
    callMathFunction(sqrt, state, llvmState, target, arguments);
}

void SpecialFunctionHandler::handleSin(ExecutionState &state, LLVMInterpreterState &llvmState, KInstruction *target,
                                       std::vector<ref<Expr>> &arguments) {
    callMathFunction(sin, state, llvmState, target, arguments);
}

void SpecialFunctionHandler::handleCos(ExecutionState &state, LLVMInterpreterState &llvmState, KInstruction *target,
                                       std::vector<ref<Expr>> &arguments) {
    callMathFunction(cos, state, llvmState, target, arguments);
}

void SpecialFunctionHandler::handleTan(ExecutionState &state, LLVMInterpreterState &llvmState, KInstruction *target,
                                       std::vector<ref<Expr>> &arguments) {
    callMathFunction(tan, state, llvmState, target, arguments);
}
