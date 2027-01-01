//===-- LLVMInterpreter.h ------------------------------------------*- C++ -*-===//
//
//                     The KLEE Symbolic Virtual Machine
//
// This file is distributed under the University of Illinois Open Source
// License. See LICENSE.TXT for details.
//
//===----------------------------------------------------------------------===//

/// @file
/// The interpreter of LLVM code.

#ifndef KLEE_INTERPRETER_LLVMINTERPRETER_H
#define KLEE_INTERPRETER_LLVMINTERPRETER_H

#include <map>
#include <set>
#include <string>
#include <unordered_map>
#include <unordered_set>
#include <vector>
#include "klee/Common.h"
#include "klee/Interpreter/Interpreter.h"
#include "klee/Interpreter/LLVMInterpreterState.h"
#include "klee/Module/Cell.h"
#include "klee/Module/KInstruction.h"
#include "klee/Module/KModule.h"
#include "klee/State/ExecutionState.h"

namespace llvm {
class Constant;
class Function;
class GlobalValue;
} // namespace llvm

namespace klee {
struct Cell;
class ExecutionState;
class Expr;
struct KInstruction;
class KModule;
class SpecialFunctionHandler;
template <class T> class ref;

/// Runs LLVM functions.
class LLVMInterpreter : public Interpreter {
protected:
    KModulePtr m_kmodule;

    /// The set of functions that must be handled via custom function handlers
    /// instead of being called directly.
    std::set<llvm::Function *> m_overridenInternalFunctions;

    /// Map of globals to their bound address. This also includes
    /// globals that have no representative object (i.e. functions).
    GlobalAddresses m_globalAddresses;

    /// Map of globals to their representative memory object.
    std::map<const llvm::GlobalValue *, ObjectKey> m_globalObjects;

    /// Map of predefined global values
    std::map<std::string, void *> m_predefinedSymbols;

    std::unique_ptr<SpecialFunctionHandler> m_specialFunctionHandler;

    /// Set to call traceInstruction() for each instruction.
    bool m_traceInstructions = false;

    void executeInstruction(ExecutionState &state, LLVMInterpreterState &llvmState, KInstruction *ki);

    /// Called before each instruction when m_traceInstructions is set.
    virtual void traceInstruction(ExecutionState &state, KInstruction *ki) {
    }

    void initializeGlobalObject(ExecutionState &state, const ObjectStatePtr &os, const llvm::Constant *c,
                                unsigned offset);

    void callExternalFunction(ExecutionState &state, LLVMInterpreterState &llvmState, KInstruction *target,
                              llvm::Function *function, std::vector<ref<Expr>> &arguments);

    void executeCall(ExecutionState &state, LLVMInterpreterState &llvmState, KInstruction *ki, llvm::Function *f,
                     std::vector<ref<Expr>> &arguments);

    // do address resolution / object binding / out of bounds checking
    // and perform the operation
    void executeMemoryOperation(ExecutionState &state, LLVMInterpreterState &llvmState, bool isWrite, ref<Expr> address,
                                ref<Expr> value /* undef if read */, KInstruction *target /* undef if write */);

    const Cell &eval(KInstruction *ki, unsigned index, LLVMInterpreterState &state) const;

    typedef void (*FunctionHandler)(LLVMInterpreter *interpreter, ExecutionState *state,
                                    LLVMInterpreterState &llvmState, KInstruction *target,
                                    std::vector<ref<Expr>> &arguments);

    /// Add a special function handler
    void addSpecialFunctionHandler(llvm::Function *function, FunctionHandler handler);

public:
    LLVMInterpreter(IStateForker &forker, ExternalDispatcher &dispatcher);
    ~LLVMInterpreter() override;

    /// Sets the module that contains the functions to run.
    const llvm::Module *setModule(llvm::Module *module);

    /// Allocates the global variables of the module in the initial state and evaluates
    /// the constants that refer to them.
    void initializeGlobals(ExecutionState &state);

    /// Sets the state up to run the function and pushes its LLVM state on its stack.
    ///
    /// @param state the state that will run the function
    /// @param llvmState the LLVM state of this state, which must not run any function yet
    /// @param function the function
    /// @param args the arguments of the function
    void pushFunction(ExecutionState &state, LLVMInterpreterState &llvmState, llvm::Function *function,
                      const std::vector<ref<Expr>> &args);

    /// Runs the LLVM code of the state until its first function returns.
    void run(ExecutionState &state) override;

    void setTraceInstructions(bool enable) {
        m_traceInstructions = enable;
    }

    KModulePtr getModule() const {
        return m_kmodule;
    }
};

} // namespace klee

#endif // KLEE_INTERPRETER_LLVMINTERPRETER_H
