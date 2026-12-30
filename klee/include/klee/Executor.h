//===-- Executor.h ----------------------------------------------*- C++ -*-===//
//
//                     The KLEE Symbolic Virtual Machine
//
// This file is distributed under the University of Illinois Open Source
// License. See LICENSE.TXT for details.
//
//===----------------------------------------------------------------------===//
//
// Class to perform actual execution, hides implementation details from external
// interpreter.
//
//===----------------------------------------------------------------------===//

#ifndef KLEE_EXECUTOR_H
#define KLEE_EXECUTOR_H

#include <map>
#include <set>
#include <string>
#include <unordered_map>
#include <unordered_set>
#include <vector>
#include "klee/Common.h"
#include "klee/ExecutionState.h"
#include "klee/Internal/Module/Cell.h"
#include "klee/Internal/Module/KInstruction.h"
#include "klee/Internal/Module/KModule.h"
#include "klee/LLVMInterpreterState.h"
#include "klee/StateManager.h"

namespace llvm {
class BasicBlock;
class BranchInst;
class CallInst;
class Constant;
class ConstantExpr;
class Function;
class GlobalValue;
class Instruction;
class Twine;
class Value;
class LLVMContext;
} // namespace llvm

namespace klee {
class Array;
struct Cell;
class ExecutionState;
class ExternalDispatcher;
class Expr;
struct KInstruction;
class KInstIterator;
class KModule;
class ObjectState;
class Searcher;
class SpecialFunctionHandler;
struct StackFrame;
class TimingSolver;
class BitfieldSimplifier;
class SolverFactory;
template <class T> class ref;

class LLVMExecutorException : public std::runtime_error {
public:
    LLVMExecutorException(const std::string &msg) : std::runtime_error(msg) {
    }
};

class Executor {
public:
    typedef std::pair<ExecutionStatePtr, ExecutionStatePtr> StatePair;

protected:
    // ======= LLVM management =======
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

    // ======= Misc =======

    std::unique_ptr<ExternalDispatcher> m_externalDispatcher;

    /// Set to call traceInstruction() for each instruction.
    bool m_traceInstructions = false;

    // ======= Execution state management =======
    StateManager m_stateManager;

    void executeInstruction(ExecutionState &state, LLVMInterpreterState &llvmState, KInstruction *ki);

    /// Called before each instruction when m_traceInstructions is set.
    virtual void traceInstruction(ExecutionState &state, KInstruction *ki) {
    }

    void initializeGlobalObject(ExecutionState &state, const ObjectStatePtr &os, const llvm::Constant *c,
                                unsigned offset);
    void initializeGlobals(ExecutionState &state);

    void callExternalFunction(ExecutionState &state, LLVMInterpreterState &llvmState, KInstruction *target,
                              llvm::Function *function, std::vector<ref<Expr>> &arguments);

    void executeCall(ExecutionState &state, LLVMInterpreterState &llvmState, KInstruction *ki, llvm::Function *f,
                     std::vector<ref<Expr>> &arguments);

    // do address resolution / object binding / out of bounds checking
    // and perform the operation
    void executeMemoryOperation(ExecutionState &state, LLVMInterpreterState &llvmState, bool isWrite, ref<Expr> address,
                                ref<Expr> value /* undef if read */, KInstruction *target /* undef if write */);

    const Cell &eval(KInstruction *ki, unsigned index, LLVMInterpreterState &state) const;

    typedef void (*FunctionHandler)(Executor *executor, ExecutionState *state, LLVMInterpreterState &llvmState,
                                    KInstruction *target, std::vector<ref<Expr>> &arguments);

    /// Add a special function handler
    void addSpecialFunctionHandler(llvm::Function *function, FunctionHandler handler);

public:
    Executor(llvm::LLVMContext &context);
    virtual ~Executor();

    /// Runs the LLVM code of the state, which must be at the top of the stack, until
    /// its first function returns.
    void run(ExecutionState &state);

    // Fork current and return states in which condition holds / does
    // not hold, respectively. One of the states is necessarily the
    // current state, and one of the states may be null.
    //
    // keepConditionTrueInCurrentState makes sure original state will have condition equal true.
    // This is useful when forking one state with several different values.
    // NOTE: In concolic mode it will recompute initial values for current state, do not use it for seed state.
    virtual StatePair fork(ExecutionState &current, const ref<Expr> &condition, bool keepConditionTrueInCurrentState,
                           std::function<void(ExecutionStatePtr, const StatePair &)> onBeforeNotify) = 0;

    virtual const llvm::Module *setModule(llvm::Module *module);

    /// Concretizes an argument of the current call instruction. For a symbolic
    /// argument, this forks a state that executes the call again with the other
    /// values.
    uint64_t concretizeArgument(ExecutionState &state, ref<Expr> argument);

    /// Forks on the condition. The new state executes the current instruction again.
    ///
    /// If fork() throws an exception, the given state also executes the instruction
    /// again when it continues, because the exception interrupted the instruction. The
    /// caller must not have changed anything yet.
    StatePair forkAndRestart(ExecutionState &state, const ref<Expr> &condition);

    static void reexecuteCurrentInstructionInForkedState(ExecutionStatePtr state, const StatePair &sp);
    static void skipCurrentInstructionInForkedState(ExecutionStatePtr state, const StatePair &sp);

    const StateSet &states() const {
        return m_stateManager.states();
    }

    KModulePtr getModule() const {
        return m_kmodule;
    }
};

} // namespace klee

#endif
