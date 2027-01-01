///
/// Copyright (C) 2026, Vitaly Chipounov
///
/// Permission is hereby granted, free of charge, to any person obtaining a copy
/// of this software and associated documentation files (the "Software"), to deal
/// in the Software without restriction, including without limitation the rights
/// to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
/// copies of the Software, and to permit persons to whom the Software is
/// furnished to do so, subject to the following conditions:
///
/// The above copyright notice and this permission notice shall be included in all
/// copies or substantial portions of the Software.
///
/// THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
/// IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
/// FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
/// AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
/// LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
/// OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
/// SOFTWARE.
///

/// @file
/// The LLVM interpreter of S2E.

#ifndef S2E_LLVMINTERPRETER_H
#define S2E_LLVMINTERPRETER_H

#include <klee/Interpreter/LLVMInterpreter.h>

class TCGLLVMTranslator;

namespace s2e {

class S2E;
class S2EExecutionState;

/// Runs the LLVM code of translation blocks and helpers. It makes the symbols of libcpu
/// available to this code and handles the calls that need special treatment.
class S2ELLVMInterpreter : public klee::LLVMInterpreter {
    S2E *m_s2e;

    /// Sets the handlers of the functions that the bitcode calls to notify S2E.
    void registerFunctionHandlers(llvm::Module &module);

    /// Replaces the memory access helpers with native handlers.
    void replaceExternalFunctionsWithSpecialHandlers();

    /// Removes the bitcode of some helpers.
    void disableConcreteLLVMHelpers();

protected:
    /// Prints the instruction to the debug log.
    void traceInstruction(klee::ExecutionState &state, klee::KInstruction *ki) override;

public:
    S2ELLVMInterpreter(S2E *s2e, TCGLLVMTranslator *translator, klee::IStateForker &forker,
                       klee::ExternalDispatcher &dispatcher);

    /// Adds the global variables of libs2e that the bitcode reads to the initial state.
    void registerExternalObjects(S2EExecutionState &state);
};

} // namespace s2e

#endif // S2E_LLVMINTERPRETER_H
