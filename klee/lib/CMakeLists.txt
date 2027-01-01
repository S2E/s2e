#===------------------------------------------------------------------------===#
#
#                     The KLEE Symbolic Virtual Machine
#
# This file is distributed under the University of Illinois Open Source
# License. See LICENSE.TXT for details.
#
#===------------------------------------------------------------------------===#
# The sources are in one directory per component, like the headers in include/klee.

klee_add_component(kleeBasic
    Stats/Statistics.cpp
)

klee_add_component(kleeSupport
    Memory/PagePool.cpp
    Support/Time.cpp
    Support/Timer.cpp
)

klee_add_component(kleaverExpr
    Constraints/ConstraintManager.cpp
    Evaluator/CachedAssignmentEvaluator.cpp
    Evaluator/ExprEvaluator.cpp
    Expr/Expr.cpp
    Expr/Updates.cpp
    ExprUtils/BitfieldSimplifier.cpp
    ExprUtils/ExprBuilder.cpp
    ExprUtils/ExprUtil.cpp
    ExprUtils/ExprVisitor.cpp
    Parser/Lexer.cpp
    Parser/Parser.cpp
    Printer/ExprPPrinter.cpp
    Printer/ExprSMTLIBPrinter.cpp
)

set(KLEE_SOLVER_SRCS
    Solver/CachingSolver.cpp
    Solver/CexCachingSolver.cpp
    Solver/ConstantDivision.cpp
    Solver/FastCexSolver.cpp
    Solver/IncompleteSolver.cpp
    Solver/IndependentSolver.cpp
    Solver/KQueryLoggingSolver.cpp
    Solver/QueryLoggingSolver.cpp
    Solver/SMTLIBLoggingSolver.cpp
    Solver/Solver.cpp
    Solver/SolverFactory.cpp
    Solver/TimingSolver.cpp
    Stats/SolverStats.cpp
)

if(ENABLE_SOLVER_Z3)
    list(APPEND KLEE_SOLVER_SRCS
        Solver/Z3ArrayBuilder.cpp
        Solver/Z3Builder.cpp
        Solver/Z3IteBuilder.cpp
        Solver/Z3Solver.cpp
    )
endif()

klee_add_component(kleaverSolver ${KLEE_SOLVER_SRCS})

klee_add_component(kleeModule
    Module/InstructionOperandTypeCheckPass.cpp
    Module/IntrinsicCleaner.cpp
    Module/KInstruction.cpp
    Module/KModule.cpp
    Module/LowerSwitch.cpp
    Module/ModuleUtil.cpp
    Module/PhiCleaner.cpp
    Module/RaiseAsm.cpp
)

klee_add_component(kleeCore
    Common.cpp
    Context.cpp
    Interpreter/ExternalDispatcher.cpp
    Interpreter/Interpreter.cpp
    Interpreter/InterpreterStack.cpp
    Interpreter/LLVMInterpreter.cpp
    Interpreter/LLVMInterpreterState.cpp
    Interpreter/SpecialFunctionHandler.cpp
    Memory/AddressSpace.cpp
    Memory/ObjectState.cpp
    Searcher/Searcher.cpp
    State/SymbolicState.cpp
    Stats/CoreStats.cpp
)

target_link_libraries(kleeSupport PRIVATE ${ZLIB_LIBRARIES})
target_link_libraries(kleaverSolver PRIVATE ${KLEE_SOLVER_LIBRARIES})

klee_get_llvm_libs(LLVM_LIBS support)
target_link_libraries(kleaverExpr PUBLIC ${LLVM_LIBS})

klee_get_llvm_libs(LLVM_LIBS core passes support)
target_link_libraries(kleeModule PUBLIC ${LLVM_LIBS})

klee_get_llvm_libs(LLVM_LIBS core support)
target_link_libraries(kleeCore PUBLIC ${LLVM_LIBS})
