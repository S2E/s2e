#===------------------------------------------------------------------------===#
#
#                     The KLEE Symbolic Virtual Machine
#
# This file is distributed under the University of Illinois Open Source
# License. See LICENSE.TXT for details.
#
#===------------------------------------------------------------------------===#
klee_add_component(kleeCore
	AddressSpace.cpp
	Common.cpp
	Context.cpp
	CoreStats.cpp
	InterpreterStack.cpp
	LLVMInterpreterState.cpp
	Interpreter.cpp
	ExternalDispatcher.cpp
	LLVMInterpreter.cpp
	Memory.cpp
	Searcher.cpp
	SpecialFunctionHandler.cpp
	SymbolicState.cpp
)

set(LLVM_COMPONENTS core support)

klee_get_llvm_libs(LLVM_LIBS ${LLVM_COMPONENTS})
target_link_libraries(kleeCore PUBLIC ${LLVM_LIBS})
