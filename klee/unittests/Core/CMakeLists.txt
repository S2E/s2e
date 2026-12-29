add_klee_unit_test(CoreTest AddressSpaceTest.cpp ConcreteBufferTest.cpp SymbolicStateTest.cpp)
add_klee_unit_test(InterpreterTest InterpreterTest.cpp)

llvm_map_components_to_libnames(LLVM_LIBS core support transformutils scalaropts codegen passes analysis)
llvm_map_components_to_libnames(LLVM_INTERPRETER_LIBS core support transformutils scalaropts codegen passes analysis ipo bitreader)

target_link_libraries(CoreTest PRIVATE kleeCore kleeModule kleaverSolver kleaverExpr kleeSupport kleeBasic ${LLVM_LIBS})
target_link_libraries(InterpreterTest PRIVATE kleeCore kleeModule kleaverSolver kleaverExpr kleeSupport kleeBasic ${LLVM_INTERPRETER_LIBS})

# Compile C sources to LLVM bitcode and expose their paths to the test.
get_filename_component(COMPILER_DIR ${CMAKE_CXX_COMPILER} DIRECTORY)
find_program(CLANG_EXECUTABLE NAMES clang-19 clang HINTS ${COMPILER_DIR} REQUIRED)

function(add_bitcode_fixture src)
    add_custom_command(
        OUTPUT ${CMAKE_CURRENT_BINARY_DIR}/${src}.bc
        COMMAND ${CLANG_EXECUTABLE} -emit-llvm -c ${ARGN}
                ${CMAKE_CURRENT_SOURCE_DIR}/LLVM/${src}.c
                -o ${CMAKE_CURRENT_BINARY_DIR}/${src}.bc
        DEPENDS ${CMAKE_CURRENT_SOURCE_DIR}/LLVM/${src}.c
        COMMENT "Compiling ${src}.c to LLVM bitcode"
    )
    add_custom_target(${src}_bc DEPENDS ${CMAKE_CURRENT_BINARY_DIR}/${src}.bc)
    add_dependencies(InterpreterTest ${src}_bc)
endfunction()

foreach(src add compute function)
    add_bitcode_fixture(${src} -O0)
endforeach()

# The floating point class predicates must stay unfolded: at -O1 and above
# clang rewrites most of them into comparisons and llvm.is.fpclass disappears.
add_bitcode_fixture(fpintrinsics -O0 -ffp-contract=on)

# The aliasing hints only show up once the inliner has run. Contraction is
# turned off to keep the fixture down to the hints and plain arithmetic.
add_bitcode_fixture(noalias -O2 -ffp-contract=off)

# The optimizer would remove the local variables and the copies.
add_bitcode_fixture(memfuncs -O0)
# On macOS, clang replaces the calls to the math library with intrinsics, unless
# these functions may set errno.
add_bitcode_fixture(mathfuncs -O0 -fmath-errno)

target_compile_definitions(InterpreterTest PRIVATE
    ADD_BC_PATH="${CMAKE_CURRENT_BINARY_DIR}/add.bc"
    COMPUTE_BC_PATH="${CMAKE_CURRENT_BINARY_DIR}/compute.bc"
    FUNCTION_BC_PATH="${CMAKE_CURRENT_BINARY_DIR}/function.bc"
    FPINTRINSICS_BC_PATH="${CMAKE_CURRENT_BINARY_DIR}/fpintrinsics.bc"
    NOALIAS_BC_PATH="${CMAKE_CURRENT_BINARY_DIR}/noalias.bc"
    MEMFUNCS_BC_PATH="${CMAKE_CURRENT_BINARY_DIR}/memfuncs.bc"
    MATHFUNCS_BC_PATH="${CMAKE_CURRENT_BINARY_DIR}/mathfuncs.bc"
)
