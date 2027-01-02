# Copyright (c) 2017 Cyberhaven
#
# Permission is hereby granted, free of charge, to any person obtaining a copy
# of this software and associated documentation files (the "Software"), to deal
# in the Software without restriction, including without limitation the rights
# to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
# copies of the Software, and to permit persons to whom the Software is
# furnished to do so, subject to the following conditions:
#
# The above copyright notice and this permission notice shall be included in all
# copies or substantial portions of the Software.
#
# THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
# IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
# FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
# AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
# LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
# OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
# SOFTWARE.

set (TCG_SOURCES)

list (APPEND TCG_SOURCES
        utils/log.c
        region.c tcg.c tcg-s2e.c tcg-op-ldst.c  tcg-common.c tcg-op.c optimize.c tcg-op-gvec.c tcg-op-vec.c
        tcg-rt/tcg-runtime-gvec.c tcg-rt/tcg-runtime.c

        fpu/softfloat.c)

if (WITH_SYMBEX)
    list(APPEND TCG_SOURCES tcg-llvm.cpp)
endif (WITH_SYMBEX)

add_library(tcg ${TCG_SOURCES})

# clang applies QEMU_FLATTEN only to direct calls, while gcc inlines the whole
# call tree. Without this limit, the paths of softfloat that do not use the host
# FPU are about twice as slow.
set_source_files_properties(fpu/softfloat.c PROPERTIES COMPILE_OPTIONS "-mllvm;-inline-threshold=1000")

set (COMMON_FLAGS "-Wall -fPIC -Werror -Wno-zero-length-array -Wno-mismatched-tags -Wno-initializer-overrides")
set (COMMON_FLAGS "${COMMON_FLAGS} -DCOMPILING_PER_TARGET -DCONFIG_SOFTMMU -DCPU_TEMP_BUF_NLONGS=128 -DTARGET_BIG_ENDIAN=0")

if (WITH_SYMBEX)
    set (COMMON_FLAGS "${COMMON_FLAGS} -DCONFIG_SYMBEX -DTCG_ENABLE_MEM_TRACING")
    set (CMAKE_CXX_FLAGS "${CMAKE_CXX_FLAGS} -std=c++20")
endif (WITH_SYMBEX)

if (WITH_SYMBEX_MP)
    set (COMMON_FLAGS "${COMMON_FLAGS} -DCONFIG_SYMBEX_MP")
endif (WITH_SYMBEX_MP)

if (TARGET_X86_64)
    set (COMMON_FLAGS "${COMMON_FLAGS} -DTARGET_X86_64")
endif (TARGET_X86_64)

if (TARGET_LONG_BITS)
    set (COMMON_FLAGS "${COMMON_FLAGS} -DTARGET_LONG_BITS=${TARGET_LONG_BITS}")
else (TARGET_LONG_BITS)
    MESSAGE (FATAL_ERROR "Please specify -DTARGET_LONG_BITS")
endif (TARGET_LONG_BITS)

# TARGET_INSN_START_EXTRA_WORDS was dropped in QEMU 11.1: tcg_gen_insn_start
# now always takes INSN_START_WORDS arguments, padded with zeroes by the caller.

set(CMAKE_C_FLAGS "${CMAKE_C_FLAGS} ${COMMON_FLAGS}")
set(CMAKE_CXX_FLAGS "${CMAKE_CXX_FLAGS} ${COMMON_FLAGS}")

MESSAGE( STATUS "CMAKE_C_FLAGS: " ${CMAKE_C_FLAGS} )
MESSAGE( STATUS "WITH_SYMBEX: " ${WITH_SYMBEX} )
MESSAGE( STATUS "WITH_SYMBEX_MP: " ${WITH_SYMBEX_MP} )

if (WITH_SYMBEX)

# KLEE runs the bitcode in the host process, so it has the architecture of the
# host. It must only use the baseline instruction set.
if(CMAKE_SYSTEM_PROCESSOR MATCHES "^(arm64|aarch64)$")
    set(BC_ARCH_FLAGS -march=armv8-a)
else()
    set(BC_ARCH_FLAGS -march=x86-64)
endif()

get_property(dirs TARGET tcg PROPERTY INCLUDE_DIRECTORIES)
foreach(dir ${dirs})
  message(STATUS "dir='${dir}'")
  set(BC_INC_DIRS "${BC_INC_DIRS} -I${dir}")
endforeach()
separate_arguments(BC_INC_DIRS)

# Optimized for size, as the rest of the bitcode library (see BC_OPT_FLAGS in
# libcpu/src/CMakeLists.txt). __OPTIMIZE_SIZE__ is undefined because fpclassify()
# would otherwise call a libm function, while KLEE can run the builtin version.
add_custom_target(
    softfloat_bc ALL
    ${CMAKE_C_COMPILER} ${CMAKE_CURRENT_SOURCE_DIR}/fpu/softfloat.c -c ${CARGS_LIST} -I${LIBTCG_INCLUDE_DIR} ${BC_INC_DIRS} -Wno-unused-function -Oz -U__OPTIMIZE_SIZE__ -mllvm -inline-threshold=50 -fmath-errno -DSYMBEX_LLVM_LIB ${BC_ARCH_FLAGS} -emit-llvm -o ${CMAKE_CURRENT_BINARY_DIR}/softfloat.bc ${BC_INC_DIRS} -fno-slp-vectorize -fno-tree-vectorize
    DEPENDS ${CMAKE_CURRENT_SOURCE_DIR}/fpu/softfloat.c
)

# The TCG runtime helpers, for the bitcode library (op_helper.bc in
# libcpu/src/CMakeLists.txt). The LLVM translator calls the bitcode version of
# a helper when the library has one. Otherwise, it declares the helper and KLEE
# calls its native code. Same options as softfloat.bc, plus the definitions
# that tcg.h needs.
separate_arguments(TCG_RUNTIME_BC_FLAGS UNIX_COMMAND "${COMMON_FLAGS}")
set(TCG_RUNTIME_BC_FLAGS ${TCG_RUNTIME_BC_FLAGS} ${BC_INC_DIRS} -Wno-unused-function -Oz
    -mllvm -inline-threshold=50 -fmath-errno -DSYMBEX_LLVM_LIB ${BC_ARCH_FLAGS} -emit-llvm -fno-slp-vectorize -fno-tree-vectorize)
add_custom_target(
    tcg_runtime_bc ALL
    ${CMAKE_C_COMPILER} ${CMAKE_CURRENT_SOURCE_DIR}/tcg-rt/tcg-runtime.c -c ${TCG_RUNTIME_BC_FLAGS} -o ${CMAKE_CURRENT_BINARY_DIR}/tcg-runtime.bc
    COMMAND ${CMAKE_C_COMPILER} ${CMAKE_CURRENT_SOURCE_DIR}/tcg-rt/tcg-runtime-gvec.c -c ${TCG_RUNTIME_BC_FLAGS} -o ${CMAKE_CURRENT_BINARY_DIR}/tcg-runtime-gvec.bc
    DEPENDS ${CMAKE_CURRENT_SOURCE_DIR}/tcg-rt/tcg-runtime.c ${CMAKE_CURRENT_SOURCE_DIR}/tcg-rt/tcg-runtime-gvec.c
)

# check-tcg-llvm runs translation blocks as host code and through the LLVM
# translator, and compares the results. The LLVM translator loads the helpers
# from a bitcode version of check-tcg-llvm-helpers.c.
set(TEST_HELPERS_BC ${CMAKE_CURRENT_BINARY_DIR}/check-tcg-llvm-helpers.bc)
add_custom_command(
    OUTPUT ${TEST_HELPERS_BC}
    COMMAND ${CMAKE_C_COMPILER} -c -emit-llvm -O1 -DTARGET_LONG_BITS=${TARGET_LONG_BITS}
            ${CMAKE_CURRENT_SOURCE_DIR}/tests/check-tcg-llvm-helpers.c -o ${TEST_HELPERS_BC}
    DEPENDS ${CMAKE_CURRENT_SOURCE_DIR}/tests/check-tcg-llvm-helpers.c
            ${CMAKE_CURRENT_SOURCE_DIR}/tests/check-tcg-llvm.h
)
add_custom_target(check_tcg_llvm_helpers_bc ALL DEPENDS ${TEST_HELPERS_BC})

llvm_map_components_to_libnames(TEST_LLVM_LIBS core mcjit native bitreader passes transformutils)
add_executable(check-tcg-llvm tests/check-tcg-llvm.cpp tests/check-tcg-llvm-helpers.c tests/check-tcg-llvm-stubs.c)
add_dependencies(check-tcg-llvm check_tcg_llvm_helpers_bc)
target_compile_definitions(check-tcg-llvm PRIVATE TEST_BITCODE_LIBRARY="${TEST_HELPERS_BC}")
target_link_libraries(check-tcg-llvm tcg ${LIBUTILS_LIBRARY_DIR}/libutils.a ${TEST_LLVM_LIBS} glib-2.0 pthread)
endif (WITH_SYMBEX)