# Copyright 2016 - Cyberhaven
# This work is licensed under the terms of the GNU LGPL, version 2.1 or later.

# The x86 helpers. In builds with symbolic execution, KLEE also needs them as
# bitcode.
set(TARGET_HELPERS
    s2e/x86-helpers.c
    target-i386/tcg/access.c target-i386/tcg/bpt_helper.c target-i386/tcg/cc_helper.c
    target-i386/tcg/excp_helper.c target-i386/tcg/fpu_helper.c target-i386/tcg/int_helper.c
    target-i386/tcg/mem_helper.c target-i386/tcg/misc_helper.c target-i386/tcg/mpx_helper.c
    target-i386/tcg/seg_helper.c
    target-i386/tcg/system/bpt_helper.c target-i386/tcg/system/misc_helper.c
    target-i386/tcg/system/seg_helper.c target-i386/tcg/system/smm_helper.c
    target-i386/tcg/system/svm_helper.c
)

add_library(
    cpu cpus.c exec.c exec-bp.c exec-memdbg.c exec-ram.c ioport.c memory.c timer.c
    accel/cpu-exec.c accel/cpu-exec-common.c accel/cputlb.c accel/tb-maint.c accel/translate-all.c accel/translator.c accel/watchpoint.c
    s2e/cpu-x86-exec.c s2e/tcg-init.c s2e/translate-events.c
    target-i386/cpu.c target-i386/helper.c target-i386/tcg-cpu.c target-i386/tcg/translate.c
    target-i386/tcg/system/excp_helper.c ${TARGET_HELPERS} disas.c
)


# cputlb.c replaces the load and store primitives of ldst_atomicity.c.inc in
# builds with symbolic execution, which leaves the upstream ones unused.
set_source_files_properties(accel/cputlb.c PROPERTIES COMPILE_OPTIONS "-Wno-unused-function")

target_include_directories (cpu PUBLIC
    ${CMAKE_CURRENT_SOURCE_DIR}
    ${CMAKE_CURRENT_SOURCE_DIR}/../include
    ${CMAKE_CURRENT_SOURCE_DIR}/target-i386
    ${CMAKE_CURRENT_SOURCE_DIR}/../include/fpu
    ${CMAKE_BINARY_DIR}/include
)

set(CMAKE_C_FLAGS "${CMAKE_C_FLAGS} -D__STDC_FORMAT_MACROS -D_GNU_SOURCE -DNEED_CPU_H  -D_FILE_OFFSET_BITS=64 -D_LARGEFILE_SOURCE -DTARGET_PHYS_ADDR_BITS=64 -DCOMPILING_PER_TARGET")
set(CMAKE_C_FLAGS "${CMAKE_C_FLAGS} -Wall -fPIC -Werror -fno-omit-frame-pointer")
set(CMAKE_C_FLAGS "${CMAKE_C_FLAGS} -fno-strict-aliasing -Wno-sign-compare -Wno-missing-field-initializers -Wno-mismatched-tags -Wno-deprecated-declarations -Wno-initializer-overrides -Wno-zero-length-array")
set(CMAKE_C_FLAGS "${CMAKE_C_FLAGS} -fexceptions -Wno-gnu-folding-constant")
# The imported upstream headers compute masks by shifting -1 to the left, for
# example TARGET_PAGE_MASK in cpu/exec/target_page.h.
set(CMAKE_C_FLAGS "${CMAKE_C_FLAGS} -Wno-shift-negative-value")

set(CMAKE_CXX_FLAGS "${CMAKE_CXX_FLAGS} -Wall -fPIC -Wno-mismatched-tags -Werror -Wno-zero-length-array")


if (WITH_SYMBEX)
set(CMAKE_C_FLAGS "${CMAKE_C_FLAGS} -DCONFIG_SYMBEX")

set(CARGS_LIST "${CMAKE_C_FLAGS}")
separate_arguments(CARGS_LIST)

get_property(dirs TARGET cpu PROPERTY INCLUDE_DIRECTORIES)
foreach(dir ${dirs})
  message(STATUS "dir='${dir}'")
  set(BC_INC_DIRS "${BC_INC_DIRS} -I${dir}")
endforeach()
separate_arguments(BC_INC_DIRS)

# KLEE runs the bitcode in the host process, so it has the architecture of the
# host. It must only use the baseline instruction set.
if(CMAKE_SYSTEM_PROCESSOR MATCHES "^(arm64|aarch64)$")
    set(BC_ARCH_FLAGS -march=armv8-a)
else()
    set(BC_ARCH_FLAGS -march=x86-64)
endif()

# Homebrew does not add the LLVM tools to the PATH
get_filename_component(COMPILER_DIR ${CMAKE_C_COMPILER} DIRECTORY)
find_program(LLVM_LINK NAMES llvm-link-19 llvm-link HINTS ${COMPILER_DIR} REQUIRED)
find_program(LLVM_DIS NAMES llvm-dis-19 llvm-dis HINTS ${COMPILER_DIR} REQUIRED)

# The bitcode library that KLEE interprets: the helpers, the softmmu access
# path (accel/cputlb.c), softfloat and the TCG runtime helpers.
#
# The bitcode is optimized for size because KLEE interprets every instruction
# of it. -Oz alone does not inline functions of a few instructions, such as
# extract64(). KLEE pushes a stack frame for each call, which costs more than
# such a body, so the inline threshold is raised to that of -Os.
# libtcg/src/CMakeLists.txt compiles softfloat.bc with the same options.
#
# On macOS, clang replaces the calls to the math library with intrinsics, unless
# these functions may set errno. KLEE has handlers for the library functions.
set(BC_OPT_FLAGS -Oz -mllvm -inline-threshold=50 -fmath-errno)
set(BC_FLAGS ${CARGS_LIST} -Wno-unused-function ${BC_OPT_FLAGS} -DSYMBEX_LLVM_LIB ${BC_ARCH_FLAGS} -emit-llvm ${BC_INC_DIRS} -fno-slp-vectorize -fno-tree-vectorize)

# The AES and carry-less multiplication helpers pass pointers to local variables
# to libutils functions. Native code cannot access the variables of code that
# runs in KLEE, so the bitcode library contains these functions too.
get_filename_component(LIBUTILS_SRC_DIR ${CMAKE_CURRENT_SOURCE_DIR}/../../libutils/src/utils ABSOLUTE)
set(BC_SOURCES ${LIBUTILS_SRC_DIR}/aes.c ${LIBUTILS_SRC_DIR}/clmul.c)
foreach(src ${TARGET_HELPERS} accel/cputlb.c)
    list(APPEND BC_SOURCES ${CMAKE_CURRENT_SOURCE_DIR}/${src})
endforeach()

foreach(src ${BC_SOURCES})
    file(RELATIVE_PATH name ${CMAKE_CURRENT_SOURCE_DIR} ${src})
    string(REPLACE "../" "" name ${name})
    string(REPLACE "/" "-" name ${name})
    set(bc ${CMAKE_CURRENT_BINARY_DIR}/bc-${name}.bc)
    add_custom_command(
        OUTPUT ${bc}
        COMMAND ${CMAKE_C_COMPILER} ${src} -c ${BC_FLAGS} -MD -MF ${bc}.d -MT ${bc} -o ${bc}
        DEPENDS ${src} ${CMAKE_CURRENT_SOURCE_DIR}/CMakeLists.txt
        DEPFILE ${bc}.d
    )
    list(APPEND HELPERS_BC ${bc})
endforeach()

add_custom_target(
    op_helper_bc ALL
    COMMAND ${LLVM_LINK} ${HELPERS_BC} ${LIBTCG_DIR}/src/softfloat.bc ${LIBTCG_DIR}/src/tcg-runtime.bc ${LIBTCG_DIR}/src/tcg-runtime-gvec.bc -o ${CMAKE_CURRENT_BINARY_DIR}/op_helper.bc
    COMMAND ${CMAKE_COMMAND} -DLLVM_DIS=${LLVM_DIS} -DBITCODE=${CMAKE_CURRENT_BINARY_DIR}/op_helper.bc -P ${CMAKE_CURRENT_SOURCE_DIR}/check-no-inline-asm.cmake
    DEPENDS ${HELPERS_BC}
)

endif (WITH_SYMBEX)

MESSAGE( STATUS "CMAKE_C_FLAGS: " ${CMAKE_C_FLAGS} )
MESSAGE( STATUS "CMAKE_C_FLAGS_RELEASE: " ${CMAKE_C_FLAGS_RELEASE} )
MESSAGE( STATUS "CMAKE_C_FLAGS_RELWITHDEBINFO: " ${CMAKE_C_FLAGS_RELWITHDEBINFO} )
MESSAGE( STATUS "WITH_SYMBEX: " ${WITH_SYMBEX} )
MESSAGE( STATUS "DIRS:" ${HOST_INCLUDE_DIR} ${TARGET_INCLUDE_DIR})
