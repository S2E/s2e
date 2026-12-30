# Copyright (C) 2017, Cyberhaven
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

add_library(
    s2e SHARED
    libs2e.cpp
    s2e-kvm-io.cpp
    s2e-kvm-state.cpp
    s2e-kvm-trace.cpp
    s2e-kvm.cpp
    s2e-kvm-vm.cpp
    s2e-kvm-vcpu.cpp
    s2e-libcpu-interface.cpp
    crashdump.cpp
    host_timer.cpp
    hw/lapic.cpp
)

add_executable(
    tests2e
    test.cpp
)

# Specify whole path for libraries so that libs2e can be relinked if any of them changes.
# Just specifying the short library name prevents cmake from detecting the dependency.
if(WITH_TARGET MATCHES "s2e")
if(APPLE)
set(LIBS -Wl,-force_load,${LIBS2EPLUGINS_LIBRARY_DIR}/libs2eplugins.a -Wl,-force_load,${LIBS2ECORE_LIBRARY_DIR}/libs2ecore.a ${LIBS})
else()
set(LIBS -Wl,--whole-archive ${LIBS2EPLUGINS_LIBRARY_DIR}/libs2eplugins.a ${LIBS2ECORE_LIBRARY_DIR}/libs2ecore.a -Wl,--no-whole-archive ${LIBS})
endif()
endif()

# libtcg refers to the softmmu and runtime helpers that libcpu defines
# (helper_*_mmu, helper_atomic_*, helper_lookup_tb_ptr), so the linker must
# search the two archives together.
if(APPLE)
# The macOS linker does not depend on the order of the libraries
set(LIBS ${LIBS} ${LIBCPU_LIBRARY_DIR}/libcpu.a ${LIBTCG_LIBRARY_DIR}/libtcg.a)
else()
set(LIBS ${LIBS} -Wl,--start-group ${LIBCPU_LIBRARY_DIR}/libcpu.a ${LIBTCG_LIBRARY_DIR}/libtcg.a -Wl,--end-group)
endif()

llvm_map_components_to_libnames(LLVM_LIBS core passes support bitreader bitstreamreader bitwriter transformutils scalaropts codegen)
if(APPLE)
    # The macOS linker rejects undefined symbols. The LLVM headers reference this library.
    llvm_map_components_to_libnames(LLVM_MCJIT_LIBS mcjit)
    list(APPEND LLVM_LIBS ${LLVM_MCJIT_LIBS})
endif()

if(WITH_TARGET MATCHES "s2e")
    set(LIBS ${LIBS} ${KLEE_LIBRARY_DIR}/libkleeCore.a
                     ${KLEE_LIBRARY_DIR}/libkleeModule.a
                     ${KLEE_LIBRARY_DIR}/libkleaverSolver.a
                     ${KLEE_LIBRARY_DIR}/libkleaverExpr.a
                     ${KLEE_LIBRARY_DIR}/libkleeSupport.a
                     ${KLEE_LIBRARY_DIR}/libkleeBasic.a)
    set(LIBS ${LIBS} ${VMI_LIBRARY_DIR}/libvmi.a
                     elf)
    set(LIBS ${LIBS} memcached
                     lua
                     ${LLVM_LIBS}
                     z3.a
                     ${PROTOBUF_LIBRARIES})
    set(LIBS ${LIBS} boost_serialization
                     boost_regex)
    if(NOT APPLE)
        set(LIBS ${LIBS} gomp)
    endif()
elseif(APPLE)
    # crashdump.cpp uses libvmi in all the targets, and the macOS linker rejects undefined symbols
    set(LIBS ${LIBS} ${VMI_LIBRARY_DIR}/libvmi.a elf ${LLVM_LIBS})
endif()

set(LIBS ${LIBS} ${LIBUTILS_LIBRARY_DIR}/libutils.a ${CAPSTONE_LIBRARIES} pthread glib-2.0)
if(NOT APPLE)
    set(LIBS ${LIBS} bsd dl)
endif()

target_link_libraries(tests2e PUBLIC ${LIBCPU_LIBRARY_DIR}/libcpu.a ${LIBUTILS_LIBRARY_DIR}/libutils.a pthread glib-2.0)
target_link_libraries(s2e ${LIBS})


set(WERROR_FLAGS "-Werror -Wno-zero-length-array -Wno-c99-extensions          \
                  -Wno-gnu-anonymous-struct -Wno-nested-anon-types            \
                  -Wno-gnu-statement-expression                               \
                  -Wno-gnu-zero-variadic-macro-arguments -Wno-vla-extension   \
                  -Wno-covered-switch-default -Wno-shift-negative-value       \
                  -Wno-deprecated-register -Wno-sign-compare                  \
                  -Wno-missing-field-initializers -Wno-mismatched-tags        \
                  -Wno-deprecated-declarations -Wno-initializer-overrides     \
                  -Wno-zero-length-array")

set(COMMON_FLAGS "-D__STDC_FORMAT_MACROS -D_GNU_SOURCE -DNEED_CPU_H  -D_FILE_OFFSET_BITS=64 -D_LARGEFILE_SOURCE -DTARGET_PHYS_ADDR_BITS=64")
set(COMMON_FLAGS "${COMMON_FLAGS} -Wall -fPIC -fno-strict-aliasing -fexceptions")

set(CMAKE_CXX_FLAGS "${CMAKE_CXX_FLAGS} ${WERROR_FLAGS} ${COMMON_FLAGS} -std=c++20")
set(CMAKE_C_FLAGS "${CMAKE_C_FLAGS} ${WERROR_FLAGS} ${COMMON_FLAGS}")
if(APPLE)
    # dyld finds the functions to intercept through a section, not through exported symbols
    set(CMAKE_SHARED_LINKER_FLAGS "-Wl,-dead_strip_dylibs -Wl,-exported_symbols_list,/dev/null")
    # The rest of the build expects the same name on all platforms
    set_target_properties(s2e PROPERTIES SUFFIX ".so")
else()
    set(CMAKE_SHARED_LINKER_FLAGS "-Wl,--as-needed -Wl,--version-script=${CMAKE_CURRENT_SOURCE_DIR}/mapfile")
endif()
