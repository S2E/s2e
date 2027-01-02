/// Copyright (c) 2026 Vitaly Chipounov
///
/// Permission is hereby granted, free of charge, to any person obtaining a copy
/// of this software and associated documentation files (the "Software"), to deal
/// in the Software without restriction, including without limitation the rights
/// to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
/// copies of the Software, and to permit persons to whom the Software is
/// furnished to do so, subject to the following conditions:
///
/// The above copyright notice and this permission notice shall be included in
/// all copies or substantial portions of the Software.
///
/// THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
/// IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
/// FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
/// AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
/// LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
/// OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
/// SOFTWARE.

#ifndef S2E_UTILS_CONFIG_HOST_H
#define S2E_UTILS_CONFIG_HOST_H

// Host configuration for the vendored QEMU utilities. Upstream gets these from
// meson through qemu/osdep.h; here they derive from compiler builtins so that
// every translation unit that includes a utils header, in any component and
// under any build rule (including the clang -emit-llvm bitcode rules), sees the
// same definitions. Struct layouts in int128.h and qtree.h depend on them.
// HOST_BIG_ENDIAN comes from utils/compiler.h, as upstream.

// Upstream CONFIG_INT128: the compiler has __int128.
#ifdef __SIZEOF_INT128__
#define CONFIG_INT128 1
#endif

// Upstream detects these at configure time; every supported host has them.
#define CONFIG_MADVISE        1
#define CONFIG_POSIX_MEMALIGN 1

// Upstream sets these from meson's host_os; every supported host is POSIX.
// utils/futex.h keys HAVE_FUTEX on CONFIG_LINUX.
#define CONFIG_POSIX 1
#if defined(__linux__)
#define CONFIG_LINUX 1
#elif defined(__APPLE__)
#define CONFIG_DARWIN 1
#endif

#ifdef CONFIG_LINUX
// pthread_condattr_setclock is plain POSIX; glibc always provides it.
#define CONFIG_PTHREAD_CONDATTR_SETCLOCK 1

// GNU extensions, in glibc since 2.12. glibc only declares them under
// _GNU_SOURCE, which libutils/src/CMakeLists.txt defines as upstream meson does.
#define CONFIG_PTHREAD_SETNAME_NP_W_TID 1
#define CONFIG_PTHREAD_GETNAME_NP       1
#define CONFIG_PTHREAD_AFFINITY_NP      1

// malloc_trim is glibc; rcu.c uses it to return freed memory to the OS.
#define CONFIG_MALLOC_TRIM 1

// The kernel provides the hardware capabilities of AArch64 hosts.
#define CONFIG_GETAUXVAL 1
#endif

#ifdef CONFIG_DARWIN
// macOS can only set the name of the calling thread.
#define CONFIG_PTHREAD_SETNAME_NP_WO_TID 1
#endif

// Upstream sets this if the compiler has cpuid.h, as GCC and clang do on x86.
// cpuinfo-i386.c then detects the optional host instructions. The TCG backend
// limits them in symbolic execution builds, see tcg-target-has.h.
#if defined(__x86_64__) || defined(__i386__)
#define CONFIG_CPUID_H 1
#endif

// Upstream only enables AVX2 when cpuid.h is usable; keep that dependency.
#ifdef CONFIG_CPUID_H
#define CONFIG_AVX2_OPT 1
#endif

// Always use QEMU's own QTree rather than aliasing it to GTree. Upstream
// switches on the glib version; keeping one implementation avoids a behavior
// change when the host glib is upgraded.
#define HAVE_GLIB_WITH_SLICE_ALLOCATOR 1

#endif
