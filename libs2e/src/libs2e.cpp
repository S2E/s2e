///
/// Copyright (C) 2015-2017, Cyberhaven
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

#include <assert.h>
#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <inttypes.h>
#include <memory>
#include <signal.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

// glib pulls in dirent.h later, and that header has no fallback when
// __REDIRECT_NTH is undefined, so include it before undefining the macro.
#include <dirent.h>

#undef __REDIRECT_NTH
#include <sys/mman.h>
#include <sys/types.h>
#include <unistd.h>

#include <cpu/exec.h>
#include "s2e-kvm-trace.h"
#include "s2e-kvm.h"

#ifdef CONFIG_SYMBEX
#include <s2e/s2e_log.h>
#endif

#include "FileDescriptorManager.h"
#include "libs2e.h"
#include "syscalls.h"

namespace s2e {
SyscallEvents g_syscalls;
}

// TODO: make this an env variable
int g_trace = 0;
static bool s_exited = false;

s2e::kvm::FileDescriptorManagerPtr g_fdm = std::make_shared<s2e::kvm::FileDescriptorManager>();

#ifdef __APPLE__
// dyld replaces the functions listed in the __interpose section, see the end of this
// file. The replacements must have other names. dyld does not apply them to the calls
// that this library makes, so unlike on Linux, calls to e.g. printf() from S2E itself
// are not intercepted. See utils/exit-hook.h for exit().
#define HOOK(name)           s2e_hook_##name
#define ORIGINAL(type, name) reinterpret_cast<type>(::name)

// All files are 64-bit on macOS
#define open64  open
#define close64 close
#else
// The dynamic linker picks the definitions of preloaded libraries first
#define HOOK(name)           name
#define ORIGINAL(type, name) reinterpret_cast<type>(dlsym(RTLD_NEXT, #name))
#endif

extern "C" {

open_t g_original_open;
int HOOK(open64)(const char *pathname, int flags, ...) {
    va_list list;
    va_start(list, flags);
    mode_t mode = va_arg(list, unsigned int);
    va_end(list);

    if (!strcmp(pathname, "/dev/kvm")) {
        printf("Opening %s\n", pathname);

        s2e::kvm::IFilePtr kvm;

        if (g_trace) {
            kvm = s2e::kvm::KVMTrace::create();
        } else {
            kvm = s2e::kvm::S2EKVM::create();
        }

        if (!kvm) {
            return -1;
        }

        int fd = g_fdm->registerInterface(kvm);
        if (fd < 0) {
            printf("Could not register fake kvm file descriptor\n");
            exit(-1);
        }

        return fd;
    } else {
        if (!g_original_open) {
            g_original_open = ORIGINAL(open_t, open);
        }
        return g_original_open(pathname, flags, mode);
    }
}

static close_t s_original_close;
int HOOK(close64)(int fd) {
    if (!s_exited && g_fdm && g_fdm->close(fd)) {
        return 0;
    } else {
        if (!s_original_close) {
            s_original_close = ORIGINAL(close_t, close);
        }
        return s_original_close(fd);
    }
}

static write_t s_original_write;
ssize_t HOOK(write)(int fd, const void *buf, size_t count) {
    if (!s_exited && g_fdm) {
        auto ifp = g_fdm->get(fd);
        if (ifp) {
            return ifp->sys_write(fd, buf, count);
        }
    }
    if (!s_original_write) {
        s_original_write = ORIGINAL(write_t, write);
    }
    return s_original_write(fd, buf, count);
}

ioctl_t g_original_ioctl;
#ifdef __APPLE__
int HOOK(ioctl)(int fd, unsigned long request, ...) {
    va_list list;
    va_start(list, request);
    uint64_t arg1 = va_arg(list, uint64_t);
    va_end(list);
#else
int HOOK(ioctl)(int fd, int request, uint64_t arg1) {
#endif
    if (!s_exited && g_fdm) {
        auto ifp = g_fdm->get(fd);
        if (ifp) {
            return ifp->sys_ioctl(fd, request, arg1);
        }
    }
    if (!g_original_ioctl) {
        g_original_ioctl = ORIGINAL(ioctl_t, ioctl);
    }
    return g_original_ioctl(fd, request, arg1);
}

static poll_t s_original_poll;
int HOOK(poll)(struct pollfd *fds, nfds_t nfds, int timeout) {
    if (!s_original_poll) {
        s_original_poll = ORIGINAL(poll_t, poll);
    }
    // TODO: do we actually have to request exit from here?
    return s_original_poll(fds, nfds, timeout);
}

static select_t s_original_select;
int HOOK(select)(int nfds, fd_set *readfds, fd_set *writefds, fd_set *exceptfds, struct timeval *timeout) {
    if (!s_original_select) {
        s_original_select = ORIGINAL(select_t, select);
    }

    int ret = s_original_select(nfds, readfds, writefds, exceptfds, timeout);
    s2e::g_syscalls.onSelect.emit();
    return ret;
}

exit_t g_original_exit;
void HOOK(exit)(int code) {
    s2e::g_syscalls.onExit.emit(code);
    if (!g_original_exit) {
        g_original_exit = ORIGINAL(exit_t, exit);
    }
    g_original_exit(code);
}

#ifdef __APPLE__
void s2e_exit(int code) {
    HOOK(exit)(code);
}
#endif

#undef mmap

mmap_t g_original_mmap;
void *HOOK(mmap)(void *addr, size_t len, int prot, int flags, int fd, off_t offset) {
    if (g_fdm) {
        auto ifp = g_fdm->get(fd);
        if (ifp) {
            return ifp->sys_mmap(addr, len, prot, flags, fd, offset);
        }
    }
    if (!g_original_mmap) {
        g_original_mmap = ORIGINAL(mmap_t, mmap);
    }
    return g_original_mmap(addr, len, prot, flags, fd, offset);
}

mmap64_t g_original_mmap64;
#ifndef __APPLE__
void *HOOK(mmap64)(void *addr, size_t len, int prot, int flags, int fd, off64_t offset) {
    if (g_fdm) {
        auto ifp = g_fdm->get(fd);
        if (ifp) {
            return ifp->sys_mmap(addr, len, prot, flags, fd, offset);
        }
    }
    if (!g_original_mmap64) {
        g_original_mmap64 = ORIGINAL(mmap_t, mmap64);
    }
    return g_original_mmap64(addr, len, prot, flags, fd, offset);
}
#endif

static dup_t s_original_dup;
int HOOK(dup)(int fd) {
    if (g_fdm) {
        auto ifp = g_fdm->get(fd);
        if (ifp) {
            return g_fdm->registerInterface(ifp);
        }
    }
    if (!s_original_dup) {
        s_original_dup = ORIGINAL(dup_t, dup);
    }
    return s_original_dup(fd);
}

static madvise_t s_original_madvise;
int HOOK(madvise)(void *addr, size_t len, int advice) {
#ifdef MADV_DONTFORK
    if (advice & MADV_DONTFORK) {
        // We must fork all memory for multi-core mode
        advice &= ~MADV_DONTFORK;
    }
#endif

    if (!advice) {
        return 0;
    }

    if (!s_original_madvise) {
        s_original_madvise = ORIGINAL(madvise_t, madvise);
    }

    return s_original_madvise(addr, len, advice);
}

//////////////////////////////////////////////////
// Intercept process's print functions to redirect
// them to S2E's debug logs.

#ifdef CONFIG_SYMBEX
static printf_t s_original_printf;
int HOOK(printf)(const char *fmt, ...) {
    va_list vl;
    va_start(vl, fmt);
    int ret = vprintf(fmt, vl);
    va_end(vl);

    va_start(vl, fmt);
    s2e_vprintf(fmt, false, vl);
    va_end(vl);

    return ret;
}

static fprintf_t s_original_fprintf;
int HOOK(fprintf)(FILE *fp, const char *fmt, ...) {
    va_list vl;
    va_start(vl, fmt);
    int ret = vfprintf(fp, fmt, vl);
    va_end(vl);

    if (fp == stdout || fp == stderr) {
        va_start(vl, fmt);
        s2e_vprintf(fmt, false, vl);
        va_end(vl);
    }

    return ret;
}
#endif

///
/// \brief check_kvm_switch verifies that KVM mode is enabled.
///
/// It's a common mistake to preload libs2e.so but forget the --enable-kvm switch
///
/// \param argc command line arg count
/// \param argv command line arguments
/// \return true if kvm switch is found
///
static bool check_kvm_switch(int argc, char **argv) {
    for (int i = 0; i < argc; ++i) {
        if (strstr(argv[i], "-enable-kvm")) {
            return true;
        }
        if (strstr(argv[i], "-accel")) {
            if (i + 1 < argc && strstr(argv[i + 1], "accel=kvm")) {
                return true;
            }
        }
    }

    return false;
}

void libs2e_init_syscalls(void) {
    static bool inited = false;

    if (inited) {
        return;
    }

    if (!g_original_open) {
        g_original_open = ORIGINAL(open_t, open64);
    }

    if (!s_original_close) {
        s_original_close = ORIGINAL(close_t, close64);
    }

    if (!g_original_ioctl) {
        g_original_ioctl = ORIGINAL(ioctl_t, ioctl);
    }

    if (!s_original_write) {
        s_original_write = ORIGINAL(write_t, write);
    }

    if (!s_original_select) {
        s_original_select = ORIGINAL(select_t, select);
    }

    if (!s_original_poll) {
        s_original_poll = ORIGINAL(poll_t, poll);
    }

    if (!g_original_exit) {
        g_original_exit = ORIGINAL(exit_t, exit);
    }

    if (!g_original_mmap) {
        g_original_mmap = ORIGINAL(mmap_t, mmap);
    }

    if (!g_original_mmap64) {
#ifdef __APPLE__
        g_original_mmap64 = g_original_mmap;
#else
        g_original_mmap64 = ORIGINAL(mmap64_t, mmap64);
#endif
    }

    if (!s_original_madvise) {
        s_original_madvise = ORIGINAL(madvise_t, madvise);
    }

    if (!s_original_dup) {
        s_original_dup = ORIGINAL(dup_t, dup);
    }

#ifdef CONFIG_SYMBEX
    s_original_printf = ORIGINAL(printf_t, printf);
    s_original_fprintf = ORIGINAL(fprintf_t, fprintf);
#endif

    inited = true;
}

void libs2e_exit(void) {
    s_exited = true;
}

/// \brief Prepares libs2e before the main function of the KVM client runs
static void libs2e_start(int argc, char **argv) {
    std::atexit(libs2e_exit);

    printf("Starting libs2e...\n");

    // libs2e might spawn other processes (e.g., from plugin code).
    // This will fail if we preload libs2e.so for these processes,
    // so we must remove this environment variable.
#ifdef __APPLE__
    unsetenv("DYLD_INSERT_LIBRARIES");
#else
    unsetenv("LD_PRELOAD");
#endif

    // When libs2e is used with qemu, verify that enable-kvm switch
    // has been specified.
    if (strstr(argv[0], "qemu") && !check_kvm_switch(argc, argv)) {
        fprintf(stderr, "Please use -enable-kvm switch before starting QEMU\n");
        exit(-1);
    }

    if (!init_ram_size(argc, argv)) {
        exit(-1);
    }
}

#ifdef __APPLE__

// dyld passes the arguments of the main function to the constructors
static void __attribute__((constructor)) libs2e_constructor(int argc, char **argv) {
    libs2e_init_syscalls();

    // Hack when we are called from a debugger or through a shell command
    if (strstr(argv[0], "bash")) {
        return;
    }

    libs2e_start(argc, argv);
}

#define INTERPOSE(hook, name)                                            \
    __attribute__((used, section("__DATA,__interpose"))) static struct { \
        const void *replacement;                                         \
        const void *original;                                            \
    } s_interpose_##name = {reinterpret_cast<const void *>(hook), reinterpret_cast<const void *>(::name)}

INTERPOSE(s2e_hook_open64, open);
INTERPOSE(s2e_hook_close64, close);
INTERPOSE(s2e_hook_write, write);
INTERPOSE(s2e_hook_ioctl, ioctl);
INTERPOSE(s2e_hook_poll, poll);
INTERPOSE(s2e_hook_select, select);
INTERPOSE(s2e_hook_exit, exit);
INTERPOSE(s2e_hook_mmap, mmap);
INTERPOSE(s2e_hook_dup, dup);
INTERPOSE(s2e_hook_madvise, madvise);
#ifdef CONFIG_SYMBEX
INTERPOSE(s2e_hook_printf, printf);
INTERPOSE(s2e_hook_fprintf, fprintf);
#endif

#else

// ****************************
// Overriding __llibc_start_main
// ****************************

// The type of __libc_start_main
typedef int (*T_libc_start_main)(int *(main) (int, char **, char **), int argc, char **ubp_av, void (*init)(void),
                                 void (*fini)(void), void (*rtld_fini)(void), void(*stack_end));

int __libc_start_main(int *(main) (int, char **, char **), int argc, char **ubp_av, void (*init)(void),
                      void (*fini)(void), void (*rtld_fini)(void), void *stack_end) __attribute__((noreturn));

int __libc_start_main(int *(main) (int, char **, char **), int argc, char **ubp_av, void (*init)(void),
                      void (*fini)(void), void (*rtld_fini)(void), void *stack_end) {

    T_libc_start_main orig_libc_start_main = (T_libc_start_main) dlsym(RTLD_NEXT, "__libc_start_main");

    libs2e_init_syscalls();

    // Hack when we are called from gdb or through a shell command
    if (strstr(ubp_av[0], "bash")) {
        (*orig_libc_start_main)(main, argc, ubp_av, init, fini, rtld_fini, stack_end);
        exit(-1);
    }

    libs2e_start(argc, ubp_av);

    (*orig_libc_start_main)(main, argc, ubp_av, init, fini, rtld_fini, stack_end);

    exit(1); // This is never reached
}

#endif
}
