/*
 * SPDX-License-Identifier: GPL-2.0-or-later
 * Host specific cpu identification.
 *
 * S2E: libutils has no per-host include directory, so the host version is
 * chosen here.
 */

#ifndef S2E_UTILS_HOST_CPUINFO_H
#define S2E_UTILS_HOST_CPUINFO_H

#if defined(__x86_64__)
#include <utils/host/x86_64/cpuinfo.h>
#elif defined(__aarch64__)
#include <utils/host/aarch64/cpuinfo.h>
#else
#error Unsupported host architecture
#endif

#endif /* S2E_UTILS_HOST_CPUINFO_H */
