/// Copyright (C) 2019  Cyberhaven
/// Copyrights of all contributions belong to their respective owners.
///
/// This library is free software; you can redistribute it and/or
/// modify it under the terms of the GNU Library General Public
/// License as published by the Free Software Foundation; either
/// version 2 of the License, or (at your option) any later version.
///
/// This library is distributed in the hope that it will be useful,
/// but WITHOUT ANY WARRANTY; without even the implied warranty of
/// MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the GNU
/// Library General Public License for more details.
///
/// You should have received a copy of the GNU Library General Public
/// License along with this library; if not, see <http://www.gnu.org/licenses/>.

/// @file
/// The list of built-in CPU models. The feature words and the CPUID feature bits
/// are in defs.h.

#ifndef LIBCPU_i386_CPUID
#define LIBCPU_i386_CPUID

#include <inttypes.h>
#include <stdio.h>
#include <tcg/utils/log.h>

#include "defs.h"

#ifdef __cplusplus
extern "C" {
#endif

/// Links the built-in CPU models of cpuid.c into the list that
/// cpu_x86_register() searches. Call it once before cpu_x86_register().
void x86_cpudef_setup(void);

void x86_cpu_list(FILE *f, fprintf_function cpu_fprintf, const char *optarg);

/* S2E: CPUID[1].ECX bit that tells the guest that it runs in S2E. */
#define CPUID_EXT_S2E (1U << 16)

#ifdef __cplusplus
}
#endif

#endif
