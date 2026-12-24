/*
 * CPU watchpoints
 *
 * Copyright (c) 2012 SUSE LINUX Products GmbH
 * SPDX-License-Identifier: LGPL-2.1-or-later
 */

#ifndef EXEC_WATCHPOINT_H
#define EXEC_WATCHPOINT_H

#include <utils/osdep.h>

#include <cpu/exec/breakpoint.h>

/* S2E: libcpu headers are also included from C++. */
#ifdef __cplusplus
extern "C" {
#endif

/* S2E: libcpu's CPUState is hand-written (cpu/state.h). This header only needs its name. */
struct CPUState;
typedef struct CPUState CPUState;

int cpu_watchpoint_insert(CPUState *cpu, vaddr addr, vaddr len, int flags, CPUWatchpoint **watchpoint);
int cpu_watchpoint_remove(CPUState *cpu, vaddr addr, vaddr len, int flags);
void cpu_watchpoint_remove_by_ref(CPUState *cpu, CPUWatchpoint *watchpoint);
void cpu_watchpoint_remove_all(CPUState *cpu, int mask);

#ifdef __cplusplus
}
#endif

#endif /* EXEC_WATCHPOINT_H */
