/// Copyright (C) 2026  Vitaly Chipounov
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
/// Everything that the upstream files in target-i386/tcg/ need from the rest of
/// QEMU. It replaces their include blocks.
///
/// Most of it comes from accel-deps.h. This header adds the prototypes of the
/// helpers, the local APIC and interrupt functions, and empty versions of the
/// plugin callbacks. It also has the functions that report the events of the
/// target code to S2E plugins.

#ifndef S2E_TARGET_DEPS_H
#define S2E_TARGET_DEPS_H

#include "s2e/accel-deps.h"

#include <math.h>

#include <cpu/accel/cpu-ldst.h>
#include <cpu/apic.h>
#include <cpu/exec/watchpoint.h>
#include <qapi/error.h>
#include <tcg/exec/helper-proto.h>
#include <utils/guest-random.h>

/*
 * Logging.
 */

#ifndef LOG_UNIMP
/* libcpu has no log flag for unimplemented features. */
#define LOG_UNIMP 0
#endif

#ifdef SYMBEX_LLVM_LIB
/* The bitcode does not log the CPU state, because the registers can be
   symbolic there. */
#undef log_cpu_state
#undef log_cpu_state_mask
#define log_cpu_state(cpu, flags)            ((void) (cpu))
#define log_cpu_state_mask(mask, cpu, flags) ((void) (cpu))
#endif

/*
 * Interrupts and system events.
 */

/* There is one vCPU. */
#define CPU_NEXT(cpu) ((CPUState *) NULL)

static inline void cpu_set_interrupt(CPUState *cpu, int mask) {
    qatomic_or(&cpu->interrupt_request, mask);
}

/* The FERR# output of the FPU, see x86-helpers.c. */
void fpu_check_raise_ferr_irq(CPUX86State *s);
void cpu_clear_ignne(void);

/*
 * Random numbers.
 */

/* Returns 8 random bytes. */
uint64_t se_guest_random(void);

#ifdef SYMBEX_LLVM_LIB
/* Native code cannot write to the buffer of the caller, which is a local
   variable of code that runs in KLEE. */
static inline int se_guest_getrandom(void *buf, size_t len, Error **errp) {
    uint64_t value = se_guest_random();
    assert(len <= sizeof(value));
    memcpy(buf, &value, len);
    return 0;
}
#define qemu_guest_getrandom se_guest_getrandom
#endif

/*
 * Plugins.
 */

#define qemu_plugin_vcpu_exception_cb(cpu, from) ((void) (from))
#define qemu_plugin_vcpu_interrupt_cb(cpu, from) ((void) (from))

/*
 * S2E events.
 */

/* Tells the plugins that the privilege level of the guest changed. */
static inline void se_privilege_change(unsigned previous, unsigned current) {
#ifdef CONFIG_SYMBEX
    if (unlikely(*g_sqi.events.on_privilege_change_signals_count)) {
        g_sqi.events.on_privilege_change(previous, current);
    }
#endif
}

#endif
