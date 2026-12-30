/// Copyright (C) 2003  Fabrice Bellard
/// Copyright (C) 2016  Cyberhaven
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

#ifndef LIBCPU_TIMER_H
#define LIBCPU_TIMER_H

#include <inttypes.h>
#include <sys/time.h>
#include <time.h>

#ifdef __cplusplus
extern "C" {
#endif

#define SCALE_MS 1000000

/*
 * S2E: the clock of get_clock(). On macOS, CLOCK_MONOTONIC is the wall clock
 * minus the boot time, so it follows the adjustments of the wall clock and may go
 * backwards. CLOCK_UPTIME_RAW does not, and like CLOCK_MONOTONIC on Linux, it stops
 * while the host sleeps.
 */
#ifdef __APPLE__
#define HOST_MONOTONIC_CLOCK CLOCK_UPTIME_RAW
#else
#define HOST_MONOTONIC_CLOCK CLOCK_MONOTONIC
#endif

typedef struct CPUTimer CPUTimer;
typedef struct CPUClock CPUClock;
typedef void CPUTimerCB(void *opaque);

/* The real time clock should be used only for stuff which does not
   change the virtual machine state, as it is run even if the virtual
   machine is stopped. The real time clock has a frequency of 1000
   Hz. */
extern CPUClock *rt_clock;

/* The virtual clock is only run during the emulation. It is stopped
   when the virtual machine is stopped. Virtual timers use a high
   precision clock, usually cpu cycles (use ticks_per_sec). */
extern CPUClock *vm_clock;

/* The host clock should be use for device models that emulate accurate
   real time sources. It will continue to run when the virtual machine
   is suspended, and it will reflect system time changes the host may
   undergo (e.g. due to NTP). The host clock has the same precision as
   the virtual clock. */
extern CPUClock *host_clock;

int64_t libcpu_get_clock_ns(CPUClock *clock);

CPUTimer *libcpu_new_timer(CPUClock *clock, int scale, CPUTimerCB *cb, void *opaque);
void libcpu_free_timer(CPUTimer *ts);
void libcpu_del_timer(CPUTimer *ts);
void libcpu_mod_timer_ns(CPUTimer *ts, int64_t expire_time);
void libcpu_mod_timer(CPUTimer *ts, int64_t expire_time);
int libcpu_timer_expired(CPUTimer *timer_head, int64_t current_time);

void libcpu_run_timers(CPUClock *clock);
void libcpu_run_all_timers(void);

/// Called when the next deadline of a clock may have changed, so that the
/// caller of libcpu_run_all_timers() can wake up in time.
/// @param opaque the argument given to libcpu_set_clock_notify()
typedef void CPUClockNotifyCB(void *opaque);

/// Sets the function that libcpu_clock_notify() calls for all clocks.
/// @param cb the function, or NULL to remove it
/// @param opaque the argument passed to @p cb
void libcpu_set_clock_notify(CPUClockNotifyCB *cb, void *opaque);

/// Calls the notification function of a clock, if there is one.
/// @param clock the clock whose next deadline may have changed
void libcpu_clock_notify(CPUClock *clock);

/// Computes when the next timer expires on any clock. A delay on the virtual
/// clock is multiplied by the clock scale factor, because the virtual clock
/// runs that many times slower than the host clock.
/// @return the number of host nanoseconds until the next timer expires,
/// 0 if a timer is already due, or -1 if there are no active timers
int64_t libcpu_get_next_timer_delay_ns(void);
void init_clocks(void);

int64_t cpu_get_ticks(void);
void cpu_enable_ticks(void);
void cpu_disable_ticks(void);

struct CPUX86State;

/// Returns the TSC of the active state. @p env is not used, because libcpu has one
/// vCPU. It can be null.
uint64_t cpu_get_tsc(struct CPUX86State *env);
void cpu_set_tsc(uint64_t tsc);

static inline CPUTimer *libcpu_new_timer_ms(CPUClock *clock, CPUTimerCB *cb, void *opaque) {
    return libcpu_new_timer(clock, SCALE_MS, cb, opaque);
}

static inline int64_t libcpu_get_clock_ms(CPUClock *clock) {
    return libcpu_get_clock_ns(clock) / SCALE_MS;
}

static inline int64_t get_ticks_per_sec(void) {
    return 1000000000LL;
}

/* real time host monotonic timer */
static inline int64_t get_clock_realtime(void) {
    struct timeval tv;

    gettimeofday(&tv, NULL);
    return tv.tv_sec * 1000000000LL + (tv.tv_usec * 1000);
}

extern int use_rt_clock;

static inline int64_t get_clock(void) {
    if (use_rt_clock) {
        struct timespec ts;
        clock_gettime(HOST_MONOTONIC_CLOCK, &ts);
        return ts.tv_sec * 1000000000LL + ts.tv_nsec;
    } else {
        /* XXX: using gettimeofday leads to problems if the date
           changes, so it should be avoided. */
        return get_clock_realtime();
    }
}

int64_t cpu_get_clock(void);

/*******************************************/
/* host CPU ticks (if available) */

static inline int64_t cpu_get_real_ticks(void) {
#if defined(__x86_64__) || defined(__i386__)
    uint32_t low, high;
    int64_t val;
    asm volatile("rdtsc" : "=a"(low), "=d"(high));
    val = high;
    val <<= 32;
    val |= low;
    return val;
#else
    /* The host CPU doesn't have an easily accessible cycle counter.
       Just return a monotonically increasing value. */
    return get_clock();
#endif
}

#ifdef __cplusplus
}
#endif

#endif
