/*
 * QEMU System Emulator
 *
 * Copyright (c) 2003-2008 Fabrice Bellard
 * Copyright (c) 2016 Cyberhaven
 *
 * Permission is hereby granted, free of charge, to any person obtaining a copy
 * of this software and associated documentation files (the "Software"), to deal
 * in the Software without restriction, including without limitation the rights
 * to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
 * copies of the Software, and to permit persons to whom the Software is
 * furnished to do so, subject to the following conditions:
 *
 * The above copyright notice and this permission notice shall be included in
 * all copies or substantial portions of the Software.
 *
 * THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
 * IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
 * FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL
 * THE AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
 * LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
 * OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN
 * THE SOFTWARE.
 */

#include <assert.h>
#include <errno.h>
#include <fcntl.h>
#include <glib.h>
#include <signal.h>
#include <stdbool.h>
#include <stdlib.h>
#include <sys/time.h>
#include <time.h>
#include <unistd.h>

#include <cpu/cpus.h>
#include "timer.h"

/***********************************************************/
/* timers */

#define QEMU_CLOCK_REALTIME 0
#define QEMU_CLOCK_VIRTUAL  1
#define QEMU_CLOCK_HOST     2

struct CPUClock {
    int type;
    int enabled;

    CPUTimer *active_timers;

    int64_t last;

    /* Called when the first timer of active_timers changes, when the clock scale
       changes, and when the virtual clock resumes. */
    CPUClockNotifyCB *notify_cb;
    void *notify_opaque;
};

struct CPUTimer {
    CPUClock *clock;
    int64_t expire_time; /* in nanoseconds */
    int scale;
    CPUTimerCB *cb;
    void *opaque;
    struct CPUTimer *next;

    int delayed;
    uint64_t delay_value;
};

static bool libcpu_timer_expired_ns(CPUTimer *timer_head, int64_t current_time) {
    return timer_head && (timer_head->expire_time <= current_time);
}

CPUClock *rt_clock;
CPUClock *vm_clock;
CPUClock *host_clock;

static CPUClock *qemu_new_clock(int type) {
    CPUClock *clock;

    clock = g_malloc0(sizeof(CPUClock));
    clock->type = type;
    clock->enabled = 1;
    clock->last = INT64_MIN;
    return clock;
}

CPUTimer *libcpu_new_timer(CPUClock *clock, int scale, CPUTimerCB *cb, void *opaque) {
    CPUTimer *ts;

    ts = g_malloc0(sizeof(CPUTimer));
    ts->clock = clock;
    ts->cb = cb;
    ts->opaque = opaque;
    ts->scale = scale;
    return ts;
}

void libcpu_free_timer(CPUTimer *ts) {
    g_free(ts);
}

/* Removes the timer from the active list of its clock. Returns true if it
   was the first one, i.e., if the next deadline of the clock changed. */
static bool timer_unlink(CPUTimer *ts) {
    CPUTimer **pt, *t;

    pt = &ts->clock->active_timers;
    for (;;) {
        t = *pt;
        if (!t) {
            return false;
        }
        if (t == ts) {
            *pt = t->next;
            return pt == &ts->clock->active_timers;
        }
        pt = &t->next;
    }
}

/* stop a timer, but do not dealloc it */
void libcpu_del_timer(CPUTimer *ts) {
    if (timer_unlink(ts)) {
        libcpu_clock_notify(ts->clock);
    }
}

/* modify the current timer so that it will be fired when current_time
   >= expire_time. The corresponding callback will be called. */
void libcpu_mod_timer_ns(CPUTimer *ts, int64_t expire_time) {
    CPUTimer **pt, *t;

    bool was_first = timer_unlink(ts);

    /* add the timer in the sorted list */
    pt = &ts->clock->active_timers;
    for (;;) {
        t = *pt;
        if (!libcpu_timer_expired_ns(t, expire_time)) {
            break;
        }
        pt = &t->next;
    }
    ts->expire_time = expire_time;
    ts->next = *pt;
    *pt = ts;

    /* Notify once, even if the timer was the first one before and after */
    if (was_first || pt == &ts->clock->active_timers) {
        libcpu_clock_notify(ts->clock);
    }
}

void libcpu_mod_timer(CPUTimer *ts, int64_t expire_time) {
    libcpu_mod_timer_ns(ts, expire_time * ts->scale);
}

int libcpu_timer_expired(CPUTimer *timer_head, int64_t current_time) {
    return libcpu_timer_expired_ns(timer_head, current_time * timer_head->scale);
}

void libcpu_run_timers(CPUClock *clock) {
    CPUTimer **ptimer_head, *ts;
    int64_t current_time;

    if (!clock->enabled) {
        return;
    }

    current_time = libcpu_get_clock_ns(clock);
    ptimer_head = &clock->active_timers;
    bool expired = false;
    for (;;) {
        ts = *ptimer_head;
        if (!libcpu_timer_expired_ns(ts, current_time)) {
            break;
        }
        /* remove timer from the list before calling the callback */
        *ptimer_head = ts->next;
        ts->next = NULL;
        expired = true;

        /* run the callback (the timer list can be modified) */
        ts->cb(ts->opaque);
    }

    /* The expired timers left the list without libcpu_del_timer() */
    if (expired) {
        libcpu_clock_notify(clock);
    }
}

int64_t libcpu_get_clock_ns(CPUClock *clock) {
    int64_t now;

    switch (clock->type) {
        case QEMU_CLOCK_REALTIME:
            return get_clock();
        default:
        case QEMU_CLOCK_VIRTUAL:
            return cpu_get_clock();
        case QEMU_CLOCK_HOST:
            now = get_clock_realtime();
            clock->last = now;
            return now;
    }
}

void init_clocks(void) {
    rt_clock = qemu_new_clock(QEMU_CLOCK_REALTIME);
    vm_clock = qemu_new_clock(QEMU_CLOCK_VIRTUAL);
    host_clock = qemu_new_clock(QEMU_CLOCK_HOST);
}

void libcpu_run_all_timers(void) {
    /* vm time timers */
    libcpu_run_timers(vm_clock);
    libcpu_run_timers(rt_clock);
    libcpu_run_timers(host_clock);
}

void libcpu_set_clock_notify(CPUClockNotifyCB *cb, void *opaque) {
    CPUClock *clocks[] = {vm_clock, rt_clock, host_clock};

    for (unsigned i = 0; i < sizeof(clocks) / sizeof(clocks[0]); ++i) {
        clocks[i]->notify_cb = cb;
        clocks[i]->notify_opaque = opaque;
    }
}

void libcpu_clock_notify(CPUClock *clock) {
    if (clock && clock->notify_cb) {
        clock->notify_cb(clock->notify_opaque);
    }
}

int64_t libcpu_get_next_timer_delay_ns(void) {
    CPUClock *clocks[] = {vm_clock, rt_clock, host_clock};
    int64_t ret = -1;

    for (unsigned i = 0; i < sizeof(clocks) / sizeof(clocks[0]); ++i) {
        CPUClock *clock = clocks[i];
        if (!clock->enabled || !clock->active_timers) {
            continue;
        }

        int64_t delay = clock->active_timers->expire_time - libcpu_get_clock_ns(clock);
        if (delay < 0) {
            delay = 0;
        }

        int64_t scale = timers_state.cpu_clock_scale_factor;
        if (clock == vm_clock && scale > 1) {
            delay = delay > INT64_MAX / scale ? INT64_MAX : delay * scale;
        }

        if (ret < 0 || delay < ret) {
            ret = delay;
        }
    }

    return ret;
}

/***********************************************************/
/* real time host monotonic timer */

int use_rt_clock;

static void __attribute__((constructor)) init_get_clock(void) {
    struct timespec ts;

    use_rt_clock = 0;
    if (clock_gettime(HOST_MONOTONIC_CLOCK, &ts) == 0) {
        use_rt_clock = 1;
    }
}

/* TSC handling */

/*
 * S2E: the TSC comes from the virtual clock and from the TSC frequency and base
 * of timers_state, which are saved with each S2E state. The TSC thus stops and
 * slows down together with the virtual clock of the active state, which drives
 * the guest timers.
 *
 * The TSC does not use the cycle counter of the host. A guest measures the
 * frequency of its TSC once, when it boots, and keeps the result in snapshots. A
 * snapshot may run on a host that has another frequency, or no cycle counter.
 */
static uint64_t get_tsc_ticks(void) {
    return (unsigned __int128) cpu_get_clock() * timers_state.cpu_tsc_khz / SCALE_MS;
}

uint64_t cpu_get_tsc(struct CPUX86State *env) {
    return get_tsc_ticks() + timers_state.cpu_tsc_base;
}

void cpu_set_tsc(uint64_t tsc) {
    timers_state.cpu_tsc_base = tsc - get_tsc_ticks();
}

int64_t cpu_get_tsc_khz(void) {
    return timers_state.cpu_tsc_khz;
}

void cpu_set_tsc_khz(int64_t tsc_khz) {
    uint64_t tsc = cpu_get_tsc(NULL);
    timers_state.cpu_tsc_khz = tsc_khz ? tsc_khz : DEFAULT_TSC_KHZ;
    cpu_set_tsc(tsc);
}
