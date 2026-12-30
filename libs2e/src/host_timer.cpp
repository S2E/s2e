///
/// Copyright (C) 2026, Vitaly Chipounov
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

/// @file
/// A one-shot host timer backed by a timerfd, or a kqueue on macOS,
/// and a helper thread.

#include <errno.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#ifdef __APPLE__
#include <sys/event.h>
#else
#include <sys/timerfd.h>
#endif
#include <time.h>
#include <unistd.h>

#include <timer.h>

#include "host_timer.h"

namespace s2e {
namespace kvm {

static constexpr int64_t NS_PER_SEC = 1000 * 1000 * 1000;

HostTimer::HostTimer(std::function<void()> callback) : m_callback(std::move(callback)) {
    start();
}

HostTimer::~HostTimer() {
    stop();
}

void HostTimer::start() {
    // In a child, the parent's helper thread may have held the lock during fork()
    pthread_mutex_init(&m_lock, nullptr);
    m_deadline = NO_DEADLINE;
    m_armed = NO_DEADLINE;
    m_stopping = false;

    open_timer();
    if (m_timer_fd < 0) {
        fprintf(stderr, "libs2e: could not create the host timer: %s\n", strerror(errno));
        exit(-1);
    }

    // The kvm client directs its signals to its own threads. A process-wide signal
    // must not run the handlers of the client on the helper thread.
    sigset_t all, old;
    sigfillset(&all);
    pthread_sigmask(SIG_SETMASK, &all, &old);
    int ret = pthread_create(&m_thread, nullptr, thread_fcn, this);
    pthread_sigmask(SIG_SETMASK, &old, nullptr);

    if (ret) {
        fprintf(stderr, "libs2e: could not start the host timer thread: %s\n", strerror(ret));
        exit(-1);
    }

#ifndef __APPLE__
    // On macOS, only the thread itself can set its name
    pthread_setname_np(m_thread, "s2e-timer");
#endif
    m_thread_running = true;
    m_owner = getpid();
}

/// Reads HOST_MONOTONIC_CLOCK. On Linux, this goes through the vDSO and makes no system call.
int64_t HostTimer::now() {
    timespec ts;
    clock_gettime(HOST_MONOTONIC_CLOCK, &ts);
    return ts.tv_sec * NS_PER_SEC + ts.tv_nsec;
}

#ifdef __APPLE__

void HostTimer::open_timer() {
    m_timer_fd = kqueue();
}

void HostTimer::close_timer() {
    // A child process does not inherit the kqueues of its parent. The number may
    // already belong to another file there.
    if (m_timer_fd >= 0 && m_owner == getpid()) {
        close(m_timer_fd);
    }
    m_timer_fd = -1;
}

bool HostTimer::wait_timer() {
    struct kevent event;
    return kevent(m_timer_fd, nullptr, 0, &event, 1, nullptr) >= 0;
}

/// Programs the host timer to expire at @p deadline. The caller holds m_lock.
/// @param deadline an absolute HOST_MONOTONIC_CLOCK time in nanoseconds, greater than zero
void HostTimer::program(int64_t deadline) {
    // Adding the timer again replaces it and clears an expiry that was not read yet.
    // Without NOTE_CRITICAL, the kernel may delay the expiry to save power.
    int64_t delay = deadline - now();
    struct kevent event;
    EV_SET(&event, 0, EVFILT_TIMER, EV_ADD | EV_ONESHOT, NOTE_NSECONDS | NOTE_CRITICAL, delay > 0 ? delay : 0, nullptr);

    if (kevent(m_timer_fd, &event, 1, nullptr, 0, nullptr) < 0) {
        // The cpu would miss its timer interrupts
        fprintf(stderr, "libs2e: could not arm the host timer: %s\n", strerror(errno));
        abort();
    }

    m_armed = deadline;
}

#else

void HostTimer::open_timer() {
    m_timer_fd = timerfd_create(HOST_MONOTONIC_CLOCK, TFD_CLOEXEC);
}

void HostTimer::close_timer() {
    if (m_timer_fd >= 0) {
        close(m_timer_fd);
        m_timer_fd = -1;
    }
}

bool HostTimer::wait_timer() {
    uint64_t expirations;
    return read(m_timer_fd, &expirations, sizeof(expirations)) >= 0;
}

/// Programs the host timer to expire at @p deadline. The caller holds m_lock.
/// @param deadline an absolute HOST_MONOTONIC_CLOCK time in nanoseconds, greater than zero
void HostTimer::program(int64_t deadline) {
    itimerspec spec = {};
    spec.it_value.tv_sec = deadline / NS_PER_SEC;
    spec.it_value.tv_nsec = deadline % NS_PER_SEC;

    if (timerfd_settime(m_timer_fd, TFD_TIMER_ABSTIME, &spec, nullptr) < 0) {
        // The cpu would miss its timer interrupts
        fprintf(stderr, "libs2e: could not arm the host timer: %s\n", strerror(errno));
        abort();
    }

    m_armed = deadline;
}

#endif

void *HostTimer::thread_fcn(void *opaque) {
    auto timer = static_cast<HostTimer *>(opaque);

#ifdef __APPLE__
    pthread_setname_np("s2e-timer");
#endif

    while (true) {
        // Programming the timer again clears an expiry that was not read yet,
        // so this only returns once the latest programmed time is reached.
        if (!timer->wait_timer()) {
            if (errno == EINTR) {
                continue;
            }
            fprintf(stderr, "libs2e: could not read the host timer: %s\n", strerror(errno));
            abort();
        }

        pthread_mutex_lock(&timer->m_lock);

        if (timer->m_stopping) {
            pthread_mutex_unlock(&timer->m_lock);
            break;
        }

        timer->m_armed = NO_DEADLINE;

        // The owner may have moved the deadline later or removed it since the
        // host timer was programmed. Only the deadline it requested last counts.
        bool expired = timer->m_deadline <= now();
        if (!expired && timer->m_deadline != NO_DEADLINE) {
            timer->program(timer->m_deadline);
        }

        pthread_mutex_unlock(&timer->m_lock);

        if (expired) {
            timer->m_callback();
        }
    }

    return nullptr;
}

int64_t HostTimer::arm(int64_t delay_ns) {
    int64_t deadline = NO_DEADLINE;
    if (delay_ns >= 0) {
        int64_t current = now();
        deadline = delay_ns < NO_DEADLINE - current ? current + delay_ns : NO_DEADLINE;
    }

    arm_at(deadline);
    return deadline;
}

void HostTimer::arm_at(int64_t deadline) {
    pthread_mutex_lock(&m_lock);
    m_deadline = deadline;
    // A later deadline is left to the helper thread, see the file comment
    if (deadline < m_armed) {
        program(deadline);
    }
    pthread_mutex_unlock(&m_lock);
}

void HostTimer::stop() {
    // In a child that did not restart the timer, the thread belongs to the parent
    if (m_thread_running && m_owner == getpid()) {
        pthread_mutex_lock(&m_lock);
        m_stopping = true;
        // A time in the past wakes up the helper thread at once
        program(1);
        pthread_mutex_unlock(&m_lock);
        pthread_join(m_thread, nullptr);
    }

    m_thread_running = false;
    close_timer();
}

void HostTimer::restart_after_fork() {
    if (m_owner == getpid()) {
        return;
    }

    // Closing the copy of the child leaves the timer of the parent untouched
    m_thread_running = false;
    close_timer();
    start();
}

} // namespace kvm
} // namespace s2e
