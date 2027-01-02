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
/// A one-shot host timer that calls a function from a helper thread when it
/// expires. libs2e uses it to end the cpu loop when a libcpu timer is due.
///
/// The owner may change the deadline many times before the timer expires, for
/// example each time the guest programs its lapic timer. Only a deadline that
/// moves earlier reprograms the host timer right away. A deadline that moves
/// later is only recorded. When the host timer then expires too early, the
/// helper thread programs the recorded deadline instead of calling the function.
/// This keeps system calls off the thread that runs the guest.

#ifndef S2E_HOST_TIMER_H
#define S2E_HOST_TIMER_H

#include <pthread.h>
#include <stdint.h>
#include <sys/types.h>

#include <functional>

namespace s2e {
namespace kvm {

class HostTimer {
public:
    static constexpr int64_t NO_DEADLINE = INT64_MAX;

private:
    std::function<void()> m_callback;

    /// The helper thread blocks on this descriptor. This is a timerfd on
    /// HOST_MONOTONIC_CLOCK, or a kqueue with one timer on macOS.
    int m_timer_fd = -1;

    /// Protects the fields below, which both the owner and the helper thread use.
    pthread_mutex_t m_lock;

    /// The deadline that the owner requested last, in HOST_MONOTONIC_CLOCK
    /// nanoseconds, or NO_DEADLINE when the timer is disarmed.
    int64_t m_deadline;

    /// The expiry time programmed in the host timer, or NO_DEADLINE once it expired.
    /// Until the host timer expires, this time is never later than m_deadline.
    int64_t m_armed;

    /// Tells the helper thread to exit on its next wake up.
    bool m_stopping;

    pthread_t m_thread;
    bool m_thread_running = false;

    /// The process that created the helper thread. A child created by fork()
    /// has no helper thread, and its descriptor refers to the timer of the parent.
    pid_t m_owner = -1;

    void start();
    void program(int64_t deadline);
    void open_timer();
    void close_timer();
    bool wait_timer();
    static int64_t now();
    static void *thread_fcn(void *opaque);

public:
    /// Creates the timer, disarmed, and starts its helper thread.
    /// @param callback the function that the helper thread calls on expiry.
    /// It runs concurrently with the thread that armed the timer.
    explicit HostTimer(std::function<void()> callback);
    ~HostTimer();

    HostTimer(const HostTimer &) = delete;
    HostTimer &operator=(const HostTimer &) = delete;

    /// Replaces any previous deadline with one @p delay_ns from now.
    /// @param delay_ns the delay in host nanoseconds, or -1 to disarm the timer
    /// @return the absolute deadline, which arm_at() accepts, or NO_DEADLINE
    int64_t arm(int64_t delay_ns);

    /// Replaces any previous deadline. Makes a system call only when the new
    /// deadline is earlier than the one programmed in the host timer.
    /// @param deadline an absolute HOST_MONOTONIC_CLOCK time in nanoseconds, or NO_DEADLINE
    void arm_at(int64_t deadline);

    /// Removes the deadline. The host timer stays programmed, so arming the timer
    /// again for the same deadline makes no system call.
    void disarm() {
        arm_at(NO_DEADLINE);
    }

    /// Stops the helper thread. The callback does not run after this returns.
    void stop();

    /// Gives a child process its own timer and helper thread. The child must
    /// call this before it arms the timer. Does nothing in the parent.
    void restart_after_fork();
};

} // namespace kvm
} // namespace s2e

#endif
