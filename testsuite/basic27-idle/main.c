// Copyright (c) 2026, Vitaly Chipounov
//
// Permission is hereby granted, free of charge, to any person obtaining a copy
// of this software and associated documentation files (the "Software"), to deal
// in the Software without restriction, including without limitation the rights
// to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
// copies of the Software, and to permit persons to whom the Software is
// furnished to do so, subject to the following conditions:
//
// The above copyright notice and this permission notice shall be included in all
// copies or substantial portions of the Software.
//
// THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
// IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
// FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
// AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
// LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
// OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
// SOFTWARE.

/// @file
/// Sleeps so that the guest has nothing to run and halts the CPU, then checks that
/// timer interrupts still wake it up. The host must not spend CPU time on a halted
/// guest, which run-tests checks. In multi-path mode, the program then forks and
/// one state sleeps while the other one runs. A halted state must not block the
/// other one.

#include <s2e/s2e.h>
#include <stdint.h>
#include <stdio.h>
#include <time.h>

#define NS_PER_SEC 1000000000ll

static int64_t now(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return ts.tv_sec * NS_PER_SEC + ts.tv_nsec;
}

/// Sleeps and checks that the guest clock moved by at least that much time.
static void sleep_ms(int64_t ms) {
    struct timespec ts = {.tv_sec = ms / 1000, .tv_nsec = (ms % 1000) * 1000000};
    int64_t start = now();

    if (nanosleep(&ts, NULL)) {
        s2e_kill_state(1, "FAILED: nanosleep");
    }

    int64_t elapsed = now() - start;
    if (elapsed < ms * 1000000) {
        s2e_printf("FAILED: slept %lld ns instead of %lld ms\n", (long long) elapsed, (long long) ms);
        s2e_kill_state(1, "FAILED");
    }
    s2e_printf("Slept %lld ms\n", (long long) (elapsed / 1000000));
}

int main(int argc, char **argv) {
    s2e_message("Idle start");
    for (int i = 0; i < 10; ++i) {
        sleep_ms(1000);
    }
    s2e_message("Idle end");

    int sleeper = 0;
    s2e_make_symbolic(&sleeper, sizeof(sleeper), "sleeper");
    // The current state keeps running after a fork, so it is the one that sleeps.
    if (sleeper == 0) {
        s2e_message("Sleeper start");
        sleep_ms(20000);
        s2e_message("Sleeper end");
    } else {
        volatile uint64_t sum = 0;
        for (int i = 0; i < 1000000; ++i) {
            sum += i;
        }
        s2e_message("Worker end");
    }

    s2e_kill_state(0, "All good");
    return 0;
}
