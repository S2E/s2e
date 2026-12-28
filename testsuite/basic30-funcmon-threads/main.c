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
///
/// A thread exits in the middle of a monitored function. The next thread gets the
/// same stack and calls another function with the same stack pointer. The return of
/// that function must not be reported as the return of the monitored function.

#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <sys/syscall.h>
#include <unistd.h>

#include <s2e/s2e.h>

// The test scripts require that the function names have a unique prefix.

__attribute__((noinline)) static void func_a_exits(void) {
    syscall(SYS_exit, 0);
}

__attribute__((noinline)) static void func_b_not_monitored(void) {
    s2e_printf("func_b runs");
}

__attribute__((noinline)) static void func_c_returns(void) {
    s2e_printf("func_c runs");
}

static uintptr_t s_frames[3];

static void *thread(void *arg) {
    int index = (int) (uintptr_t) arg;
    s_frames[index] = (uintptr_t) __builtin_frame_address(0);

    // All calls push the return address at the same location
    if (index == 0) {
        func_a_exits();
    } else if (index == 1) {
        func_b_not_monitored();
    } else {
        func_c_returns();
    }

    return NULL;
}

int main(int argc, char **argv) {
    for (int i = 0; i < 3; ++i) {
        pthread_t t;
        if (pthread_create(&t, NULL, thread, (void *) (uintptr_t) i) || pthread_join(t, NULL)) {
            s2e_printf("FAILED: could not run thread %d", i);
            return 1;
        }
    }

    if (s_frames[0] != s_frames[1] || s_frames[0] != s_frames[2]) {
        s2e_printf("FAILED: the threads did not use the same stack");
        return 1;
    }

    s2e_printf("All good");
    return 0;
}
