///
/// Copyright (C) 2015-2017, Cyberhaven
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

#include <glib.h>
#include <initializer_list>
#include <stdio.h>

#include <cpu/exec.h>
#include <timer.h>

#include "coroutine.h"

static Coroutine *s_coroutine;
static uint64_t s_max = 100 * 1000 * 1000;

static void fcn(void *p) {
    while (1) {
        coroutine_yield();
    }
}

// This tests the overhead of a coroutine context switch
static void test_coroutine() {
    s_coroutine = coroutine_create(fcn, 1 << 20);

    for (uint64_t i = 0; i < s_max; ++i) {
        coroutine_enter(s_coroutine, NULL);
    }
}

// The guest TSC must run at the requested frequency, relative to the virtual
// clock, and must not jump when the frequency changes.
static void test_tsc_frequency() {
    cpu_enable_ticks();
    g_assert_cmpint(cpu_get_tsc_khz(), ==, DEFAULT_TSC_KHZ);

    for (int64_t khz : {3700083, 25000, 0}) {
        const int64_t expected_khz = khz ? khz : DEFAULT_TSC_KHZ;

        // Leave the clock stopped, so that it has the same value in all the calls below
        cpu_disable_ticks();
        cpu_set_tsc(1ull << 40);
        cpu_set_tsc_khz(khz);
        g_assert_cmpint(cpu_get_tsc_khz(), ==, expected_khz);
        g_assert_cmpuint(cpu_get_tsc(nullptr), ==, 1ull << 40);
        const int64_t start = cpu_get_clock();

        cpu_enable_ticks();
        g_usleep(20000);
        cpu_disable_ticks();

        const double elapsed_ms = (cpu_get_clock() - start) / (double) SCALE_MS;
        const double ticks = cpu_get_tsc(nullptr) - (1ull << 40);
        g_assert_cmpfloat(elapsed_ms, >=, 20);
        g_assert_cmpfloat_with_epsilon(ticks, elapsed_ms * expected_khz, 2);

        cpu_enable_ticks();
    }
}

int main() {
    // cpu_gen_init();
    // tcg_prologue_init(&tcg_ctx);
    printf("Starting tests...\n");
    test_coroutine();
    test_tsc_frequency();

    return 0;
}
