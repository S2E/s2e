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
/// Calls a function until the Lua instrumentation skips a call. Meanwhile, the onTimer
/// handler forks, yields, and kills the state that runs at that time.

#include <s2e/s2e.h>

static volatile unsigned g_count;

__attribute__((noinline)) static void func_a_counts(void) {
    ++g_count;
}

int main(int argc, char **argv) {
    volatile unsigned calls = 0;

    while (1) {
        func_a_counts();
        if (g_count == calls) {
            break;
        }

        ++calls;
        if (g_count != calls) {
            s2e_kill_state(1, "FAILED: wrong number of calls");
        }
    }

    s2e_kill_state(0, "done");
    return 0;
}
