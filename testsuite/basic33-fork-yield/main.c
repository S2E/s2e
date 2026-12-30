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
/// Forks on a branch and on a symbolic address. The configuration of the test yields
/// the current state in each fork. Each path checks the value that it loaded.

#include <s2e/s2e.h>
#include <stdint.h>

#define TABLE_SIZE 4

static uint32_t g_table[TABLE_SIZE];

int main(int argc, char **argv) {
    unsigned index;

    for (unsigned i = 0; i < TABLE_SIZE; ++i) {
        g_table[i] = i * 0x01010101;
    }

    s2e_make_symbolic(&index, sizeof(index), "index");

    if (index >= TABLE_SIZE) {
        s2e_kill_state(0, "index too large");
    }

    // This forks for each value of the index.
    uint32_t value = g_table[index];

    s2e_concretize(&index, sizeof(index));
    s2e_concretize(&value, sizeof(value));

    if (value != index * 0x01010101) {
        s2e_kill_state(1, "FAILED: wrong value");
    }

    s2e_kill_state(0, "right value");
    return 0;
}
