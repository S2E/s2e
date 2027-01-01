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
/// Builds a number from four symbolic bytes and merges the two paths that each
/// byte creates. Then forks on the merged number and checks on both sides that it
/// matches the symbolic bytes. It runs as a BIOS, because an interrupt in a merge
/// group can change the concrete CPU state and prevent the merge.

#include <inttypes.h>
#include <s2e/s2e.h>

#define NB_BITS 4

/// Forks on each input. The two paths write different values to the result, so
/// each merge must combine them in a symbolic expression.
static uint32_t read_number(uint8_t *inputs) {
    uint32_t number = 0;

    for (int i = 0; i < NB_BITS; ++i) {
        s2e_make_symbolic(&inputs[i], sizeof(inputs[i]), "input");
        number <<= 1;

        s2e_merge_group_begin();
        if (inputs[i]) {
            number |= 1;
        }
        s2e_merge_group_end();
    }

    return number;
}

/// Computes the number again from the concrete values of the inputs. If the merged
/// expression is right, only one value of the number is possible for these inputs.
static int is_correct(uint32_t number, uint8_t *inputs) {
    uint32_t expected = 0;

    s2e_concretize(inputs, NB_BITS);
    s2e_concretize(&number, sizeof(number));

    for (int i = 0; i < NB_BITS; ++i) {
        expected = (expected << 1) | (inputs[i] != 0);
    }

    return number == expected;
}

void main(void) {
    // The code and the static data of the BIOS are read-only, so this is on the stack.
    uint8_t inputs[NB_BITS];
    uint32_t number = read_number(inputs);
    const char *message = "other number";

    if (number == 0xd) {
        message = "number is 0xd";
    }

    if (!is_correct(number, inputs)) {
        s2e_kill_state(1, "FAILED: wrong number");
    }

    s2e_kill_state(0, message);
}
