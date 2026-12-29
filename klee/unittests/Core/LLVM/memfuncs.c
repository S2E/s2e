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

// Functions that copy and fill local variables. They must be compiled at
// -O0, because the optimizer removes the variables otherwise.

#include <stdint.h>
#include <string.h>

struct data {
    uint64_t a, b, c;
};

uint64_t copy_local(uint64_t a, uint64_t b) {
    struct data src = {a, b, a ^ b};
    struct data dst = {0, 0, 0};
    memcpy(&dst, &src, sizeof(dst));
    return dst.a + 3 * dst.b + 5 * dst.c;
}

uint64_t move_overlapping(uint64_t a) {
    uint8_t buf[16] = {0};
    uint64_t ret;
    memcpy(buf, &a, sizeof(a));
    memmove(buf + 3, buf, sizeof(a));
    memcpy(&ret, buf + 3, sizeof(ret));
    return ret;
}

uint64_t set_local(int value) {
    uint64_t ret = 0;
    memset(&ret, value, 5);
    return ret;
}
