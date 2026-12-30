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
/// Calls functions that LuaFunctionInstrumentation instruments with "fork = true".

#include <s2e/s2e.h>

__attribute__((noinline)) static void func_a_concrete(void) {
    s2e_printf("func_a runs");
}

__attribute__((noinline)) static void func_b_symbolic(int arg) {
    s2e_printf("func_b runs");
}

int main(int argc, char **argv) {
    int arg;

    // The registers contain no symbolic data, so S2E runs this call in concrete mode.
    func_a_concrete();

    // S2E runs this call in symbolic mode, because a register contains the argument.
    s2e_make_symbolic(&arg, sizeof(arg), "arg");
    func_b_symbolic(arg);

    s2e_kill_state(0, "done");
    return 0;
}
