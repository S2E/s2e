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

///
/// Functions exercising: function calls, returns, switch statements,
/// integer truncation, pointer-integer conversions, and function pointers.
///
/// No standard-library headers are included; unsigned long is used as a
/// pointer-sized integer (64-bit on Linux x86-64).
///

/// Helper called by call_chain – exercises Instruction::Call internally.
static int double_it(int x) {
    return x * 2;
}

/// Calls double_it and adds an offset.
/// Exercises Instruction::Call and the matching Instruction::Ret paths.
int call_chain(int x) {
    return double_it(x) + 1;
}

/// Multi-way branch – exercises Instruction::Switch.
/// Returns 10/20/30 for cases 0/1/2 and -1 for the default arm.
int classify(int x) {
    switch (x) {
        case 0:
            return 10;
        case 1:
            return 20;
        case 2:
            return 30;
        default:
            return -1;
    }
}

/// Truncate i32 → i8 – exercises Instruction::Trunc.
unsigned char trunc_to_u8(unsigned int x) {
    return (unsigned char) x;
}

/// Truncate i32 → i16 – exercises Instruction::Trunc.
unsigned short trunc_to_u16(unsigned int x) {
    return (unsigned short) x;
}

/// Convert pointer to integer – exercises Instruction::PtrToInt.
unsigned long ptr_to_int(void *p) {
    return (unsigned long) p;
}

/// Convert integer to pointer – exercises Instruction::IntToPtr.
void *int_to_ptr(unsigned long x) {
    return (void *) x;
}

/// Call fn(x) through a function pointer – exercises an indirect
/// Instruction::Call where the callee is a non-constant SSA value.
///
/// The caller must supply a concrete (non-symbolic) function pointer so
/// that the interpreter can resolve the callee at interpretation time.
int apply(int (*fn)(int), int x) {
    return fn(x);
}
