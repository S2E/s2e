/// S2E Selective Symbolic Execution Platform
///
/// Copyright (c) 2026 Vitaly Chipounov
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

#ifndef POVTEST_GDB_CLIENT_H
#define POVTEST_GDB_CLIENT_H

#include <stdint.h>

/// Registers in the order in which the gdb server of an i386 target returns them.
/// The first eight have the same numbers as in the POV negotiation protocol.
enum gdb_reg_t { GDB_EAX, GDB_ECX, GDB_EDX, GDB_EBX, GDB_ESP, GDB_EBP, GDB_ESI, GDB_EDI, GDB_EIP, GDB_REG_COUNT };

/// @brief Connects to the gdb server listening on the given Unix socket.
/// Waits until the server creates the socket.
/// @return the socket or -1 on error
int gdb_connect(const char *path);

/// @brief Runs the program until it accesses invalid memory or terminates.
/// @param regs the registers at the time of the invalid access
/// @return 1 if the program accessed invalid memory, 0 if it terminated, -1 on error
int gdb_run_until_segfault(int fd, uint32_t regs[GDB_REG_COUNT]);

#endif
