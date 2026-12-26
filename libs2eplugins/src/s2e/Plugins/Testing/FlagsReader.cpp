///
/// Copyright (c) 2026, Vitaly Chipounov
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

/// @file
/// Returns EFLAGS to the guest. See FlagsReader.h.

#include <s2e/cpu.h>

#include <s2e/S2E.h>

#include "FlagsReader.h"

namespace s2e {
namespace plugins {

S2E_DEFINE_PLUGIN(FlagsReader, "Returns EFLAGS to the guest", "FlagsReader", "BaseInstructions");

void FlagsReader::initialize() {
}

void FlagsReader::handleOpcodeInvocation(S2EExecutionState *state, uint64_t guestDataPtr, uint64_t guestDataSize) {
    uint64_t flags = state->regs()->getFlags();

    if (guestDataSize != sizeof(flags) || !state->mem()->write(guestDataPtr, &flags, sizeof(flags))) {
        getWarningsStream(state) << "ERROR: could not write the flags\n";
    }
}

} // namespace plugins
} // namespace s2e
