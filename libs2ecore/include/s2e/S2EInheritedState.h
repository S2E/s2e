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

/// @file
/// The plain fields of an execution state that a fork copies.

#ifndef S2E_INHERITEDSTATE_H
#define S2E_INHERITEDSTATE_H

#include <klee/Memory/ObjectState.h>
#include "InitialStateTag.h"

#include "S2ETranslationBlock.h"

#include <cpu/cpus.h>

#include <llvm/ADT/SmallVector.h>

#include <set>
#include <stdint.h>
#include <utility>

namespace s2e {

/// The flags and the other plain fields of S2EExecutionState. A fork copies all of
/// them with the default copy constructor. A field that must have a different value in
/// the new state belongs in S2EExecutionState instead.
struct S2EInheritedState {
    using ToRunSymbolically = std::set<std::pair<uint64_t, uint64_t>>;

    /// Set to the PC where execution should be switched to symbolic, e.g., due to an
    /// access to symbolic memory.
    uint64_t m_startSymbexAtPC = (uint64_t) -1;

    /// Set to true when the state is killed. The cpu loop actively checks for such a
    /// condition, and, when met, asks the scheduler to get a new state.
    bool m_zombie = false;

    /// Set to true if this state is yielding.
    bool m_yielded = false;

    /// Set to true when the state executes code in concrete mode.
    /// NOTE: When m_runningConcrete is true, CPU registers that contain concrete
    /// values are stored in the shared region (env global variable), all other CPU
    /// registers are stored in ObjectState.
    bool m_runningConcrete = true;

    /// The state will stay in the current S2E process. The load balancer will not send
    /// it to a different process.
    bool m_pinned = false;

    /// Do not switch to any other state until this state is killed.
    bool m_isStateSwitchForbidden = false;

    /// Set to true if the state must not fork.
    bool m_forkDisabled = false;

    /// Set to true when a plugin interrupted a fork. The state then continues with the
    /// interpreters that are still on its stack.
    bool m_forkAborted = false;

    /// Set when execution enters doInterrupt, reset when it exits.
    bool m_runningExceptionEmulationCode = false;

    /// The pairs of program counter and page directory where execution must switch to
    /// symbolic mode.
    ToRunSymbolically m_toRunSymbolically;

    /// The libcpu time accounting variables while the state is inactive.
    TimersState m_timersState = {};

    S2ETranslationBlockPtr m_lastS2ETb;

    /// Makes the names of the symbolic variables unique.
    unsigned m_nextSymbVarId = 0;

    llvm::SmallVector<klee::ObjectKey, 8> m_saveOnContextSwitch;

    explicit S2EInheritedState(InitialStateTag) {
    }
};

} // namespace s2e

#endif // S2E_INHERITEDSTATE_H
