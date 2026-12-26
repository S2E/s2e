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
/// Checks the arguments that the handlers of the translation events receive.
/// See TranslationEventChecker.h.

#include <s2e/cpu.h>

#include <s2e/Plugins/OSMonitors/Support/ProcessExecutionDetector.h>
#include <s2e/S2E.h>
#include <s2e/Utils.h>

#include <sstream>

#include "TranslationEventChecker.h"

namespace s2e {
namespace plugins {

S2E_DEFINE_PLUGIN(TranslationEventChecker, "Checks the translation events of the tracked processes",
                  "TranslationEventChecker", "ProcessExecutionDetector");

void TranslationEventChecker::initialize() {
    m_detector = s2e()->getPlugin<ProcessExecutionDetector>();

    CorePlugin *core = s2e()->getCorePlugin();
    core->onTranslateBlockStart.connect(sigc::mem_fun(*this, &TranslationEventChecker::onTranslateBlockStart));
    core->onTranslateBlockComplete.connect(sigc::mem_fun(*this, &TranslationEventChecker::onTranslateBlockComplete));
    core->onStateKill.connect(sigc::mem_fun(*this, &TranslationEventChecker::onStateKill));
}

void TranslationEventChecker::disconnect() {
    m_insnStartConnection.disconnect();
    m_insnEndConnection.disconnect();
    m_regAccessConnection.disconnect();
}

void TranslationEventChecker::onTranslateBlockStart(ExecutionSignal *signal, S2EExecutionState *state,
                                                    TranslationBlock *tb, uint64_t pc) {
    // A translation that raised an exception did not complete.
    disconnect();

    if (!m_detector->isTrackedPc(state, pc, true)) {
        return;
    }

    CorePlugin *core = s2e()->getCorePlugin();
    m_insnStartConnection = core->onTranslateInstructionStart.connect(
        sigc::mem_fun(*this, &TranslationEventChecker::onTranslateInstructionStart));
    m_insnEndConnection = core->onTranslateInstructionEnd.connect(
        sigc::mem_fun(*this, &TranslationEventChecker::onTranslateInstructionEnd));
    m_regAccessConnection = core->onTranslateRegisterAccessEnd.connect(
        sigc::mem_fun(*this, &TranslationEventChecker::onTranslateRegisterAccess));
}

void TranslationEventChecker::onTranslateBlockComplete(S2EExecutionState *state, TranslationBlock *tb, uint64_t pc) {
    disconnect();
}

// The translation events receive the linear address of the instruction. The
// handlers of the execution signals receive eip, which is that address minus
// the base of the code segment.

void TranslationEventChecker::onTranslateInstructionStart(ExecutionSignal *signal, S2EExecutionState *state,
                                                          TranslationBlock *tb, uint64_t pc) {
    signal->connect(sigc::bind(sigc::mem_fun(*this, &TranslationEventChecker::onInstructionStart), pc - tb->cs_base));
}

void TranslationEventChecker::onTranslateInstructionEnd(ExecutionSignal *signal, S2EExecutionState *state,
                                                        TranslationBlock *tb, uint64_t pc) {
    signal->connect(sigc::bind(sigc::mem_fun(*this, &TranslationEventChecker::onInstructionEnd), pc - tb->cs_base,
                               tb->cs_base != 0));
}

/// Checks the masks of two instructions whose operands are known from their
/// first bytes: "jmp rel8" (eb), which uses no register and no memory, and
/// "mov (%ebx), %eax" (8b 03), which loads EAX from memory.
void TranslationEventChecker::onTranslateRegisterAccess(ExecutionSignal *signal, S2EExecutionState *state,
                                                        TranslationBlock *tb, uint64_t pc, uint64_t rmask,
                                                        uint64_t wmask, bool accessesMemory) {
    uint8_t code[2];
    if (!state->mem()->read(pc, code, sizeof(code))) {
        return;
    }

    std::stringstream ss;
    ss << hexval(pc) << ": rmask=" << hexval(rmask) << " wmask=" << hexval(wmask) << " mem=" << accessesMemory;

    if (code[0] == 0xeb) {
        ++m_jmpChecks;
        if (rmask || wmask || accessesMemory) {
            error(state, "jmp rel8 at " + ss.str());
        }
    } else if (code[0] == 0x8b && code[1] == 0x03) {
        ++m_loadChecks;
        if (rmask != (1 << R_EBX) || wmask != (1 << R_EAX) || !accessesMemory) {
            error(state, "mov (%ebx), %eax at " + ss.str());
        }
    }
}

void TranslationEventChecker::onInstructionStart(S2EExecutionState *state, uint64_t pc, uint64_t eip) {
    m_lastStartPc = eip;
    m_lastEnded = false;
}

void TranslationEventChecker::onInstructionEnd(S2EExecutionState *state, uint64_t pc, uint64_t eip,
                                               bool nonzeroCsBase) {
    ++m_endChecks;
    if (nonzeroCsBase) {
        ++m_csBaseEndChecks;
    }

    if (pc != eip) {
        std::stringstream ss;
        ss << "the instruction end handler of " << hexval(eip) << " received " << hexval(pc);
        error(state, ss.str());
    }

    if (m_lastEnded && m_lastStartPc == eip) {
        std::stringstream ss;
        ss << "the instruction end handler of " << hexval(eip) << " ran twice";
        error(state, ss.str());
    }

    m_lastEnded = true;
}

void TranslationEventChecker::onStateKill(S2EExecutionState *state) {
    getInfoStream(state) << "instruction ends: " << m_endChecks << ", with a nonzero cs_base: " << m_csBaseEndChecks
                         << ", jmp masks: " << m_jmpChecks << ", load masks: " << m_loadChecks
                         << ", errors: " << m_errors << "\n";
}

void TranslationEventChecker::error(S2EExecutionState *state, const std::string &message) {
    ++m_errors;
    getWarningsStream(state) << "ERROR: " << message << "\n";
}

} // namespace plugins
} // namespace s2e
