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
/// A plugin that checks the translation events for the testsuite.

#ifndef S2E_PLUGINS_TRANSLATION_EVENT_CHECKER_H
#define S2E_PLUGINS_TRANSLATION_EVENT_CHECKER_H

#include <s2e/CorePlugin.h>
#include <s2e/Plugin.h>
#include <s2e/S2EExecutionState.h>

namespace s2e {
namespace plugins {

class ProcessExecutionDetector;

/// Checks the translation events of the instructions of the processes that
/// ProcessExecutionDetector tracks, for the testsuite. Each failed check prints
/// a warning that starts with "ERROR", and each state that ends prints the
/// number of checks and errors.
///
/// The check that the instruction end handler runs once keeps the last
/// instruction start in the plugin, so it works only for a program that runs in
/// one state.
class TranslationEventChecker : public Plugin {
    S2E_PLUGIN

    ProcessExecutionDetector *m_detector;

    sigc::connection m_insnStartConnection;
    sigc::connection m_insnEndConnection;
    sigc::connection m_regAccessConnection;

    /// The pc of the last instruction whose start handler ran.
    uint64_t m_lastStartPc = 0;

    /// Set when the end handler ran for the instruction at m_lastStartPc.
    bool m_lastEnded = true;

    uint64_t m_endChecks = 0;
    uint64_t m_csBaseEndChecks = 0;
    uint64_t m_jmpChecks = 0;
    uint64_t m_loadChecks = 0;
    uint64_t m_errors = 0;

public:
    TranslationEventChecker(S2E *s2e) : Plugin(s2e) {
    }

    void initialize();

private:
    void disconnect();

    void onTranslateBlockStart(ExecutionSignal *signal, S2EExecutionState *state, TranslationBlock *tb, uint64_t pc);
    void onTranslateBlockComplete(S2EExecutionState *state, TranslationBlock *tb, uint64_t pc);

    void onTranslateInstructionStart(ExecutionSignal *signal, S2EExecutionState *state, TranslationBlock *tb,
                                     uint64_t pc);
    void onTranslateInstructionEnd(ExecutionSignal *signal, S2EExecutionState *state, TranslationBlock *tb,
                                   uint64_t pc);
    void onTranslateRegisterAccess(ExecutionSignal *signal, S2EExecutionState *state, TranslationBlock *tb, uint64_t pc,
                                   uint64_t rmask, uint64_t wmask, bool accessesMemory);

    void onInstructionStart(S2EExecutionState *state, uint64_t pc, uint64_t eip);
    void onInstructionEnd(S2EExecutionState *state, uint64_t pc, uint64_t eip, bool nonzeroCsBase);

    void onStateKill(S2EExecutionState *state);

    void error(S2EExecutionState *state, const std::string &message);
};

} // namespace plugins
} // namespace s2e

#endif
