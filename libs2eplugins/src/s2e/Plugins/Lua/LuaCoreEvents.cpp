///
/// Copyright (C) 2015, Dependable Systems Laboratory, EPFL
/// Copyright (C) 2015, Cyberhaven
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

#include <s2e/ConfigFile.h>
#include <s2e/S2E.h>
#include <s2e/S2EExecutor.h>
#include <s2e/Utils.h>

#include "LuaCoreEvents.h"
#include "LuaInstrumentationState.h"
#include "LuaS2EExecutionState.h"

namespace s2e {
namespace plugins {

S2E_DEFINE_PLUGIN(LuaCoreEvents, "Exposes core events to lua scripts", "", "LuaBindings");

void LuaCoreEvents::initialize() {
    getInfoStream() << "Registering instrumentation for core signals\n";
    registerCoreSignals(getConfigKey());
}

std::string LuaCoreEvents::checkCoreSignal(const std::string &cfgname, const std::string &name) {
    ConfigFile *cfg = s2e()->getConfig();
    std::stringstream ss;
    ss << cfgname << "." << name;
    std::string ret = cfg->getString(ss.str());
    if (ret.length() > 0) {
        if (!cfg->isFunctionDefined(ret)) {
            getWarningsStream() << ret << " is not declared in the Lua script\n";
            exit(-1);
        }

        getDebugStream() << "Registering " << name << "(" << ret << ")\n";
    }
    return ret;
}

void LuaCoreEvents::registerCoreSignals(const std::string &cfgname) {
    m_onStateFork = checkCoreSignal(cfgname, "onStateFork");
    if (m_onStateFork.length() > 0) {
        // The other handlers must run first, because the Lua function skips the
        // remaining ones if it kills the state or yields.
        s2e()->getCorePlugin()->onStateFork.connect(sigc::mem_fun(*this, &LuaCoreEvents::onStateFork),
                                                    fsigc::signal_base::LOW_PRIORITY);
    }

    m_onStateForkDecide = checkCoreSignal(cfgname, "onStateForkDecide");
    if (m_onStateForkDecide.length() > 0) {
        s2e()->getCorePlugin()->onStateForkDecide.connect(sigc::mem_fun(*this, &LuaCoreEvents::onStateForkDecide));
    }

    m_onStateKill = checkCoreSignal(cfgname, "onStateKill");
    if (m_onStateKill.length() > 0) {
        s2e()->getCorePlugin()->onStateKill.connect(sigc::mem_fun(*this, &LuaCoreEvents::onStateKill));
    }

    m_onTimer = checkCoreSignal(cfgname, "onTimer");
    if (m_onTimer.length() > 0) {
        s2e()->getCorePlugin()->onTimer.connect(sigc::mem_fun(*this, &LuaCoreEvents::onTimer));
    }
}

/// Calls the Lua function after a fork with the state that forked.
void LuaCoreEvents::onStateFork(S2EExecutionState *state, const std::vector<S2EExecutionState *> &newStates,
                                const std::vector<klee::ref<klee::Expr>> &newConditions) {
    lua_State *L = s2e()->getConfig()->getState();
    LuaS2EExecutionState luaS2EState(state);

    lua_getglobal(L, m_onStateFork.c_str());
    Lunar<LuaS2EExecutionState>::push(L, &luaS2EState);

    callLuaFunction(L, 1, 0);
}

void LuaCoreEvents::onStateForkDecide(S2EExecutionState *state, const klee::ref<klee::Expr> &condition,
                                      bool &allowForking) {
    lua_State *L = s2e()->getConfig()->getState();
    LuaS2EExecutionState luaS2EState(state);
    LuaInstrumentationState luaInstrumentation;

    lua_getglobal(L, m_onStateForkDecide.c_str());
    Lunar<LuaS2EExecutionState>::push(L, &luaS2EState);
    Lunar<LuaInstrumentationState>::push(L, &luaInstrumentation);

    callLuaFunction(L, 2, 1);
    allowForking = lua_toboolean(L, -1) != 0;
    lua_pop(L, 1);

    if (!allowForking) {
        s2e()->getInfoStream() << "instrumentation prevented forking at pc=" << hexval(state->regs()->getPc()) << "\n";
    }
}

void LuaCoreEvents::onStateKill(S2EExecutionState *state) {
    lua_State *L = s2e()->getConfig()->getState();
    LuaS2EExecutionState luaS2EState(state);
    LuaInstrumentationState luaInstrumentation;

    lua_getglobal(L, m_onStateKill.c_str());
    Lunar<LuaS2EExecutionState>::push(L, &luaS2EState);
    Lunar<LuaInstrumentationState>::push(L, &luaInstrumentation);

    callLuaFunction(L, 2, 0);

    if (luaInstrumentation.exitCpuLoop()) {
        throw CpuExitException();
    }
}

/// Calls the Lua function with the current state. No translation block runs at that time.
void LuaCoreEvents::onTimer() {
    lua_State *L = s2e()->getConfig()->getState();
    LuaS2EExecutionState luaS2EState(g_s2e_state.get(), false);
    LuaInstrumentationState luaInstrumentation;

    lua_getglobal(L, m_onTimer.c_str());
    Lunar<LuaS2EExecutionState>::push(L, &luaS2EState);
    Lunar<LuaInstrumentationState>::push(L, &luaInstrumentation);

    callLuaFunction(L, 2, 0);

    if (luaInstrumentation.exitCpuLoop()) {
        throw CpuExitException();
    }
}

} // namespace plugins
} // namespace s2e
