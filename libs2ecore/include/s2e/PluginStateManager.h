///
/// Copyright (C) 2015-2016, Cyberhaven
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

#ifndef __S2E_PLUGIN_STATE_MANAGER_H__

#define __S2E_PLUGIN_STATE_MANAGER_H__

#include <cassert>
#include <memory>
#include <vector>

#include <s2e/Plugin.h>
#include "InitialStateTag.h"

namespace s2e {

typedef PluginState *(*PluginStateFactory)(Plugin *p);

/// Holds the state that each plugin keeps for one execution path. Handlers that run
/// for each translation block or instruction look up their state here, so the lookup
/// is an array access.
class PluginStateManager {
private:
    /// Indexed by Plugin::getStateIndex(). The entry of a plugin is null until the
    /// plugin requests its state for the first time.
    std::vector<std::unique_ptr<PluginState>> m_states;

    PluginState *create(Plugin *plugin, PluginStateFactory factory) {
        // The factory may request the state of other plugins, so call it first.
        std::unique_ptr<PluginState> state(factory(plugin));
        assert(state);

        auto index = plugin->getStateIndex();
        if (index >= m_states.size()) {
            m_states.resize(index + 1);
        }
        m_states[index] = std::move(state);
        return m_states[index].get();
    }

public:
    explicit PluginStateManager(InitialStateTag) {
    }

    PluginStateManager(const PluginStateManager &other) {
        m_states.reserve(other.m_states.size());
        for (const auto &state : other.m_states) {
            m_states.emplace_back(state ? state->clone() : nullptr);
        }
    }

    PluginState *getPluginState(Plugin *plugin, PluginStateFactory factory) {
        auto index = plugin->getStateIndex();
        if (index < m_states.size() && m_states[index]) [[likely]] {
            return m_states[index].get();
        }
        return create(plugin, factory);
    }

    /// Returns the state of the plugin, or null if there is none yet. T must be the
    /// type of the state of the plugin or one of its base classes.
    template <typename T> T *getPluginState(const Plugin *plugin) const {
        auto index = plugin->getStateIndex();
        if (index >= m_states.size()) {
            return nullptr;
        }
        assert(!m_states[index] || dynamic_cast<T *>(m_states[index].get()));
        return static_cast<T *>(m_states[index].get());
    }
};

} // namespace s2e

#endif
