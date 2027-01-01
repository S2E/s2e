#!/bin/sh

set -e

echo "Patching s2e-config.lua..."

. ${TESTSUITE_ROOT}/helpers.sh

ADDR_A=$(get_func_addr $TARGET func_a_concrete)
ADDR_B=$(get_func_addr $TARGET func_b_symbolic)

cat << EOT >> "$PROJECT_DIR/s2e-config.lua"

add_plugin("FunctionMonitor")
add_plugin("LuaFunctionInstrumentation")

pluginsConfig.LuaFunctionInstrumentation = {
    instrumentation = {
        func_a_concrete = {
            module_name = "$(basename $TARGET)",
            name = "func_a_concrete",
            pc = $ADDR_A,
            param_count = 0,
            fork = true,
            convention = "cdecl",
        },
        func_b_symbolic = {
            module_name = "$(basename $TARGET)",
            name = "func_b_symbolic",
            pc = $ADDR_B,
            param_count = 0,
            fork = true,
            convention = "cdecl",
        },
    }
}

function log_event(name, instrumentation_state, is_call)
    if not is_call then
        g_s2e:debug(name .. " returned")
    elseif instrumentation_state:isChild() then
        g_s2e:debug(name .. " called in the child")
    else
        g_s2e:debug(name .. " called in the parent")
    end
end

function func_a_concrete(state, instrumentation_state, is_call)
    log_event("func_a", instrumentation_state, is_call)
end

function func_b_symbolic(state, instrumentation_state, is_call)
    log_event("func_b", instrumentation_state, is_call)
end

pluginsConfig.LuaCoreEvents = {
    onStateFork = "count_fork",
}

function count_fork(state)
    g_s2e:debug("onStateFork was called")
end
EOT
