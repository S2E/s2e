#!/bin/sh

set -e

echo "Patching s2e-config.lua..."

. ${TESTSUITE_ROOT}/helpers.sh

ADDR=$(get_func_addr $TARGET func_a_forks)

cat << EOT >> "$PROJECT_DIR/s2e-config.lua"

add_plugin("FunctionMonitor")
add_plugin("LuaFunctionInstrumentation")

pluginsConfig.LuaFunctionInstrumentation = {
    instrumentation = {
        func_a_forks = {
            module_name = "$(basename $TARGET)",
            name = "func_a_forks",
            pc = $ADDR,
            param_count = 0,
            fork = true,
            convention = "cdecl",
        }
    }
}

function func_a_forks(state, instrumentation_state, is_call)
end

pluginsConfig.LuaCoreEvents = {
    onStateFork = "count_fork",
}

function count_fork(state)
    g_s2e:debug("onStateFork was called")
end
EOT
