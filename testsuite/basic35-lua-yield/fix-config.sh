#!/bin/sh

set -e

echo "Patching s2e-config.lua..."

. ${TESTSUITE_ROOT}/helpers.sh

ADDR=$(get_func_addr $TARGET func_a_yields)

cat << EOT >> "$PROJECT_DIR/s2e-config.lua"

add_plugin("FunctionMonitor")
add_plugin("LuaFunctionInstrumentation")

pluginsConfig.LuaFunctionInstrumentation = {
    instrumentation = {
        func_a_yields = {
            module_name = "$(basename $TARGET)",
            name = "func_a_yields",
            pc = $ADDR,
            param_count = 0,
            fork = false,
            convention = "cdecl",
        }
    }
}

function func_a_yields(state, instrumentation_state, is_call)
    if is_call then
        state:yield()
        g_s2e:debug("FAILED: the script continued after the yield")
    end
end
EOT
