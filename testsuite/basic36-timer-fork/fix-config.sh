#!/bin/sh

set -e

echo "Patching s2e-config.lua..."

. ${TESTSUITE_ROOT}/helpers.sh

ADDR=$(get_func_addr $TARGET func_a_counts)

cat << EOT >> "$PROJECT_DIR/s2e-config.lua"

add_plugin("FunctionMonitor")
add_plugin("LuaFunctionInstrumentation")

pluginsConfig.LuaFunctionInstrumentation = {
    instrumentation = {
        func_a_counts = {
            module_name = "$(basename $TARGET)",
            name = "func_a_counts",
            pc = $ADDR,
            param_count = 0,
            fork = false,
            convention = "cdecl",
        }
    }
}

pluginsConfig.LuaCoreEvents = {
    onTimer = "on_timer",
}

-- All the states share these variables.
program_runs = false
ticks = 0

function func_a_counts(state, instrumentation_state, is_call)
    program_runs = true

    -- The program ends when a call is skipped.
    if is_call and ticks >= 4 then
        instrumentation_state:skipFunction(true)
    end
end

function on_timer(state, instrumentation_state)
    if not program_runs then
        return
    end

    ticks = ticks + 1

    if ticks <= 2 then
        if not state:fork() then
            g_s2e:debug("FAILED: could not fork")
        end
    elseif ticks == 3 then
        state:yield()
        g_s2e:debug("FAILED: the script continued after the yield")
    elseif ticks == 4 then
        state:kill(0, "killed by the timer")
        g_s2e:debug("FAILED: the script continued after the kill")
    end
end
EOT
