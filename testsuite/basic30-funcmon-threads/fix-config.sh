#!/bin/bash
# Copyright (c) 2026, Vitaly Chipounov
#
# Permission is hereby granted, free of charge, to any person obtaining a copy
# of this software and associated documentation files (the "Software"), to deal
# in the Software without restriction, including without limitation the rights
# to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
# copies of the Software, and to permit persons to whom the Software is
# furnished to do so, subject to the following conditions:
#
# The above copyright notice and this permission notice shall be included in all
# copies or substantial portions of the Software.
#
# THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
# IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
# FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
# AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
# LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
# OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
# SOFTWARE.

set -e

echo "Patching s2e-config.lua..."

. ${TESTSUITE_ROOT}/helpers.sh

cat << EOC >> $PROJECT_DIR/s2e-config.lua

add_plugin("FunctionMonitor")
add_plugin("LuaFunctionInstrumentation")

pluginsConfig.LuaFunctionInstrumentation = {
    instrumentation = {
    }
}
EOC

for f in func_a_exits func_c_returns; do
    ADDR=$(get_func_addr $TARGET $f)
    if [ "x$ADDR" = "x" ]; then
        echo "Could not get address for $f"
        exit 1
    fi

cat << EOC >> $PROJECT_DIR/s2e-config.lua

pluginsConfig.LuaFunctionInstrumentation.instrumentation["$f"] = {
    module_name = "$(basename $TARGET)",
    name = "$f",
    pc = $ADDR,
    param_count = 0,
    fork = false,
    convention = "cdecl",
}

function $f(state, instrumentation_state, is_call)
    if is_call then
        g_s2e:debug("called $f")
    else
        g_s2e:debug("returned from $f")
    end
end
EOC
done
