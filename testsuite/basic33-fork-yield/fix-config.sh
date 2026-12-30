#!/bin/sh

set -e

echo "Patching s2e-config.lua..."

cat << EOT >> "$PROJECT_DIR/s2e-config.lua"

pluginsConfig.LuaCoreEvents = {
    onStateFork = "yield_on_fork",
}

function yield_on_fork(state)
    state:yield()
end
EOT
