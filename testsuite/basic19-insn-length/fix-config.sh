#!/bin/sh

set -e

echo "Patching s2e-config.lua..."

# The guest kernel module reports the SIGSEGV of the #GP and of the page fault as
# a fault of the process. The test expects these signals, so the state must keep
# running.
cat << EOT >> "$PROJECT_DIR/s2e-config.lua"

pluginsConfig.LinuxMonitor.terminateOnSegfault = false
EOT
