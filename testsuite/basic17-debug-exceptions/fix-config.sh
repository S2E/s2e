#!/bin/sh

set -e

. ${TESTSUITE_ROOT}/helpers.sh

echo "Patching s2e-config.lua..."

PROJECT_NAME="$(basename $PROJECT_DIR)"

# The io sync case reads an I/O port with ioperm(), which needs root, so the
# target runs with sudo. s2e.so is not preloaded, the test does not use it.
if echo $PROJECT_NAME | grep -q linux; then
sed_in_place 's|LD_PRELOAD="${S2E_SO}" "${TARGET}"|sudo "${TARGET}"|' "$PROJECT_DIR/bootstrap.sh"
grep -q 'sudo "${TARGET}"' "$PROJECT_DIR/bootstrap.sh"
fi

# The guest kernel module reports the SIGTRAP of a data breakpoint, and the SIGILL
# of an icebp that the processor does not support, as a fault of the process. The
# test expects these signals, so the state must keep running. The Windows targets
# handle their exceptions themselves.
if echo $PROJECT_NAME | grep -q linux; then
cat << EOT >> "$PROJECT_DIR/s2e-config.lua"

pluginsConfig.LinuxMonitor.terminateOnSegfault = false
pluginsConfig.LinuxMonitor.terminateOnTrap = false
EOT
fi
