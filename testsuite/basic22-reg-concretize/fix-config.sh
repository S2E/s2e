#!/bin/sh

set -e

. ${TESTSUITE_ROOT}/helpers.sh

# The program reads an I/O port with ioperm(), which needs root, so the target
# runs with sudo. s2e.so is not preloaded, the test does not use it.
sed_in_place 's|LD_PRELOAD="${S2E_SO}" "${TARGET}"|sudo "${TARGET}"|' "$PROJECT_DIR/bootstrap.sh"
grep -q 'sudo "${TARGET}"' "$PROJECT_DIR/bootstrap.sh"
