#!/bin/sh
set -e

. ${TESTSUITE_ROOT}/helpers.sh

sed_in_place 's/S2E_SYM_ARGS=""/S2E_SYM_ARGS="1"/g' "$PROJECT_DIR/bootstrap.sh"
