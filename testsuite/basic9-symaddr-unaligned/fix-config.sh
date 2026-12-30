#!/bin/sh
set -e

. ${TESTSUITE_ROOT}/helpers.sh

echo "Patching s2e-config.lua..."

PROJECT_NAME="$(basename $PROJECT_DIR)"

sed_in_place 's/kleeArgs = {/kleeArgs = { "--fork-on-symbolic-address=false"/g' "$PROJECT_DIR/s2e-config.lua"

