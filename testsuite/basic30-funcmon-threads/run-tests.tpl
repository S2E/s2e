#!/bin/bash

{% include 'common-run.sh.tpl' %}

s2e run -n {{ project_name }}

if grep -q "FAILED" $S2E_LAST/debug.txt; then
    exit 1
fi

grep -q "All good" $S2E_LAST/debug.txt

OUT="$(grep -E "\] (called|returned from) func_" $S2E_LAST/debug.txt | cut -d ']' -f 2)"

set +e
IFS='' read -r -d '' EXPECTED <<EOX
 called func_a_exits
 called func_c_returns
 returned from func_c_returns
EOX
set -e

if [ "${OUT%$'\n'}" != "${EXPECTED%$'\n'}" ]; then
    echo "Incorrect output:"
    echo "$OUT"
    echo "Expected:"
    echo "$EXPECTED"
    exit 1
fi
