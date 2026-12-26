#!/bin/bash

{% include 'common-run.sh.tpl' %}

s2e run -n {{ project_name }}

# errexit ignores a command that is inverted with "!", so this needs an explicit exit.
if grep -q "FAILED\|FlagsReader: ERROR" $S2E_LAST/debug.txt; then
    exit 1
fi

grep -q "All good" $S2E_LAST/debug.txt
