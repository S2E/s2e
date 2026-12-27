#!/bin/bash

{% include 'common-run.sh.tpl' %}

s2e run -n {{ project_name }}

# errexit ignores a command that is inverted with "!", so this needs an explicit exit.
if grep -q "FAILED" $S2E_LAST/debug.txt; then
    exit 1
fi

# Both sides of the fork must finish.
if [ "$(grep -c "All good" $S2E_LAST/debug.txt)" -ne 2 ]; then
    exit 1
fi
