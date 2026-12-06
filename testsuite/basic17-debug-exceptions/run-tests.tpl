#!/bin/bash

{% include 'common-run.sh.tpl' %}

s2e run -n {{ project_name }}

# errexit ignores a command that is inverted with "!", so this needs an explicit exit.
if grep -q "FAILED" $S2E_LAST/debug.txt; then
    exit 1
fi

# Three cases fork in KLEE while a breakpoint is armed, so the program ends in
# eight paths, and each one must pass all the cases (see main.c).
test "$(grep -c "All good" $S2E_LAST/debug.txt)" -eq 8
