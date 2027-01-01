#!/bin/bash

{% include 'common-run.sh.tpl' %}

s2e run -n {{ project_name }}

# Checks how many times the given text appears in the log.
check_count() {
    if [ "$(grep -c "$2" $S2E_LAST/debug.txt)" -ne "$1" ]; then
        echo "Expected $1 times: $2"
        exit 1
    fi
}

# Lua allows at most 200 nested calls from C++. The test yields more often than that,
# to check that a yield also ends the call to the script.
check_count 300 "Yielding state"
check_count 0 "FAILED"
check_count 1 'message: "done"'
