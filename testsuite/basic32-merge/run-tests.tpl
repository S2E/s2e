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

# There is one fork and one merge for each of the four inputs, and one more fork
# on the merged number.
check_count 5 "Forking state"
check_count 4 "Merged with state"
check_count 4 "Killed by merge"

# Both sides of the last fork must be possible and have the right number.
check_count 1 'message: "number is 0xd"'
check_count 1 'message: "other number"'
check_count 0 "FAILED"
