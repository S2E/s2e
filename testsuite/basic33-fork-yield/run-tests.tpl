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

# One fork is for the branch and three are for the four entries of the table.
check_count 4 "Forking state"
check_count 4 "Yielding state"

# Each path must end, and must have the value that belongs to its index.
check_count 1 'message: "index too large"'
check_count 4 'message: "right value"'
check_count 0 "FAILED"
