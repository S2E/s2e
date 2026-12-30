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

check_count 1 "Forking state"
check_count 1 "onStateFork was called"

# Both states run the function.
check_count 2 "func_a runs"
check_count 2 'message: "done"'
