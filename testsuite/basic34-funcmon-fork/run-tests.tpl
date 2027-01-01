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

# Both functions fork in the initial state. The child of the first fork also calls the
# second function, which does not fork again, because KeyValueStore remembers the fork.
check_count 2 "Forking state"
check_count 2 "onStateFork was called"

check_count 1 "func_a called in the parent"
check_count 1 "func_a called in the child"
check_count 2 "func_a runs"
check_count 2 "func_a returned"

check_count 2 "func_b called in the parent"
check_count 1 "func_b called in the child"
check_count 3 "func_b runs"
check_count 3 "func_b returned"

check_count 3 'message: "done"'
