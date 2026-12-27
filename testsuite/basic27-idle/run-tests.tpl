#!/bin/bash

{% include 'common-run.sh.tpl' %}

cd "$DIR_NAME"

# Prints the time in seconds at which the guest printed the given message. It is the
# first field of the log lines.
message_time() {
    grep "Message from guest.*: $1" $S2E_LAST/debug.txt | head -n 1 | cut -d ' ' -f 1
}

# Runs the test in single-path (true) or multi-path (false) mode.
run_idle() {
    local SINGLE_PATH="$1"
    local NB_STATES="$2"

    jq ".single_path = $SINGLE_PATH" project.json > project.json.tmp
    mv project.json.tmp project.json

    # User and system time of S2E
    local TIMEFORMAT="%R %U %S"
    { time s2e run -n {{ project_name }} 2>&3; } 3>&2 2> times.txt
    read -r WALL USR SYS <<< "$(tail -n 1 times.txt)"

    if grep -q "FAILED" $S2E_LAST/debug.txt; then
        exit 1
    fi

    if [ "$(grep -c "All good" $S2E_LAST/debug.txt)" -ne $NB_STATES ]; then
        exit 1
    fi

    # The program sleeps for 30 seconds. S2E uses the CPU all the time if the guest
    # does not halt. The background services of some guests keep running during the
    # first seconds, so this does not expect 30 idle seconds.
    if (( $(bc <<< "$WALL - $USR - $SYS < 10") )); then
        echo "The guest did not halt: elapsed=$WALL user=$USR system=$SYS"
        exit 1
    fi

    # The timer interrupt must wake up a halted state on time, also after S2E switched
    # to another state in the meantime.
    local START="$(message_time "Sleeper start")"
    local END="$(message_time "Sleeper end")"
    if [ $((END - START)) -gt 30 ]; then
        echo "The state slept for $((END - START)) seconds instead of 20"
        exit 1
    fi

    # The halted state must not block the other one.
    if [ "$SINGLE_PATH" = "false" ] && [ "$(message_time "Worker end")" -ge "$END" ]; then
        echo "The halted state blocked the other state"
        exit 1
    fi
}

run_idle true 1
run_idle false 2
