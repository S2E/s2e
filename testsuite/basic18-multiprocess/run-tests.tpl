#!/bin/bash

{% include 'common-run.sh.tpl' %}

s2e run -c 4 -n {{ project_name }}

# With more than one process, each S2E process writes to its own numbered
# subdirectory of s2e-last, the first process included. Processes that run out
# of paths exit and new ones take their place, so there are usually more than
# 4 subdirectories. Each new process logs the slot it took, from 0 to 3.
cat $S2E_LAST/[0-9]*/debug.txt > $S2E_LAST/all-debug.txt

echo === Checking that 4 processes ran at the same time
MAX_SLOT=$(grep -o "Started new node id=[0-9]* index=[0-9]*" $S2E_LAST/all-debug.txt | sed 's/.*index=//' | sort -n | tail -1)
if [ "$MAX_SLOT" != 3 ]; then
    echo "Expected a process in slot 3, the highest slot was ${MAX_SLOT:-none}"
    exit 1
fi

echo === Checking that the processes forked 256 paths in total
grep -q "Byte 0 is non-zero" $S2E_LAST/all-debug.txt
grep -q "Byte 0 is zero" $S2E_LAST/all-debug.txt
grep -q "Byte 7 is non-zero" $S2E_LAST/all-debug.txt
grep -q "Byte 7 is zero" $S2E_LAST/all-debug.txt

PATH_COUNT=$(grep -c "Byte 7 is" $S2E_LAST/all-debug.txt)
if [ "$PATH_COUNT" -ne 256 ]; then
    echo "Expected 256 paths, got $PATH_COUNT"
    exit 1
fi

check_coverage {{project_name}} 60

s2e forkprofile {{ project_name }} > $S2E_LAST/forkprofile.txt
grep -q -i main.c $S2E_LAST/forkprofile.txt
