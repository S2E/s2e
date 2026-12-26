#!/bin/bash

{% include 'common-run.sh.tpl' %}

s2e run -n {{ project_name }}

# errexit ignores a command that is inverted with "!", so this needs an explicit exit.
if grep -q "FAILED" $S2E_LAST/debug.txt; then
    exit 1
fi

grep -q "All good" $S2E_LAST/debug.txt

# KVM_GET_REGS concretizes r8. The reason must name it.
grep -q "reason: access to r8 register" $S2E_LAST/debug.txt
if grep -q "reason: access to cc_[a-z0-9]* register" $S2E_LAST/debug.txt; then
    exit 1
fi
