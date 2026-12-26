#!/bin/bash

{% include 'common-run.sh.tpl' %}

s2e run -n {{ project_name }}

# errexit ignores a command that is inverted with "!", so this needs an explicit exit.
if grep -q "FAILED\|TranslationEventChecker: ERROR" $S2E_LAST/debug.txt; then
    exit 1
fi

grep -q "All good" $S2E_LAST/debug.txt

echo === Checking that each check ran
SUMMARY=$(grep "TranslationEventChecker: instruction ends" $S2E_LAST/debug.txt | tail -n 1)
echo "$SUMMARY"
echo "$SUMMARY" | grep -q "with a nonzero cs_base: [1-9]"
echo "$SUMMARY" | grep -q "jmp masks: [1-9]"
echo "$SUMMARY" | grep -q "load masks: [1-9]"
echo "$SUMMARY" | grep -q "errors: 0$"
