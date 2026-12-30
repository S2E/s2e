#!/bin/bash

{% include 'common-run.sh.tpl' %}

s2e run -n {{ project_name }} &
S2E_PID=$!
trap "rc=\$?; kill $S2E_PID 2>/dev/null || true; wait $S2E_PID 2>/dev/null || true; (exit \$rc); on_exit" EXIT

wait_s2e

TARGET="$(jq  -r '.target.files[0]' $DIR_NAME/project.json)"

CUR_DIR="$(pwd)"

# The PoV must set the PC and GP register to these values
BITS="$(get_bitness $TARGET)"
PLATFORM="$(get_platform $TARGET)"

if [ "$BITS" = "32" ]; then
    EXPECTED_PC="0x44556677"
    EXPECTED_GP="0xccddeeff"
    EXPECTED_SHELLCODE_REGS="eax ebx ecx edx esi edi esp ebp"
    if [ "$PLATFORM" = "linux" ]; then
        EXPECTED_GENERIC_REGS="ebp"
    elif [ "$PLATFORM" = "windows" ]; then
        EXPECTED_GENERIC_REGS="ebp"
    else
        echo Invalid platform
        exit 1
    fi
else
    EXPECTED_PC="0x0011223344556677"
    EXPECTED_GP="0x8899aabbccddeeff"
    EXPECTED_SHELLCODE_REGS="rax rbx rcx rdx rsi rdi rsp rbp"
    EXPECTED_GENERIC_REGS="rbp"
fi

# Run in GDB the target binary using the generated test case PoV as input.
# GDB will catch the segfault and dump registers.
dump_linux_regs() {
    local TARGET="$1"
    local RECIPE="$2"

    if [ "$(uname)" != "Darwin" ]; then
        gdb -batch -ex "r" -ex "info registers" --args $TARGET $RECIPE
        return
    fi

    # The container runs x86 binaries with QEMU's user mode emulation, which does not
    # support ptrace. Use the gdb server of QEMU instead.
    run_in_container bash -c '
        QEMU_GDB=/tmp/gdb.sock "$1" "$2" &
        timeout 30 sh -c "until [ -S /tmp/gdb.sock ]; do sleep 0.1; done" || exit 1
        gdb -batch -ex "target remote /tmp/gdb.sock" -ex "c" -ex "info registers" "$1"
    ' bash $TARGET $RECIPE
}

check_linux_pov() {
    local TARGET="$1"
    local RECIPE="$2"
    local EXPECTED_PC="$3"
    local EXPECTED_GP="$4"
    local EXPECTED_REG_NAME="$5"

    local REG_DUMP="$(dump_linux_regs $TARGET $RECIPE)"

    echo "$REG_DUMP" | grep eip | grep -q $EXPECTED_PC
    echo "$REG_DUMP" | grep $EXPECTED_REG_NAME | grep -q $EXPECTED_GP
}

# Run the target binary in Wine using the generated test case PoV as input.
# Dump registers when it crashes.
dump_windows_regs() {
    local TARGET="$1"
    local RECIPE="$2"

    if [ "$(uname)" != "Darwin" ]; then
        echo -e 'c\nkill\nq' | DISPLAY="" winedbg $TARGET $RECIPE
        return
    fi

    # winedbg needs ptrace, which is not available in the container. Get the registers from
    # the exception log of Wine instead, and print them in the same way as winedbg.
    run_in_container bash -c '
        export DISPLAY= WINEARCH=win32 WINEDEBUG=-all WINEDLLOVERRIDES="winedbg.exe=d"
        wineboot -i >/dev/null 2>&1
        WINEDEBUG=-all,+seh timeout 60 wine "$1" "$2" 2>&1
    ' bash $TARGET $RECIPE | grep "seh:dispatch_exception" | head -n 3 | tr " " "\n" \
        | sed -n -e "s/^ip=/EIP:/p" -e "s/^eax=/EAX:/p" -e "s/^ebx=/EBX:/p" -e "s/^ecx=/ECX:/p" \
                 -e "s/^edx=/EDX:/p" -e "s/^esi=/ESI:/p" -e "s/^edi=/EDI:/p" -e "s/^ebp=/EBP:/p"
}

check_windows_pov() {
    local TARGET="$1"
    local RECIPE="$2"
    local EXPECTED_PC="$3"
    local EXPECTED_GP="$4"
    local EXPECTED_REG_NAME="$5"

    if [ "$EXPECTED_REG_NAME" = "esp" ]; then
        # winedbg doesn't work properly if esp gets corrupted, so just ignore this this
        return
    fi

    local REG_DUMP="$(dump_windows_regs $TARGET $RECIPE)"

    echo "$REG_DUMP" | grep EIP | grep -q $(echo $EXPECTED_PC | cut -d 'x' -f 2)

    local EXPECTED_REG_NAME_UP=$(echo $EXPECTED_REG_NAME | tr '[:lower:]' '[:upper:]')
    echo "$REG_DUMP" | grep $EXPECTED_REG_NAME_UP | grep -q $(echo $EXPECTED_GP | cut -d 'x' -f 2)
}

# Check that the POV actually reproduces the vulnerability
check_pov() {
    local TARGET="$1"
    local RECIPE="$2"
    local EXPECTED_PC="$3"
    local EXPECTED_GP="$4"
    local EXPECTED_REG_NAME="$5"

    if [ "x$PLATFORM" = "xlinux" ]; then
        check_linux_pov $TARGET $RECIPE $EXPECTED_PC $EXPECTED_GP $EXPECTED_REG_NAME
    elif [ "x$PLATFORM" = "xwindows" ]; then
        # XXX: winedbg doesn't work properly on 64-bit binaries, the debugger hangs
        # when there is a crash and the stack is messed up. We should replay these POVs
        # inside a Windows guest instead.
        if [ "$BITS" = "32" ]; then
            check_windows_pov $TARGET $RECIPE $EXPECTED_PC $EXPECTED_GP $EXPECTED_REG_NAME
        fi
    else
        echo "Unsupported platform"
        exit 1
    fi
}

# Validates that the expected files have been generated
check_expected_povs() {
    local RECIPES="$1"

    for REG in $EXPECTED_SHELLCODE_REGS; do
        if ! echo $RECIPES | grep -q "generic_shellcode_$REG"; then
            echo Did not find recipe "generic_shellcode_$REG"
            return 1
        fi
    done

    for REG in $EXPECTED_GENERIC_REGS; do
        if ! echo $RECIPES | grep -q "generic_reg_$REG"; then
            echo Did not find recipe "generic_reg_$REG"
            return 1
        fi
    done

    return 0
}

# Periodically check for expected POVs while S2E is running.
# If all expected POVs are found, stop S2E early.
while kill -0 $S2E_PID 2>/dev/null; do
    RECIPES=$S2E_LAST/*input_0-recipe-type1_*
    if check_expected_povs "$RECIPES" >/dev/null 2>&1; then
        echo "All expected POVs found, stopping S2E"
        kill $S2E_PID 2>/dev/null
        wait $S2E_PID 2>/dev/null || true
        break
    fi

    sleep 2
done

# Wait for S2E to finish if it exited on its own
wait $S2E_PID 2>/dev/null || true

RECIPES=$S2E_LAST/*input_0-recipe-type1_*

check_expected_povs "$RECIPES" || exit 1

for RECIPE in $RECIPES; do
    echo Checking $RECIPE
    RECIPE_NAME="$(basename $RECIPE)"

    # Extract the desired register name from the test case file name
    EXPECTED_REG_NAME="$(echo $RECIPE_NAME | cut -d '_' -f 8 | cut -d '.' -f 1)"

    check_pov $TARGET $RECIPE $EXPECTED_PC $EXPECTED_GP $EXPECTED_REG_NAME
done
