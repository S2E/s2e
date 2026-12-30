if [ "$(uname)" = "Darwin" ]; then
    # The default objdump on macOS does not show the names of the functions that
    # ELF binaries call through the PLT
    objdump() {
        x86_64-linux-gnu-objdump "$@"
    }

    # Homebrew installs the GNU timeout command under this name
    timeout() {
        gtimeout "$@"
    }

    # S2E has its own Podman machine, named s2e
    podman() {
        command podman --connection s2e "$@"
    }
fi

# Runs a command in the container that s2e build uses for the guest tools. This allows
# running x86 Linux binaries on macOS.
run_in_container() {
    podman run --platform linux/amd64 --rm -v "$S2EDIR:$S2EDIR" -w "$(pwd)" s2e-build-env-tools "$@"
}

# Applies a sed expression to a file. The -i option of GNU sed and that of BSD sed
# are only compatible when they have a backup suffix.
sed_in_place() {
    local EXPRESSION="$1"
    local FILE="$2"
    sed -i.bak "$EXPRESSION" "$FILE"
    rm "$FILE.bak"
}

get_bitness() {
    local TARGET_NAME="$(basename $1)"
    if echo $TARGET_NAME | grep -q 32; then
        echo 32
    elif echo $TARGET_NAME | grep -q 64; then
        echo 64
    else
        echo "Invalid bitness encoded in $TARGET_NAME"
        exit 1
    fi
}

get_platform() {
    local TARGET_NAME="$(basename $1)"
    if echo $TARGET_NAME | grep -q windows; then
        echo windows
    elif echo $TARGET_NAME | grep -q linux; then
        echo linux
    else
        echo "Invalid platform encoded in $TARGET_NAME"
        exit 1
    fi
}

# This function takes the path to an executable file (ELF, PE), a function name in that
# executable, and returns the corresponding address.
get_func_addr() {
    local BINARY="$1"
    local FUNCTION_NAME="$2"
    local ADDR=""
    if echo $BINARY | grep -q ".exe"; then
        ADDR="$(objdump -S $BINARY  | grep "<_$FUNCTION_NAME>:" | head -n 1 | cut -d ' ' -f 1)"
        if [ "x$ADDR" = "x" ]; then
            ADDR="$(objdump -S $BINARY  | grep "<$FUNCTION_NAME>:" | head -n 1 | cut -d ' ' -f 1)"
        fi
    else
        ADDR="$(objdump -t $BINARY  | grep $FUNCTION_NAME | cut -d ' ' -f 1 | head -n 1)"
    fi

    if [ "x$ADDR" = "x" ]; then
        return
    fi
    echo 0x$ADDR
}
