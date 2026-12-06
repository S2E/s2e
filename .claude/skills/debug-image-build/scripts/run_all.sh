#!/bin/bash
# Starts one ready_worker.sh per image and waits for all of them.
#
# Usage: run_all.sh [target...]
#   With no argument, the targets are all the image.raw.s2e.ready files that
#   exist under $S2EDIR/images (run it while the snapshots are still there).
#   The list is saved to $S2EDIR/ready-loop/targets.txt and reused when no
#   snapshot exists anymore.
#
#   MAX_ITER   number of passing runs after which each worker stops (default 10)
#
# The script deletes the .ready file of each target, so that make rebuilds the
# snapshot, and then dry-runs each target with make -n. A target whose dry run
# runs more than one QEMU command would rebuild earlier install steps, so the
# script stops instead.

: "${S2EDIR:?source s2e_activate first}"
HERE=$(cd "$(dirname "$0")" && pwd)
OUT=$S2EDIR/ready-loop
mkdir -p "$OUT"

if [ $# -gt 0 ]; then
    printf "%s\n" "$@" > "$OUT/targets.txt"
elif find "$S2EDIR/images/" -name image.raw.s2e.ready | grep -q .; then
    find "$S2EDIR/images/" -name image.raw.s2e.ready -printf "%P\n" | sort > "$OUT/targets.txt"
elif [ ! -s "$OUT/targets.txt" ]; then
    echo "No .ready snapshot and no $OUT/targets.txt: pass the targets explicitly." >&2
    exit 1
fi

# Same variables as ready_worker.sh.
export S2E_INSTALL_ROOT=$S2EDIR/install OUTDIR=$S2EDIR/images DEBUG_INTERMEDIATE_RULES=1
export S2E_LINUX_KERNELS_ROOT=${S2E_LINUX_KERNELS_ROOT:-$S2EDIR/source/s2e-linux-kernel}
export QEMU_FTP_PORT=15468 ISODIR=${ISODIR:-}

# Only .ready files are deleted. The earlier steps take hours to rebuild.
while read -r t; do
    case "$t" in
        *image.raw.s2e.ready) rm -f -- "$S2EDIR/images/$t" ;;
        *)
            echo "$t is not a .ready target. Not starting." >&2
            exit 1
            ;;
    esac
done < "$OUT/targets.txt"

while read -r t; do
    n=$(cd "$S2EDIR/images" && make -f "$S2EDIR/source/guest-images/Makefile" -r -n "$S2EDIR/images/$t" 2>&1 | grep -c qemu-system)
    if [ "$n" != 1 ]; then
        echo "Dry run of $t runs $n QEMU commands, expected 1. Not starting." >&2
        echo "Windows images need ISODIR set to the folder given to --iso-dir." >&2
        exit 1
    fi
done < "$OUT/targets.txt"

echo "Starting $(wc -l < "$OUT/targets.txt") workers. Results: $OUT/workers.log"
while read -r t; do
    "$HERE/ready_worker.sh" "$t" "${MAX_ITER:-10}" &
done < "$OUT/targets.txt" >> "$OUT/workers.log" 2>&1
wait
