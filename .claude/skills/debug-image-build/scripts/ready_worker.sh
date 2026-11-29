#!/bin/bash
# Rebuilds one ready snapshot in a loop until a run fails or MAX_ITER runs pass.
#
# Usage: ready_worker.sh <target> [max_iter]
#   target: path relative to $S2EDIR/images, e.g. debian-12.5-i386/image.raw.s2e.ready
#
# Environment:
#   S2EDIR   the S2E environment (set by s2e_activate), required
#   ISODIR   the folder given to s2e image_build --iso-dir, required for
#            Windows images (make checks that the installation ISO exists)
#   TIMEOUT  limit for one run (default 90m)
#   GUI=1    show the QEMU window (default headless)
#
# Each run deletes only the .ready file, so make reruns only the snapshot step.
# Output goes to $S2EDIR/ready-loop: one PASS/FAIL line per run on stdout,
# libcpu: lines of every run in libcpu-diagnostics.log, and the make log plus
# serial logs and screenshots of a failed run in workers/<image>/.

TARGET=$1
MAX_ITER=${2:-10}
: "${S2EDIR:?source s2e_activate first}"
IMAGES=$S2EDIR/images
NAME=${TARGET%/image.raw.s2e.ready}
OUT=$S2EDIR/ready-loop
LOGDIR=$OUT/workers/${NAME//\//_}
TIMEOUT=${TIMEOUT:-90m}

# The variables that s2e image_build passes to make.
export S2E_INSTALL_ROOT=$S2EDIR/install
export S2E_LINUX_KERNELS_ROOT=${S2E_LINUX_KERNELS_ROOT:-$S2EDIR/source/s2e-linux-kernel}
export OUTDIR=$IMAGES
export QEMU_FTP_PORT=15468
export ISODIR=${ISODIR:-}
# Without this, make rebuilds the whole Windows install chain.
export DEBUG_INTERMEDIATE_RULES=1
if [ "$GUI" = 1 ]; then
    # Empty GRAPHICS removes -nographic, like s2e image_build -g.
    export GRAPHICS=
else
    unset GRAPHICS
fi

mkdir -p "$LOGDIR"
cd "$IMAGES" || exit 1

for i in $(seq 1 "$MAX_ITER"); do
    LOG=$LOGDIR/iter$i.log
    rm -f "$IMAGES/$TARGET"
    START=$(date +%s)
    timeout --foreground "$TIMEOUT" make -f "$S2EDIR/source/guest-images/Makefile" -r "$IMAGES/$TARGET" > "$LOG" 2>&1
    STATUS=$?
    ELAPSED=$(( $(date +%s) - START ))

    grep "^libcpu:" "$LOG" | sed "s|^|[$NAME iter $i] |" >> "$OUT/libcpu-diagnostics.log"

    if [ $STATUS -eq 0 ] && [ -f "$IMAGES/$TARGET" ]; then
        echo "[$(date)] PASS $NAME iter $i ${ELAPSED}s"
        rm -f "$LOG"
        continue
    fi

    echo "[$(date)] FAIL $NAME iter $i status $STATUS ${ELAPSED}s log $LOG"
    dst=$LOGDIR/failed-iter$i
    mkdir -p "$dst/screenshots"
    cp "$IMAGES/.tmp-output/$NAME/ready_serial.txt" "$dst/" 2>/dev/null
    cp "$IMAGES/$NAME/serial_ready.txt" "$dst/" 2>/dev/null
    # Screenshots are numbered every 5 s. Keep the last 60 (5 minutes).
    shots=$IMAGES/.tmp-output/$NAME/ready_screenshots
    ls "$shots" 2>/dev/null | sort -n | tail -60 | sed "s|^|$shots/|" | xargs -r cp -t "$dst/screenshots/"
    exit 1
done
echo "[$(date)] DONE $NAME $MAX_ITER iterations"
