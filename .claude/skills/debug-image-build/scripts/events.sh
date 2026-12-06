#!/bin/bash
# Prints one line per event worth acting on, for the Monitor tool:
# failed runs, double and triple faults reported by libcpu, and runs that take
# much longer than usual (a hang produces no FAIL line until the timeout).
#
# Usage: events.sh [linux_limit_s] [windows_limit_s]   (defaults 600 and 2700)

: "${S2EDIR:?source s2e_activate first}"
cd "$S2EDIR/ready-loop" || exit 1
touch workers.log libcpu-diagnostics.log
LINUX_LIMIT=${1:-600}
WINDOWS_LIMIT=${2:-2700}

tail -n0 -F workers.log | grep --line-buffered -E "FAIL|DONE" &
tail -n0 -F libcpu-diagnostics.log | grep --line-buffered -E "libcpu: (double|triple) fault" &

# The make log of a run is created when the run starts and only gets a few
# lines at QEMU startup, so its age is the duration of the run.
declare -A seen
while true; do
    now=$(date +%s)
    for f in workers/*/iter*.log; do
        [ -f "$f" ] || continue
        case "$f" in
            workers/windows*) lim=$WINDOWS_LIMIT ;;
            *) lim=$LINUX_LIMIT ;;
        esac
        age=$(( now - $(stat -c %Y "$f") ))
        if [ $age -gt "$lim" ] && [ -z "${seen[$f]}" ]; then
            seen[$f]=1
            echo "STALL $f running for $((age / 60)) min"
        fi
    done
    sleep 60
done
