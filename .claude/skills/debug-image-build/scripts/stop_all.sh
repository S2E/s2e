#!/bin/bash
# Stops the workers and the QEMU processes of the current user, by PID.
#
# It never matches by process name across users: other QEMU instances on the
# host (e.g., libvirt VMs, whose name is also truncated to "qemu-system-x86")
# run as other users and must not be touched. It never uses pkill -f with a
# plain pattern either, which would also match the shell running this script.

W=$(pgrep -u "$(id -u)" -f "[r]eady_worker.sh")
[ -n "$W" ] && kill $W
sleep 2
for _ in 1 2 3; do
    Q=$(ps -u "$(id -u)" -o pid=,comm= | awk '$2 ~ /^qemu-system/ {print $1}')
    [ -z "$Q" ] && break
    kill $Q
    sleep 3
done
echo "workers left: $(pgrep -u "$(id -u)" -fc '[r]eady_worker.sh')," \
     "qemu left: $(ps -u "$(id -u)" -o comm= | grep -c '^qemu-system')"
