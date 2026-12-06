#!/bin/bash
# Builds one image from evenly spaced screenshots of a run, to see the guest's
# progress at a glance with the Read tool.
#
# Usage: montage.sh <screenshot dir> <output.png> [count]   (default 16)
# The screenshots are numbered N.png, one every 5 s.

DIR=$1
OUT=$2
COUNT=${3:-16}
files=($(ls "$DIR" | sed 's/\.png$//' | sort -n))
total=${#files[@]}
[ "$total" -eq 0 ] && { echo "no screenshots in $DIR" >&2; exit 1; }
step=$(( total > COUNT ? total / COUNT : 1 ))
sel=()
for ((i = 0; i < total; i += step)); do
    sel+=("$DIR/${files[$i]}.png")
done
# Always include the last screenshot, taken when QEMU exited.
sel+=("$DIR/${files[$((total - 1))]}.png")
# -label applies to the images that follow it.
montage -label '%f' "${sel[@]}" -tile 4x -geometry 320x240+2+2 "$OUT"
echo "$OUT: ${#sel[@]} of $total screenshots"
