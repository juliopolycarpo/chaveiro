#!/usr/bin/env bash
# Experiment of #168, option C: after the job's own build, which unit directories of the
# restored cache did Cargo use (it touches invoked.timestamp of every unit it considers, fresh
# or not) and which stayed as they were restored.
# `exp168-cache-live.sh <profile directory under target> <marker file made before the build>`
set -uo pipefail

profile="$1"
marker="$2"
build="target/$profile/build"

echo "exp168 --- sample unit layout"
find target -name invoked.timestamp 2> /dev/null | head -3 | sed 's/^/exp168 sample /'

live_kib=0
stale_kib=0
live_units=0
stale_units=0
stale_list=$(mktemp)
for unit in "$build"/*/*/; do
  unit=${unit%/}
  kib=$(du -sk "$unit" | awk '{print $1}')
  if [[ -n $(find "$unit" -name invoked.timestamp -newer "$marker" -print -quit 2> /dev/null) ]]; then
    live_kib=$((live_kib + kib))
    live_units=$((live_units + 1))
  else
    stale_kib=$((stale_kib + kib))
    stale_units=$((stale_units + 1))
    echo "$kib $unit" >> "$stale_list"
  fi
done
echo "exp168 live-units=$live_units live-kib=$live_kib stale-units=$stale_units stale-kib=$stale_kib"
echo "exp168 --- the 15 largest units the build did not use, KiB"
sort -n -r "$stale_list" | head -15 | sed 's/^/exp168 stale /'
echo "exp168 --- stale units by crate name, KiB"
awk '{n = split($2, p, "/"); c[p[n - 1]] += $1; k[p[n - 1]]++} END {for (x in c) printf "%d exp168 stale-crate=%s units=%d kib=%d\n", c[x], x, k[x], c[x]}' "$stale_list" | sort -n -r | head -12 | cut -d' ' -f2-
rm -f "$stale_list"
