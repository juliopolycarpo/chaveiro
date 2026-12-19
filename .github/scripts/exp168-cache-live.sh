#!/usr/bin/env bash
# Experiment of #168, option C: which unit directories of the restored cache the job's own build
# uses. Cargo does not touch a fresh unit, so the build's JSON messages name the units instead:
# every compiler-artifact lists its files, a build-script-executed its out_dir.
#
#   exp168-cache-live.sh snapshot <profile>                 before the build: sizes of the units restored
#   exp168-cache-live.sh report <profile> <messages.json>   after it: the restored units the build used
set -uo pipefail

mode="$1"
profile="$2"
build="target/$profile/build"
snapshot="${RUNNER_TEMP:-/tmp}/exp168-units-before.txt"

case "$mode" in
  snapshot)
    # "<KiB> <unit directory>", one unit per build/<crate>/<hash> directory.
    for unit in "$build"/*/*/; do
      unit=${unit%/}
      echo "$(du -sk "$unit" | awk '{print $1}') $unit"
    done > "$snapshot"
    echo "exp168 restored-units=$(wc -l < "$snapshot") restored-kib=$(awk '{s += $1} END {print s + 0}' "$snapshot")"
    ;;
  report)
    messages="$3"
    used=$(mktemp)
    # Unit directory of a path under target/<profile>/build/<crate>/<hash>/...
    jq -r '(select(.reason == "compiler-artifact") | .filenames[]?), (select(.reason == "build-script-executed") | .out_dir)' "$messages" 2> /dev/null \
      | sed -n "s|^.*\(target/$profile/build/[^/]*/[^/]*\)/.*|\1|p" | sort -u > "$used"
    echo "exp168 units-named-by-the-build=$(wc -l < "$used")"
    # A path that is not under build/ (an executable in deps/, say) is not a restored unit.
    awk 'NR == FNR {used[$1] = 1; next} {kib = $1; unit = $2; if (unit in used) {l += kib; lc++} else {s += kib; sc++}} END {printf "exp168 restored-used-units=%d used-kib=%d restored-unused-units=%d unused-kib=%d\n", lc, l, sc, s}' "$used" "$snapshot"
    echo "exp168 --- the largest restored units the build did not name, KiB"
    awk 'NR == FNR {used[$1] = 1; next} !($2 in used)' "$used" "$snapshot" | sort -n -r | head -12 | sed 's/^/exp168 unused /'
    echo "exp168 --- unused units by crate, KiB"
    awk 'NR == FNR {used[$1] = 1; next} !($2 in used) {n = split($2, p, "/"); c[p[n - 1]] += $1; k[p[n - 1]]++} END {for (x in c) printf "%d exp168 unused-crate=%s units=%d kib=%d\n", c[x], x, k[x], c[x]}' "$used" "$snapshot" | sort -n -r | head -10 | cut -d' ' -f2-
    rm -f "$used"
    ;;
  *)
    echo "usage: exp168-cache-live.sh snapshot|report <profile> [messages.json]" >&2
    exit 2
    ;;
esac
