#!/usr/bin/env bash
# Experiment of #168, option C: what a restored Cargo cache holds, and what each part costs to
# extract. `exp168-cache-composition.sh <profile directory under target, such as debug>`.
# Every figure is printed as an `exp168` line.
set -uo pipefail

profile="$1"
scratch=$(mktemp -d)
cargo_home="${CARGO_HOME:-$HOME/.cargo}"

kib() { du -sk "$@" 2> /dev/null | awk '{s += $1} END {print s + 0}'; }

echo "exp168 total-restored-kib=$(kib "$cargo_home/registry" "$cargo_home/git" "$cargo_home/bin" target)"
echo "exp168 --- target, two levels, KiB"
du -k --max-depth=2 target 2> /dev/null | sort -n -r | head -20 | sed 's/^/exp168 du /'
for part in \
  "registry-index:$cargo_home/registry/index" \
  "registry-cache:$cargo_home/registry/cache" \
  "registry-src:$cargo_home/registry/src" \
  "git:$cargo_home/git" \
  "bin:$cargo_home/bin" \
  "target-deps:target/$profile/deps" \
  "target-build:target/$profile/build" \
  "target-fingerprint:target/$profile/.fingerprint" \
  "target-incremental:target/$profile/incremental"; do
  name=${part%%:*}
  path=${part#*:}
  [[ -e "$path" ]] || { echo "exp168 part=$name missing"; continue; }
  files=$(find "$path" -type f | wc -l)
  # The archive as the cache action makes it (zstd), and how long extracting it alone takes.
  tar -C "$(dirname "$path")" -cf - "$(basename "$path")" 2> /dev/null | zstd -3 -T0 -q -o "$scratch/$name.tzst"
  archive=$(stat -c %s "$scratch/$name.tzst")
  mkdir "$scratch/x-$name"
  start=$(date +%s.%N)
  tar -xf "$scratch/$name.tzst" -C "$scratch/x-$name" --use-compress-program "zstd -d" 2> /dev/null
  end=$(date +%s.%N)
  awk -v n="$name" -v k="$(kib "$path")" -v f="$files" -v a="$archive" -v s="$start" -v e="$end" \
    'BEGIN {printf "exp168 part=%-20s size-kib=%8d files=%6d archive-bytes=%10d extract-seconds=%.2f\n", n, k, f, a, e - s}'
  rm -rf "$scratch/x-$name" "$scratch/$name.tzst"
done

echo "exp168 --- target/$profile/deps by extension, KiB"
find "target/$profile/deps" -type f -printf '%s %f\n' 2> /dev/null \
  | awk '{n = split($2, p, "."); e = (n > 1) ? p[n] : "(none)"; s[e] += $1; c[e]++} END {for (e in s) printf "%8d exp168 ext=%-8s files=%5d kib=%8d\n", s[e] / 1024, e, c[e], s[e] / 1024}' | sort -n -r | cut -c10-
echo "exp168 --- the 12 largest files under target/$profile/deps, KiB"
find "target/$profile/deps" -type f -printf '%s %f\n' 2> /dev/null | sort -n -r | head -12 | awk '{printf "exp168 big kib=%8d %s\n", $1 / 1024, $2}'
echo "exp168 --- debug sections in the largest rlibs"
find "target/$profile/deps" -name '*.rlib' -printf '%s %p\n' 2> /dev/null | sort -n -r | head -5 | while read -r total file; do
  debug=0
  while read -r size; do
    debug=$((debug + 0x$size))
  done < <(objdump -h "$file" 2> /dev/null | awk '$2 ~ /^\.debug_/ {print $3}')
  echo "exp168 rlib=$(basename "$file") bytes=$total debug-section-bytes=$debug"
done
rm -rf "$scratch"
