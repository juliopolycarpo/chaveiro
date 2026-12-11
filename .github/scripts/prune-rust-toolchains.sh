#!/usr/bin/env bash
# Leaves the toolchain rust-toolchain.toml pins as the only one, and the default.
#
# Swatinem/rust-cache puts `rustc -vV` of every installed toolchain into its cache key. The
# runner images ship their own `stable`, which nothing here builds with; when an image
# update moved it, every key changed and each job started from an empty cache.
set -euo pipefail

# Installs the pinned toolchain if the image lacks it, and names it.
rustup show active-toolchain > /dev/null 2>&1 || rustup toolchain install
pinned=$(rustup show active-toolchain | cut -d' ' -f1)
for toolchain in $(rustup toolchain list | cut -d' ' -f1); do
  if [ "$toolchain" != "$pinned" ]; then
    rustup toolchain uninstall "$toolchain"
  fi
done
rustup default "$pinned"
rustup toolchain list
