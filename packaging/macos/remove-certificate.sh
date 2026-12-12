#!/usr/bin/env bash
# Deletes the temporary keychain import-certificate.sh made, and its folder.
#
#   remove-certificate.sh
#
# Reads CHAVEIRO_SIGNING_KEYCHAIN; with none set there is nothing to remove. It never
# fails: it runs at the end of a job, where an error would only hide the one that mattered.
set -uo pipefail

keychain=${CHAVEIRO_SIGNING_KEYCHAIN:-}
if [[ -z "$keychain" ]]; then
  exit 0
fi

# The user's search list without the temporary keychain.
remaining=$(security list-keychains -d user | tr -d '"' | tr -s ' ' | grep -vF "$keychain" | xargs)
if [[ -n "$remaining" ]]; then
  # shellcheck disable=SC2086 # the remaining paths are the words to pass on
  security list-keychains -d user -s $remaining || true
fi
security delete-keychain "$keychain" || true
rm -rf "$(dirname "$keychain")"
exit 0
