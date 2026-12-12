#!/usr/bin/env bash
# Imports a Developer ID Application certificate into a temporary keychain.
#
#   import-certificate.sh >> "$GITHUB_ENV"
#
# APPLE_DEVELOPER_ID_P12_BASE64 is the certificate with its private key as a .p12 file, in
# base64, and APPLE_DEVELOPER_ID_P12_PASSWORD the password it was exported with. The keychain
# is a file in RUNNER_TEMP (or the system's temporary directory) that is put first in the
# user's search list so codesign finds the identity; remove-certificate.sh deletes it.
#
# The identity must be one the system trusts (not expired, not revoked, chained to Apple's
# Developer ID authority). CHAVEIRO_SIGNING_TEST_CERTIFICATE=1, set by CI for its own
# certificate, accepts one it does not. When any step fails the keychain is deleted and the
# user's search list put back: the caller never got its path to clean up.
#
# Standard output carries the two variables the other scripts read, one `NAME=value` per
# line: CHAVEIRO_SIGNING_IDENTITY (the certificate's hash) and CHAVEIRO_SIGNING_KEYCHAIN
# (the keychain's path). Everything else goes to standard error, never a secret.
set -euo pipefail

for variable in APPLE_DEVELOPER_ID_P12_BASE64 APPLE_DEVELOPER_ID_P12_PASSWORD; do
  if [[ -z "${!variable:-}" ]]; then
    echo "::error::($variable): expected a value | received: nothing" >&2
    exit 1
  fi
done

scratch=$(mktemp -d "${RUNNER_TEMP:-${TMPDIR:-/tmp}}/chaveiro-signing.XXXXXX")
keychain="$scratch/chaveiro-signing.keychain-db"
# Known to this script alone: nothing prints it, and the keychain goes with the job.
password=$(openssl rand -hex 24)

# The user's search list as it was, to put back if this script fails.
existing=$(security list-keychains -d user | tr -d '"' | tr -s ' ' | xargs)
succeeded=
undo_on_failure() {
  if [[ -z "$succeeded" ]]; then
    if [[ -n "$existing" ]]; then
      # shellcheck disable=SC2086 # the existing paths are the words to pass on
      security list-keychains -d user -s $existing >&2 || true
    fi
    security delete-keychain "$keychain" >&2 || true
    rm -rf "$scratch"
  fi
}
# Set before the keychain is made, so no later step can leave it behind unlocked.
trap undo_on_failure EXIT

security create-keychain -p "$password" "$keychain" >&2
# Six hours without locking: a notarization wait sits between two uses of the key.
security set-keychain-settings -lut 21600 "$keychain" >&2
security unlock-keychain -p "$password" "$keychain" >&2

base64 --decode <<< "$APPLE_DEVELOPER_ID_P12_BASE64" > "$scratch/identity.p12"
# -T /usr/bin/codesign lets codesign use the key; the partition list below keeps the
# system from asking the (absent) user.
security import "$scratch/identity.p12" -f pkcs12 -k "$keychain" \
  -P "$APPLE_DEVELOPER_ID_P12_PASSWORD" -T /usr/bin/codesign -T /usr/bin/security >&2
rm -f "$scratch/identity.p12"
security set-key-partition-list -S apple-tool:,apple:,codesign: -s -k "$password" "$keychain" > /dev/null

# The keychain first, then the ones the user had, so codesign sees the identity and the
# system's chain.
# shellcheck disable=SC2086 # the existing paths are the words to pass on
security list-keychains -d user -s "$keychain" $existing >&2

# The hash of the first Developer ID Application identity; `-v` keeps the ones whose chain
# the system accepts.
find_identity() {
  security find-identity "$@" -p codesigning "$keychain" | awk '/Developer ID Application/ && !found { print $2; found = 1 }'
}
identity=$(find_identity -v)
# The signature carries the intermediate certificate of Developer ID in its chain. The
# system usually has it; fetch it only when the identity does not validate without.
if [[ -z "$identity" ]]; then
  echo "Developer ID intermediate certificate not found; fetching it." >&2
  curl -fsSL -o "$scratch/DeveloperIDG2CA.cer" https://www.apple.com/certificateauthority/DeveloperIDG2CA.cer
  security import "$scratch/DeveloperIDG2CA.cer" -k "$keychain" >&2
  identity=$(find_identity -v)
fi
if [[ -z "$identity" && -n "${CHAVEIRO_SIGNING_TEST_CERTIFICATE:-}" ]]; then
  # CI's own certificate chains to nothing the system trusts; codesign can still use it.
  identity=$(find_identity)
fi
if [[ -z "$identity" ]]; then
  security find-identity -p codesigning "$keychain" >&2 || true
  echo "::error::(signing identity): expected a Developer ID Application certificate the system trusts in the .p12 | received: none" >&2
  exit 1
fi
echo "Signing identity: $identity" >&2

succeeded=1
echo "CHAVEIRO_SIGNING_IDENTITY=$identity"
echo "CHAVEIRO_SIGNING_KEYCHAIN=$keychain"
