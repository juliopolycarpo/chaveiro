#!/usr/bin/env bash
# Sends a signed app or disk image to Apple's notary service, waits for the verdict and
# staples the ticket to it.
#
#   notarize.sh <Chaveiro.app | image.dmg>
#
# APPLE_NOTARY_KEY_ID and APPLE_NOTARY_ISSUER_ID name an App Store Connect API key, and
# APPLE_NOTARY_KEY_P8_BASE64 is its .p8 private key in base64. The release notarizes the app
# first and then builds the image from the stapled app: a ticket stapled to the image alone
# would leave the app, once copied out of it, to a Gatekeeper that has to be online to find
# the ticket. An app is zipped for the upload, as the service takes no bare bundle.
# A rejection prints the notary service's log of what it found.
set -euo pipefail

if [[ $# -ne 1 ]]; then
  echo "usage: $0 <Chaveiro.app | image.dmg>" >&2
  exit 2
fi
artifact=$1

for variable in APPLE_NOTARY_KEY_ID APPLE_NOTARY_ISSUER_ID APPLE_NOTARY_KEY_P8_BASE64; do
  if [[ -z "${!variable:-}" ]]; then
    echo "::error::($variable): expected a value | received: nothing" >&2
    exit 1
  fi
done

scratch=$(mktemp -d)
trap 'rm -rf "$scratch"' EXIT
key="$scratch/AuthKey.p8"
base64 --decode <<< "$APPLE_NOTARY_KEY_P8_BASE64" > "$key"
credentials=(--key "$key" --key-id "$APPLE_NOTARY_KEY_ID" --issuer "$APPLE_NOTARY_ISSUER_ID")

upload=$artifact
if [[ -d "$artifact" ]]; then
  # ditto keeps the signature, the modes and the extended attributes the way notarytool wants.
  upload="$scratch/$(basename "$artifact").zip"
  ditto -c -k --keepParent "$artifact" "$upload"
fi

# The exit status of `submit --wait` for a rejection varies between Xcode releases, so the
# verdict is read from the answer.
result=$(xcrun notarytool submit "$upload" "${credentials[@]}" --wait --output-format json) || true
echo "$result"
status=$(plutil -extract status raw -o - - <<< "$result" 2> /dev/null || true)
submission=$(plutil -extract id raw -o - - <<< "$result" 2> /dev/null || true)
if [[ "$status" != Accepted ]]; then
  if [[ -n "$submission" ]]; then
    xcrun notarytool log "$submission" "${credentials[@]}" || true
  fi
  echo "::error::(notarization of $(basename "$artifact")): expected Accepted | received: ${status:-no answer}" >&2
  exit 1
fi

xcrun stapler staple "$artifact"
xcrun stapler validate "$artifact"
