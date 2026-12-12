#!/usr/bin/env bash
# Sends a signed disk image to Apple's notary service, waits for the verdict and staples the
# ticket to the image and to the apps given with it.
#
#   notarize.sh <image.dmg> [<Chaveiro.app>...]
#
# APPLE_NOTARY_KEY_ID and APPLE_NOTARY_ISSUER_ID name an App Store Connect API key, and
# APPLE_NOTARY_KEY_P8_BASE64 is its .p8 private key in base64. Notarizing the image covers
# the app inside it, so the ticket of each app given is fetched by its hash after the image
# was accepted and stapled to it: the archive's app then passes Gatekeeper offline too.
# A rejection prints the notary service's log of what it found.
set -euo pipefail

if [[ $# -lt 1 ]]; then
  echo "usage: $0 <image.dmg> [<Chaveiro.app>...]" >&2
  exit 2
fi
image=$1
shift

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

# The exit status of `submit --wait` for a rejection varies between Xcode releases, so the
# verdict is read from the answer.
result=$(xcrun notarytool submit "$image" "${credentials[@]}" --wait --output-format json) || true
echo "$result"
status=$(plutil -extract status raw -o - - <<< "$result" 2> /dev/null || true)
submission=$(plutil -extract id raw -o - - <<< "$result" 2> /dev/null || true)
if [[ "$status" != Accepted ]]; then
  if [[ -n "$submission" ]]; then
    xcrun notarytool log "$submission" "${credentials[@]}" || true
  fi
  echo "::error::(notarization of $(basename "$image")): expected Accepted | received: ${status:-no answer}" >&2
  exit 1
fi

xcrun stapler staple "$image"
xcrun stapler validate "$image"
for app in "$@"; do
  xcrun stapler staple "$app"
  xcrun stapler validate "$app"
done
