#!/usr/bin/env bash
# Makes a self-signed code signing certificate named like a Developer ID one, for CI to
# run the signing scripts end to end without the maintainer's account.
#
#   make-test-signing-certificate.sh <output-dir>
#
# Writes <output-dir>/identity.p12, protected by the password `chaveiro-test`. Apple knows
# nothing of this certificate: macOS does not trust it, `codesign` can use it all the same,
# and Gatekeeper and the notary service would refuse what it signs. The system's own
# LibreSSL makes it: the p12 of a newer OpenSSL uses a MAC that `security import` cannot read.
set -euo pipefail

if [[ $# -ne 1 ]]; then
  echo "usage: $0 <output-dir>" >&2
  exit 2
fi
output=$1
mkdir -p "$output"

/usr/bin/openssl req -x509 -newkey rsa:2048 -nodes -days 2 \
  -keyout "$output/identity.key" -out "$output/identity.crt" \
  -subj "/CN=Developer ID Application: Chaveiro CI Test (TEST123456)/OU=TEST123456" \
  -addext "keyUsage=critical,digitalSignature" \
  -addext "extendedKeyUsage=critical,codeSigning" 2> /dev/null
/usr/bin/openssl pkcs12 -export -inkey "$output/identity.key" -in "$output/identity.crt" \
  -out "$output/identity.p12" -passout pass:chaveiro-test
rm -f "$output/identity.key" "$output/identity.crt"
echo "$output/identity.p12"
