#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-or-later
#
# Runs the official Bitwarden CLI in a container, for the cross-client test in
# ../vaultwarden.rs. Usage: BITWARDENCLI_APPDATA_DIR=/some/dir bw.sh <bw args...>
#
# - BITWARDENCLI_APPDATA_DIR (required): an absolute host directory for the CLI's state.
#   It is mounted at the same path, so one directory is one CLI profile.
# - BW_SESSION, BW_PASSWORD, BW_CLIENTID, BW_CLIENTSECRET: passed through by name from
#   the environment, never on a command line, where `ps` would show them.
# - Stdin and stdout are forwarded, so `bw encode` and `--raw` output work as usual.
#
# The CLI refuses plain-HTTP servers (`ApiService.fetch` throws InsecureUrlNotAllowedError
# outside development builds), so this also keeps a Caddy container running as an HTTPS
# front for the test server: https://localhost:$BW_TLS_PORT (default 8225) proxies to
# $BW_TLS_UPSTREAM (default 127.0.0.1:8224). The CLI trusts Caddy's local CA through
# NODE_EXTRA_CA_CERTS. Both containers use the host network.
set -euo pipefail

# The CLI release under test. Pinned so a new release cannot change the test's outcome
# unseen; raise it on purpose. 2026.11.1 was current on 2026-12-09.
BW_VERSION=2026.11.1

dir=${BITWARDENCLI_APPDATA_DIR:?set BITWARDENCLI_APPDATA_DIR to an absolute directory for the CLI state}
case $dir in
/*) ;;
*)
  echo "bw.sh: expected an absolute BITWARDENCLI_APPDATA_DIR | received: $dir" >&2
  exit 2
  ;;
esac
mkdir -p "$dir"

tls_port=${BW_TLS_PORT:-8225}
tls_upstream=${BW_TLS_UPSTREAM:-127.0.0.1:8224}
front="chaveiro-bw-tls-$tls_port"
if [ "$(docker inspect -f '{{.State.Running}}' "$front" 2>/dev/null)" != true ]; then
  docker start "$front" >/dev/null 2>&1 ||
    docker run -d --name "$front" --network host -v chaveiro-bw-caddy:/data caddy:2 \
      caddy reverse-proxy --from "https://localhost:$tls_port" --to "$tls_upstream" \
      --internal-certs --disable-redirects >/dev/null
fi

# The CLI runs as root in the container; hand its files back to the caller afterwards, so
# the caller can delete the directory.
owner="$(id -u):$(id -g)"
ca=/caddy/caddy/pki/authorities/local/root.crt

docker run --rm -i --network host \
  -v chaveiro-bw-npm:/root/.npm \
  -v chaveiro-bw-caddy:/caddy:ro \
  -v "$dir:$dir" \
  -e BITWARDENCLI_APPDATA_DIR \
  -e BW_SESSION -e BW_PASSWORD -e BW_CLIENTID -e BW_CLIENTSECRET \
  -e BW_VERSION="$BW_VERSION" -e OWNER="$owner" -e NODE_EXTRA_CA_CERTS="$ca" \
  node:22-slim \
  sh -c '
    # A fresh front writes its CA a moment after it starts.
    tries=0
    while [ ! -s "$NODE_EXTRA_CA_CERTS" ] && [ $tries -lt 50 ]; do sleep 0.2; tries=$((tries + 1)); done
    npx -y --loglevel=error "@bitwarden/cli@$BW_VERSION" "$@"
    status=$?
    chown -R "$OWNER" "$BITWARDENCLI_APPDATA_DIR"
    exit $status' bw "$@"
