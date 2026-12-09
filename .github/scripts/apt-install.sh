#!/usr/bin/env bash
# Installs Ubuntu packages on a CI runner: `apt-install.sh <package>...`.
#
# Some ubuntu-latest images have started with only Microsoft's apt repository configured,
# so `apt-get install` found no Ubuntu package at all. When no Ubuntu archive is
# configured, this adds the one for the runner's release and architecture first.
set -euo pipefail

if ! grep -rqs 'ubuntu\.com/ubuntu' /etc/apt/sources.list /etc/apt/sources.list.d/; then
  codename=$(. /etc/os-release && echo "$VERSION_CODENAME")
  # amd64 is served from the main archive, every other architecture from ports.
  if [ "$(dpkg --print-architecture)" = amd64 ]; then
    archive=http://archive.ubuntu.com/ubuntu
  else
    archive=http://ports.ubuntu.com/ubuntu-ports
  fi
  echo "::warning::no Ubuntu apt source on this runner; adding $archive for $codename"
  sudo tee /etc/apt/sources.list.d/ubuntu-archive.sources > /dev/null <<EOF
Types: deb
URIs: $archive
Suites: $codename $codename-updates $codename-security
Components: main universe
Signed-By: /usr/share/keyrings/ubuntu-archive-keyring.gpg
EOF
fi

sudo apt-get update
sudo apt-get install --yes --no-install-recommends "$@"
