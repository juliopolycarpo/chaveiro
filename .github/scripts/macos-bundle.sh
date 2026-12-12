#!/usr/bin/env bash
# Assembles Chaveiro.app from built programs, ad-hoc signs it and checks what it made.
#
#   macos-bundle.sh <programs-dir> <version> <destination-dir>
#
# <programs-dir> holds chaveiro, chaveiro-agent, chaveiro-gui and chaveiro-prompt (such as
# target/release). The bundle goes to <destination-dir>/Chaveiro.app, replacing one that is
# there. The release workflow builds the archives with it and the CI workflow runs it on
# debug builds, so the bundle that ships is the one that is tested.
#
# All four programs sit in Contents/MacOS, as the agent expects: it starts the dialog and the
# window from its own directory. The window, chaveiro-gui, is the bundle's main executable,
# so opening the app shows it. LSUIElement keeps every program of the bundle out of the Dock
# and the application switcher: the agent and the dialog are not apps to switch to.
#
# The signature is ad hoc (`codesign -s -`): it seals the bundle against damage, it names no
# developer. Developer ID signing and notarization are separate work.
set -euo pipefail

if [[ $# -ne 3 ]]; then
  echo "usage: $0 <programs-dir> <version> <destination-dir>" >&2
  exit 2
fi
programs=$1
version=$2
destination=$3

# Apple reads these as dotted integers. A pre-release suffix (0.2.0-rc.1) is not one.
core=${version%%[-+]*}
if [[ ! "$core" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]]; then
  echo "::error::(bundle version): expected MAJOR.MINOR.PATCH, optionally followed by -suffix | received: $version" >&2
  exit 1
fi

PROGRAMS=(chaveiro chaveiro-agent chaveiro-gui chaveiro-prompt)
MAIN_EXECUTABLE=chaveiro-gui
app="$destination/Chaveiro.app"
rm -rf "$app"
mkdir -p "$app/Contents/MacOS"
for program in "${PROGRAMS[@]}"; do
  if [[ ! -x "$programs/$program" ]]; then
    echo "::error::(bundle program): expected an executable file | received: nothing at $programs/$program" >&2
    exit 1
  fi
  install -m 0755 "$programs/$program" "$app/Contents/MacOS/$program"
done

cat > "$app/Contents/Info.plist" << PLIST
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
	<key>CFBundleDevelopmentRegion</key>
	<string>en</string>
	<key>CFBundleExecutable</key>
	<string>$MAIN_EXECUTABLE</string>
	<key>CFBundleIdentifier</key>
	<string>io.github.juliopolycarpo.chaveiro</string>
	<key>CFBundleInfoDictionaryVersion</key>
	<string>6.0</string>
	<key>CFBundleName</key>
	<string>Chaveiro</string>
	<key>CFBundlePackageType</key>
	<string>APPL</string>
	<key>CFBundleShortVersionString</key>
	<string>$core</string>
	<key>CFBundleVersion</key>
	<string>$core</string>
	<key>LSUIElement</key>
	<true/>
	<key>NSHighResolutionCapable</key>
	<true/>
</dict>
</plist>
PLIST
chmod 0644 "$app/Contents/Info.plist"

plutil -lint "$app/Contents/Info.plist"

# The programs that are not the main executable first, then the bundle, which signs the main
# executable and seals the rest. Signing chaveiro-gui by itself would not work: codesign
# takes the main executable of a bundle for the bundle and refuses it while another program
# in Contents/MacOS is unsigned. Builds for Apple silicon hide this, as the linker has
# already signed them; Intel builds are unsigned.
for program in "${PROGRAMS[@]}"; do
  if [[ "$program" != "$MAIN_EXECUTABLE" ]]; then
    codesign --force --sign - "$app/Contents/MacOS/$program"
  fi
done
codesign --force --sign - "$app"
codesign --verify --strict --verbose=2 "$app"
echo "$app"
