#!/bin/sh
# Builds bin/Hallpass.app, signed ad hoc: there's no developer identity, so
# the hardened runtime is what keeps other programs from injecting code.
# Usage: app/build.sh [release|debug]
set -eu
cd "$(dirname "$0")"
config=${1:-release}
swift build -c "$config" --product Hallpass
# Built and signed elsewhere, so a failed build leaves the last good one.
stage=$(mktemp -d)
mkdir -p "$stage/Hallpass.app/Contents/MacOS"
cp -R Resources "$stage/Hallpass.app/Contents/Resources"
cp "$(swift build -c "$config" --show-bin-path)/Hallpass" "$stage/Hallpass.app/Contents/MacOS/Hallpass"
cp Info.plist "$stage/Hallpass.app/Contents/Info.plist"
codesign --force --sign - --options runtime --entitlements Hallpass.entitlements "$stage/Hallpass.app"
app=../bin/Hallpass.app
rm -rf "$app"
mv "$stage/Hallpass.app" "$app"
rmdir "$stage"
