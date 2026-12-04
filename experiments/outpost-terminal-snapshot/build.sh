#!/bin/bash
set -euo pipefail
umask 077
test "$#" -eq 2 || { echo 'Usage: bash build.sh XCFRAMEWORK_ZIP FIXTURE_DIRECTORY_OR_--live' >&2; exit 1; }
archive="$1"
fixture="$2"
sources="$(cd "$(dirname "$0")" && pwd)"
export DEVELOPER_DIR="${DEVELOPER_DIR:-/Applications/Xcode.app/Contents/Developer}"

checksum=c254eb28ebf5dcb7a9211bbd5730a60e5896dea91ffd61cb078848476d578e7c
printf '%s  %s\n' "$checksum" "$archive" | shasum -a 256 -c
build="$(mktemp -d /tmp/outpost-snapshot-build.XXXXXX)"
unzip -q "$archive" -d "$build"
printf 'Build directory: %s\n' "$build"

build_app() {
  local platform="$1" target="$2" slice="$3" app="$4" binary="$5" resources="$6" plist="$7"
  shift 7
  mkdir -p "$(dirname "$binary")" "$resources"
  if [[ "$fixture" != --live ]]; then
    mkdir "$resources/Fixture"
    local file
    for file in main.snp main.live alternate.snp continuation.live query.live return.live; do
      cp "$fixture/$file" "$resources/Fixture/$file"
    done
  fi
  cp "$sources/Info.plist" "$plist"
  local sdk
  sdk="$(xcrun --sdk "$platform" --show-sdk-path)"
  xcrun --sdk "$platform" swiftc -swift-version 6 -parse-as-library \
    -target "$target" -sdk "$sdk" -module-cache-path "$build/module-cache" \
    -I "$build/GhosttyNextKit.xcframework/$slice/Headers" \
    "$sources/GhosttyTerminal.swift" "$sources/SnapshotTrial.swift" "$sources/SnapshotApp.swift" \
    "$sources/LiveTerminal.swift" "$sources/LiveTrial.swift" \
    "$build/GhosttyNextKit.xcframework/$slice/libghostty-internal.a" \
    -framework IOSurface -framework CoreFoundation -framework CoreGraphics \
    -framework CoreText -framework CoreVideo -framework QuartzCore -framework Metal \
    -framework Foundation -lc++ "$@" -o "$binary"
  if [[ "$platform" == iphonesimulator ]]; then
    plutil -insert CFBundleSupportedPlatforms -json '["iPhoneSimulator"]' "$plist"
    plutil -insert UIDeviceFamily -json '[1,2]' "$plist"
    plutil -insert UILaunchScreen -json '{}' "$plist"
    plutil -insert MinimumOSVersion -string 26.0 "$plist"
  fi
  codesign --force --sign - "$app"
}

mac="$build/mac/OutpostSnapshot.app"
build_app macosx "$(uname -m)-apple-macosx26.0" macos-arm64_x86_64 \
  "$mac" "$mac/Contents/MacOS/OutpostSnapshot" "$mac/Contents/Resources" "$mac/Contents/Info.plist" \
  -framework AppKit -framework Carbon

sim="$build/sim/OutpostSnapshot.app"
build_app iphonesimulator arm64-apple-ios26.0-simulator ios-arm64-simulator \
  "$sim" "$sim/OutpostSnapshot" "$sim" "$sim/Info.plist" -framework UIKit
