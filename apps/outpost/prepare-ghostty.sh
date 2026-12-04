#!/bin/bash
set -euo pipefail

if (( $# > 1 )); then
    echo "Usage: bash apps/outpost/prepare-ghostty.sh [verified-archive.zip]" >&2
    exit 2
fi

app_dir="$(cd "$(dirname "$0")" && pwd)"
vendor="$app_dir/Vendor"
pin=xcframework-eec9bac449738e2b0fe0f7bef2e6985bf5be11d2-apple-v6
checksum=c254eb28ebf5dcb7a9211bbd5730a60e5896dea91ffd61cb078848476d578e7c
mkdir -p "$vendor"
if [[ -d "$vendor/GhosttyNextKit.xcframework" ]]; then
    echo "GhosttyNextKit is already installed in $vendor."
    exit 0
fi

stage="$(mktemp -d "$vendor/.install.XXXXXX")"
trap 'rm -rf -- "$stage"' EXIT
archive="${1:-$stage/GhosttyNextKit.xcframework.zip}"
if (( $# == 0 )); then
    curl --disable --fail --location --proto '=https' --proto-redir '=https' \
        --connect-timeout 15 --max-time 240 --output "$archive" \
        "https://github.com/manaflow-ai/ghostty-next/releases/download/$pin/GhosttyNextKit.xcframework.zip"
fi
printf '%s  %s\n' "$checksum" "$archive" | shasum -a 256 -c
unzip -q "$archive" -d "$stage"
mv -n "$stage/GhosttyNextKit.xcframework" "$vendor/"
