#!/bin/bash
# Run only on the owner's signing Mac with the reviewed checkout selected.
set -euo pipefail
umask 077

if [[ $# != 3 || ! $1 =~ ^[0-9A-Fa-f]{40}$ || ! $2 =~ ^[0-9]+(\.[0-9]+){0,2}$ ]]; then
  echo 'usage: sign-daemon.sh CERTIFICATE_FINGERPRINT BUNDLE_VERSION OUTPUT.tar.gz' >&2
  exit 2
fi
fingerprint=$1 version=$2
output_dir=$(/bin/realpath "$(dirname "$3")")
output="$output_dir/$(basename "$3")"
if [[ -e $output || -L $output ]]; then
  echo 'Choose a new output path for the reviewed signed archive.' >&2
  exit 1
fi

cd "$(dirname "$0")/.."
revision=$(git rev-parse HEAD)
packages=$(nix build --no-link --print-out-paths --no-update-lock-file "git+file://$PWD?rev=$revision#basecamp-daemon")
stage=$(/usr/bin/mktemp -d /private/tmp/basecamp-sign-daemon.XXXXXX)
tmp_archive=$(/usr/bin/mktemp "$output.tmp.XXXXXX")
trap '/bin/rm -rf "$stage"; /bin/rm -f "$tmp_archive"' EXIT
name=BasecampDaemon.app
bundle="$stage/$name"
/bin/mkdir -p "$bundle/Contents/MacOS"
/usr/bin/install -m 0555 "$packages/bin/basecamp-daemon" "$bundle/Contents/MacOS/basecamp-daemon"
cat >"$bundle/Contents/Info.plist" <<EOF
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "https://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
<key>CFBundleIdentifier</key><string>org.basecamp.service</string>
<key>CFBundleName</key><string>Basecamp Daemon</string>
<key>CFBundleExecutable</key><string>basecamp-daemon</string>
<key>CFBundlePackageType</key><string>APPL</string>
<key>CFBundleVersion</key><string>$version</string>
<key>LSBackgroundOnly</key><true/>
</dict></plist>
EOF
/usr/bin/plutil -lint "$bundle/Contents/Info.plist"
signing_args=(--force --sign "$fingerprint" --options runtime --timestamp=none)
if [[ -n ${BASECAMP_SIGNING_KEYCHAIN:-} ]]; then
  signing_args+=(--keychain "$BASECAMP_SIGNING_KEYCHAIN")
fi
/usr/bin/codesign "${signing_args[@]}" "$bundle"
requirement="=identifier \"org.basecamp.service\" and certificate leaf = H\"$fingerprint\""
/usr/bin/codesign --verify --strict -R "$requirement" "$bundle"

# Normalize archive headers and keep app copies out of the signing checkout.
TZ=UTC /usr/bin/find "$bundle" -exec /usr/bin/touch -t 200101010000 {} +
COPYFILE_DISABLE=1 /usr/bin/tar --uid 0 --gid 0 --uname root --gname wheel -cf - -C "$stage" "$name" |
  /usr/bin/gzip -n >"$tmp_archive"
/bin/mv -n "$tmp_archive" "$output"
[[ ! -e $tmp_archive ]] || { echo 'Output path appeared during signing.' >&2; exit 1; }
printf 'Reviewed source: %s\n' "$revision"
/usr/bin/shasum -a 256 "$output"
