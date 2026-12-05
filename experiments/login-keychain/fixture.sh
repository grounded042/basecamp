#!/bin/bash
# Synthetic login Keychain fixture. Run as the owner in the GUI login session.
set -euo pipefail
umask 077

action=${1:?usage: fixture.sh prepare|seed|load|check|stop|retire DIRECTORY [1|2] [delay]}
dir=${2:?provide a new absolute private directory for this fixture}
version=${3:-1}
delay=${4:-0}
[[ "$delay" =~ ^(0|[1-9]|[1-5][0-9]|60)$ ]]
[[ "$version" == 1 || "$version" == 2 ]]
# The directory is embedded in a plist. Copy the owner runbook commands exactly
# or use an absolute path composed of these characters.
[[ "$dir" =~ ^/[a-zA-Z0-9._/-]+$ && "$dir" != / && "$dir" != */../* && "$dir" != */.. ]]
[[ "$(/usr/bin/id -u)" != 0 ]]
here=$(cd -- "$(dirname -- "$0")" && pwd)
domain="gui/$(/usr/bin/id -u)"

if [[ "$action" == prepare ]]; then
    /bin/mkdir -m 700 "$dir"
    /usr/bin/uuidgen | /usr/bin/tr -d '-' | /usr/bin/tr '[:upper:]' '[:lower:]' > "$dir/nonce"
    source=$(cd "$here/../.." && pwd)
    (
        cd "$source"
        export CGO_ENABLED=0
        go build -trimpath -buildvcs=false -tags keychainfixture -o "$dir/helper-1" ./experiments/login-keychain/cmd
        go build -trimpath -buildvcs=false -tags keychainfixture -ldflags '-X main.fixtureBuild=upgrade' -o "$dir/helper-2" ./experiments/login-keychain/cmd
    )
    for version in 1 2; do
        /bin/cp "$dir/helper-$version" "$dir/publisher-$version"
        /usr/bin/codesign --force --sign - --options runtime --identifier dev.basecamp.fixture.helper "$dir/helper-$version"
        /usr/bin/codesign --force --sign - --options runtime --identifier dev.basecamp.fixture.publisher "$dir/publisher-$version"
    done
    /bin/cp "$dir/helper-1" "$dir/unrelated"
    /usr/bin/codesign --force --sign - --options runtime --identifier dev.basecamp.fixture.unrelated "$dir/unrelated"
    /usr/bin/swiftc -suppress-warnings -module-cache-path "$dir/modules" "$here/enroll.swift" -o "$dir/enroll"
    for bin in helper-1 helper-2 publisher-1 publisher-2 unrelated enroll; do
        /usr/bin/codesign --verify --strict "$dir/$bin"
    done
    (cd "$dir" && /usr/bin/shasum -a 256 helper-{1,2} publisher-{1,2} unrelated enroll > SHA256)
    printf 'Prepared %s\n' "$dir"
    exit
fi

[[ -d "$dir" && ! -L "$dir" && -O "$dir" && "$(/usr/bin/stat -f %Lp "$dir")" == 700 ]]
nonce=$(< "$dir/nonce")
[[ "$nonce" =~ ^[a-f0-9]{32}$ ]]
label="dev.basecamp.fixture.$nonce"
item="$label-$version"
other=2
[[ "$version" == 1 ]] || other=1
plist="$dir/$label.plist"
target="$domain/$label"
out="$dir/probe.log"

case "$action" in
    seed)
        (cd "$dir" && /usr/bin/shasum -a 256 -s -c SHA256)
        "$dir/enroll" seed-token "$item" "$dir/helper-$version"
        "$dir/enroll" seed-key "$item" "$dir/publisher-$version"
        ;;
    load)
        (cd "$dir" && /usr/bin/shasum -a 256 -s -c SHA256)
        if /bin/launchctl print "$target" >/dev/null 2>&1; then
            echo "Stop the fixture agent before loading a new case." >&2
            exit 1
        fi
        : > "$out"
        cat > "$plist" <<PLIST
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
<key>Label</key><string>$label</string>
<key>ProgramArguments</key><array>
<string>$dir/helper-$version</string><string>suite</string>
<string>$item</string><string>$item</string>
<string>$dir/publisher-$version</string><string>$dir/unrelated</string>
<string>$dir/helper-$other</string><string>$dir/publisher-$other</string><string>$delay</string>
</array>
<key>LimitLoadToSessionType</key><string>Aqua</string>
<key>WorkingDirectory</key><string>/</string>
<key>RunAtLoad</key><true/>
<key>Umask</key><integer>63</integer>
<key>ExitTimeOut</key><integer>60</integer>
<key>StandardOutPath</key><string>$out</string>
<key>StandardErrorPath</key><string>$out</string>
</dict></plist>
PLIST
        /usr/bin/plutil -lint "$plist"
        /bin/launchctl bootstrap "$domain" "$plist"
        ;;
    check)
        /bin/launchctl print "$target" | /usr/bin/awk '/state =|last exit code =|domain =|program =/'
        # A persistent owner-installed fixture appends after each login.
        /usr/bin/awk '
            /^Fixture run / { block = ""; passed = 0; failed = 0 }
            { block = block $0 "\n" }
            /^PASS / { passed++ }
            /^FAIL / { failed++ }
            END { printf "%s", block; exit !(passed == 13 && failed == 0) }
        ' "$out"
        ;;
    stop)
        /bin/launchctl bootout "$target"
        ;;
    retire)
        (cd "$dir" && /usr/bin/shasum -a 256 -s -c SHA256)
        "$dir/enroll" delete-token "$item"
        "$dir/enroll" delete-key "$item"
        ;;
    *)
        echo "Unknown fixture action" >&2
        exit 1
        ;;
esac
