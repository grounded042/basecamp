# Rex snapshot renderer fixture

This disposable SwiftUI app uses the verified GhosttyNextKit archive, the [Rex fixture and Go probe](../outpost-terminal-relay/README.md), and Xcode. The app bundles six private fixture files from one live Rex trial. It restores the actual snapshots and applies the captured live PTY bytes in order through Ghostty's native surface APIs. The Go probe alone connects to Rex. The shell follows the [earlier terminal fixture](../outpost-terminal/README.md), which remains available for comparison.

## Verify the dependency

Run from the repository root on an Apple Silicon Mac with full Xcode, an installed iOS Simulator runtime, and existing `gh` and `jq` commands. Public HTTPS and Sigstore trust material are needed for the initial verification. The commands use a temporary, empty GitHub CLI configuration.

~~~sh
set -e
review=$(mktemp -d /tmp/outpost-ghostty-review.XXXXXX)
revision=eec9bac449738e2b0fe0f7bef2e6985bf5be11d2
tag="xcframework-$revision-apple-v6"
checksum=c254eb28ebf5dcb7a9211bbd5730a60e5896dea91ffd61cb078848476d578e7c
base="https://github.com/manaflow-ai/ghostty-next/releases/download/$tag"
(
  cd "$review"
  for file in GhosttyNextKit.xcframework.zip SHA256SUMS manifest.json; do
    curl -q -fsSL --proto '=https' --output "$file" "$base/$file"
  done
  printf '%s  %s\n' "$checksum" GhosttyNextKit.xcframework.zip | shasum -a 256 -c
  shasum -a 256 -c SHA256SUMS
  curl -q -fsSL --proto '=https' --output source.tar.gz \
    "https://api.github.com/repos/manaflow-ai/ghostty-next/tarball/$revision"
  curl -q -fsSL --proto '=https' --output commit.json \
    "https://api.github.com/repos/manaflow-ai/ghostty-next/commits/$revision"
  jq -e --arg revision "$revision" '.sha == $revision and .commit.verification.verified' commit.json
  curl -q -fsSL --proto '=https' --output attestations.json \
    "https://api.github.com/repos/manaflow-ai/ghostty-next/attestations/sha256:$checksum"
  jq -ec '.attestations[].bundle' attestations.json > provenance.jsonl
  mkdir gh-config source
  env GH_CONFIG_DIR="$PWD/gh-config" GH_PROMPT_DISABLED=1 GH_NO_UPDATE_NOTIFIER=1 GH_TOKEN= GITHUB_TOKEN= \
    gh attestation verify GhosttyNextKit.xcframework.zip --bundle provenance.jsonl \
    --repo manaflow-ai/ghostty-next \
    --signer-workflow manaflow-ai/ghostty-next/.github/workflows/next-xcframework.yml \
    --source-digest "$revision" --source-ref refs/heads/release/cmux-vt-1.0.1-cell-bg \
    --deny-self-hosted-runners --format json > verified.json
  jq -e 'length > 0' verified.json
  tar -xzf source.tar.gz --strip-components=1 -C source
  cat source/LICENSE
  upstream=$(cat source/next/UPSTREAM_BASE)
  jq -e --arg revision "$revision" --arg upstream "$upstream" --arg tag "$tag" --arg checksum "$checksum" \
    '.commit == $revision and .upstream_base == $upstream and .release_tag == $tag and .archive.sha256 == $checksum' manifest.json
  unzip -q GhosttyNextKit.xcframework.zip
  cd GhosttyNextKit.xcframework
  plutil -p Info.plist
  jq -r '.slices[] | "\(.sha256)  \(.library)"' ../manifest.json > slice-checksums
  shasum -a 256 -c slice-checksums
  for library in */libghostty-internal.a; do lipo -info "$library"; done
  for header in */Headers/ghostty.h; do cmp "$header" ../source/include/ghostty.h; done
)
~~~

Expect macOS arm64/x86_64, iOS arm64, and iOS Simulator arm64. The archive contains static libraries and headers. The signed source revision carries Ghostty's MIT license. The publisher's workflow builds on its configured Mac runner, then signs the checked archive in the GitHub-hosted publish job. The [spike report](../../docs/outpost-terminal-spike.md) records the scope of that evidence.

## Build and run

~~~sh
bash experiments/outpost-terminal-relay/snapshot-fixture.sh
fixture=/tmp/outpost-relay.REPLACE_ME/renderer
bash experiments/outpost-terminal-snapshot/build.sh "$review/GhosttyNextKit.xcframework.zip" "$fixture"
build=/tmp/outpost-snapshot-build.REPLACE_ME
export DEVELOPER_DIR=/Applications/Xcode.app/Contents/Developer

"$build/mac/OutpostSnapshot.app/Contents/MacOS/OutpostSnapshot" --verify
xcrun simctl list devices available
simulator=REPLACE_WITH_AN_EXISTING_ARM64_SIMULATOR_UUID
xcrun simctl boot "$simulator" # Run if shut down.
xcrun simctl bootstatus "$simulator" -b
xcrun simctl install "$simulator" "$build/sim/OutpostSnapshot.app"
xcrun simctl launch --console-pty --terminate-running-process "$simulator" dev.basecamp.outpost-snapshot-fixture --verify > "$build/simulator.log" 2>&1
cat "$build/simulator.log"
grep -q '^SNAPSHOT PASS' "$build/simulator.log"
~~~

Both runs should print `SNAPSHOT PASS`. The check reads Ghostty's screen and history state plus its presented Metal frames. It tests invalid version, truncated READY and HISTORY, the input byte limit, the surface's scrollback override, and the real Rex replay sequence. Launch without `--verify` to keep the window open and use the history button. The renderer keeps the 80×24 host grid, so a narrow viewport can crop cells. Manual keyboard, touch, interactive resize ownership, and physical devices require separate acceptance.


## Build and launch the live terminal

Use the verified archive from the dependency instructions above. Run the build from the Basecamp root. The live build uses the same SwiftUI surface and needs no captured fixture files.

~~~sh
bash experiments/outpost-terminal-snapshot/build.sh "$review/GhosttyNextKit.xcframework.zip" --live
build=/tmp/outpost-snapshot-build.REPLACE_ME
export DEVELOPER_DIR=/Applications/Xcode.app/Contents/Developer
xcrun simctl list devices available
~~~

Start [one live fixture and relay](../outpost-terminal-relay/README.md#run-the-live-basecamp-relay) in another shell. Copy its private directory into `trial`. Use one native client at a time, or follow the relay runbook for concurrent Rex access.

~~~sh
trial=/tmp/outpost-relay.REPLACE_ME
"$build/mac/OutpostSnapshot.app/Contents/MacOS/OutpostSnapshot" \
  --relay-port "$(cat "$trial/relay-port")" --relay-token "$(cat "$trial/relay-token")"
~~~

On iOS Simulator, choose an installed arm64 simulator and boot it if needed. Use the current live trial path.

~~~sh
simulator=REPLACE_WITH_AN_EXISTING_ARM64_SIMULATOR_UUID
xcrun simctl boot "$simulator" # Run if shut down.
xcrun simctl bootstatus "$simulator" -b
open -a "$DEVELOPER_DIR/Applications/Simulator.app" --args -CurrentDeviceUDID "$simulator"
xcrun simctl install "$simulator" "$build/sim/OutpostSnapshot.app"
xcrun simctl launch --terminate-running-process "$simulator" dev.basecamp.outpost-snapshot-fixture \
  --relay-port "$(cat "$trial/relay-port")" --relay-token "$(cat "$trial/relay-token")"
~~~

1. After **Connected**, click the terminal on Mac or tap **Keyboard** on Simulator. Type `12` and see events `31` then `32`. Use the history controls to see line 01 and return to live output.
2. Type `a` to enter the red alternate screen. Try Escape, Tab, Up, and Ctrl-C. On iOS the test view has those keys above the keyboard. Look for `1b`, `09`, `1b 4f 41`, and `03` as separate hex events. Type `?` for one cursor report from Rex and `q` to return to the main screen.
3. Use **Fit PTY to view** after changing the available width or height, then type `s`. Compare the reported PTY size to the connection status. The viewport can crop the initial 80×24 grid on compact Simulator widths until you request a fit.
4. Disconnect Outpost and use [the independent Rex CLI](../outpost-terminal-relay/README.md#inspect-the-same-session-through-rex) to send `x`. Connect again and verify the same PID, history and the new `input=78` event.

### Automated native live check

Start a fresh launcher for each run. Add `--verify-live` at the end of the macOS launch command. On Simulator, use this console launch after installing the app.

~~~sh
xcrun simctl launch --console-pty --terminate-running-process "$simulator" \
  dev.basecamp.outpost-snapshot-fixture \
  --relay-port "$(cat "$trial/relay-port")" --relay-token "$(cat "$trial/relay-token")" --verify-live
~~~

Each app should print `LIVE RELAY PASS` and exit. It checks rendered Metal frames, ordered PTY events, programmatic keyboard entry, the mode-aware special keys, a single terminal query response, fresh snapshot restoration, and an in-stream resize. Physical keyboard and touch behavior, manual window resizing, and compact and expanded physical-device behavior remain owner checks.
