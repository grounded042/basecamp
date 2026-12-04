# Outpost terminal relay experiment

The snapshot probe records two bounded Rex attachments and their subsequent ordered PTY bytes from one short-lived fixture. Its private output directory contains only GHOSTSNP snapshots and terminal bytes. Rex sockets, tickets, control messages, and identifiers stay on the probe side.

## Run the live Basecamp relay

Use Apple Silicon macOS, the installed Rex 1.0.1 CLI (API revision 31), and the repository Go toolchain. Build the [native app](../outpost-terminal-snapshot/README.md#build-and-launch-the-live-terminal) before starting the fixture so its five-minute lifetime is available for testing. Run this from the Basecamp root in a dedicated terminal.

~~~sh
bash experiments/outpost-terminal-relay/live-fixture.sh
~~~

The launcher prints a private `/tmp/outpost-relay.*` directory. It starts one fixed fixture with `--shell=none`, one Rex Unix socket with mode `0600`, and a Basecamp experiment listener on an ephemeral `127.0.0.1` port. The launcher keeps the port and synthetic bearer in separate owner-only files. Ctrl-C in the launcher stops both experiment processes. The fixture and relay have independent five-minute limits. Start a fresh launcher for each automated live test or native `--verify-live` run.

### Automated relay checks

Run the race tests and vet from the repository root. The Go live test uses the launched fixture and should be run with the SwiftUI app disconnected.

~~~sh
GOPROXY=off GOTOOLCHAIN=local go test -race ./experiments/outpost-terminal-relay/...
GOPROXY=off GOTOOLCHAIN=local go vet ./experiments/outpost-terminal-relay/...

trial=/tmp/outpost-relay.REPLACE_ME
relay_rex='/Applications/Rex.app/Contents/Helpers/Rex Server.rex/Contents/MacOS/rex'
OUTPOST_RELAY_TRIAL="$trial" OUTPOST_RELAY_REX="$relay_rex" OUTPOST_RELAY_LIVE=1 \
  GOPROXY=off GOTOOLCHAIN=local go test -race -count=1 -run '^TestLiveRelay$' \
  -v -timeout=30s ./experiments/outpost-terminal-relay
~~~

The live test checks rejected authorization and conversation IDs, methods and bounds, one active Outpost attachment, and a fresh attachment ID on reconnect. It attaches a second Rex client and moves resize ownership from Outpost to Rex and back. The fixture reports 74×22 while Outpost owns the block and 64×20 when Rex takes it. An Outpost proposal for 70×21 takes effect after Rex releases the block. Disconnecting Outpost returns ownership to the waiting Rex client. Official CLI capture and input verify the same fixture process while Outpost is attached, absent and attached again. Finally the client stops draining its HTTP response during the fixture's fixed 4 MiB burst. The test checks that the relay drops the viewer and the original PTY finishes the burst and accepts further Rex input.

### Inspect the same session through Rex

For a manual session, run these while Outpost is connected. Use the launcher directory from that run.

~~~sh
trial=/tmp/outpost-relay.REPLACE_ME
relay_rex='/Applications/Rex.app/Contents/Helpers/Rex Server.rex/Contents/MacOS/rex'
test -S "$trial/rex.sock"
session=$(plutil -extract session_id raw "$trial/fixture.json")
block=$(plutil -extract initial_windows.0.block_ids.0 raw "$trial/fixture.json")
rex_fixture() {
  test -S "$trial/rex.sock" || return 1
  env -i PATH=/usr/bin:/bin REX_HOME="$trial/rex-home" REX_RUNTIME_DIR="$trial/runtime" \
    "$relay_rex" --autostart=false --timeout 2s -S "$trial/rex.sock" "$1" \
    -s "$session" -b "$block" "${@:2}"
}
rex_fixture capture
rex_fixture send s
rex_fixture capture
~~~

The PID, event counter and PTY size agree with Outpost. Disconnect Outpost, send `x` through the same CLI function, then reconnect in Outpost. The fresh snapshot includes the event for `x` (`input=78`) and the same PID. The Go test commands above exercise the concurrent Rex resize claims on the same socket.

### Relay contract and limits

The launcher supplies the server's sole mapping from conversation `fixture` to Rex's session and block. All three loopback operations require the synthetic bearer. The GET attachment returns a fresh ID in `X-Outpost-Attachment`, which both POST operations require. The Rex socket, identifiers, tickets and resume tokens stay server-side.

| Request | Body or response |
| --- | --- |
| `GET /v1/conversations/fixture/terminal` | Stream of frames with a one-byte kind and four-byte big-endian payload length. Kind 1 carries two big-endian UInt16 grid dimensions followed by GHOSTSNP v1. Kind 2 carries PTY bytes. Kind 3 carries the canonical grid in the same four-byte format. |
| `POST /v1/conversations/fixture/terminal/input` | UTF-8 bytes from Ghostty, including control and escape sequences. Rex acknowledges the queued bytes before HTTP 204. |
| `POST /v1/conversations/fixture/terminal/resize` | Four-byte grid proposal. Rex applies it for the owner or when the proposing client later gains ownership. The stream reports the canonical grid. |

The relay uses Rex's nonce-marked metadata to find the initial snapshot boundary and to relay later canonical resizes in order. The fixed fixture uses the default Rex theme. The relay consumes theme records and ends the viewer stream on child exit. The renderer uses the pinned Ghostty mirror mode, leaving automatic terminal replies to Rex. A fresh attachment after disconnect restores current state and history. During an in-stream grid change Ghostty's mirror grid clips or pads existing rows. A fresh snapshot restores Rex's canonical reflow.

The experiment caps snapshots at 256 KiB, output messages at 64 KiB, Rex metadata at 4 KiB, input at 1 KiB, grids at 240×120, and each viewer's pending queue at eight frames. It caps attachments at two minutes, HTTP connections at 16, and concurrent commands at one. It protects socket and HTTP reads and writes with setup, request and write deadlines. Queue saturation or a stalled HTTP write drops the attachment and leaves the PTY running. The client has a 1 KiB input buffer and one latest resize proposal. See [trial evidence and open gates](../../docs/outpost-terminal-spike.md#live-basecamp-terminal-relay--2026-12-04-utc).

## Collect data for the GhosttyNextKit fixture

Run from the repository root on a Mac with the official Rex app and the project's Go toolchain installed.

~~~sh
bash experiments/outpost-terminal-relay/snapshot-fixture.sh
GOPROXY=off GOTOOLCHAIN=local go test ./experiments/outpost-terminal-relay/...
GOPROXY=off GOTOOLCHAIN=local go vet ./experiments/outpost-terminal-relay/...
~~~

The script runs one fresh server on a temporary Unix socket and stops it when the probe returns. It prints the path of the `renderer` directory for the [SwiftUI fixture](../outpost-terminal-snapshot/README.md). The Go test observes main output, closes the attachment, writes one event while disconnected, and observes the start of a cursor-positioning sequence on a witness attachment. It then opens a fresh attachment in the alternate screen, delivers the remaining escape bytes, checks Rex's cursor-position reply, and returns to the main screen at the host's 80×24 grid.

## Historical VT capture experiment

The commands below reproduce the earlier VT capture failure. See the [spike report](../../docs/outpost-terminal-spike.md#disposable-rex-relay-spike--2026-12-04-utc).

## Start a disposable Rex server on a Mac

Run this from the Basecamp repository root. It uses the official Rex executable bundled with the Mac app, a private temporary directory, and a Unix socket. The fixture exits after five minutes.

~~~sh
(
  set -eu
  umask 077
  relay_rex='/Applications/Rex.app/Contents/Helpers/Rex Server.rex/Contents/MacOS/rex'
  test -x "$relay_rex"
  relay_trial=$(mktemp -d /tmp/outpost-relay.XXXXXX)
  mkdir "$relay_trial/runtime" "$relay_trial/rex-home"
  touch "$relay_trial/init.lua"

  GOPROXY=off GOTOOLCHAIN=local go build -o "$relay_trial/fixture" ./experiments/outpost-terminal-relay/fixture
  GOPROXY=off GOTOOLCHAIN=local go test -c -o "$relay_trial/capture.test" ./experiments/outpost-terminal-relay
  printf 'Disposable directory for the operator shell: %s\n' "$relay_trial"

  exec env -i PATH=/usr/bin:/bin \
    REX_HOME="$relay_trial/rex-home" REX_RUNTIME_DIR="$relay_trial/runtime" \
    "$relay_rex" --autostart=false server run --listen "unix://$relay_trial/rex.sock" \
    --socket-mode 0600 --state-dir "$relay_trial/state" --config "$relay_trial/init.lua" \
    --restore=false --no-fs --max-sessions 1 --max-blocks 1 --max-windows 1 --max-panes 1
)
~~~

## Run the probe and inspect the same fixture

In a second shell, set `relay_trial` to the directory printed above. These commands use that exact socket and start only the fixed Go fixture. Run the test once per fresh fixture.

~~~sh
relay_trial=/tmp/outpost-relay.REPLACE_ME
relay_rex='/Applications/Rex.app/Contents/Helpers/Rex Server.rex/Contents/MacOS/rex'

relay_rex_cli() {
  test -S "$relay_trial/rex.sock" || return 1
  env -i PATH=/usr/bin:/bin \
    REX_HOME="$relay_trial/rex-home" REX_RUNTIME_DIR="$relay_trial/runtime" \
    "$relay_rex" --autostart=false --timeout 3s -S "$relay_trial/rex.sock" "$@"
}

(
  set -eu
  umask 077
  relay_rex_cli api call server.version
  relay_rex_cli new outpost-relay --json --cwd "$relay_trial" --shell=none \
    -- "$relay_trial/fixture" > "$relay_trial/fixture.json"
  env -i PATH=/usr/bin:/bin OUTPOST_RELAY_TRIAL="$relay_trial" OUTPOST_RELAY_REX="$relay_rex" \
    "$relay_trial/capture.test" -test.v -test.timeout=30s

  relay_session=$(plutil -extract session_id raw "$relay_trial/fixture.json")
  relay_block=$(plutil -extract initial_windows.0.block_ids.0 raw "$relay_trial/fixture.json")
  relay_rex_cli capture -s "$relay_session" -b "$relay_block"
  relay_rex_cli send -s "$relay_session" -b "$relay_block" s
  for attempt in 1 2 3 4 5 6 7 8 9 10; do
    relay_capture=$(relay_rex_cli capture -s "$relay_session" -b "$relay_block")
    case "$relay_capture" in
      *'input=73'*) printf '%s\n' "$relay_capture"; exit 0 ;;
    esac
    sleep 0.1
  done
  exit 1
)
~~~

The test should report a missing `g` when capture comes first and an overlapping `d` when attachment comes first. The official CLI can still read the same process marker and history. Press Ctrl-C in the server shell when done to end the disposable session. Remove the printed temporary directory after the server stops.
