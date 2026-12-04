#!/bin/bash
# Run from the Basecamp root. The only retained renderer inputs are fixture bytes.
set -euo pipefail
umask 077
relay_rex='/Applications/Rex.app/Contents/Helpers/Rex Server.rex/Contents/MacOS/rex'
test -x "$relay_rex"
relay_trial=$(mktemp -d /tmp/outpost-relay.XXXXXX)
mkdir "$relay_trial/runtime" "$relay_trial/rex-home"
touch "$relay_trial/init.lua"

export GOPROXY=off GOTOOLCHAIN=local
go build -o "$relay_trial/fixture" ./experiments/outpost-terminal-relay/fixture
go test -c -o "$relay_trial/probe.test" ./experiments/outpost-terminal-relay

rex_env() {
  env -i PATH=/usr/bin:/bin REX_HOME="$relay_trial/rex-home" REX_RUNTIME_DIR="$relay_trial/runtime" "$relay_rex" "$@"
}

env -i PATH=/usr/bin:/bin REX_HOME="$relay_trial/rex-home" REX_RUNTIME_DIR="$relay_trial/runtime" \
  "$relay_rex" --autostart=false server run --listen "unix://$relay_trial/rex.sock" \
  --socket-mode 0600 --state-dir "$relay_trial/state" --config "$relay_trial/init.lua" \
  --restore=false --no-fs --max-sessions 1 --max-blocks 1 --max-windows 1 --max-panes 1 \
  > "$relay_trial/server.log" 2>&1 &
relay_pid=$!
trap 'kill -TERM "$relay_pid" 2>/dev/null || true; wait "$relay_pid" || true' EXIT
trap 'exit 1' INT TERM

for attempt in {1..30}; do
  test ! -S "$relay_trial/rex.sock" || break
  sleep 0.1
done
test -S "$relay_trial/rex.sock"
rex_env --autostart=false --timeout 3s -S "$relay_trial/rex.sock" api call server.version
rex_env --autostart=false --timeout 3s -S "$relay_trial/rex.sock" \
  new outpost-relay --json --cwd "$relay_trial" --shell=none -- "$relay_trial/fixture" \
  > "$relay_trial/fixture.json"
env -i PATH=/usr/bin:/bin OUTPOST_RELAY_TRIAL="$relay_trial" OUTPOST_RELAY_REX="$relay_rex" \
  OUTPOST_RELAY_SNAPSHOT=1 "$relay_trial/probe.test" -test.run '^TestRexSnapshot$' -test.v -test.timeout=30s
