#!/bin/bash
# Run from the Basecamp root. Ctrl-C stops the relay and this Rex instance.
set -euo pipefail
umask 077
relay_rex='/Applications/Rex.app/Contents/Helpers/Rex Server.rex/Contents/MacOS/rex'
test -x "$relay_rex"
trial=$(mktemp -d /tmp/outpost-relay.XXXXXX)
mkdir "$trial/runtime" "$trial/rex-home"
touch "$trial/init.lua"
/usr/bin/openssl rand -hex 16 > "$trial/relay-token"

export GOPROXY=off GOTOOLCHAIN=local
go build -o "$trial/fixture" ./experiments/outpost-terminal-relay/fixture
go build -o "$trial/relay" ./experiments/outpost-terminal-relay/cmd

rex_env() {
  env -i PATH=/usr/bin:/bin REX_HOME="$trial/rex-home" REX_RUNTIME_DIR="$trial/runtime" "$relay_rex" "$@"
}

env -i PATH=/usr/bin:/bin REX_HOME="$trial/rex-home" REX_RUNTIME_DIR="$trial/runtime" \
  "$relay_rex" --autostart=false server run --listen "unix://$trial/rex.sock" \
  --socket-mode 0600 --state-dir "$trial/state" --config "$trial/init.lua" \
  --restore=false --no-fs --max-sessions 1 --max-blocks 1 --max-windows 1 --max-panes 1 \
  > "$trial/server.log" 2>&1 &
rex_pid=$!
relay_pid=''
cleanup() {
  if [[ -n "$relay_pid" ]]; then
    kill -TERM "$relay_pid" 2>/dev/null || true
    wait "$relay_pid" || true
  fi
  kill -TERM "$rex_pid" 2>/dev/null || true
  wait "$rex_pid" || true
}
trap cleanup EXIT
trap 'exit 1' INT TERM

for attempt in {1..30}; do
  test ! -S "$trial/rex.sock" || break
  sleep 0.1
done
test -S "$trial/rex.sock"
rex_env --autostart=false --timeout 3s -S "$trial/rex.sock" api call server.version
rex_env --autostart=false --timeout 3s -S "$trial/rex.sock" \
  new outpost-relay --json --cwd "$trial" --shell=none -- "$trial/fixture" > "$trial/fixture.json"

"$trial/relay" "$trial" &
relay_pid=$!
for attempt in {1..30}; do
  test ! -s "$trial/relay-port" || break
  sleep 0.1
done
test -s "$trial/relay-port"
printf 'Live trial directory: %s\n' "$trial"
wait "$relay_pid"
