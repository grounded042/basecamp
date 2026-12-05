#!/bin/sh
# Owner-operated dedicated-account synthetic SIWC verification for UID/GID 5500.
# Exercises native Go cross-account browser authorization, file persistence (0700/0600),
# refresh-token rotation, ordinary personal access denial, revocation, and cleanup.
# Zero JavaScript/Node/npm/DevKit, zero host activation, zero real credentials,
# zero operational model calls.
set -eu

repo_root="$(cd "$(dirname "$0")/.." && pwd -P)"
stage=/private/tmp/bc-siwc-stage
service_user=basecamp
service_home=/private/var/db/basecamp

if [ "$(id -un)" = root ]; then
  printf '%s\n' 'Run this script as the ordinary personal owner account (not root).' >&2
  exit 1
fi
if [ "$(id -u "$service_user"):$(id -g "$service_user")" != "5500:5500" ]; then
  printf '%s\n' "Expected reserved $service_user account to have UID/GID 5500:5500." >&2
  exit 1
fi

cleanup() {
  /bin/rm -rf -- "$stage"
  /usr/bin/sudo -k 2>/dev/null || true
}
trap cleanup EXIT

umask 022
/bin/rm -rf -- "$stage"
/bin/mkdir -m 0755 "$stage"
(
  cd "$repo_root"
  GOPROXY=off GOTOOLCHAIN=local go build -tags siwcsynthetic -o "$stage/basecamp" ./cmd/basecamp
)
/bin/chmod 0755 "$stage/basecamp"

printf '%s\n' "Authenticating sudo once on this terminal for $service_user (UID/GID 5500)..."
/usr/bin/sudo -v

# Verify personal account cannot access service home before test.
if /bin/ls "$service_home" >/dev/null 2>&1; then
  printf '%s\n' "Unexpected personal read access to $service_home" >&2
  exit 1
fi

printf '%s\n' 'Running native Go dedicated-account synthetic SIWC verification (your browser will open briefly and show "Return to your app")...'
(
  cd "$repo_root"
  BASECAMP_VERIFY_DEDICATED_ACCOUNT=1 \
  BASECAMP_SYNTHETIC_BIN="$stage/basecamp" \
  BASECAMP_SERVICE_USER="$service_user" \
  BASECAMP_SERVICE_HOME="$service_home" \
  BASECAMP_OPEN_BROWSER=1 \
  GOPROXY=off GOTOOLCHAIN=local go test -v -count=1 ./internal/siwc -run '^TestDedicatedAccountCrossContext$'
)

# Verify cleanup of any temporary synthetic directory under /private/var/db/basecamp.
leftover="$(cd / && /usr/bin/sudo -n -u "$service_user" -- /usr/bin/find "$service_home" -maxdepth 1 -name 'siwc-cross-account-*' -print)"
if [ -n "$leftover" ]; then
  printf 'Leftover synthetic directory under %s: %s\n' "$service_home" "$leftover" >&2
  exit 1
fi

# Verify cleanup of temporary staging directory (trap also runs on exit).
/bin/rm -rf -- "$stage"
test ! -e "$stage"
printf '%s\n' "Cleanup verified: zero siwc-cross-account-* directories under $service_home and $stage removed."
