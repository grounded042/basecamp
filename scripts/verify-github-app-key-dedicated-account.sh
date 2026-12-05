#!/bin/sh
# Owner-operated dedicated-account synthetic GitHub App RSA key verification for UID/GID 5500.
# Exercises Basecamp-managed file-backed RSA key enrollment (via private stdin pipe),
# 0700/0600 permissions, zero ACLs, ordinary personal-account read denial, RS256 App JWT
# signing against a local synthetic GitHub API, atomic replacement, explicit local removal,
# and zero-leftover cleanup.
# Zero Keychain, zero real GitHub credentials, zero host activation, zero operational inference.
set -eu

repo_root="$(cd "$(dirname "$0")/.." && pwd -P)"
stage=/private/tmp/bc-github-key-stage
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
  GOPROXY=off GOTOOLCHAIN=local go build -tags publishsynthetic -o "$stage/basecamp" ./cmd/basecamp
)
/bin/chmod 0755 "$stage/basecamp"

printf '%s\n' "Authenticating sudo once on this terminal for $service_user (UID/GID 5500)..."
/usr/bin/sudo -v

# Verify personal account cannot access service home before test.
if /bin/ls "$service_home" >/dev/null 2>&1; then
  printf '%s\n' "Unexpected personal read access to $service_home" >&2
  exit 1
fi

printf '%s\n' 'Running dedicated-account synthetic GitHub App RSA key verification (zero real GitHub calls)...'
(
  cd "$repo_root"
  BASECAMP_VERIFY_DEDICATED_ACCOUNT=1 \
  BASECAMP_SYNTHETIC_BIN="$stage/basecamp" \
  BASECAMP_SERVICE_USER="$service_user" \
  BASECAMP_SERVICE_HOME="$service_home" \
  GOPROXY=off GOTOOLCHAIN=local go test -v -count=1 ./internal/publish -run '^TestDedicatedAccountAppKeySigning$'
)

# Verify cleanup of any temporary synthetic directory under /private/var/db/basecamp.
leftover="$(cd / && /usr/bin/sudo -n -u "$service_user" -- /usr/bin/find "$service_home" -maxdepth 1 -name 'github-key-verify-*' -print)"
if [ -n "$leftover" ]; then
  printf 'Leftover synthetic directory under %s: %s\n' "$service_home" "$leftover" >&2
  exit 1
fi

# Verify cleanup of temporary staging directory (trap also runs on exit).
/bin/rm -rf -- "$stage"
test ! -e "$stage"
printf '%s\n' "Cleanup verified: zero github-key-verify-* directories under $service_home and $stage removed."
