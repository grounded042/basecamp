#!/bin/sh
# Owner-operated dedicated-account synthetic SIWC verification for UID/GID 5500.
# Exercises cross-account browser authorization, file persistence (0700/0600),
# refresh-token rotation, ordinary personal access denial, revocation, and cleanup.
# Zero host activation, zero real credentials, zero operational model calls.
set -eu

repo_root="$(cd "$(dirname "$0")/.." && pwd -P)"
stage=/private/tmp/bc-siwc-stage
service_user=basecamp
service_home=/private/var/db/basecamp
devkit_rev=0a36fefeb913055c8c7a1a29b63d82b96b2e841a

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

# Reuse existing staged non-secret artifacts if present, otherwise stage fresh.
if [ ! -x "$stage/basecamp" ] || [ ! -f "$stage/devkit/packages/local/dist/oauth.js" ] || [ ! -f "$stage/siwc-session.mjs" ]; then
  umask 022
  /bin/rm -rf -- "$stage"
  /bin/mkdir -m 0755 "$stage" "$stage/npm-home"
  env -i HOME="$stage/npm-home" PATH=/usr/bin:/bin GIT_CONFIG_NOSYSTEM=1 \
    GIT_CONFIG_GLOBAL=/dev/null GIT_TERMINAL_PROMPT=0 /usr/bin/git \
    clone --quiet --no-checkout --template= \
    https://github.com/openai/sign-in-with-chatgpt-devkit.git "$stage/devkit"
  env -i HOME="$stage/npm-home" PATH=/usr/bin:/bin GIT_CONFIG_NOSYSTEM=1 \
    GIT_CONFIG_GLOBAL=/dev/null GIT_TERMINAL_PROMPT=0 /usr/bin/git \
    -C "$stage/devkit" checkout --quiet --detach "$devkit_rev"
  test "$(env -i HOME="$stage/npm-home" PATH=/usr/bin:/bin GIT_CONFIG_NOSYSTEM=1 GIT_CONFIG_GLOBAL=/dev/null /usr/bin/git -C "$stage/devkit" rev-parse HEAD)" = "$devkit_rev"
  (
    cd "$stage/devkit"
    : > "$stage/npm-home/user-npmrc"
    : > "$stage/npm-home/global-npmrc"
    env -i PATH="$PATH" HOME="$stage/npm-home" npm ci --ignore-scripts --no-audit --no-fund \
      --userconfig "$stage/npm-home/user-npmrc" --globalconfig "$stage/npm-home/global-npmrc" \
      --cache "$stage/npm-cache" --workspace @siwc/local --include-workspace-root
    env -i PATH="$PATH" HOME="$stage/npm-home" ./node_modules/.bin/tsc -p packages/local/tsconfig.json
  )
  (
    cd "$repo_root"
    GOPROXY=off GOTOOLCHAIN=local go build -o "$stage/basecamp" ./cmd/basecamp
    /bin/cp scripts/siwc-session.mjs "$stage/siwc-session.mjs"
  )
  /bin/chmod -R a+rX "$stage"
  /bin/rm -rf -- "$stage/npm-home" "$stage/npm-cache"
fi

printf '%s\n' "Authenticating sudo once on this terminal for $service_user (UID/GID 5500)..."
/usr/bin/sudo -v

# Verify personal account cannot access service home before test.
if /bin/ls "$service_home" >/dev/null 2>&1; then
  printf '%s\n' "Unexpected personal read access to $service_home" >&2
  exit 1
fi

printf '%s\n' 'Running dedicated-account synthetic SIWC verification (your browser will open briefly and show "Return to your app")...'
node "$repo_root/tests/siwc/cross-account-verify.mjs" \
  --devkit "$stage/devkit/packages/local/dist" \
  --basecamp "$stage/basecamp" \
  --helper "$stage/siwc-session.mjs" \
  --service-user "$service_user" \
  --service-home "$service_home" \
  --open-personal-browser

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
