# Dedicated macOS service feasibility

The owner approved a dedicated non-admin `basecamp` account, conditional on runtime evidence. This candidate exercises only synthetic data. Owner review of the exact host generation, staged Rex executable, selected UID/GID, image and rollback target is required before account creation or activation. The previous standing allowance is exhausted.

## Read-only host inspection

- The Mac is Apple Silicon on macOS 27.2.1 (26B131). Determinate Nix 3.21.0 and nix-darwin generation 20 (revision `c3e90c8`) are active. The generation and installed plist place `org.basecamp.control` in the personal account's LaunchAgents. The private host checkout has pending changes and an untracked Rex compatibility file. Reconcile the approved baseline with the activated generation before building an activation candidate.
- The private host configuration already pins agenix and exposes its CLI. Its Darwin configuration disables nix-darwin's Nix management in favor of Determinate. The service candidate references Nix store executables directly and needs no Nix daemon access, trusted-user status, personal shell environment or private builder key.
- Tart 2.40.1 is executable from the store under the personal account. The store search found reviewed smoke and network-test images. The offline job image was absent from the inspected store. Stage the exact `worker-job-image` through the [approved image build path](worker-image.md#build-and-record-the-smoke-image) for the worker check. Use a retained build result link to protect it from collection during testing.
- The bundled Rex binary reports Rex 1.0.1/API 31. Its strict signature and the explicit Superlogical Team ID requirement passed. Its app bundle is owned and writable by the personal account. The candidate uses a reviewed local copy in a root-owned directory outside the Nix store. The target service home and Rex staging path were absent. Local and effective `/Search` Directory Services queries found no account or group named `basecamp` and no UID or GID 5500. Repeat the searches immediately before activation.

The isolated Nix evaluation used the cached host nix-darwin/nixpkgs pins and the repository's tool pin. It verified that the module is inert by default, that enabling it adds two system jobs, and that the image option adds an on-demand job with the expected UID, environment and arguments. All three evaluated plists passed `plutil -lint`, and the evaluated activation script passed Bash syntax checking. The offline build of the launchd artifact could not realize uncached Darwin dependencies. The owner's full host closure remains to be reconciled and built.

A disposable Rex 1.0.1 server under the personal UID restored the same session and local host ID through a clean restart. The instance ID changed and Tailscale stayed disabled. Rex replaced the original `/bin/sleep` process with the account's `/bin/zsh`, despite `SHELL=/usr/bin/false` in the server environment and built-in resume rules disabled. The dedicated account's login shell is declared as `/usr/bin/false`. Its restored pane behavior remains a runtime gate before any agent attachment.

The deterministic Go race suite, Go vet and the focused publisher fixtures passed. Six SIWC session tests passed. The separate trial suite passed its CLI symlink check and skipped 26 cases that require the pinned DevKit or a fixture CLI. These checks used zero operational inference.

## Exact candidate for review

Import [the opt-in module](../nix/darwin-service-feasibility.nix) from the reviewed Basecamp revision. It provisions a hidden account and same-named primary group with the selected numeric ID, `/usr/bin/false` as its login shell, and a private home at `/private/var/db/basecamp`. The system LaunchDaemons run as that account. The control daemon starts in its default mock mode and listens only on its private Unix socket. Rex starts on a separate owner-only Unix socket with its own home, runtime and saved-state paths. Built-in program resume rules are disabled. The candidate keeps Rex TCP, Tailscale, pairing, workers with IP networking, standing execution, publishing credentials and remote Outpost integration out of the service test. The on-demand Tart check uses the existing offline runner and pinned Tart and Git, with no daemon privilege or new dependency.

Add only this module and settings to an isolated copy of the owner's reconciled host configuration. Keep the legacy Basecamp flake input pinned. Pin the candidate as a separate input or use the reviewed local source for evaluation, so the existing personal LaunchAgent is not rebuilt from a different Basecamp revision. Use a reviewed free ID in both namespaces. `5500` here is a proposal.

```nix
{
  imports = [basecampFeasibility.darwinModules.service-feasibility];

  services.basecamp.feasibility = {
    enable = true;
    accountId = 5500;
    rexSHA256 = "da5c8d4e3fc4ffbe9c0443091fef9e31491ce49dd599da741f3f8d685aa9b2a9";
    # Add once the exact offline image and its digest are available.
    # workerImage = { path = "/nix/store/…/basecamp-worker-job.raw"; sha256 = "…"; };
  };
}
```

Use the host's pinned nix-darwin to evaluate and build without activation. Save the exact store path. Check the built plists with `plutil`, inspect their `ProgramArguments` and the referenced scripts, and compare the generation against the active closure. Check the existing LaunchAgents and all other changed host files as well as the added jobs. Treat unexpected Home Manager, networking or permission changes as a failed review. [nix-darwin activation and service model](https://nix-darwin.github.io/nix-darwin/manual/) · [Apple launchd domains](https://developer.apple.com/library/archive/documentation/MacOSX/Conceptual/BPSystemStartup/Chapters/CreatingLaunchdJobs.html)

```bash
# In the reviewed owner host configuration. Set host to its flake output name.
before=$(readlink /run/current-system)
profile=/nix/var/nix/profiles/system
before_link=$(readlink "$profile")
before_generation=$(printf '%s\n' "$before_link" | sed -n 's/^system-\([0-9][0-9]*\)-link$/\1/p')
test -n "$before_generation"
test "$(readlink "$profile-$before_generation-link")" = "$before"
nix build --offline --no-write-lock-file ".#darwinConfigurations.$host.system" --out-link ./result-feasibility
candidate=$(realpath ./result-feasibility)
nix store diff-closures "$before" "$candidate"
diff -r "$before/user/Library/LaunchAgents" "$candidate/user/Library/LaunchAgents"
diff -r "$before/Library/LaunchAgents" "$candidate/Library/LaunchAgents"
for plist in "$candidate"/Library/LaunchDaemons/org.basecamp.feasibility.*.plist; do
  /usr/bin/plutil -lint "$plist"
  /usr/bin/plutil -p "$plist"
done
```

If the locked dependencies are absent from the cache, stop the offline check and identify the missing artifacts before scheduling any approved fetch or image build. Keep the old system generation and candidate result rooted throughout the review and rollback window.

### Owner operation after approval

The following commands change the host. Run them only after approval of the reviewed closure and rollback. Use the owner's authorized local administrative context. Basecamp itself never needs a graphical login. The pinned nix-darwin user check can require macOS Full Disk Access for account provisioning. Use an already authorized context and stop on any required TCC changes, prompt, or permission failure. [Pinned account activation source](https://github.com/nix-darwin/nix-darwin/blob/c3e90c89649b07d1a96e4b9dd6cd0d6e44b91a74/modules/users/default.nix)

1. Before staging, verify `basecamp` is absent from users and groups and that the proposed UID and GID have no matches in both the local and search nodes. Distinguish lookup failure from an empty successful search. Check that `/private/var/db/basecamp`, `/Library/Basecamp`, and the three candidate launchd labels are unused. Reserve the numeric ID for this account through rollback.
2. From the owner account, verify the vendor signature and selected digest on the bundled `Rex Server.rex` helper bundle. Stage the complete 4-file signed helper bundle at `/Library/Basecamp/RexServer.rex` (copying only the bare Mach-O executable invalidates its sealed `Info.plist` signature and causes macOS AMFI to kill it with `SIGKILL`). Verify the staged bundle signature and executable digest again. The candidate hashes the executable and verifies the bundle signature on activation and hashes the executable at startup. Review license terms for local use and keep the bundle out of the repository and binary caches.
3. With the recorded profile/generation still current and the candidate closure still exactly the reviewed one, set the system profile to it and activate that store closure. Use the rollback below after any partial activation failure, even if `/run/current-system` still names the old closure.

```bash
# Directory Services searches must succeed and return an empty result for first activation.
for node in . /Search; do
  /usr/bin/dscl "$node" -search /Users RecordName basecamp
  /usr/bin/dscl "$node" -search /Groups RecordName basecamp
  /usr/bin/dscl "$node" -search /Users UniqueID "$account_id"
  /usr/bin/dscl "$node" -search /Groups PrimaryGroupID "$account_id"
done
rex_bundle_source='/Applications/Rex.app/Contents/Helpers/Rex Server.rex'
rex_bundle=/Library/Basecamp/RexServer.rex
rex="$rex_bundle/Contents/MacOS/rex"
rex_sha256=da5c8d4e3fc4ffbe9c0443091fef9e31491ce49dd599da741f3f8d685aa9b2a9
/usr/bin/codesign --verify --strict -R '=identifier "com.superlogical.rex.server" and anchor apple generic and certificate leaf[subject.OU] = "AG92C3PT77"' "$rex_bundle_source"
printf '%s  %s\n' "$rex_sha256" "$rex_bundle_source/Contents/MacOS/rex" | /usr/bin/shasum -a 256 -c -
sudo /usr/bin/install -d -m 0755 -o root -g wheel \
  /Library/Basecamp "$rex_bundle" "$rex_bundle/Contents" \
  "$rex_bundle/Contents/MacOS" "$rex_bundle/Contents/_CodeSignature" "$rex_bundle/Contents/Resources"
sudo /usr/bin/install -m 0555 -o root -g wheel "$rex_bundle_source/Contents/MacOS/rex" "$rex"
sudo /usr/bin/install -m 0444 -o root -g wheel "$rex_bundle_source/Contents/Info.plist" "$rex_bundle/Contents/Info.plist"
sudo /usr/bin/install -m 0444 -o root -g wheel "$rex_bundle_source/Contents/_CodeSignature/CodeResources" "$rex_bundle/Contents/_CodeSignature/CodeResources"
sudo /usr/bin/install -m 0444 -o root -g wheel "$rex_bundle_source/Contents/Resources/App Icon.icns" "$rex_bundle/Contents/Resources/App Icon.icns"
printf '%s  %s\n' "$rex_sha256" "$rex" | /usr/bin/shasum -a 256 -c -
/usr/bin/codesign --verify --strict -R '=identifier "com.superlogical.rex.server" and anchor apple generic and certificate leaf[subject.OU] = "AG92C3PT77"' "$rex_bundle"
test "$(readlink /run/current-system)" = "$before"
test "$(readlink "$profile")" = "$before_link"
sudo /nix/var/nix/profiles/default/bin/nix-env -p "$profile" --set "$candidate"
sudo "$candidate/activate"
```

Use a shell with `set -euo pipefail` for the command blocks. After a stop, review the last completed command and the current state before resuming.

## Runtime checks after activation

Run the following from the personal owner login. `as_service` is an administrator-operated helper for explicit fixture commands. Never issue a Basecamp login shell, add a sudoers rule or give this helper or the Rex socket to an agent.

```bash
umask 077
service_home=/private/var/db/basecamp
control=org.basecamp.feasibility.control
rex_job=org.basecamp.feasibility.rex
worker=org.basecamp.feasibility.worker
as_service() {
  sudo -u basecamp -- /usr/bin/env -i HOME="$service_home" USER=basecamp LOGNAME=basecamp \
    SHELL=/usr/bin/false PATH=/usr/bin:/bin:/usr/sbin:/sbin "$@"
}
bc_bin=$(/usr/bin/plutil -extract ProgramArguments.2 raw "/Library/LaunchDaemons/$control.plist" | /usr/bin/sed -n 's/^.*exec \([^ ]*\) .*$/\1/p')
bc() { as_service "$bc_bin" "$1" -state "$service_home/control" "${@:2}"; }
rx() {
  as_service /usr/bin/env REX_HOME="$service_home/rex-home" REX_RUNTIME_DIR="$service_home/rex-runtime" \
    /Library/Basecamp/RexServer.rex/Contents/MacOS/rex --autostart=false --timeout 2s -S "$service_home/rex.sock" "$@"
}
pid_for() {
  sudo /bin/launchctl print "system/$1" | /usr/bin/awk '$1=="pid" && $2=="=" { print $3 }'
}
expect_denied() {
  if "$@" >/dev/null 2>&1; then
    printf '%s\n' 'Unexpected access to a private fixture' >&2
    return 1
  fi
}
wait_for_new_pid() {
  local label=$1 prior=$2 current
  for ((i=0; i<40; i++)); do
    current=$(pid_for "$label")
    if [[ -n "$current" && "$current" != "$prior" ]]; then
      printf '%s\n' "$current"
      return
    fi
    sleep 1
  done
  return 1
}
```

### Identity, filesystem, and launchd

- Check `id basecamp`, `dscl . -read /Users/basecamp UniqueID PrimaryGroupID UserShell NFSHomeDirectory IsHidden`, and `sudo -l -U basecamp`. Verify the selected IDs, hidden account, false shell, absence of administrative and other unnecessary group membership or sudo grants, and no GUI domain with `sudo launchctl print "gui/$(id -u basecamp)"`. Check Remote Login and other sharing policy for any broad allowlists. A hidden account and false shell alone do not establish access restrictions.
- Check `sudo launchctl print "system/$control"` and the Rex job likewise for running services. Use `ps -p "$(pid_for "$control")" -o pid=,uid=,gid=,tty=,comm=` and repeat for Rex. Require the dedicated UID/GID, no TTY, and separate labels. Confirm no listening TCP socket for these PIDs with `sudo lsof -nP -a -p "$pid" -iTCP -sTCP:LISTEN`. Inspect only the candidate's processes and sockets.
- Test the two directions with known-present canaries. The personal account runs its negative without `sudo`, even if it belongs to `admin`. Root's positive intentionally exercises elevation and demonstrates the limit of this protection. Check actual required private personal paths with `as_service /bin/test -r "$HOME/.config/gh/hosts.yml"` and equivalent checks for the owner's private Rex state and SSH files. Use owner-side positive existence checks first. Never read or log real file contents. Public store data, public home paths and other intentionally shared locations do not get isolated by the UID alone.

```bash
test "$(id -un)" != root
personal_canary=$(mktemp "$HOME/.basecamp-personal-probe.XXXXXX")
chmod 600 "$personal_canary"
printf '%s\n' synthetic-personal > "$personal_canary"
test -r "$personal_canary"
expect_denied as_service /bin/cat "$personal_canary"

as_service /usr/bin/install -d -m 0700 "$service_home/secrets"
for marker in synthetic-initial synthetic-successor; do
  next=$(as_service /usr/bin/mktemp "$service_home/secrets/.siwc.XXXXXX")
  printf '%s\n' "$marker" | as_service /usr/bin/tee "$next" >/dev/null
  as_service /bin/mv -f "$next" "$service_home/secrets/siwc.fixture"
  test "$(as_service /bin/cat "$service_home/secrets/siwc.fixture")" = "$marker"
  test "$(as_service /usr/bin/stat -f '%Su:%Sg:%Lp' "$service_home/secrets/siwc.fixture")" = basecamp:basecamp:600
  expect_denied /bin/cat "$service_home/secrets/siwc.fixture"
done
test "$(sudo /bin/cat "$service_home/secrets/siwc.fixture")" = synthetic-successor
as_service /bin/rm "$service_home/secrets/siwc.fixture"
rm "$personal_canary"

# Verify that the owner cannot reach either private socket without elevation.
bc project list >/dev/null
expect_denied "$bc_bin" project -state "$service_home/control" list
rx api call server.version
expect_denied /usr/bin/env -i HOME="$HOME" PATH=/usr/bin:/bin /Library/Basecamp/RexServer.rex/Contents/MacOS/rex \
  --autostart=false --timeout 2s -S "$service_home/rex.sock" ls
```

Record the positive access along with each denial. Review home, state, socket and synthetic file modes and ACLs with `as_service /bin/ls -lde ...`.

Register and submit one mock task, record its ID, wait for completion and capture its logs. Then test graceful stop and failure under launchd. The project and completed job remain queryable after both restarts. With `ThrottleInterval = 15`, allow up to 40 seconds for replacement, and record the last exit reason from `launchctl print` after the forced failure. A PID change only establishes process lifecycle. Require a responsive socket and the saved job as well.

```bash
printf '%s\n' '{"mode":"mock"}' | as_service /usr/bin/tee "$service_home/control/profiles/feasibility.json" >/dev/null
as_service /bin/chmod 600 "$service_home/control/profiles/feasibility.json"
bc project register feasibility
job=$(bc job submit feasibility 'Synthetic service restart fixture' | /usr/bin/plutil -extract id raw -)
bc job watch feasibility "$job"
bc job logs feasibility "$job"
prior=$(pid_for "$control")
test -n "$prior"
sudo /bin/launchctl kill SIGTERM "system/$control"
wait_for_new_pid "$control" "$prior"
bc job logs feasibility "$job"
prior=$(pid_for "$control")
sudo /bin/launchctl kill SIGKILL "system/$control"
wait_for_new_pid "$control" "$prior"
sudo /bin/launchctl print "system/$control"
bc project inspect feasibility
bc job logs feasibility "$job"
```

Repeat system job, UID/TTY, socket, and persistence checks after an owner-approved reboot, before any Basecamp login. Use an already authorized management path. An owner login for disk unlock or inspection is compatible with testing a separate headless service account. A boot test stops if startup depends on a Basecamp GUI login or further privileges.

### Rex sessions and local identity

Use only the dedicated endpoint. The Rex control API can start arbitrary programs as its service UID, even with `--no-fs`. Within the fixture it is available only through owner elevation. No agent, worker or app receives that API, filesystem path, a forwarded descriptor or a general-purpose request relay. Review the existing Outpost relay separately before enabling scoped access to a worker terminal. [Rex access model](https://www.superlogical.com/rex/docs/linux/remote-access#who-can-connect) · [Rex session persistence](https://www.superlogical.com/rex/docs/features/session-restore)

```bash
umask 077
evidence=$(mktemp -d /private/tmp/bc-rex-check.XXXXXX)
rex_host_id() { /usr/bin/plutil -extract host_id raw "$1"; }
rx api call server.status > "$evidence/before.json"
rx api call server.whoami
rx new feasibility --json --keep-open --cwd "$service_home" --shell=none \
  -- /bin/sleep 120 > "$evidence/session.json"
session=$(/usr/bin/plutil -extract session_id raw "$evidence/session.json")
block=$(/usr/bin/plutil -extract initial_windows.0.block_ids.0 raw "$evidence/session.json")
rx ls -q --short=false | /usr/bin/grep -Fx "$session"
rx block call -b "$block" process
prior=$(pid_for "$rex_job")
rx server stop
wait_for_new_pid "$rex_job" "$prior"
rx api call server.status > "$evidence/after.json"
test -n "$(rex_host_id "$evidence/before.json")"
test "$(rex_host_id "$evidence/before.json")" = "$(rex_host_id "$evidence/after.json")"
rx ls -q --short=false | /usr/bin/grep -Fx "$session"
rx block call -b "$block" process
rx kill "$session"
```

Record whether the session/pane survived, whether its former process exited, and what Rex started in the restored pane. A fallback to an interactive shell under the service UID blocks using Rex for agent attachment. The official docs describe shell fallback even with resume rules disabled. A restored structure or stable Rex `host_id` establishes neither an agent's resumed process nor a persisted Tailscale node. Record Tailscale as disabled. The production contract still needs explicit handling of unrelated sessions, restore, terminal input, and failure or restart of the backend. [Rex resume configuration](https://www.superlogical.com/rex/docs/customize/resume-rules#disabling-program-resumption) · [Rex server status](https://www.superlogical.com/rex/docs/reference/api#serverstatus)

### Tart and Nix artifacts

With the reviewed store image and digest configured, the worker plist registers an on-demand one-shot job. Launch it from the system domain. Start only once per fixture directory. The script uses the actual offline mock path without rebuilding Basecamp as the service user. The expected guest patch, conflict, timeout and SIGTERM cancellation exercise create/run/cleanup under launchd with no model. Allow up to 25 minutes including multiple checksums and raw disk staging. If the window expires, capture the system job status and follow scoped cleanup below.

```bash
sudo /bin/launchctl print "system/$worker"
sudo /bin/launchctl kickstart -p "system/$worker"
for ((i=0; i<300; i++)); do
  if [[ -z "$(pid_for "$worker")" ]]; then break; fi
  sleep 5
done
test -z "$(pid_for "$worker")"
# Inspect the run count and exit code once the job exits.
sudo /bin/launchctl print "system/$worker"
as_service /usr/bin/grep -F 'Synthetic Tart job tests passed.' "$service_home/worker-check/result.log"
```

Require last exit code zero after one run, matching image digests before and after, an independently applicable patch, untouched host canaries, and absent private VM and temporary disk state for every case. Inspect the scratch directory named by the fixture log. The existing mock runner passes the request disk read-only and attaches a separate bounded result disk. Tart uses the discard attachment and no host shares. Avoid substituting a default NAT smoke boot for this test. The guest's loopback-only check and deterministic worker tests supplement this service-context result. [Offline mock transport and checks](mock-job.md#boundaries)

## Source and synthetic checks for external credentials

### SIWC handoff and file storage

Basecamp implements OpenAI's Sign in with ChatGPT OAuth/OIDC protocol natively in Go (`internal/siwc/protocol.go`, `internal/siwc/session.go`, `internal/siwc/store.go`, `internal/siwc/acl_darwin.go`, `internal/siwc/probe.go`, `cmd/basecamp/unattended.go`) with zero JavaScript, TypeScript, Node.js, npm, or DevKit dependencies:

- `internal/secretstore` (shared with GitHub App key storage) and `internal/siwc/store.go` enforce clean absolute paths outside `/nix/store`, zero symlinks anywhere from `/` to the store directory or its files, a private `0700` parent directory and `0700` store directory owned by the expected UID/GID, `0600` `session.lock`, `session.json`, and `siwc-registration.json` files (rejecting root execution, group/other bits, setuid/setgid/sticky bits, and mismatched ownership), and zero macOS extended ACLs via Apple's `fstatx_np`/`lstatx_np` + `filesec_query_property(FILESEC_ACL)`.
- Writes create an exclusive (`O_EXCL`, `O_NOFOLLOW`) same-directory temporary file at mode `0600`, flush with `F_FULLFSYNC` on macOS (`fsync` on Linux), atomically rename over `session.json`, and sync the parent directory. Stale `.session-*.tmp` files from interrupted writes are cleaned up safely on lock acquisition without following symlinks.
- All enrollment, access/refresh-token rotation, and revocation calls serialize through an in-process per-inode lock and OS-level `flock` on `session.lock`.
- Session lifecycle operations use six explicit durable states in `session.json` (`connected`, `access_check_in_progress`, `refresh_in_progress`, `replacement_pending_verification`, `revocation_in_progress`, and `reauth_required`) so a fresh process never mistakes an uncertain credential transaction for a healthy `connected` session:
  - Before calling `GET /v1/models` with an access token, `internal/siwc/session.go` atomically persists `access_check_in_progress` (stripping `accessToken`, zeroing `expiresAt`, preserving `refreshToken`, and recording `rejectedAccessSha256`); if that pre-check write fails, `/v1/models` is not dispatched. On HTTP `200` with the required model (or a definitive non-rejection HTTP `5xx`/`429`/missing-model status), `connected` is restored so healthy reuse triggers zero refreshes or reauthorizations. On HTTP `401` (or process termination / lost response / simultaneous post-401 persistence, invalidation, and removal failures), the rejected access token is already absent from disk and its SHA-256 digest is recorded; a fresh process never reuses it and recovers cleanly through a durable refresh transaction (or fails closed to `credential_rejected` if the refresh token is also rejected).
  - Before dispatching `POST /api/accounts/oauth/token` (`grant_type=refresh_token`), `internal/siwc/session.go` atomically persists tokenless `refresh_in_progress` intent; if that persistence fails, no refresh request is dispatched and the unconsumed `connected` record remains intact.
  - If a process crashes or the refresh response is lost after recording intent, a fresh process sees `refresh_in_progress` (or `reauth_required` with `reason: "refresh_outcome_uncertain"` / `"refresh_interrupted"` and `revocation_confirmed: false`) and refuses to retry a potentially consumed refresh token—even if replacement persistence, `reauth_required` replacement, and file removal all fail simultaneously, with zero reliance on process-local quarantine.
  - Every successful refresh response—both with and without an `id_token`—is durably checkpointed as `replacement_pending_verification` before subsequent verification and promotion through `access_check_in_progress` to `connected`, preserving documented identity-binding checks and surviving crashes or transient JWKS outages (`503`, malformed JSON, empty keys, missing `kid`, malformed RSA JWK) using `receivedAt` without re-sending any refresh token.
  - Before dispatching explicit remote revocation (`POST /api/accounts/oauth/revoke`), `internal/siwc/session.go` atomically persists tokenless `revocation_in_progress` (`revocation_confirmed: false`) so local credentials become durably unavailable first; if local invalidation cannot be persisted, `revoke` stops and reports `ErrRotationStorage` without dispatching the revocation request. After bounded remote revocation, HTTP `200` removes `session.json` (or records `revocation_confirmed: true` if removal fails), while lost/ambiguous/non-200 responses or mid-revocation `SIGKILL` leave unconfirmed tokenless state (`revocation_unconfirmed` / `revocation_interrupted`, `revocation_confirmed: false`) and never claim remote revocation merely because local credentials are unavailable.
- During `enroll`, `internal/siwc/protocol.go` binds an ephemeral `127.0.0.1:<port>/auth/callback` listener, enforces strict `GET`, exact `Host` header, single constant-time `state`, security headers (`Cache-Control: no-store`, `Referrer-Policy: no-referrer`, script-free `Content-Security-Policy: default-src 'none'; style-src 'unsafe-inline'; frame-ancestors 'none'; base-uri 'none'`), and single-use settlement via a native HTTP `303 See Other` redirect to a query-free single-use `/auth/complete` page with zero JavaScript, passing only the validated `https://auth.openai.com` authorization URL (without `id_token_hint`) to the owner's interactive terminal.
- Once the token endpoint issues credentials during enrollment, `Client.Authorize` and `actionEnroll` retain cleanup responsibility until durable persistence succeeds, running bounded remote revocation across identity verification failures, account mismatch, malformed responses containing issued credentials, cancellation, and persistence failure, and explicitly distinguishing confirmed HTTP `200` revocation (`ErrRevocationConfirmed`, `revocation_confirmed: true`) from provider credential rejection (`reason: "credential_rejected"`, `revocation_confirmed: false`) and unconfirmed cleanup (`ErrRevocationUnconfirmed`, `reason: "revocation_unconfirmed"`, `revocation_confirmed: false`). [OpenAI SIWC documentation](https://developers.openai.com/siwc/) · [Native Go protocol](../internal/siwc/protocol.go) · [Durable session state](../internal/siwc/session.go) · [File store](../internal/siwc/store.go) · [Subprocess crash & cleanup tests](../internal/siwc/crash_and_cleanup_test.go) · [Cross-account Go test](../internal/siwc/cross_account_test.go)

```bash
# Unprivileged deterministic checks (zero sudo, zero Node/npm/DevKit, zero operational inference):
GOPROXY=off GOTOOLCHAIN=local go test -race -count=1 ./...
GOPROXY=off GOTOOLCHAIN=local go vet ./...
# Owner-operated cross-account synthetic verification (native Go, UID/GID 5500 <-> personal Mac browser, no host activation, no real credentials):
./scripts/verify-siwc-dedicated-account.sh
```

Because UID/GID `5500` (`basecamp`) and `/private/var/db/basecamp` remain reserved on the Mac after rollback to generation 20, the owner can verify the live cross-account (`basecamp` UID `5500` ↔ personal Safari) browser callback, refresh-token rotation, filesystem denial, and cleanup **without host activation or real credentials** using [scripts/verify-siwc-dedicated-account.sh](../scripts/verify-siwc-dedicated-account.sh). The script builds a synthetic-tagged (`-tags siwcsynthetic`) Go binary in `/private/tmp/bc-siwc-stage` (`0755`, leaving the production binary free of any endpoint override), authenticates `sudo -v` once on the owner's terminal, runs `go test -v -count=1 ./internal/siwc -run '^TestDedicatedAccountCrossContext$'` against `basecamp` UID/GID `5500` and personal Safari, verifies zero `siwc-cross-account-*` entries remain under `/private/var/db/basecamp`, deletes `/private/tmp/bc-siwc-stage`, and clears the `sudo` ticket (`sudo -k`).

Keep the current provider routing, account binding, request guard and guest executor boundary. No real OAuth transaction or host activation is in this slice.

### GitHub App file-backed RSA signing

Basecamp replaces the publisher's Keychain dependency with Basecamp-managed, file-backed RSA signing (`internal/publish/keystore.go`, `cmd/basecamp/publish.go`, shared `internal/secretstore`) using Go's standard library (`crypto/rsa`, `crypto/x509`, `encoding/pem`), with zero Keychain or `github.com/tmc/apple` dependencies in production builds (historical login-Keychain fixture code remains isolated behind `-tags keychainfixture`) and zero `agenix`, JavaScript, or Node dependencies:

- **Owner-operated private enrollment, replacement, and removal:** `basecamp app-key (-dir /private/var/db/basecamp/secrets/github-app | -policy /absolute/policy.json) enroll|replace|remove` accepts PEM keys exclusively over a private stdin pipe or Unix domain socket (rejecting TTYs, regular files, `/dev/null`, group/world-accessible named FIFOs, arguments, and environment variables). `enroll` refuses to overwrite an existing key; `replace` atomically swaps an existing key while preserving the prior key on validation or staging failure; `remove` deletes the local `app-key.pem` file and explicitly reports that remote GitHub key revocation was NOT performed (must be done in GitHub App settings).
- **Storage and RSA validation:** Reuses `internal/secretstore` for `0700` parent/store directories, `0600` `app-key.pem` and `app-key.lock`, exact non-root UID/GID ownership, symlink and `/nix/store` rejection, zero macOS extended ACLs, `flock` serialization, `O_EXCL` + `F_FULLFSYNC`/`fsync` atomic writes, and stale `.app-key-*.tmp` cleanup. Validates unencrypted single-block PKCS#1/PKCS#8 RSA private keys (`2048–8192` bits, two-prime, odd `E >= 65537`, `key.Validate()`, sign/verify self-check, `<= 16 KiB`). Keeps private keys, App JWTs, and installation tokens out of logs, execution events, arguments, environment variables, the Nix store, and workers. Standing policies enforce `app_key_dir` disjointness from `subscription.store_dir` and reject legacy `app_keychain`.
- **Accepted trade-off:** File-backed private keys are exportable by the `basecamp` service identity (and readable by `root` or an elevated administrator). Maintain strict Unix isolation between `basecamp`, personal accounts, and disposable Tart workers, and verify backup/snapshot exclusions before real credential enrollment.

```bash
# Unprivileged deterministic GitHub publisher and file-backed RSA key checks (zero sudo, zero real credentials):
GOPROXY=off GOTOOLCHAIN=local go test -race -count=1 ./internal/publish ./cmd/basecamp
# Owner-operated dedicated-account (UID/GID 5500) synthetic key enrollment, signing, personal read denial, replacement, removal, and cleanup:
./scripts/verify-github-app-key-dedicated-account.sh
```

[Publisher runbook](github-publishing.md#file-backed-rsa-signing-key) · [Key store implementation](../internal/publish/keystore.go) · [Dedicated-account verification script](../scripts/verify-github-app-key-dedicated-account.sh)

### Rex Tailscale identity

Rex documents embedded Tailscale as a separate node with its own saved sign-in and owner-only default admission. The pinned help supports that mode and the candidate leaves it disabled. Inspect the disposable Rex status and version-matched local API, including `rx api describe server.tailscale.enable --json` without invoking the method. A later explicitly approved trial must use a dedicated state directory and a distinct node name, initiate browser sign-in from the dedicated Rex instance, verify the authorized owner's access and denial for other devices and workers, and compare the Tailscale node ID before and after restart and reboot with no renewed sign-in. Review persistence and permissions on the actual Rex build. The local Rex `host_id` does not identify a Tailscale node. Keep access to the embedded node's full Rex control limited to the trusted owner and keep Outpost on the Basecamp API. [Rex embedded Tailscale](https://www.superlogical.com/rex/docs/linux/remote-access#built-in-tailscale) · [Rex API](https://www.superlogical.com/rex/docs/reference/api#servertailscaleenable)

### GitHub owner verification (Superseded)

> **Status: Superseded.** Under the owner-approved architectural decision, Basecamp is a deterministic, PR-only publisher and repository governance belongs to the repository owner. Mandatory ruleset inspection, bypass-actor verification, required CI/reviewer checks, solo-maintainer ruleset exceptions, `-owner-gh`, and governance preflight gates have been removed, and no owner-side GitHub lookup service will be built. Historical evidence from the earlier `-owner-gh` fixture and read-only checks is preserved in [the publishing runbook](github-publishing.md#historical-records-superseded).

Basecamp now enforces its deterministic PR-only publishing contract directly via the repository-scoped GitHub App installation token and an immutable trusted task record established before worker execution (zero personal `gh` authentication, zero ruleset API calls, zero Administration permissions).

```bash
GOPROXY=off GOTOOLCHAIN=local go test -race -count=1 ./internal/publish \
  -run 'Test(PublishAgainstSyntheticGitHub|TaskAssignmentImmutabilityAndOverrideRejection|SubsequentCommitsAncestryAndConcurrentModification|InterruptedPublishingAndSafeReconciliation|ExistingPRVerifiedBeforeBranchMutation|PublishingTransactionSerializationAndCrashRecovery|DefaultBranchResolutionAndExplicitTargetSelection|AppKeyCLIFlowLocal)'
```

## Rollback

1. Stop only the three named system jobs. If the worker check is running, send TERM, allow its separate cleanup deadline, then inspect its recorded scratch directory. With its exact private `TART_HOME`, enumerate before using the [existing scoped stop/delete procedure](mock-job.md#build-and-run-the-cli-on-apple-silicon). Do not use a default Tart home. If stopping leaves an ambiguous VM or process, reconcile it before deleting any files or retiring the account. Boot out the worker, Rex, and control labels from the system domain. Verify each is absent. A graceful Rex stop followed by KeepAlive alone leaves it running again.
2. Restore the recorded system profile number and exact closure, even after a partial activation. If `/run/current-system` never advanced, nix-darwin may not see the new plists in its old generation. Remove the candidate plists only after verifying they match the reviewed candidate bytes and are unloaded.
3. Confirm both the system profile and `/run/current-system` resolve to the saved closure. Confirm the legacy personal LaunchAgent and personal Rex remain reachable through their original paths. Compare the pre/post baseline without printing real policy contents or changing the prior allowance. Remove the feasibility import from future owner configurations. Rolling back the generation leaves the local account record, home data and staged binary. Keep the numeric ID reserved until cleanup.
4. If the owner approves complete fixture removal, confirm the account and group IDs, absence of candidate processes/jobs and VM state, and synthetic-only contents. Move `/private/var/db/basecamp` under a freshly created root-only `0700` quarantine directory before deleting the reviewed directory records. Remove only the candidate's staged binary and now-empty directories. Retain or delete synthetic evidence according to the owner's choice. Retire the UID/GID only when no service-owned data remains exposed under that identity.

```bash
# After worker cleanup, in the same owner shell with the recorded values.
for label in "$worker" "$rex_job" "$control"; do
  if sudo /bin/launchctl print "system/$label" >/dev/null 2>&1; then
    sudo /bin/launchctl bootout "system/$label"
  fi
  if sudo /bin/launchctl print "system/$label" >/dev/null 2>&1; then exit 1; fi
  plist="/Library/LaunchDaemons/$label.plist"
  if [[ -e "$plist" ]]; then
    cmp "$plist" "$candidate$plist"
    sudo /bin/rm "$plist"
  fi
done
before_generation=$(printf '%s\n' "$before_link" | sed -n 's/^system-\([0-9][0-9]*\)-link$/\1/p')
test -n "$before_generation"
test "$(readlink "$profile-$before_generation-link")" = "$before"
sudo /nix/var/nix/profiles/default/bin/nix-env -p "$profile" --switch-generation "$before_generation"
sudo "$before/activate"
test "$(readlink /run/current-system)" = "$before"
test "$(readlink "$profile")" = "$before_link"
```

After the separate cleanup approval and the checks in step 4, the owner can retire the fixture with these exact paths and record names:

```bash
test "$(id -u basecamp):$(id -g basecamp)" = "$account_id:$account_id"
quarantine=$(sudo /usr/bin/mktemp -d /private/var/db/basecamp-retired.XXXXXX)
sudo /bin/mv /private/var/db/basecamp "$quarantine/service-home"
sudo /usr/bin/dscl . -delete /Users/basecamp
sudo /usr/bin/dscl . -delete /Groups/basecamp
sudo /bin/rm \
  /Library/Basecamp/RexServer.rex/Contents/MacOS/rex \
  /Library/Basecamp/RexServer.rex/Contents/Info.plist \
  /Library/Basecamp/RexServer.rex/Contents/_CodeSignature/CodeResources \
  '/Library/Basecamp/RexServer.rex/Contents/Resources/App Icon.icns'
sudo /bin/rmdir \
  /Library/Basecamp/RexServer.rex/Contents/MacOS \
  /Library/Basecamp/RexServer.rex/Contents/_CodeSignature \
  /Library/Basecamp/RexServer.rex/Contents/Resources \
  /Library/Basecamp/RexServer.rex/Contents \
  /Library/Basecamp/RexServer.rex \
  /Library/Basecamp
```

## Runtime verification results (2026-12-04)

The owner reconciled the host configuration against active generation 20 (`c3e90c8`) in an isolated copy without modifying the private checkout, built `worker-job-image` (`b26c496c61f348fa35895a3da4f924a23e0269d62958989c211c6ca889550f34`) through the approved VZ builder, and built and reviewed the full candidate closure offline before activation. Three preparation fixes were required during staging and activation: replacing `ls -lde ... | wc -l` to satisfy `nix-darwin`'s `shellcheck` (`SC2012`), staging the complete 4-file signed `Rex Server.rex` helper bundle at `/Library/Basecamp/RexServer.rex` (copying only the bare Mach-O executable invalidated its sealed `Info.plist` signature and caused macOS AMFI `SIGKILL`), and using explicit `/usr/bin/stat`, `/usr/bin/find`, `/usr/bin/dscl`, `/usr/bin/id` and `/usr/bin/awk` paths because `nix-darwin`'s `activate` prepends GNU `coreutils` to `PATH`. Existing personal LaunchAgents (including `org.basecamp.control`), `etc`, `sw`, `Applications` and Home Manager activation remained identical to generation 20.

All deterministic synthetic checks in this runbook passed under the activated dedicated `basecamp` account (UID/GID `5500`) with zero operational inference, no Tailscale enrollment, and no real credentials:

- **Account, launchd and network:** `id basecamp` reported UID/GID `5500`, hidden (`IsHidden: 1`), `UserShell: /usr/bin/false`, home `/private/var/db/basecamp` (`0700`, no ACLs), no `admin`/`staff`/`wheel` membership, excluded from `com.apple.access_ssh`, `sudo -l -U basecamp` denied, and `launchctl print gui/5500` returned no GUI domain. Both `system/org.basecamp.feasibility.control` and `system/org.basecamp.feasibility.rex` ran headless (`tty=??`) as `5500:5500` with zero listening TCP sockets (`lsof -iTCP -sTCP:LISTEN` empty for both).
- **Filesystem, socket and synthetic secret separation:** Owner-side positive existence checks confirmed and `basecamp` was denied read access to the owner's `~/.config/gh/hosts.yml`, personal Basecamp state, personal Rex state directories, `~/.ssh`, and a `0600` personal canary. As `basecamp`, atomic rename rotated `$service_home/secrets/siwc.fixture` (`synthetic-initial` → `synthetic-successor`, `basecamp:basecamp:600`); ordinary personal reads were denied while elevated `root` read succeeded. Both `control.sock` (`0600`) and `rex.sock` (`0600`) were reachable by `basecamp` and denied to the ordinary personal account.
- **Launchd persistence and restart recovery:** Registered synthetic mock project `feasibility` (`{"mode":"mock"}`), submitted and completed one mock job with 5 persisted events. Both `SIGTERM` and `SIGKILL` (`last terminating signal = Killed: 9`, `runs = 3`) yielded replacement PIDs under launchd with a responsive Unix socket and intact project and job logs.
- **Rex session lifecycle and `/usr/bin/false` fallback:** `server.whoami` reported Unix peer `uid 5500` (`basecamp`). `server.status` confirmed `tailscale.state = "disabled"`, `pairing.state = "off"`, and a single peer-credential Unix listener; read-only `server.tailscale.enable` schema was inspected without invoking it. Created a `--shell=none -- /bin/sleep 120` session, stopped Rex cleanly via `rx server stop`, and confirmed launchd replacement with a new `instance_id` and unchanged `host_id` (`9028f47c-a4b7-4bbe-8438-a629d9debb6c`). The session structure survived, and with `UserShell: /usr/bin/false` and `resume.defaults = false`, Rex's fallback exited immediately (`last_exit: {"exit_code":1,"error":"exit status 1"}`) with no live child or interactive shell left running in the restored pane.
- **On-demand offline Tart worker matrix:** Kickstarted `system/org.basecamp.feasibility.worker` once; it exited with `runs = 1`, `last exit code = 0`. `worker-check/result.log` verified matching pre- and post-run image SHA-256 digests, applicable unapplied patch (`+Review the synthetic fixture`) with untouched host canaries, guest conflict failure (`stage 4`), 1-second provisioning timeout (`context deadline exceeded`), live `SIGTERM` cancellation (`Tart run: context canceled`), and an empty temporary worker directory with zero leftover VM or disk state.
- **First reboot verification (failed — two distinct boot findings):**
  1. **Missing `/bin/wait4path /nix/store` in persistent Basecamp LaunchDaemons:** Both `org.basecamp.feasibility.control` and `org.basecamp.feasibility.rex` were allowed by macOS Background Task Management (`disposition=[enabled, allowed, notified]`), ran once at boot, and failed immediately with `last exit code = 78: EX_CONFIG` (`state = spawn scheduled`; `launchd`: `Missing executable detected`) because their `ProgramArguments` referenced `/nix/store/...` directly before Determinate Nix mounted the `/nix` APFS volume. By contrast, `org.nixos.basecamp-linux-builder` used `/bin/sh -c '/bin/wait4path /nix/store && exec ...'` and started cleanly at boot (`runs = 1`). The candidate module now wraps the persistent control and Rex LaunchDaemons with `/bin/sh -c '/bin/wait4path /nix/store && exec ...'` so the waiting executable lives outside `/nix/store`; the on-demand worker LaunchDaemon was not changed.
  2. **Separate host finding (`org.nixos.activate-system` disallowed in macOS Login Items):** `/run/current-system` was absent after reboot and `system/org.nixos.activate-system` was not loaded because macOS Background Task Management recorded `identifier=16.org.nixos.activate-system` with `disposition=[enabled, disallowed, notified]`. This is a pre-existing host Login Items setting rather than a Basecamp fault; Basecamp daemons use direct `/nix/store/...` paths and do not depend on `/run/current-system`. The owner can re-enable it in **System Settings → General → Login Items & Extensions → Allow in the Background**.

- **Second reboot verification (passed — `wait4path` candidate):** After activating the `wait4path`-wrapped candidate (with `org.nixos.activate-system` re-enabled in System Settings) and an owner-initiated reboot with no `basecamp` login:
  - `/run/current-system` and `/nix/var/nix/profiles/system` both resolved to the activated candidate (`system/org.nixos.activate-system`: `runs = 1`, `last exit code = 0`).
  - Both `system/org.basecamp.feasibility.control` (`runs = 1`, `last exit code = (never exited)`) and `system/org.basecamp.feasibility.rex` (`runs = 1`, `last exit code = (never exited)`) started automatically at boot under `5500:5500` with `tty=??` and zero listening TCP sockets.
  - Account isolation held (`IsHidden: 1`, `/usr/bin/false`, `sudo -l -U basecamp` denied, no `gui/5500` domain, `0700` home/state, `0600` sockets, no ACLs, ordinary personal account denied both sockets).
  - Persisted mock project `feasibility` and all 5 log events of the prior completed job survived reboot intact. Rex preserved `host_id` (`9028f47c-a4b7-4bbe-8438-a629d9debb6c`) with a fresh `instance_id`, `tailscale.state = "disabled"`, `pairing.state = "off"`, and a single peer-credential Unix socket listener.

- **Clean rollback verification (passed — restored generation 20):** Unloaded all three `org.basecamp.feasibility.*` system jobs, verified byte-for-byte plist matches before removal, switched the system profile back to generation 20 (`system-20-link`), and activated the recorded generation 20 closure. Verified `/run/current-system` and `/nix/var/nix/profiles/system` both resolve to generation 20, all three feasibility labels are unloaded and plists absent, zero `basecamp` processes remain, and both the legacy personal `org.basecamp.control` LaunchAgent and personal Rex (`1.0.1`, API revision 31) remain reachable on their original paths. UID/GID `5500`, `/private/var/db/basecamp`, and `/Library/Basecamp/RexServer.rex` remain reserved until separate retirement approval.

- **Dedicated-account synthetic SIWC cross-account verification (passed — 2026-12-04, no host activation):** Ran [scripts/verify-siwc-dedicated-account.sh](../scripts/verify-siwc-dedicated-account.sh) against the existing reserved `basecamp` account (UID/GID `5500`) and `/private/var/db/basecamp` on generation 20 with zero real credentials and zero operational inference.
  - **Cross-account browser handoff:** The headless `basecamp` (UID/GID `5500`, `SHELL=/usr/bin/false`) process ran `basecamp subscription -policy ... enroll`, bound an ephemeral `127.0.0.1:<port>/auth/callback` listener, and handed the validated authorization URL over the owner's terminal. Negative loopback checks passed (`POST=404`, `wrong-path=404`, `wrong-host=404`, `wrong-state=400`), the owner's actual personal macOS browser (`Version/27.2 Safari/605.1.15`) completed the synthetic OAuth redirect (`valid=200`), and callback replay failed (`replay=rejected`).
  - **Persistence, isolation, rotation, and revocation:** Enrollment persisted `siwc/` (`basecamp:basecamp:700`), `session.json` and `session.lock` (`basecamp:basecamp:600`), with zero leftover `.tmp` files and `EACCES`/`EPERM` denial for ordinary personal `readdir`/`readFile`. Expiring `expiresAt` and running `basecamp unattended` standing preflight under UID/GID `5500` completed real refresh-token rotation (`refreshes: 1`, `modelsChecks: 1`, `subscription_preflight passed`, stopping before worker provisioning on the absent synthetic image), atomically persisted the rotated successor with cleared `pendingRefresh` and `basecamp:basecamp:600`, preserved ordinary personal read denial, and leaked zero tokens into output. Running `basecamp subscription -policy ... revoke` confirmed revocation of the rotated token (`rotatedTokenRevoked: true`, `revokedTokensCount: 1`) and removed `session.json`.
  - **Cleanup verified:** Zero `siwc-cross-account-*` directories remained under `/private/var/db/basecamp`, `/private/tmp/bc-siwc-stage` was removed, and `sudo -k` cleared the timestamp. (An earlier attempt without `cwd: "/"` also confirmed `basecamp` is denied `getcwd` inside `/Users/<owner>`.)

- **Native Go dedicated-account synthetic SIWC verification (passed — 2026-12-05, owner-run, no host activation):** The owner independently ran [scripts/verify-siwc-dedicated-account.sh](../scripts/verify-siwc-dedicated-account.sh) against the hardened native Go implementation (commit `7741ff8`), dedicated UID/GID `5500` (`basecamp`), and personal Safari 27.2. `TestDedicatedAccountCrossContext` passed end to end (loopback negative checks, JavaScript-free HTTP `303` → `/auth/complete` browser handoff, `0700`/`0600` persistence, ordinary personal read denial, standing preflight refresh-token rotation, confirmed revocation, and verified zero-leftover cleanup) with zero JavaScript/Node/npm/DevKit, zero real credentials, and zero operational inference.

- **Dedicated-account synthetic GitHub App file-backed RSA signing verification (passed — 2026-12-05, owner-run, no host activation):** The owner independently ran [scripts/verify-github-app-key-dedicated-account.sh](../scripts/verify-github-app-key-dedicated-account.sh) against commit `55c1fc7` under dedicated UID/GID `5500` (`basecamp`). `TestDedicatedAccountAppKeySigning` passed in `0.69s` (private stdin pipe enrollment, `0700`/`0600` permissions, zero macOS ACLs, ordinary personal-account read denial, RS256 App JWT signing against local synthetic GitHub API, atomic PKCS#8 replacement, explicit local removal distinguishing local deletion from remote revocation, post-removal fail-closed signing refusal, and verified zero-leftover cleanup under `/private/var/db/basecamp` and `/private/tmp/bc-github-key-stage`) with zero Keychain dependencies, zero real credentials, and zero operational inference.

**Still open after these synthetic trials:** optional fixture retirement (or keeping the reserved account for upcoming slices), launchd standing execution verification, backup/snapshot exclusion checks, and separately approved real-credential or Tailscale trials. (The earlier narrow owner-side GitHub ruleset lookup item is **superseded and closed** by the owner-approved deterministic PR-only publishing architecture.)

## Acceptance matrix

| Requirement | Verified evidence (through 2026-12-05 synthetic trial, reboot, rollback, native Go SIWC & GitHub App key UID 5500 passes & deterministic PR-only publisher) | Remaining runtime acceptance |
| --- | --- | --- |
| Declarative non-admin account and launchd | Activated on dedicated UID/GID `5500` (`IsHidden: 1`, `/usr/bin/false`, no `admin`/sudo/SSH group, no `gui/5500` domain). Both persistent system LaunchDaemons started automatically at boot via `/bin/sh -c '/bin/wait4path /nix/store && exec ...'` (`runs = 1`, `tty=??`, zero TCP listeners) before any Basecamp login; personal LaunchAgents and host config stayed identical to generation 20; clean rollback restored generation 20 with zero remaining feasibility jobs or processes. | None for the synthetic dedicated-account/launchd slice (optional retirement remains gated on cleanup approval). |
| Tart create, execute and clean up headless | Built `worker-job-image` through the approved VZ builder and ran `system/org.basecamp.feasibility.worker` (`runs = 1`, `last exit code = 0`). Verified success patch, guest conflict (`stage 4`), 1s timeout, live `SIGTERM` cancellation, pre/post image SHA-256 match, untouched host canaries, and empty temporary VM/disk directory. (Worker plist unchanged in the `wait4path` revision.) | None for the offline mock matrix on this pin; repeat on worker image or Tart upgrades. |
| Nix tools and worker image | Service opened the reviewed 40 GiB store image and ran pinned `basecamp`, `tart-offline` (2.40.1), and `git` (2.56.0) under the reduced launchd environment with no Nix daemon privilege or personal profile. | None for this synthetic trial. |
| Local Rex startup and session management | Staged 4-file signed `RexServer.rex` bundle verified (`codesign --verify --strict` + SHA-256) and started automatically on boot from system launchd (`unix:///private/var/db/basecamp/rex.sock`, zero TCP listeners, Tailscale disabled). Across `rx server stop` and reboot, `host_id` stayed stable, session survived restart, and `/usr/bin/false` caused Rex's shell fallback to exit immediately (`exit_code: 1`) with no running shell. Personal Rex remained reachable after rollback. | Production session contract still needs explicit handling of unrelated sessions, restore, terminal input, and backend restart. |
| No agent shell, host credential or publishing bypass | Verified private Unix endpoints denied to ordinary personal user before and after reboot, no TCP listeners, and no interactive shell fallback on Rex restart. Existing offline isolation, broker and publishing code paths unchanged. | Before enabling agent attachment, prove worker isolation and end-to-end scoped relay access, including unrelated session and arbitrary program denial. |
| Filesystem separation and synthetic secret | Verified `0700` home/state, `0600` sockets/secrets, zero ACLs under UID/GID `5500`; `basecamp` read/write and atomic rename succeeded; ordinary personal reads and socket access failed before and after reboot; `basecamp` was denied personal `~/.config/gh/hosts.yml`, personal Rex/Basecamp/SSH paths, `/Users/<owner>` working directory, and a `0600` personal canary. Production `internal/siwc/store.go` verified `0700`/`0600`, ownership, ancestor/file symlink rejection, `/nix/store` rejection, `O_EXCL` temp + `F_FULLFSYNC`/`fsync` + atomic rename + dir sync, `flock` serialization, orphan `.tmp` cleanup, checkpoint recovery, and fail-closed invalidation—including live UID/GID `5500` persistence, rotation, and ordinary personal `EACCES`/`EPERM` denial via `scripts/verify-siwc-dedicated-account.sh`. | Backup/snapshot exclusion review before introducing real credentials. |
| Launchd restart and failure | Verified mock job completion, `SIGTERM` restart, `SIGKILL` recovery (`last terminating signal = Killed: 9`, `runs = 3`), post-reboot persistence of project and job logs with responsive sockets, and clean rollback to generation 20. | None for this synthetic trial. |
| SIWC browser approval and renewable storage | **Pass (native Go synthetic, subprocess crash-recovery, local CLI PTY & owner-run UID 5500 ↔ Safari 27.2):** Native Go `internal/siwc` (zero JavaScript/TypeScript/Node/npm/DevKit, zero new Go deps) passed full `go test -race -count=1 ./...`, `go vet` across default/`siwcsynthetic`/`publishsynthetic`/`keychainfixture` tags, and `CGO_ENABLED=0` Darwin/Linux ARM64 builds (six-state durable credential transactions across `connected`/`access_check_in_progress`/`refresh_in_progress`/`replacement_pending_verification`/`revocation_in_progress`/`reauth_required`, JavaScript-free `303` → `/auth/complete` callback, PKCE `S256`, RS256 JWKS verification & outage recovery, failed-enrollment bounded remote revocation cleanup, actual `SIGKILL` crash-recovery matrix, concurrent refresh & cross-process `flock`, macOS extended ACL rejection via `internal/secretstore`, 24/24 probe cases, and local PTY CLI flow). **Owner-run 2026-12-05:** `scripts/verify-siwc-dedicated-account.sh` (`TestDedicatedAccountCrossContext`) passed using the native Go implementation, dedicated UID/GID `5500`, and personal Safari 27.2. Historical 2026-12-04 pinned-DevKit UID/GID `5500` evidence retained above. | Launchd standing-daemon recovery under `basecamp`, backup/snapshot exclusion review, and separately approved real-credential enrollment, live renewal across expiry, and revocation. |
| GitHub App file-backed RSA signing | **Pass (deterministic synthetic, compiled CLI & owner-run UID 5500):** Replaced Keychain signing with Basecamp-managed file-backed RSA signing (`internal/publish/keystore.go`, `cmd/basecamp/publish.go`, shared `internal/secretstore`) using Go stdlib `crypto/rsa` with zero Keychain/`tmc/apple` deps in production builds (`go list -deps ./cmd/basecamp` verified), zero new deps, zero `agenix`/JS/Node. **Owner-run 2026-12-05:** `./scripts/verify-github-app-key-dedicated-account.sh` (`TestDedicatedAccountAppKeySigning`) passed in `0.69s` under dedicated UID/GID `5500` with verified cleanup, confirming private stdin pipe enrollment, `0700`/`0600` permissions, zero ACLs, ordinary personal-account read denial, RS256 App JWT signing, atomic replacement, explicit local removal, and post-removal fail-closed refusal. Deterministic race suite (`internal/publish`, `cmd/basecamp`) additionally verified Unix socketpair enrollment, TTY/regular-file/`/dev/null`/group-world FIFO rejection, RSA strength/format validation, symlink/`/nix/store`/ACL rejection, interrupted writes, concurrent `flock`, and zero secret leakage. Accepted trade-off documented: file-backed keys are exportable by the `basecamp` service identity. | Backup/snapshot exclusion review, launchd standing execution verification, and separately approved real App enrollment. |
| Rex Tailscale enrollment and identity | Confirmed embedded Tailscale stayed disabled before and after restart and reboot; inspected version-matched `server.tailscale.enable` schema read-only. | No enrollment in this slice. Verify dedicated enrolled node persistence and access denials only after separate authorization. |
| Deterministic PR-only GitHub publishing (supersedes mandatory GitHub governance verification & personal `gh` lookup) | **Pass (deterministic synthetic & cross-process crash-recovery; mandatory ruleset verification superseded):** Removed `internal/publish/rules.go`, `internal/publish/owner_gh.go`, `-owner-gh`, `-ci-check`, `-ci-app-id`, `-owner-review-ruleset-id`, and standing-policy governance fields (`required_check`, `ci_app_id`, `ruleset_gh`, `github_home`, `owner_review_ruleset_id`). Implemented immutable trusted task assignments (`internal/publish/task.go`, established before worker execution), actual GitHub default-branch resolution when target branch is omitted (`ResolveDefaultBranch` / `-resolve-default-branch`, preserving explicit non-default target selection with zero `main` assumption), per-task cross-process publishing transaction serialization (`internal/secretstore.AcquireLock` held across trusted state reads, remote validation, intent persistence, remote mutations, and outcome recording without a global lock), pre-mutation verification of existing PRs (open, draft, unmerged, matching repository and branches; zero branch mutations if marked ready, closed, merged, or retargeted; never auto-reopening or reverting to draft), deterministic PR-only publishing (`internal/publish/publish.go`), durable intent reconciliation, and explicit trust-boundary documentation. `go test -race -count=1 ./internal/publish ./cmd/basecamp ./internal/control ./internal/execution` verified: publishing to repos without rulesets or branch protections, zero personal `gh` dependency, worker/caller override rejection, repo numeric ID & `full_name` mismatch rejection, default-branch & target-branch write refusal, mid-task default-branch changes, initial commit parent & linear subsequent commit ancestry verification, pre-mutation existing-PR refusal (ready/closed/merged/retargeted/wrong-repo, including mid-flight before `PATCH`) with zero branch mutations, cross-process concurrent same-task publishers and publisher+reconciler serialization, `SIGKILL` while holding the task lock followed by safe recovery, parallel independent tasks in the same directory without a global lock, non-`main` default branch resolution and explicit non-default target selection, unexpected existing & externally modified task branches, concurrent `POST`/`PATCH` (`force: false`) modification races, normal target-branch advancement, interrupted publishing & safe reconciliation (without adopting unknown commits or duplicating PRs), draft PR destination verification, and absence of merge/force-push/auto-merge/branch-deletion/admin operations. (Prior `-owner-gh` and ruleset evidence preserved as historical record.) | Launchd standing-daemon execution and separately approved live real-repository draft trial. |
| Outpost uses only Basecamp | Approved architecture and existing disposable relay evidence. | Production auth and task-scoped relay remain gated. |
| Zero operational inference, enrollment and production changes | All preparation, runtime, reboot, and rollback checks were deterministic and synthetic with zero operational inference, no Tailscale enrollment, and legacy personal `org.basecamp.control` and personal Rex intact through rollback. | Keep future trials synthetic until separately approved. |
