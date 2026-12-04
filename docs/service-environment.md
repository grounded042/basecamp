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
2. From the owner account, verify the vendor signature and selected digest on the bundled Rex executable. Stage only that executable. Verify the staged signature and digest again. The candidate hashes it on activation and at startup. Review license terms for local use and keep the executable out of the repository and binary caches.
3. With the recorded profile/generation still current and the candidate closure still exactly the reviewed one, set the system profile to it and activate that store closure. Use the rollback below after any partial activation failure, even if `/run/current-system` still names the old closure.

```bash
# Directory Services searches must succeed and return an empty result for first activation.
for node in . /Search; do
  /usr/bin/dscl "$node" -search /Users RecordName basecamp
  /usr/bin/dscl "$node" -search /Groups RecordName basecamp
  /usr/bin/dscl "$node" -search /Users UniqueID "$account_id"
  /usr/bin/dscl "$node" -search /Groups PrimaryGroupID "$account_id"
done
rex_source='/Applications/Rex.app/Contents/Helpers/Rex Server.rex/Contents/MacOS/rex'
rex=/Library/Basecamp/bin/rex
rex_sha256=da5c8d4e3fc4ffbe9c0443091fef9e31491ce49dd599da741f3f8d685aa9b2a9
/usr/bin/codesign --verify --strict -R '=identifier "com.superlogical.rex.server" and anchor apple generic and certificate leaf[subject.OU] = "AG92C3PT77"' "$rex_source"
printf '%s  %s\n' "$rex_sha256" "$rex_source" | /usr/bin/shasum -a 256 -c -
sudo /usr/bin/install -d -m 0755 -o root -g wheel /Library/Basecamp /Library/Basecamp/bin
sudo /usr/bin/install -m 0555 -o root -g wheel "$rex_source" "$rex"
printf '%s  %s\n' "$rex_sha256" "$rex" | /usr/bin/shasum -a 256 -c -
/usr/bin/codesign --verify --strict -R '=identifier "com.superlogical.rex.server" and anchor apple generic and certificate leaf[subject.OU] = "AG92C3PT77"' "$rex"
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
bc_bin=$(/usr/bin/plutil -extract ProgramArguments.0 raw "/Library/LaunchDaemons/$control.plist")
bc() { as_service "$bc_bin" "$1" -state "$service_home/control" "${@:2}"; }
rx() {
  as_service /usr/bin/env REX_HOME="$service_home/rex-home" REX_RUNTIME_DIR="$service_home/rex-runtime" \
    /Library/Basecamp/bin/rex --autostart=false --timeout 2s -S "$service_home/rex.sock" "$@"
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
expect_denied /usr/bin/env -i HOME="$HOME" PATH=/usr/bin:/bin /Library/Basecamp/bin/rex \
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

The pinned DevKit binds an ephemeral loopback callback before invoking the injectable `openBrowser` function. The service can retain state, PKCE verifier and nonce in process while showing only the authorization URL through an owner-controlled handoff. The owner opens it in a personal browser **on the same Mac** so the browser can reach the service's loopback address. The service owns callback validation and code exchange. Treat even the browser authorization link as transient. Keep callback code and URLs, bearer material and browser data out of logs, argv, Outpost, Rex and workers. A future enrollment helper must implement this owner handoff. The existing standing helper uses the default browser launcher, while the trial helper supports injection. [Pinned DevKit implementation](https://github.com/openai/sign-in-with-chatgpt-devkit/blob/0a36fefeb913055c8c7a1a29b63d82b96b2e841a/packages/local/src/oauth.ts) · [Trial hook](../scripts/siwc-trial.mjs) · [Standing helper](../scripts/siwc-session.mjs)

```bash
node --test tests/siwc/session.test.mjs
# Use only a reviewed local build of the pinned DevKit and a locally built Basecamp.
BASECAMP_SIWC_DEVKIT_DIST="$devkit_dist" BASECAMP_SIWC_TEST_CLI="$fixture_cli" \
  node --test tests/siwc/trial.test.mjs
```

The browser hook fixture substitutes local OAuth and exercises invalid state then the valid callback, nonce and returning-account checks. After approval, reproduce the same shape with a synthetic service-owned listener and the personal browser, including callback expiry, replay, wrong state and closed listener. Use an owner-only authenticated handoff channel. The file-mode exercise above proves only UID access and rename behavior. Separately validate the production store: a private `0700` directory and `0600` files, same-directory exclusive temp creation, fsync of file and parent directory, atomic rename, symlink and owner checks, serialization, checkpoint-before-successor, recovery on restart, and revocation on rejected persistence. Keep the current provider routing, account binding, request guard and guest executor boundary. No real OAuth transaction is in this slice.

### Rex Tailscale identity

Rex documents embedded Tailscale as a separate node with its own saved sign-in and owner-only default admission. The pinned help supports that mode and the candidate leaves it disabled. Inspect the disposable Rex status and version-matched local API, including `rx api describe server.tailscale.enable --json` without invoking the method. A later explicitly approved trial must use a dedicated state directory and a distinct node name, initiate browser sign-in from the dedicated Rex instance, verify the authorized owner's access and denial for other devices and workers, and compare the Tailscale node ID before and after restart and reboot with no renewed sign-in. Review persistence and permissions on the actual Rex build. The local Rex `host_id` does not identify a Tailscale node. Keep access to the embedded node's full Rex control limited to the trusted owner and keep Outpost on the Basecamp API. [Rex embedded Tailscale](https://www.superlogical.com/rex/docs/linux/remote-access#built-in-tailscale) · [Rex API](https://www.superlogical.com/rex/docs/reference/api#servertailscaleenable)

### GitHub owner verification

The existing `-owner-gh` path launches `gh` with the publisher's own UID and home. Its argument and environment filtering cannot bridge the account boundary. The future service can use scoped App reads where GitHub provides complete evidence. If `bypass_actors` are omitted, GitHub requires a lookup by a principal with ruleset write access. Preserve the publisher's fail-closed behavior and repeated checks before writes. An owner-operated fixed GET can establish owner-side evidence for this feasibility slice. An unattended owner-side broker or other narrow policy evidence handoff needs a separate design. Verify repository and ruleset binding, freshness at every publishing gate, rejection of omissions and changed rules, bounded responses, and absence of writes and personal credentials on the service side. Do not configure a privileged `gh` process or share the personal profile with the service. [Publisher runbook](github-publishing.md#live-verification-gate) · [GitHub ruleset detail permissions](https://docs.github.com/en/rest/repos/rules#get-a-repository-ruleset)

```bash
GOPROXY=off GOTOOLCHAIN=local go test -count=1 ./internal/publish \
  -run 'Test(PublishAgainstSyntheticGitHub|OwnerGH|Protection|OwnerReviewRuleset)'
```

Use the existing synthetic App and `gh` transport to check fixed read arguments, reduced environment, missing bypass evidence, changed policy, exact repository scope and token revocation. No real `gh` request is required here. At a later gate, agenix delivers a private App PEM to the service from a trusted identity unavailable to workers. Test owner and mode of the decrypted destination, key access before serving, current App scope, in-memory installation tokens and revocation. Neither the private key nor the tokens belong in the Nix store.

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
sudo /bin/rm /Library/Basecamp/bin/rex
sudo /bin/rmdir /Library/Basecamp/bin /Library/Basecamp
```

## Acceptance matrix

| Requirement | Evidence available before activation | Runtime acceptance still required |
| --- | --- | --- |
| Declarative non-admin account and launchd | Evaluated with the cached pins. Directory Services queries found the proposed name and IDs unused. | Verify effective UID/GID, memberships, login and sudo denial, system domain, start before a Basecamp GUI login and reboot recovery. |
| Tart create, execute and clean up headless | Reuses pinned Tart 2.40.1, seed image boundary and offline mock path. Offline job image absent from the inspected store. | Run the on-demand matrix with exact pins. Verify success, guest failure, deadline, cancellation, checksum and VM/disk absence. |
| Nix tools and worker image | Tart version checked as the personal user. Direct store references avoid personal profiles or daemon privileges. | Service opens the reviewed image and invokes store binaries with the reduced launchd environment. |
| Local Rex startup and session management | Vendor signature passed. Same session and local host ID survived an isolated personal-UID restart. Rex restored a login shell in place of the fixture process. | Start from system launchd, create and manage the fixture, confirm restored state and local identity, and inspect the fallback with the dedicated false login shell. |
| No agent shell, host credential or publishing bypass | No agent in the service slice. Private Unix Rex control and mock-only daemon. Existing offline isolation, broker and publishing code paths remain in use. | Validate endpoint denial and Rex fallback. Before enabling agent attachment, prove worker isolation and end-to-end scoped relay access, including unrelated session and arbitrary program denial. |
| Filesystem separation and synthetic secret | Home permission and umask declared. Personal home group/other access was inspected as metadata. | Service read/write works, ordinary personal reads and socket access fail, service reads of personal canaries and private credential paths fail. Root/elevated access remains possible. |
| Launchd restart and failure | KeepAlive, 15-second throttle and stop deadlines are declared. | TERM and KILL yield new PIDs, responsive sockets and persisted mock state. Record exit status and confirm clean rollback. |
| SIWC browser approval and renewable storage | Pinned callback and browser hook reviewed. Six synthetic session/rotation cases passed. The DevKit-dependent browser cases were not rerun in this slice. Current standing helper has no owner handoff. | Synthetic cross-account browser callback, owner-only durable writes and recovery. Real authorization, renewal and revocation require a separate trial. |
| Rex Tailscale enrollment and identity | Pinned CLI and vendor API source review. Dedicated local state is separate from embedded node identity. | No enrollment in this slice. Verify dedicated enrolled node persistence and access denials only after separate authorization. |
| GitHub protections without personal `gh` | Focused publisher fixtures passed. GitHub's omission of `bypass_actors` for callers without ruleset write access leaves an owner-side requirement. | Prove the future narrow owner-side interface end to end without personal credential access. Real App signing and token lifecycle require their own approval. |
| Outpost uses only Basecamp | Approved architecture and existing disposable relay evidence. | Production auth and task-scoped relay remain gated. |
| Zero operational inference, enrollment and production changes | No service activation or enrollment during preparation. Candidate jobs are deterministic. | Keep the service trial synthetic. Preserve the exhausted ledger and original host/Rex state through rollback. |
