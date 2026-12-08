# Local Operator Experience

This document records the first local Operator Experience vertical slice for Basecamp, separating **implemented functionality** (within existing approved trust boundaries) from **proposed future mechanisms** (pending explicit owner design approval) and **outstanding live acceptance gates**.

## Implemented in this slice

### 1. Fresh-terminal CLI ergonomics and state discovery

- **State discovery (`cmd/basecamp/control.go`):** Control client commands (`status`, `project`, `job`, `reviews`) and `standing` resolve the private state directory in order without hardcoding deployment paths:
  1. Explicit `-state <dir>` flag.
  2. `BASECAMP_STATE` environment variable.
  3. `$HOME/control` when `$HOME/control/control.sock` (or `$HOME/control` without `$HOME/.basecamp/control.sock`) exists.
  4. `$HOME/.basecamp` fallback (preserving legacy local and mock compatibility).
- **Flexible flag placement:** Flags (`-state`, `-json`, `-format`) work both before and after subcommands (for example `basecamp project inspect basecamp -json` and legacy `basecamp job -state "$state" submit basecamp '...'`). Task text in `job submit` is never parsed as flags, even when it starts with `-`.
- **Dual output format (`-format auto|text|json` and `-json`):**
  - On an interactive terminal (`stdout` is a TTY), commands default to concise, scannable, secret-free human-readable output (`status` displays both daemon/credential readiness and every registered project's standing authorization, remaining attempts, expiry, and blocked reasons).
  - When piped or redirected (for example `integrations/rex/basecamp.lua`, `jq`, or `plutil`), commands default to indented JSON, preserving compatibility with existing machine-readable clients and scripts.
  - Pass `-json` (or `-format json`) to force JSON on a terminal, or `-format text` to force human-readable output when piped.
- **Actionable connection diagnostics:** Missing sockets or permission denials report the resolved state directory and source (`-state`, `BASECAMP_STATE`, or default) with safe guidance rather than raw `lstat` errors, without suggesting permission weakening.

### 2. Safe structured authorization and control errors

- **Structured API errors (`internal/control/api.go`, `internal/control/server.go`, `cmd/basecamp/control_runner.go`):**
  - Control API error responses retain the top-level `"error"` field for backward compatibility and add optional `"code"`, `"reasons"`, and `"hint"` fields.
  - Replaces generic `"operation is unavailable in the current state"` rejections with specific allowlisted codes and reason lists, reporting all simultaneous conditions together (for example both `standing_authorization_expired` and `standing_allowance_exhausted` on an expired, exhausted grant; or `project_paused` alongside standing blocks).
  - Distinct structured reasons distinguish:
    - `project_paused`, `standing_execution_disabled`
    - `profile_dir_unsafe`, `profile_missing`, `profile_unsafe`, `profile_invalid`, `profile_modified`
    - `standing_dir_unsafe`, `standing_policy_missing`, `standing_policy_unsafe`, `standing_policy_invalid`, `standing_policy_modified`, `standing_ledger_unavailable`
    - `standing_authorization_expired`, `standing_allowance_exhausted`, `standing_included_usage_required`, `standing_attempt_limit_invalid`, `standing_limits_invalid`, `standing_model_missing`, `standing_model_invalid`
- **Enriched read-only project views (`internal/control/state.go`):**
  - `Profile` adds `standing_policy`, `allowed_paths`, `attempts_remaining`, and `blocked_reasons`; `ProjectView` adds `blocked_reasons` and `hint`.
  - No `state.json` snapshot schema changes were introduced; no credentials or secret bytes are exposed.

### 3. Minimal local operator wrapper (`basecamp-ctl`)

- **Dedicated-account isolation preserved (`nix/darwin-basecamp.nix`):**
  - When `services.basecamp.enable = true`, `nix/darwin-basecamp.nix` installs an unprivileged `/nix/store` wrapper script `basecamp-ctl` alongside `basecamp`.
  - Uses standard interactive macOS `/usr/bin/sudo -u basecamp` with `/usr/bin/env -i` and `BASECAMP_STATE=/private/var/db/basecamp/control` (skipping `sudo` when already running as the dedicated service UID).
  - Zero `sudoers` rules, zero setuid binaries, zero socket permission widening (`control.sock` remains `0600` owned by `basecamp:basecamp`), and zero network listeners.
  - **Authority separation:** `basecamp-ctl` strictly allowlists routine control commands (`status`, `project`, `job`, `reviews`) and rejects `standing`, `subscription`, `app-key`, `publish`, `serve`, `unattended`, `run`, `draft-pr`, and `research` so task submission and grant/credential management remain distinct authorities.
  - **Not activated by this PR:** `basecamp-ctl` becomes available on the host only after the owner reviews the PR and runs normal `darwin-rebuild switch`.

### 4. Guided owner-operated standing authorization workflow

- **Local administrative commands (`cmd/basecamp/standing_renew.go`):**
  - `basecamp standing inspect <project>` — read-only inspection of `profiles/<project>.json`, pinned `policy.json` digest verification, scope, expiry, and cumulative `attempt-*` ledger (works even when the daemon is stopped).
  - `basecamp standing renew <project> [-extend DURATION | -expires RFC3339] [-add-attempts N] [-dry-run]` — eliminates manual JSON editing, `shasum -a 256` calculation, manual profile re-pinning, and manual pause/register/resume steps while upholding all security invariants:
    - Separate local authority: never exposed over `control.sock`, excluded from `basecamp-ctl`, and never invoked automatically by `job submit`.
    - Explicit owner approval: requires an interactive owner terminal (`/dev/tty` or interactive stdin/stderr TTY) and exact typed confirmation (`renew <project>`) after displaying the preserved scope, cumulative ledger count, and before/after values. There is no `-yes` or `-force` bypass flag.
    - Cumulative attempt accounting: never deletes, renames, or resets `attempt-*` files; computes `new_max_attempts = max(current_max_attempts, attempts_used) + add_attempts` (bounded `1..100`).
    - Scope preservation: updates only `expires_at` and/or `max_attempts`; preserves `repository`, `repository_id`, `target_branch`, `allowed_paths`, `included_usage_only`, `subscription`, binary/image SHA-256 pins, and optional limits untouched.
    - Fail-closed pinning & interruption safety: refuses to renew if `policy.json` already disagrees with `standing_sha256`, if `profiles/<project>.json` disagrees with the daemon's registered `profile_sha256`, if any active/queued job exists, or if files/directories fail strict `0700`/`0600`/no-symlink/no-ACL checks. Holds `run.lock`, pauses an active project before writing, writes `policy.json` and `profiles/<project>.json` atomically (`O_EXCL` + `F_FULLFSYNC`/`fsync` + rename + dir sync), attempts rollback of `policy.json` if writing the profile fails, re-registers on the running daemon, and preserves a project's prior paused state. If interrupted mid-update, digest mismatch keeps the daemon fail-closed until reconciled.

## Proposed design (not implemented or activated — requires explicit owner approval)

### Eliminating `sudo` for routine local operation

- **Rejected shortcuts (unsafe):**
  - Widening `/private/var/db/basecamp/control` or `control.sock` to a shared Unix group (`0750`/`0660`) or granting `NOPASSWD` sudo rules is **rejected**: any ambient process running under the owner's personal macOS account (including coding agents, IDE extensions, or repository build scripts) would silently inherit operator access to submit tasks to Basecamp.
- **Proposed direction (converged with Milestone 2):**
  - Rather than adding a throwaway local privileged helper or interim unauthenticated network listener, converge local and remote operator authentication on Milestone 2's authenticated loopback API (explicit paired owner credentials or a Touch ID / macOS `LocalAuthentication`-gated local credential broker). This allows prompt-light, owner-present authentication from both the local CLI and Outpost without exposing raw `control.sock` to personal-account coding agents or weakening dedicated-account isolation.
  - Implementing any new authentication broker, Touch ID helper, or remote API remains gated on explicit owner design approval.

### Scope-changing policy updates

- Changing standing policy scope (such as `allowed_paths`, `target_branch`, `subscription.model`, or optional execution limits) or renewing grants from Outpost remains deferred to a future owner-approved slice so `standing renew` stays strictly limited to expiry and attempt-allowance renewal over an already-reviewed scope.

## Workstream coordination (Reliable Operation)

At branch creation (reference commit `e3660d381d075b637b3b98cbff13ab109d909652`), `gh pr list --state open` reported zero open pull requests in `grounded042/basecamp`.

To minimize merge conflicts with the parallel **Reliable Operation** workstream:

- **Untouched by this slice:** `cmd/basecamp/unattended.go`, `internal/siwc/`, `internal/codex/`, `internal/tart/`, `internal/job/`, `internal/publish/`, `internal/execution/`, `state.json` persistence schema (`snapshot`, `load`, `save`, `recoverJobs`), and job execution dispatch (`runNext`).
- **Potentially overlapping files (narrowly scoped edits only):**
  - `internal/control/state.go` — additive optional JSON fields on `Profile` and `ProjectView` plus allowlisted reason/error constants only.
  - `internal/control/api.go` and `internal/control/server.go` — structured `APIError` and specific rejection diagnostics in `view`, `register`, `pause`, `submit`, `cancel`, and `acknowledge` only.
  - `cmd/basecamp/control_runner.go` — structured profile/policy validation diagnostics in `grant` and `Profile` only (`Run` and `Diagnostics` untouched).
  - `nix/darwin-basecamp.nix` — additive `operatorWrapper` (`basecamp-ctl`) in `environment.systemPackages` only (`preActivation`, `launchd`, `tartStorage`, and `rex` untouched).
  - `docs/control.md`, `docs/service-environment.md`, and `docs/roadmap.md`.

## Owner-operated acceptance procedure

Run this procedure only after reviewing the PR and (for steps 3–4) activating the reviewed generation through your normal `darwin-rebuild` workflow. Do **not** renew the live production standing grant unless separately decided.

1. **Deterministic verification (zero sudo, zero live state, zero inference):**
   ```sh
   GOPROXY=off GOTOOLCHAIN=local go test -race -count=1 ./...
   GOPROXY=off GOTOOLCHAIN=local go vet ./...
   nix-instantiate --parse nix/darwin-basecamp.nix
   ```
2. **Unprivileged mock smoke check (verifies fresh-terminal CLI ergonomics and JSON compatibility):**
   - Start a temporary daemon: `state=$(mktemp -d /tmp/bc-ops.XXXXXX) && basecamp serve -state "$state"`
   - In a fresh terminal with `export BASECAMP_STATE="$state"`:
     - Verify `basecamp status` prints concise human-readable readiness without `-state`.
     - Verify `basecamp status -json` and `basecamp status | cat` emit valid JSON.
     - Register a mock project, submit a task, verify human-readable output, pause the project, and verify `basecamp job submit demo 'test'` returns structured `project_paused` with actionable remediation hint (never `"operation is unavailable in the current state"`).
     - Test `basecamp standing inspect` and `basecamp standing renew -dry-run` against a disposable standing fixture under `$state` (verifying cumulative ledger preservation and explicit confirmation).
3. **Host upgrade check (only after owner reviews closure diff and runs `darwin-rebuild switch`):**
   - From a fresh personal terminal with no shell helpers or environment variables set:
     - Run `basecamp-ctl status` — confirm interactive `sudo` authentication, concise human-readable output showing daemon readiness, credentials metadata (`present`), and the `basecamp` project's remaining attempts and expiry.
     - Run `basecamp-ctl project inspect basecamp` — confirm policy path, allowed paths, remaining attempts, expiry, and specific blocked reasons (if expired/exhausted).
     - Run `basecamp-ctl reviews` and `basecamp-ctl project jobs basecamp` — confirm concise secret-free output.
     - Verify `basecamp-ctl standing renew basecamp -extend 24h` is **refused** by `basecamp-ctl` (confirming authority separation).
     - Verify `basecamp-ctl status -json` and `basecamp-ctl status | cat` emit valid machine-readable JSON.
     - Verify direct unprivileged `/run/current-system/sw/bin/basecamp status -state /private/var/db/basecamp/control` remains **denied** with an actionable permission diagnostic (confirming `0700`/`0600` isolation is intact).
4. **Read-only renewal dry-run against production (no modification):**
   ```sh
   sudo -u basecamp -- /usr/bin/env -i HOME=/private/var/db/basecamp USER=basecamp LOGNAME=basecamp \
     SHELL=/usr/bin/false PATH=/usr/bin:/bin:/usr/sbin:/sbin BASECAMP_STATE=/private/var/db/basecamp/control \
     /run/current-system/sw/bin/basecamp standing inspect basecamp
   sudo -u basecamp -- /usr/bin/env -i HOME=/private/var/db/basecamp USER=basecamp LOGNAME=basecamp \
     SHELL=/usr/bin/false PATH=/usr/bin:/bin:/usr/sbin:/sbin BASECAMP_STATE=/private/var/db/basecamp/control \
     /run/current-system/sw/bin/basecamp standing renew basecamp -extend 24h -add-attempts 2 -dry-run
   ```
   Confirm the dry-run displays the preserved scope, cumulative attempt count (unchanged), and computed digests while leaving `policy.json` and `profiles/basecamp.json` byte-for-byte untouched. Actual renewal (omitting `-dry-run` and typing `renew basecamp`) remains a separate explicit owner decision.
