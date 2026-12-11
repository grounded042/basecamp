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
- **Context-aware operator command guidance:** When invoked through `basecamp-ctl` (which exports validated display hints `BASECAMP_OPERATOR_COMMAND`, `BASECAMP_SERVICE_USER`, `BASECAMP_SERVICE_HOME`, and `BASECAMP_ADMIN_BIN` inside its scrubbed `env -i` environment), human-readable CLI output and remediation hints format routine follow-up commands (`watch`, `logs`, `ack`, `project register|resume|inspect`) with `basecamp-ctl` and format administrative renewal/subscription commands with the full copy-pasteable dedicated-account `sudo -u basecamp -- /usr/bin/env -i ... /run/current-system/sw/bin/basecamp` invocation — without assuming shell variables, aliases, or manually discovered state paths. Machine-readable JSON responses from the daemon remain canonical and unchanged.
- **Actionable connection diagnostics:** Missing sockets or permission denials report the resolved state directory and source (`-state`, `BASECAMP_STATE`, or default) with safe guidance rather than raw `lstat` errors, without suggesting permission weakening.

### 2. Safe structured authorization and control errors

- **Single authoritative standing validation (`cmd/basecamp/control_runner.go`, `cmd/basecamp/unattended.go`, `cmd/basecamp/standing_renew.go`):**
  - `standingPolicy.usageBlockReasons` and `standingPolicy.authorizationBlockReasons` provide one authoritative implementation shared by standalone `checkUsage()`, `projectRunner.Profile()`, and `standing inspect` / `standing renew`, eliminating drift between admission and diagnostic checks.
- **Structured API errors (`internal/control/api.go`, `internal/control/server.go`, `cmd/basecamp/control_runner.go`):**
  - Control API error responses retain the top-level `"error"` field for backward compatibility and add optional `"code"`, `"reasons"`, and `"hint"` fields.
  - Replaces generic `"operation is unavailable in the current state"` rejections with specific allowlisted codes and reason lists, reporting all simultaneous conditions together (for example both `standing_authorization_expired` and `standing_allowance_exhausted` on an expired, exhausted grant; or `project_paused` alongside standing blocks).
  - Distinct structured reasons distinguish:
    - `project_paused`, `standing_execution_disabled`
    - `profile_dir_unsafe`, `profile_missing`, `profile_unsafe`, `profile_invalid`, `profile_modified`
    - `standing_dir_unsafe`, `standing_policy_missing`, `standing_policy_unsafe`, `standing_policy_invalid`, `standing_policy_modified`, `standing_ledger_unavailable`
    - `standing_authorization_expired`, `standing_allowance_exhausted`, `standing_included_usage_required`, `standing_attempt_limit_invalid`, `standing_limits_invalid`, `standing_model_missing`, `standing_model_invalid`, `standing_scope_invalid`
- **Enriched read-only project views (`internal/control/state.go`):**
  - `Profile` adds `standing_policy`, `scope`, `allowed_paths`, `attempts_remaining`, and `blocked_reasons`; `ProjectView` adds `blocked_reasons` and `hint`.
  - No `state.json` snapshot schema changes were introduced; no credentials or secret bytes are exposed.

### 3. Minimal local operator wrapper (`basecamp-ctl`)

- **Dedicated-account isolation preserved (`nix/darwin-basecamp.nix`):**
  - When `services.basecamp.enable = true`, `nix/darwin-basecamp.nix` installs an unprivileged `/nix/store` wrapper script `basecamp-ctl` alongside `basecamp`.
  - Uses standard macOS `/usr/bin/sudo -u basecamp` with `/usr/bin/env -i` and `BASECAMP_STATE=/private/var/db/basecamp/control` (skipping `sudo` when already running as the dedicated service UID).
  - Zero `sudoers` rules, zero setuid binaries, zero socket permission widening (`control.sock` remains `0600` owned by `basecamp:basecamp`), and zero network listeners.
  - **Ergonomic guardrail, not an independent security boundary:** `basecamp-ctl`'s subcommand allowlist (`status`, `project`, `job`, `reviews`) prevents accidental invocation of administrative commands through the routine wrapper and keeps the command surface clear, but it is **not** an independent security boundary — any caller able to authenticate to `sudo -u basecamp` can invoke `/run/current-system/sw/bin/basecamp` directly. The actual enforcement boundaries remain macOS UID/GID `5500` isolation (`0700`/`0600` paths and socket), macOS `sudo` authentication, the `control.sock` API having no policy/profile/credential write endpoints, and explicit interactive confirmation plus SHA-256 pinning for renewal.
  - **`sudo` authentication caching caveat:** Standard macOS `sudo` caches authentication for a bounded window (`timestamp_timeout`, typically 5 minutes per TTY unless host `sudoers` configures otherwise). During an active cached `sudo` ticket in the same terminal session, a process running inside that same terminal could invoke `sudo -u basecamp` without a fresh prompt until the ticket expires or `sudo -k` is run. Do not run untrusted coding agents in a terminal with an active cached `sudo` ticket.
  - **TTY and piped output behavior:** Verified with a real PTY (`script -q /dev/null`) and a real pipe in `TestOperatorWrapperTTYAndPipeBehavior`: interactive PTY stdout defaults to concise human-readable text, piped stdout emits indented JSON, and `-json` forces JSON on a PTY. Note that on macOS, standard `sudo` preserves stdout TTY/pipe status unless `use_pty` is enabled in host `sudoers` (if `use_pty` is enabled on a host, scripts should pass `-json` explicitly when machine-readable output is required).
  - **Not activated by this PR:** `basecamp-ctl` becomes available on the host only after the owner reviews the PR and runs normal `darwin-rebuild switch`.

### 4. Guided owner-operated standing authorization workflow

- **Local administrative commands (`cmd/basecamp/standing_renew.go`):**
  - `basecamp standing inspect <project>` — read-only inspection of `profiles/<project>.json`, pinned `policy.json` digest verification, explicit proposal `scope` (`paths` or `repository`) and `allowed_paths`, expiry, and cumulative `attempt-*` ledger (works even when the daemon is stopped).
  - `basecamp standing renew <project> [-extend DURATION | -expires RFC3339] [-add-attempts N] [-dry-run]` — eliminates manual JSON editing, `shasum -a 256` calculation, manual profile re-pinning, and manual pause/register/resume steps while preserving the existing `scope` and `allowed_paths` verbatim.
  - `basecamp standing scope <project> (-repository | -paths PATH[,PATH...]) [-dry-run]` — guided owner-operated mechanism to explicitly switch standing proposal scope between constrained file allowlists (`scope: "paths"` with 1–10 relative non-hidden `.md`/`.txt` files) and explicit repository-wide draft-PR proposal authority (`scope: "repository"`, omitting `allowed_paths`), without manual JSON editing or digest calculation. Reuses the exact shared transactional update engine (`commitStandingPolicyUpdate`) and safety properties of `standing renew`:
    - Separate local authority: never exposed over `control.sock`, excluded from `basecamp-ctl`, and never invoked automatically by `job submit`.
    - Explicit scope-specific owner approval: requires an interactive owner terminal and exact typed confirmation (`authorize repository scope <project>` or `authorize paths scope <project>`, no bypass flag) after displaying preserved authorization fields, the before/after scope transition, and the explicit authority boundary (draft PR proposals only; no merge, deploy, `.github/workflows` edits, GitHub App permission expansion, or host execution/activation; repository instructions like `AGENTS.md` and proposed security diffs remain untrusted content).
    - Preserves non-scope fields verbatim: never alters `expires_at`, `max_attempts`, cumulative `attempt-*` accounting, `repository`, `repository_id`, `target_branch`, `included_usage_only`, `subscription`, binary/image SHA-256 pins, or optional limits. Works even while a policy is expired or exhausted (printing a follow-up `standing renew` hint before `project resume`).
  - **Shared transactional safety properties (`standing renew` and `standing scope`):**
    - Separate local authority: never exposed over `control.sock`, excluded from `basecamp-ctl`, and never invoked automatically by `job submit`.
    - Explicit owner approval: requires an interactive owner terminal (`/dev/tty` or interactive stdin/stderr TTY) and exact typed confirmation (`renew <project>`, `authorize repository scope <project>`, or `authorize paths scope <project>`) after displaying the preserved scope, cumulative ledger count, and before/after values. There is no `-yes` or `-force` bypass flag.
    - Cumulative attempt accounting: never deletes, renames, or resets `attempt-*` files; `standing renew` computes `new_max_attempts = max(current_max_attempts, attempts_used) + add_attempts` (bounded `1..100`).
    - Scope preservation on renewal: `standing renew` updates only `expires_at` and/or `max_attempts`; preserves `repository`, `repository_id`, `target_branch`, `scope`, `allowed_paths`, `included_usage_only`, `subscription`, binary/image SHA-256 pins, and optional limits untouched.
    - **Post-confirmation revalidation, pause gating, and explicit owner resume:** Holds `run.lock` on the standing directory throughout. After interactive owner confirmation, revalidates the approved expiry against the current clock, re-reads and verifies exact SHA-256 digests of `policy.json` and `profiles/<project>.json`, re-counts the cumulative `attempt-*` ledger, and re-inspects daemon registration, paused state, and active/queued jobs before touching disk. If another operator independently paused, resumed, registered, submitted a job, modified files, or charged an attempt during confirmation, renewal fails closed with zero disk modifications. For active registered projects, renewal pauses the project; immediately before writing authorization files (for **all** registered projects, including projects that were already paused before renewal), renewal revalidates that the project remains registered with the approved profile pin, remains paused, and still has zero active or queued jobs, plus re-verifies disk digests. Renewal **never automatically resumes** a project: after updating files and re-registering with the daemon, the project remains paused and the CLI prints the explicit owner resume command (`project resume <project>`).
    - **Atomic write outcome classification and failure handling:** `writePrivateFileAtomicWithHooks` explicitly distinguishes pre-rename failures (`Replaced: false`, destination untouched) from post-rename parent-directory sync failures (`Replaced: true`, destination already replaced on disk with unconfirmed directory durability). Callers never claim a file is unchanged or rolled back after a post-rename error:
      - Pre-rename policy failure: neither file replaced; project remains paused if paused.
      - Post-rename policy dir-sync failure: reports that `policy.json` was replaced with unconfirmed durability, skips profile update so the daemon fails closed on `standing_policy_modified`, and points to `standing inspect`.
      - Pre-rename profile failure: attempts best-effort atomic rollback of `policy.json` to its original bytes and reports the exact rollback outcome (including if rollback itself fails pre- or post-rename).
      - Post-rename profile dir-sync failure: both `policy.json` and `profiles/<project>.json` already match on disk; skips rollback and skips daemon re-registration so `state.json` remains fail-closed on `profile_modified` until verified and re-registered.

- **Remaining concurrency and interruption limitations (documented without claiming transactional guarantees):**
  - **No cross-process transaction across filesystem and daemon:** Renewal holds `run.lock` on the standing directory and revalidates daemon pause/pin/job state immediately before writing files, but there is no atomic cross-process transaction spanning the pre-write daemon check, the two file renames, and `POST /projects` re-registration. If another administrative operator concurrently resumes the project or edits profiles/registration *between* the pre-write check and file replacement, renewal cannot prevent that external mutation atomically; instead, `POST /projects` re-registration fails closed (`project_must_be_paused` / `project_has_active_jobs`), and SHA-256 digest pinning causes the daemon to fail closed (`standing_policy_modified` or `profile_modified`) until reconciled. Because renewal never auto-resumes, an independent `project pause` cannot be overridden by renewal.
  - **Abrupt process termination (`SIGKILL`) or power loss:** Deterministic tests verify returned pre-rename and post-rename/dir-sync errors via failure injection, which is **not** proof of kernel/filesystem crash recovery across `SIGKILL` or power loss. If killed between `policy.json` and `profiles/<project>.json` renames, the daemon fails closed on `standing_policy_modified`; if killed between `profiles/<project>.json` rename and `POST /projects` re-registration, the daemon fails closed on `profile_modified` and leaves the project paused until reconciled with `standing inspect` and `project register`.

### 5. Enroll an additional repository

Run `basecamp standing enroll` directly in the dedicated service account with the private daemon running. Choose an existing registered standing project (`-from`) whose GitHub App installation, ChatGPT session, and approved tools the owner authorizes for reuse. Before enrollment, the same App installation must already cover the new repository, and the approved local Git mirror must have the current head of the target branch. The command does not install the App or change its permissions.

Preview the grant with placeholder values like these:

```sh
basecamp standing enroll demo \
  -from existing -repository owner/demo -repository-id 123456 \
  -source /absolute/path/to/approved-mirror.git \
  -paths docs/guide.md,docs/faq.md -attempts 2 \
  -expires 2027-01-15T18:00:00Z -dry-run
```

Use `-branch` to select a non-default branch, `-model` to choose an approved model other than the source project's model, or `-repository-wide` instead of `-paths` to authorize repository-wide draft PR proposals. For that scope, first review the [repository owner verification guidance](github-publishing.md#owner-verification-before-repository-wide-proposals).

The preview shows the verified repository name and numeric ID, the exact branch to pin, scope, model, included usage restriction, attempt allowance, expiry, and credential readiness. GitHub checks use a single-repository, memory-only installation token and confirm revocation. The SIWC check verifies a local renewable session without contacting OpenAI or rotating credentials. Model access and live eligibility are checked at job admission. Verify included allowance and that automatic credit purchases are off in ChatGPT Settings before approval.

Remove `-dry-run` and type `enroll demo` at the terminal prompt to approve the displayed grant. Basecamp rechecks credentials and the selected branch, creates the private policy and profile, calculates their pins, and registers the project paused. It refuses to replace an existing project, staged profile, or ledger. Run `basecamp-ctl project inspect demo` to review the registered grant and `basecamp-ctl project resume demo` when ready. `basecamp-ctl` and the routine API cannot create or change authorization files.

If registration is interrupted after the files are saved, inspect the grant with `basecamp standing inspect demo` and the registry with `basecamp-ctl project inspect demo`. If the pinned grant is intact and the project is absent, use `basecamp-ctl project register demo` against the updated daemon to finish paused registration. If only the policy directory exists under `<state>/standing/<repository-id>`, inspect it before retrying; enrollment refuses to overwrite it.

## Proposed design (not implemented or activated — requires explicit owner approval)

### Eliminating `sudo` for routine local operation

- **Rejected shortcuts (unsafe):**
  - Widening `/private/var/db/basecamp/control` or `control.sock` to a shared Unix group (`0750`/`0660`) or granting `NOPASSWD` sudo rules is **rejected**: any ambient process running under the owner's personal macOS account (including coding agents, IDE extensions, or repository build scripts) would silently inherit operator access to submit tasks to Basecamp.
- **Proposed direction (converged with Milestone 2):**
  - Rather than adding a throwaway local privileged helper or interim unauthenticated network listener, converge local and remote operator authentication on Milestone 2's authenticated loopback API (explicit paired owner credentials or a Touch ID / macOS `LocalAuthentication`-gated local credential broker). This allows prompt-light, owner-present authentication from both the local CLI and Outpost without exposing raw `control.sock` to personal-account coding agents or weakening dedicated-account isolation.
  - Implementing any new authentication broker, Touch ID helper, or remote API remains gated on explicit owner design approval.

### Other policy updates and Outpost approvals

- Standing proposal scope transitions (`paths` ↔ `repository`) are now handled by the local administrative command `basecamp standing scope` (requiring explicit interactive owner confirmation and leaving registered projects paused). Changing other standing policy fields (such as `target_branch`, `subscription.model`, or optional execution limits) or renewing/changing grants from Outpost remains deferred to a future owner-approved slice.

## Original workstream coordination (Reliable Operation)

At branch creation (reference commit `e3660d381d075b637b3b98cbff13ab109d909652`), `gh pr list --state open` reported zero open pull requests in `grounded042/basecamp`.

To minimize merge conflicts with the parallel **Reliable Operation** workstream:

- **Untouched by this slice:** `internal/siwc/`, `internal/codex/`, `internal/tart/`, `internal/job/`, `internal/publish/`, `internal/execution/`, `state.json` persistence schema (`snapshot`, `load`, `save`, `recoverJobs`), and job execution dispatch (`runNext`).
- **Potentially overlapping files (narrowly scoped edits only):**
  - `cmd/basecamp/unattended.go` — `standingPolicy.checkUsage` delegates to the shared authoritative `usageBlockReasons` helper (no execution or admission behavior changes; verified by `TestStandingValidationEquivalence`).
  - `internal/control/state.go` — additive optional JSON fields on `Profile` and `ProjectView` plus allowlisted reason/error constants only.
  - `internal/control/api.go` and `internal/control/server.go` — structured `APIError` and specific rejection diagnostics in `view`, `register`, `pause`, `submit`, `cancel`, and `acknowledge` only.
  - `cmd/basecamp/control_runner.go` — authoritative `usageBlockReasons`/`authorizationBlockReasons` and structured profile/policy validation diagnostics in `grant` and `Profile` only (`Run` and `Diagnostics` untouched).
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
5. **Owner verification before enabling repository-wide standing scope (separate explicit owner decision — NOT activated by this PR):**
   - Complete the GitHub repository verification checklist in [github-publishing.md](github-publishing.md#owner-verification-before-repository-wide-proposals) (zero Actions secrets exposed to `pull_request`, zero `pull_request_target` workflows, zero self-hosted runners, read-only default `GITHUB_TOKEN`, verified Apps/webhooks, and `main` branch protection with no Basecamp App bypass).
   - Preview the scope transition read-only without modifying live authorization:
     ```sh
     sudo -u basecamp -- /usr/bin/env -i HOME=/private/var/db/basecamp USER=basecamp LOGNAME=basecamp \
       SHELL=/usr/bin/false PATH=/usr/bin:/bin:/usr/sbin:/sbin BASECAMP_STATE=/private/var/db/basecamp/control \
       /run/current-system/sw/bin/basecamp standing scope basecamp -repository -dry-run
     ```
   - Verify `basecamp-ctl standing scope basecamp -repository` is **refused** by `basecamp-ctl`.
   - Only when explicitly ready to authorize repository-wide draft-PR proposals, re-run without `-dry-run`, verify the printed summary and authority boundary, type `authorize repository scope basecamp`, renew expiry/attempts separately if expired/exhausted (`basecamp standing renew basecamp ...`), and explicitly run `basecamp-ctl project resume basecamp`.
