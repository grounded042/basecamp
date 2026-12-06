# Run Basecamp without per-job approvals

An owner sets up one standing policy and enrolls a ChatGPT session on the trusted Mac. After that, an existing trusted remote operator can launch Basecamp with just the task descriptions. Basecamp runs tasks in order. Each gets its own offline VM, executor capability, attempt record, and draft branch.

```sh
basecamp unattended -policy /absolute/path/to/policy.json \
  -task 'Update the usage guide for the current CLI' \
  -task 'Add a short troubleshooting example to the FAQ'
```

Run this directly as the configured Mac user through the existing remote operator connection. The command accepts closed stdin. It generates a job ID, resolves the target branch (using the configured `target_branch` or resolving the repository's actual default branch from GitHub when omitted), pins the committed ref from the trusted local source, checks the allowance, and prepares the disposable worker automatically. The first failed task stops the batch. Drafts from earlier successful tasks remain available for review. Concurrent invocations for the same policy directory fail before admission.

In Rex, run the command in a regular terminal pane. Each job prints its ID and its draft URL on success. Open the URL in GitHub to review the patch and CI from the phone. Keep the terminal pane open while the Rex client disconnects. To cancel deliberately, press Ctrl+C in the running pane. Basecamp uses the same worker cleanup path as a local run. [Rex session behavior](https://www.superlogical.com/rex/docs/automate/cli)

## One-time owner setup

1. Install a reviewed build of Basecamp and the pinned Tart and Codex binaries on the Mac (Basecamp has zero Node.js, npm, SIWC DevKit, or Keychain dependencies in production builds). Keep the executable and tool paths under trusted host control. Enroll the GitHub App RSA signing key in the private service secrets directory using the [publishing runbook](github-publishing.md#file-backed-rsa-signing-key).
2. Approve one target repository and its local source mirror. The local mirror must have `refs/heads/<target_branch>` at the expected starting commit (where `<target_branch>` is the explicitly configured `target_branch` or the repository's actual GitHub default branch). Run `basecamp publish -verify-app` against the selected repository to verify App scope, repository identity, target branch existence, starting commit tree, and token revocation (zero ruleset inspection and zero personal `gh` authentication required; see [repository owner guidance](github-publishing.md#repository-owner-guidance) for recommended GitHub-side protections).
3. Create a private policy directory with mode `0700` beneath the dedicated Basecamp service directory (for example `/private/var/db/basecamp/standing`), with no symlinks and no macOS extended ACLs in the path. Basecamp stores the renewable SIWC session in a private `0700` subdirectory (default `<policy-dir>/siwc`, or an explicit `subscription.store_dir` beneath the private service directory) containing mode `0600` `session.json` and `session.lock` files owned by the service UID/GID. Basecamp rejects symlinks, `/nix/store` paths, world- or group-writable parents, unexpected ownership, macOS extended ACLs (`fstatx_np`/`lstatx_np`/`filesec_query_property`), and modes other than `0700`/`0600`. Keep the GitHub App signing store separate from the SIWC directory.
4. Save the policy as an owner-only file with mode `0600`. Use the existing verified `siwc-registration.json` (`0600`, no ACLs, owned by the service UID/GID). The policy records the owner-approved GitHub target, allowed paths, deadline, and maximum job attempts. In ChatGPT Usage, allow Basecamp to use the included plan and disable credit use for apps, automatic reload, and any workspace paid overage. The app usage limit is a cap on its share of the plan. Basecamp does not fetch a remaining balance. Record the owner's confirmation through `included_usage_only` and choose a short expiry for the initial trial. [ChatGPT Usage](https://chatgpt.com/settings/usage) · [OpenAI app usage and credit controls](https://help.openai.com/en/articles/20001542-using-your-chatgpt-plan-in-other-apps-and-sites)
5. Run `basecamp subscription -policy /absolute/path/to/policy.json enroll` from an owner-controlled interactive Mac terminal (under the dedicated service account once approved). Native Go `internal/siwc` binds an ephemeral `127.0.0.1` `/auth/callback` listener, retains `state`, `nonce`, and the PKCE `S256` verifier in memory, validates the constructed `https://auth.openai.com` authorization URL, and prints it only to the interactive terminal (never to stdout logs, argv, environment variables, files, or workers). Open that link in your personal browser **on the same Mac** so the loopback callback reaches the service process, which replies with a JavaScript-free HTTP `303 See Other` redirect to `/auth/complete`, verifies the RS256 JWKS-signed identity against the saved registration, and atomically persists `session.json` (`status: "connected"`) under the service identity. Subsequent jobs reuse the grant and serialize refresh-token rotation under `session.lock`. To inspect the account's currently listed SIWC models without exposing credentials, run `basecamp subscription -policy /absolute/path/to/policy.json models` (which uses the same enrolled session and durable credential lifecycle to return listed `slug` and `display_name` entries plus whether the policy's configured model is available, and works even before `subscription.model` is configured). Set the owner-approved slug explicitly in `subscription.model` (and update any pinned project profile SHA-256). For revocation, run `basecamp subscription -policy /absolute/path/to/policy.json revoke`. Basecamp durably invalidates local credentials (`revocation_in_progress`, tokenless) before dispatching remote revocation, removes `session.json` after the provider confirms HTTP `200` revocation, and otherwise records a tokenless `reauth_required` (`revocation_unconfirmed`) marker and instructs you to disconnect the app in ChatGPT Settings. [OpenAI session renewal and revocation](https://developers.openai.com/siwc/token-sharing-open-source/profiles-and-sessions#refreshing-tokens) · [OpenAI SIWC models and inference](https://developers.openai.com/siwc/token-sharing-open-source/models-and-inference)

Enrollment checks the private credential directory by writing, reading back, and removing a synthetic probe record atomically (`O_EXCL` same-directory temp file, durable sync, atomic rename, and parent directory sync) before starting the browser handoff. Once the token endpoint issues credentials during enrollment, Basecamp retains bounded remote revocation cleanup responsibility across identity verification failures, account mismatch, malformed responses containing issued credentials, cancellation, and persistence failure, honestly distinguishing confirmed HTTP `200` revocation (`revocation_confirmed: true`) from provider credential rejection (`reason: "credential_rejected"`, `revocation_confirmed: false`) and unconfirmed cleanup (`reason: "revocation_unconfirmed"`, `revocation_confirmed: false`). Session lifecycle transitions use six explicit durable states (`connected`, `access_check_in_progress`, `refresh_in_progress`, `replacement_pending_verification`, `revocation_in_progress`, `reauth_required`): before calling `/v1/models`, Basecamp persists `access_check_in_progress` (stripping `accessToken` and recording `rejectedAccessSha256` while preserving `refreshToken`) and restores `connected` only after a verified non-rejection response so rejected tokens can never be reused even after `SIGKILL` or simultaneous post-401 storage failures; before dispatching a refresh request, Basecamp persists tokenless `refresh_in_progress` (refusing to dispatch if intent persistence fails) and durably checkpoints every successful replacement (with or without an ID token) as `replacement_pending_verification` before verification and promotion; and before dispatching explicit remote revocation, Basecamp persists tokenless `revocation_in_progress` (refusing to dispatch if local invalidation fails) so local credentials become durably unavailable first without falsely claiming remote revocation on lost, ambiguous, or interrupted outcomes.

Example policy with placeholder paths and IDs.

```json
{
  "expires_at": "2026-12-02T18:00:00Z",
  "max_attempts": 2,
  "included_usage_only": true,
  "tart": "/absolute/path/to/tart",
  "image": "/absolute/path/to/offline-worker.raw",
  "image_sha256": "<reviewed image SHA-256>",
  "codex": "/absolute/path/to/codex",
  "source": "/absolute/path/to/approved-mirror.git",
  "repository": "owner/repository",
  "repository_id": 123,
  "target_branch": "main",
  "app_id": 456,
  "installation_id": 789,
  "app_key_dir": "/absolute/path/to/service-home/secrets/github-app",
  "publisher": "/absolute/path/to/enrolled-publisher",
  "publisher_sha256": "<reviewed publisher SHA-256>",
  "allowed_paths": ["docs/usage.md", "docs/faq.md"],
  "subscription": {
    "registration": "/absolute/path/to/siwc-registration.json",
    "store_dir": "/absolute/path/to/service-home/secrets/siwc",
    "model": "gpt-6.2-sol"
  }
}
```

`target_branch` is optional; when omitted, Basecamp resolves the repository's actual default branch from GitHub via the pinned publisher before establishing the immutable task assignment (explicit `target_branch` selection is preserved, and `main` is never assumed). `subscription.model` is required for standing job execution (failing closed at `policy` if omitted or invalid, while optional for `basecamp subscription -policy ... enroll|models|revoke` so the owner can inspect listed models before selecting one). Basecamp uses the exact configured `subscription.model` consistently across SIWC eligibility verification (`GET /v1/models`), Codex configuration (`config.toml`), the generated local `models.json` catalog, thread verification, and the inference request guard (`POST /v1/responses`), failing closed without silently substituting another model when the selected model is unavailable. Model-catalog diagnostics safely distinguish missing approved model (`check_access_to_the_approved_subscription_model`), provider HTTP failures (`subscription_model_catalog_http_error` with HTTP status), malformed catalogs (`subscription_model_catalog_malformed`), and network failures (`subscription_model_catalog_network_error`) without exposing credentials or raw response bodies. Legacy fields (`app_keychain`, `required_check`, `ci_app_id`, `ruleset_gh`, `github_home`, `owner_review_ruleset_id`) are rejected by strict JSON decoding.

## What the policy permits

- One job at a time per policy directory. Basecamp records and syncs an attempt before it asks for a subscription token or boots a VM. Every admitted attempt counts, including failures and interrupted runs. The ledger survives process restart and has no automatic refill. Only the owner renews the policy by reviewing usage and changing its allowance or expiry.
- Up to three inference requests per job, a 45-second turn, and a two-minute worker deadline. Session renewal runs natively in Go (`internal/siwc`), serializes rotation through `session.lock`, persists pre-dispatch `access_check_in_progress` before `/v1/models`, tokenless `refresh_in_progress` before refresh dispatch, `replacement_pending_verification` for every refresh replacement (with or without an ID token), and tokenless `revocation_in_progress` before explicit remote revocation, promotes to `connected` (`0600` + `F_FULLFSYNC`/`fsync` + parent sync) prior to releasing an access token to the job, prevents reuse of rejected access tokens across crashes and storage failures, distinguishes credential rejection from confirmed remote revocation and unconfirmed cleanup, and fails closed across process restarts via durable on-disk state without process-local quarantine. The access token stays on the Mac. Provider entitlement or refresh failures stop the batch. The account settings govern credit use, while local policy governs request admission. The SIWC preview does not expose a per-request output token ceiling. [Preview limitations](https://developers.openai.com/siwc/token-sharing-open-source/preview-limitations)
- Changes to configured non-executable Markdown or text paths. Before worker execution, Basecamp establishes and persists an immutable trusted task record (`task-<job-id>.json`) binding the task ID, repository name and numeric ID, target branch, starting commit, and `basecamp/<job-id>` publishing branch. The trusted host validates the exact patch with an isolated Git index and invokes the pinned publisher with `-task-record` and the reviewed patch digest. The publisher enforces the deterministic PR-only contract (assigned repository and `basecamp/<job-id>` branch only, never writing to the current default branch or target branch, linear commit ancestry, race-safe ref creation/non-forced updates, draft PR against `target_branch`, and safe reconciliation of interrupted publishing via `basecamp publish -reconcile`). Target-branch advancement during task execution is normal. The disposable worker has no GitHub credential, task record, host checkout, or general network access.
- Human review and the required CI remain necessary for merging. Deployment and changes to credentials, permissions, or policy are owner actions. To stop an active batch before changing its policy or revoking its session, send `SIGTERM` to that Basecamp process. A crash or lost acknowledgment during GitHub publication can leave a branch or a draft. Inspect the reported job ID before retrying. [Recover a worker after an uncatchable failure](mock-job.md#build-and-run-the-cli-on-apple-silicon)

## Verification

The native Go synthetic session, protocol, probe, file-store, and subprocess crash-recovery tests cover dynamic registration and reuse, enrollment with service-initiated browser handoff, JavaScript-free HTTP `303 See Other` → `/auth/complete` loopback callback validation and single-use behavior, PKCE `S256`, RS256 JWKS verification, issuer/audience/`azp`/nonce/subject checks, bounded remote revocation cleanup on failed enrollment (confirmed and unconfirmed across identity, mismatch, malformed-response, cancellation, and persistence failures), repeat access without unnecessary refresh or reauthorization, atomic durable writes, `0700`/`0600` and ownership enforcement, macOS extended ACL rejection, symlink and unsafe-path rejection, interrupted temp-file cleanup, six-state durable credential transactions (pre-`/v1/models` `access_check_in_progress` across HTTP `401` + simultaneous persistence/invalidation/removal failures and `SIGKILL` + fresh-process recovery, pre-dispatch refresh intent failure, `SIGKILL` after refresh intent before dispatch, `SIGKILL` after provider consumption before replacement persistence, lost refresh responses, unconditional checkpointing with and without ID tokens, fresh-process checkpoint recovery across `SIGKILL` and JWKS outages, simultaneous refresh persistence/invalidation/removal failures without in-memory quarantine, pre-revoke local invalidation failure refusing remote dispatch, `SIGKILL` after local invalidation before remote revocation and after remote revocation before recording result, lost/ambiguous vs confirmed revocation responses), serialized concurrent refresh rotation, response diagnostics, and refusal of unapproved accounts, missing or revoked grants, and unavailable models. The publisher fixture suite exercises protected draft creation and failed GitHub policy checks. The offline standing-policy integration test uses a synthetic model and a local publisher fixture.

```sh
GOPROXY=off GOTOOLCHAIN=local go test -race -count=1 ./...
GOPROXY=off GOTOOLCHAIN=local go vet ./...
# Owner-operated dedicated service account (UID/GID 5500 <-> personal Mac browser, native Go, no Node/DevKit, no host activation):
./scripts/verify-siwc-dedicated-account.sh
```

The live fixture on Tart 2.40.1 and Codex 0.169.0 booted an offline ARM64 VM for the standing-policy path. The local publisher received the exact worker patch, digest, and pinned base without stdin or credential environment variables. The VM and private job state were gone, the local source stayed intact, and the next launch was denied at the one-attempt limit. The publisher used synthetic credentials in its separate GitHub fixture suite.

A separate standalone invocation from the Mac used closed stdin and returned an unapplied patch with both guest execution markers. `git apply --cached --check` passed, the source stayed clean, and the disposable copy of the reviewed image matched its checksum before removal. The program ran directly with no interactive Codex supervisor.

```sh
basecamp run -agent codex-synthetic -repo "$fixture" \
  -task 'Demonstrate direct non-interactive Basecamp execution' \
  -image "$image" -image-sha256 "$image_sha256" \
  -out "$patch" -timeout 2m </dev/null
```

## Standing admission and failure evidence

The standalone runner and daemon check policy and allowance, the exact pinned publisher and the SIWC session before reserving an attempt. The publisher preflight checks GitHub App scope, repository identity, target branch existence, and the starting commit tree, then revokes its scoped installation token. Credential refusal before reservation consumes no attempt. A charged attempt remains charged after later failure. The daemon exposes the saved stage and safe reason through job history and watch. [Standing reliability](standing-reliability.md#approved-architecture-and-implementation)

## Live Rex pilot

On 2026-12-01 the owner launched one `basecamp unattended` batch from a regular Rex terminal after one private-window ChatGPT enrollment. Both offline Tart workers completed. The second job used the same Keychain-backed session without another sign-in or approval. The host recorded two inference requests and two completed streams per job, four total of six permitted. The policy required included-only use. The request counts do not measure the fraction of the ChatGPT plan consumed or verify billing.

The trusted App opened two drafts on unique Basecamp branches. GitHub returned the exact worker patch for each draft, one approved text file per patch, and the pinned `main` as the sole parent of each head commit. Both drafts passed the required independent CI check and remained blocked on human review. `main` stayed at the pinned commit.

Basecamp destroyed both workers, confirmed provider-session revocation, removed the temporary Keychain, and restored the original Keychain search list. Live refresh across access-token expiry and access after Mac logout or reboot still need verification for routine unattended operation. [Roadmap](roadmap.md#current-implementation-priorities)
