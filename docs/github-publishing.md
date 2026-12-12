# Trusted GitHub publishing

Basecamp is a **deterministic, PR-only publisher**. Repository governance—branch protections, rulesets, CI requirements, and review policies—belongs to the repository owner. Basecamp supports repositories regardless of their configured GitHub rulesets or branch protections, requires no personal `gh` authentication, and does not run an owner-side GitHub lookup service.

The [dedicated service direction](service-environment.md#github-app-file-backed-rsa-signing) uses Basecamp-managed enrollment and restricted owner-only file storage under the dedicated service account for the GitHub App RSA signing key (`agenix` is an optional operator deployment mechanism, not a Basecamp dependency), signing RS256 App JWTs with Go's standard library (`crypto/rsa`) and zero Keychain dependency in production builds. Owner-operated UID/GID `5500` synthetic verification (`./scripts/verify-github-app-key-dedicated-account.sh`, `TestDedicatedAccountAppKeySigning`) passed in 0.69s with verified cleanup. Historical Keychain, `-owner-gh`, ruleset-gate, and supervised pilot records are preserved at the bottom of this document and clearly marked as superseded.

## Trusted task assignment and deterministic publishing contract

Before worker execution begins, trusted Basecamp state establishes and persists an immutable `TaskAssignment` inside an owner-only (`0600` in a `0700` directory) trusted task record (`internal/publish/task.go`):

- **Immutable task identifier** (`task_id`, matching `^[a-z0-9][a-z0-9-]{0,63}$`).
- **Repository identity** (`repository` as `owner/name` and GitHub's stable numeric `repository_id`).
- **Target branch** (`target_branch`, e.g., `trunk`, `main`, or `release/2026`, validated as a safe Git branch name). When the owner does not explicitly configure a target branch, Basecamp resolves the repository's actual default branch from GitHub (`basecamp publish -resolve-default-branch` / `publish.ResolveDefaultBranch`) before establishing the immutable task assignment; explicit target branch selection is always preserved, and Basecamp does not assume the default branch is named `main`.
- **Exact starting commit hash** (`start_commit`, 40-character SHA-1 pinned from the trusted local source repository before worker execution and verified against GitHub).
- **Basecamp-generated publishing branch** (`publish_branch`, always `basecamp/<task_id>`, never equal to `target_branch`).

Workers never receive the task record or credentials and cannot control or override any assignment field. `basecamp publish -confirm-publish` derives its destination strictly from `-task-record` and refuses destination override flags (`-repo`, `-repo-id`, `-target-branch`, `-base`, `-job-id`).

The publisher enforces the following invariants on every run:

1. **Assigned repository only:** Verify App identity and minimal permissions (`GET /app`), active repository-selected installation (`GET /repos/{owner}/{repo}/installation`), single-repository installation token scoping (`POST /app/installations/{id}/access_tokens` + `GET /installation/repositories`), and repository metadata (`GET /repos/{owner}/{repo}` confirming exact numeric `id` and `full_name`).
2. **Assigned Basecamp branch only:** Write exclusively to `refs/heads/basecamp/<task_id>`. Never write to the repository's current `default_branch` or the task's `target_branch`—rechecking `GET /repos/{owner}/{repo}` immediately before any ref mutation and draft PR operation so mid-task default-branch changes to `basecamp/<task_id>` fail closed.
3. **Linear, verified commit ancestry:** Build the initial task commit directly on `start_commit` (verifying its remote tree matches the local trusted tree). Extend subsequent commits linearly on the recorded `last_published_commit` without rewriting history, verifying the single-parent ancestry chain back to `start_commit` on GitHub before creating new commits.
4. **Normal target-branch advancement:** Verify that `target_branch` exists on GitHub, without requiring its tip to remain equal to `start_commit`. Target-branch advancement during task execution is normal and does not block publication of a valid task branch.
5. **Race-safe ref creation and non-forced updates:** Refuse unexpected existing branches on initial publish and externally modified or missing task branches on subsequent publishes. Create initial branches atomically with `POST /repos/{owner}/{repo}/git/refs` and extend existing task branches with `PATCH /repos/{owner}/{repo}/git/refs/heads/{branch}` setting `"force": false`.
6. **Draft pull requests only (verified before branch mutation):** Open draft pull requests (`"draft": true`) from `basecamp/<task_id>` against `target_branch`. Before appending commits to an existing task branch (both before creating commits/trees/intent and again right before `PATCH /git/refs/heads/{branch}`), verify that the associated pull request remains open, draft, not merged, and correctly associated with the assigned repository (`head.repo` and `base.repo`), source branch (`basecamp/<task_id>`), and target branch (`target_branch`). If the owner has marked the PR ready for review, closed it, merged it, or changed its destination, stop before modifying the branch. Basecamp never reopens PRs or returns them to draft automatically.
7. **Forbidden operations:** Basecamp never merges PRs, enables auto-merge, force-pushes, deletes remote branches, modifies repository settings, or modifies repository rules/rulesets.
8. **Per-task serialized publishing transactions:** Publishing and reconciliation serialize per task using the shared cross-process locking primitives (`internal/secretstore.AcquireLock`: in-process per-file lock + OS `flock` on `.<task-record>.lock`). The lock is held across reading trusted state, validating remote state, persisting `pending_intent`, performing remote mutations, and recording the final outcome so concurrent publisher or reconciler invocations for the same task cannot overwrite each other's publishing intent. Independent tasks use distinct per-task locks with no global publishing lock, and abrupt process termination (`SIGKILL`) causes the kernel to release the OS `flock` so a fresh invocation can safely recover.
9. **Publishing reconciliation:** Before modifying any remote ref, Basecamp atomically persists a `pending_intent` (`phase: "ref_write"` with `parent_commit`, `tree_sha`, `commit_sha`, `patch_sha256`, `update_ref`) to the task record, then advances it to `phase: "draft_pr"` after confirming the ref write and clears it once the draft PR is confirmed. The original publishing invocation and `basecamp publish -reconcile -task-record <path>` use the same intent under the per-task lock. Basecamp accepts only its recorded commit after checking the remote tree, parent, and ancestry against `start_commit`. It can recover a matching open draft from a `state=all` lookup scoped to the task branch. Unexpected commits and closed, merged, non-draft, or retargeted PRs stop reconciliation.

### Trust boundary and non-goals

- The starting commit (`start_commit`) is pinned from the trusted local source repository (`-source`) before worker execution and verified against GitHub (commit existence and matching tree SHA).
- Basecamp trusts the repository owner to manage repository governance (branch protections, rulesets, CI checks, and review policies) and not to concurrently repurpose an active Basecamp task branch (for example, changing the repository's default branch to an active `basecamp/<task-id>` branch or modifying an active task branch concurrently).
- Basecamp preserves deterministic destination restrictions, pre-mutation PR and repository checks, and non-forced updates (`POST /git/refs`, `PATCH` with `force: false`). It does not introduce additional machinery to defend against deliberately hostile owner behavior and does not claim atomic cross-request guarantees (such as an atomic check-PR-and-update-ref or check-default-branch-and-update-ref transaction) that GitHub's REST API does not provide.

## Run a task through to a draft

Give `basecamp draft-pr` the exact starting commit with `-base`, an optional `-target-branch` (if omitted, Basecamp resolves the repository's actual default branch from GitHub via the pinned publisher before establishing the immutable task record; explicit `-target-branch` selection is preserved), and an absolute `-source` path to a local repository containing that commit. A private bare repository is sufficient. Basecamp establishes the immutable trusted task record before starting the disposable worker, sends only the committed tree to the worker, and destroys the worker before opening the review prompt.

Review the patch at the printed path from another terminal. Basecamp keeps it in a private temporary directory and prints the target repository, target branch, task branch (`basecamp/<job-id>`), starting commit, and SHA-256 of the worker's original bytes. Type `publish <printed SHA-256>` into the waiting terminal only after reviewing that patch. Return cancels, and the approval expires after five minutes. The temporary patch is removed when the command exits.

Point `-publisher` at the reviewed absolute path of the Basecamp publisher executable, pass its reviewed hash with `-publisher-sha256`, and pass `-app-key-dir` pointing to the Basecamp-managed private key store directory. The connected command checks the executable at startup and again after approval. It invokes the publisher with `-confirm-publish -task-record <path>` and the reviewed patch digest on a reduced environment (`PATH` and `TMPDIR` only—no `HOME`, no `GH_TOKEN`, no `ACCESS_TOKEN`).

For ChatGPT subscription inference, use the [supervised sign-in procedure](codex-subscription.md#connected-task-to-draft-trial). The usage confirmation authorizes inference. The later patch confirmation authorizes publication.

## Review, publish, and reconcile

1. Review the unapplied patch independently against the trusted task record's parent commit (`start_commit` for initial publication, `last_published_commit` for subsequent commits).
2. Basecamp builds a private disposable Git index with no working files, filters, or repo-provided config. It applies the patch to that index, checks the resulting tree, and removes the disposable checkout before using GitHub credentials. The source repository's working files, index, and refs stay untouched. The publisher accepts UTF-8 text patches of at most 1 MiB and up to 8 MiB of changed text, rejecting unsafe paths, binary patches, changes to symlinks or submodules, and changes under `.github/workflows`.
3. Basecamp acquires the per-task cross-process lock (`internal/secretstore.AcquireLock`) and holds it across the entire transaction: reading the trusted task record, validating the patch against the expected parent commit, verifying the configured GitHub App and active repository-selected installation, minting a short-lived memory-only access token scoped to the single numeric `repository_id`, verifying the returned permissions and repository scope, confirming `GET /repos/{owner}/{repo}` matches `repository_id` and `repository` and that `default_branch != publish_branch`, and verifying `target_branch` existence, commit ancestry, and (before appending commits to an existing task branch) that the associated draft PR remains open, draft, unmerged, and associated with the assigned repository, source branch, and target branch.
4. Basecamp uploads the verified tree, creates and reads back a single-parent commit, persists `pending_intent` durably to the task record under the held lock, rechecks repository identity, `default_branch`, and (for existing branches) existing draft PR state, performs race-safe ref creation (`POST /git/refs`) or non-forced fast-forward update (`PATCH` with `force: false`), confirms the remote ref, creates (or verifies) the draft pull request against `target_branch`, and records the final outcome before releasing the lock.
5. When a newly written commit, ref, or draft is temporarily unconfirmed, Basecamp makes up to four follow-up reads after the first probe, backing off from 100 to 800 ms, with a five-second budget for the follow-up reads. This covers brief GitHub propagation delays without tying up the task lock and installation token during an outage. An uncertain ref or draft write is inspected against intent without replaying the mutation in the same invocation. If the match becomes visible, the original job records the draft receipt and completes normally. A lost commit creation response with no trustworthy SHA cannot be reconciled; Basecamp stops before writing a ref. The job log distinguishes write errors, read errors, unconfirmed visibility, and conflicting remote state, with the operation and HTTP status when available.
6. The installation token is always revoked at the end of the attempt, including on policy refusals or cancellation. If publication still stops with a recorded intent, `basecamp publish -reconcile -task-record <path> -app-id ... -installation-id ... -app-key-dir ...` can inspect it again before any retry. An explicit reconciliation can clear an unapplied ref intent if the remote ref remains at its recorded prior state. [GitHub create-reference API](https://docs.github.com/en/rest/git/refs#create-a-reference) · [GitHub update-reference API](https://docs.github.com/en/rest/git/refs#update-a-reference) · [Token revocation](https://docs.github.com/en/rest/apps/installations#revoke-an-installation-access-token)

For a new standing draft, the same Codex turn proposes a title and writes the description in Markdown. Basecamp redacts credentials, neutralizes active mentions and issue closing keywords, and converts Markdown images to links. Trusted patch evidence precedes the separately labeled agent report. The selected title and report are saved with the publishing intent so reconciliation can reuse them; missing text or text that does not fit GitHub or the existing intent record falls back to Basecamp's title or patch evidence. The full redacted response remains available in `job inspect`. PR text never selects the repository, branches, commit, or draft status. When Basecamp adds commits to an existing draft, it keeps the current PR text.

Each new commit uses the first-line `PR title:` from the current engineering turn as its subject, including revisions to an existing draft. The report body stays out of the commit message. If the title is missing, exceeds the PR title limit, or contains a GitHub Actions skip directive, the subject remains `chore(basecamp): publish approved job <task-id>`. GitHub attributes the commit to the authenticated App bot, and Basecamp writes the `Basecamp-Repository` and `Basecamp-Job` trailers from the trusted task assignment. Reconciliation still verifies and uses the recorded commit SHA.

## Repository owner guidance

Repository governance belongs to the repository owner. Basecamp operates cleanly on repositories with or without branch protections or rulesets, and repository owners should configure GitHub-side protections appropriate to each repository's risk profile:

- **Recommended GitHub App permissions:** Grant **only** **Metadata: Read-only**, **Contents: Read and write**, and **Pull requests: Read and write**. Register the App as **Only on this account** (with webhooks and user OAuth disabled) and install it using **Only select repositories** for explicitly approved repositories. Do **not** grant **Administration**, **Workflows**, **Checks**, or **Commit statuses** permissions. Basecamp refuses any App or installation token with broader permissions. [GitHub App token scoping](https://docs.github.com/en/apps/creating-github-apps/authenticating-with-a-github-app/generating-an-installation-access-token)
- **Important permission scope note (`Contents: write` vs. Basecamp's contract):** GitHub's **Contents: Read and write** permission is broader than Basecamp's intended publishing behavior—GitHub does not offer a built-in permission limited solely to creating/updating `basecamp/*` branches. Basecamp enforces its own narrow, deterministic PR-only contract in trusted host code (restricting writes strictly to `basecamp/<task-id>`, refusing writes to the current default branch or assigned target branch, disallowing force-pushes and branch deletion, and never merging). **Repository branch protections and rulesets provide independent, GitHub-enforced defense in depth** in case of host compromise or misconfiguration.
- **Recommended default-branch protection:** Protect your default/target branches (for example `main`) with a GitHub repository ruleset or branch protection rule that blocks direct pushes, blocks force-pushes and deletions, requires pull requests for all changes, and grants the Basecamp App **no** bypass.
- **Recommended CI checks:** Run automated tests/checks from an independent GitHub Actions workflow (with minimal read-only `contents: read` permissions and zero unnecessary secrets) and require passing status checks before merge on protected branches.
- **Recommended human review:** Require human review before merge (for solo personal repositories where GitHub prevents self-approval, owners can review and merge Basecamp's bot-authored draft PRs directly, or configure an owner-only PR bypass rule on an approval ruleset if desired).
- **Deferred helper:** An optional CLI helper to scaffold or inspect recommended GitHub repository settings/rulesets is deferred and not implemented in this slice.

### Owner verification before repository-wide proposals

When authorizing `scope: "repository"` for a standing project, Basecamp still enforces draft-PR-only publishing, immutable task assignments, minimal App permissions (no `Workflows` or `Administration`), local rejection of `.github/workflows` and `.git`, and zero host execution of proposed code. However, because repository-wide draft PRs can modify Go source, tests (`*_test.go`), `go.mod`, Nix files, and scripts, **indirect execution** can occur when CI or a human reviewer runs builds/tests on the PR branch. Because Basecamp intentionally does not inspect GitHub repository settings, **separately verify the following repository-side settings in GitHub before enabling repository-wide standing scope**:

1. **GitHub Actions secrets and environments:** Confirm zero repository or organization Actions secrets/variables are accessible to `pull_request` workflows (restrict any future secrets strictly to protected deployment environments requiring explicit manual approval).
2. **Workflow triggers and permissions:** Confirm no `pull_request_target` workflows exist, all PR workflows declare minimal `permissions: { contents: read }`, `persist-credentials: false`, and `cache: false`, and repository Settings → Actions → General sets default `GITHUB_TOKEN` workflow permissions to **Read repository contents and packages permissions** with **Allow GitHub Actions to create and approve pull requests** disabled.
3. **Runners:** Confirm **zero self-hosted runners** are attached to the repository or organization (untrusted PR tests must run only on ephemeral GitHub-hosted runners).
4. **Installed GitHub Apps and webhooks:** Confirm no other installed GitHub App, webhook, preview-deploy bot, or merge bot automatically executes code from or merges `basecamp/*` PR branches.
5. **Branch protections / rulesets:** Confirm default/target branches block direct pushes, force-pushes, and deletions, require PRs, grant Basecamp's App **no** bypass, and require human review before merge.
6. **Human review discipline:** Always inspect the PR diff in GitHub before checking out a draft PR locally or running `go test`, `nix build`, `darwin-rebuild`, or `scripts/*.sh` on your Mac; pay special attention to diffs in `*_test.go`, `internal/publish/`, `internal/siwc/`, `internal/control/`, `cmd/basecamp/standing_renew.go`, `nix/`, and `AGENTS.md` (green PR CI does not prove security tests were not weakened in the same PR).

## App preflight

Run the publisher in verification mode after enrolling the App key. This mode checks the App and selected-repository installation, mints a single-repository token, verifies repository identity (`id`, `full_name`, valid `default_branch`), optionally compares a local `-source` and `-base` commit tree and checks `-target-branch` existence on GitHub (resolving the repository's actual `default_branch` when `-target-branch` is omitted), revokes the token, and confirms GitHub returns HTTP `401` on further use. Zero repository writes and zero ruleset or personal `gh` lookups are performed. To resolve the repository's default branch read-only without `-base`, use `-resolve-default-branch`.

```sh
"$publisher" publish -verify-app \
  -repo "$repo" -repo-id "$repo_id" \
  -app-id "$app_id" -installation-id "$installation_id" \
  -app-key-dir /private/var/db/basecamp/secrets/github-app
```

### Installation token cleanup

App preflight, default-branch resolution, publishing, and reconciliation share the same cleanup for each installation token Basecamp receives. Cleanup continues after parent cancellation and gives the DELETE and its verification 10 seconds in total. After `DELETE /installation/token` returns HTTP `204`, Basecamp immediately probes `GET /installation/repositories` with the same token. HTTP `200` triggers another probe after a delay that doubles from 100 ms to a maximum of 1 second. Only HTTP `401` within the cleanup deadline confirms invalidation. Other responses and transport failures stop verification. [GitHub installation API](https://docs.github.com/en/rest/apps/installations?apiVersion=2026-03-10#revoke-an-installation-access-token)

The `installation_token_cleanup` event reports `token_revocation_request_failed` if DELETE fails and `token_revocation_verification_failed` if Basecamp cannot confirm invalidation. Evidence includes the HTTP status when available. The token stays in memory and response bodies are excluded from diagnostics. Unconfirmed cleanup fails the operation. Preflight failure stops before attempt admission, and a confirmed branch or draft receipt from publishing remains available for reconciliation.

#### Standing deployment

1. Pause and drain affected projects using the [control procedure](control.md#state-and-authorization). Review the fixed revision and stage the fixed publisher at a protected absolute path. Compute SHA-256 over the final executable bytes after any signing or packaging.
2. Stage the matching daemon revision so its evidence allowlist accepts both new cleanup reasons. If the host sets `services.basecamp.signedDaemon.tools.publisher`, update that path to match the staged publisher as part of the owner-managed nix-darwin upgrade. A daemon upgrade alone still selects the publisher pinned by the standing policy.
3. Set `publisher` and `publisher_sha256` in each affected standing policy. Compute the updated policy SHA-256, set `standing_sha256` in the project profile, and re-register the paused project. Preserve the policy directory and its attempt ledger.
4. Run the read-only App preflight above with the exact new publisher under the service identity, using the project's `-source`, `-base`, and `-target-branch` as applicable. With `-execution-events` it should report `installation_token_cleanup passed`. Resume after verification. For rollback, restore the matching daemon, publisher path and executable digest, and policy/profile pins before resuming.

## File-backed RSA signing key

Basecamp manages the GitHub App RSA private key in a restricted owner-only directory inside the dedicated service account's secrets directory (for example `/private/var/db/basecamp/secrets/github-app`), reusing the same `internal/secretstore` file-handling guarantees as SIWC:

- **Path, ownership, permission, and ACL enforcement:** Both the parent secrets directory and the key store directory must be clean absolute paths outside `/nix/store` with zero symlink ancestors, exact mode `0700`, expected non-root UID/GID ownership, and zero macOS extended ACLs (`fstatx_np`/`lstatx_np` + `filesec_query_property(FILESEC_ACL)`). Both `app-key.pem` and `app-key.lock` must be regular files with exact mode `0600`, expected UID/GID ownership, no symlinks, and zero extended ACLs. Standing policies also reject any `app_key_dir` that overlaps or nests with `subscription.store_dir`.
- **Private input channel:** `basecamp app-key enroll` and `basecamp app-key replace` accept key material exclusively over a private stdin pipe or Unix domain socket, rejecting interactive terminals (TTYs), regular files, `/dev/null`, group/world-accessible named FIFOs, CLI arguments, and environment variables. Private keys, App JWTs, and installation tokens are never written to logs, execution events, arguments, environment variables, the Nix store, or workers.
- **RSA format and strength validation:** Only unencrypted single-block PKCS#1 (`RSA PRIVATE KEY`) or PKCS#8 (`PRIVATE KEY`) PEM inputs of at most 16 KiB with no preamble/trailing garbage and no PEM headers are accepted. Keys must be mathematically valid two-prime RSA keys (`2048–8192` bits, odd exponent `>= 65537`), pass `rsa.PrivateKey.Validate()` and a PKCS#1 v1.5 SHA-256 sign/verify self-check, and are stored in canonical PKCS#1 PEM form.
- **Atomic, durable writes and locking:** Enrollment and replacement serialize via an in-process per-inode lock and OS `flock` on `app-key.lock`, stage canonical PEM bytes to an `O_EXCL` same-directory temporary file at mode `0600`, flush with `F_FULLFSYNC` on macOS (`fsync` on Linux), atomically rename onto `app-key.pem`, sync the directory, and clean stale `.app-key-*.tmp` files on open. `enroll` refuses to overwrite an existing key; `replace` requires an existing key and preserves it untouched if validation or staging fails.
- **Explicit local removal vs. remote revocation:** `basecamp app-key remove` verifies ownership, permissions, and zero ACLs, deletes `app-key.pem`, syncs the directory, and explicitly reports that **remote GitHub key revocation was NOT performed**—the owner must delete or revoke the retired private key separately in GitHub App settings.
- **Accepted security trade-off:** File-backed private keys are **exportable by processes running as the dedicated `basecamp` service identity** (as well as `root` or an administrator exercising elevation). The owner accepted losing Keychain non-exportability in exchange for reliable headless launchd operation without interactive Keychain prompts, subject to keeping untrusted workers isolated from the `basecamp` account, removing temporary key downloads after enrollment, preserving repository-scoped short-lived memory-only installation tokens, and remotely revoking retired keys in GitHub App settings (since historical credentials may survive in any future backups or APFS snapshots; see [point-in-time backup observations](service-environment.md#backup-and-snapshot-observations-2026-12-05)).

```sh
# Owner-operated enrollment under the dedicated service account via private stdin pipe
# (run only after separate approval for real credentials; remove temporary downloads afterward):
/bin/cat "$pem" | sudo -u basecamp -- /usr/bin/env -i \
  HOME=/private/var/db/basecamp USER=basecamp LOGNAME=basecamp SHELL=/usr/bin/false PATH=/usr/bin:/bin \
  "$publisher" app-key -dir /private/var/db/basecamp/secrets/github-app enroll

# Atomic local key replacement (revoke the superseded key separately in GitHub App settings):
/bin/cat "$next_pem" | sudo -u basecamp -- /usr/bin/env -i \
  HOME=/private/var/db/basecamp USER=basecamp LOGNAME=basecamp SHELL=/usr/bin/false PATH=/usr/bin:/bin \
  "$publisher" app-key -dir /private/var/db/basecamp/secrets/github-app replace

# Explicit local removal (does NOT revoke the key on GitHub):
sudo -u basecamp -- /usr/bin/env -i \
  HOME=/private/var/db/basecamp USER=basecamp LOGNAME=basecamp SHELL=/usr/bin/false PATH=/usr/bin:/bin \
  "$publisher" app-key -dir /private/var/db/basecamp/secrets/github-app remove
```

`basecamp app-key` also accepts `-policy /absolute/policy.json` in place of `-dir` to target `app_key_dir` under the standing policy lock. Production builds carry zero Keychain or `github.com/tmc/apple` dependencies.

## Verification

```sh
GOPROXY=off GOTOOLCHAIN=local go test -race -count=1 ./...
GOPROXY=off GOTOOLCHAIN=local go vet ./...
GOPROXY=off GOTOOLCHAIN=local go run ./cmd/basecamp publish -help
GOPROXY=off GOTOOLCHAIN=local go run ./cmd/basecamp app-key -help
# Owner-operated dedicated-account (UID/GID 5500) synthetic key enrollment, signing, personal denial, replacement, removal, and cleanup:
./scripts/verify-github-app-key-dedicated-account.sh
```

Owner-operated runtime verification (2026-12-05): `./scripts/verify-github-app-key-dedicated-account.sh` passed (`TestDedicatedAccountAppKeySigning`, 0.69s under UID/GID `5500`) with verified cleanup.

Deterministic tests (`internal/publish`, `cmd/basecamp`, `internal/control`, `internal/execution`) use real disposable Git indexes, synthetic RSA keys, and a deterministic synthetic GitHub API fixture. They cover:

- Publication to repositories without rulesets or branch protections and without personal `gh` authentication (`PATH=/nonexistent`, `GH_TOKEN`/`GITHUB_TOKEN` unset).
- Immutable task assignment established before worker execution, refusal of worker/caller override attempts (repository, repository ID, target branch, starting commit, job ID, or untrusted patch-embedded instructions), and refusal of tampered or non-private task records.
- Repository identity mismatch (numeric `id` and `full_name`), default-branch and target-branch write rejection, and default-branch changes during task execution (blocking if changed to `basecamp/<task-id>`, continuing against assigned `target_branch` if changed to an unrelated branch).
- Initial commit parent (`start_commit`), subsequent commits extending `last_published_commit` linearly with ancestry verification back to `start_commit` (rejecting broken or merge ancestry), normal target-branch advancement, unexpected existing task branches, externally modified task branches, and concurrent remote modification racing `POST /git/refs` and non-forced `PATCH` (`force: false`).
- Publishing reconciliation across unapplied and ambiguous ref writes, temporary `404`s after commit and ref creation, a lost draft creation response followed by an empty draft lookup, and cancellation during verification. Cases also cover refusal of different patches while intent is pending and refusal to adopt unknown commits or non-draft, closed, or retargeted PRs.
- Pre-mutation verification of existing PRs before appending commits: PR marked ready for review, closed, merged, retargeted to another base branch, or mismatched repository/head association produces zero branch mutations (including mid-flight change before `PATCH`) and never reopens or returns PRs to draft.
- Per-task cross-process publishing transaction serialization (`internal/secretstore.AcquireLock`): concurrent publisher OS processes for the same task, concurrent publishing and reconciliation, abrupt `SIGKILL` termination while holding the task lock followed by safe recovery and stale temp-file cleanup, and independent tasks in the same directory completing without a global publishing lock.
- Non-`main` default branch resolution (repositories whose default branch is `trunk` with no `main` ref) across `ResolveDefaultBranch`, `-verify-app`, `draft-pr`, and `unattended`, alongside preserved explicit non-default target branch selection (e.g., `release/2026`).
- Draft PR destination verification (including non-`main` and non-default target branches) and strict assertions banning merge, force-push, auto-merge, branch deletion, rules/rulesets, and administrative operations.
- Full credential-isolation, file-backed RSA key store, and patch-validation regression coverage, plus strict rejection of removed governance flags and standing-policy fields.

Both ARM64 guest binaries and the production Darwin/Linux `basecamp` binaries build offline with `CGO_ENABLED=0` and zero Keychain or `github.com/tmc/apple` dependencies.

---

## Historical records (superseded)

### Superseded: Mandatory live governance gate and `-owner-gh`

> **Status: Superseded.** Removed under the owner-approved architectural decision that Basecamp is a deterministic, PR-only publisher and repository governance belongs to the repository owner. `-owner-gh`, `-ci-check`, `-ci-app-id`, `-owner-review-ruleset-id`, `ruleset_gh`, `github_home`, `required_check`, `ci_app_id`, `owner_review_ruleset_id`, `internal/publish/rules.go`, and `internal/publish/owner_gh.go` have been removed. No owner-side GitHub lookup service will be built. Historical evidence below is preserved for project continuity.

- Earlier supervised preflight (2026-12-01) exercised `gh` 2.96.0 read-only ruleset inspection on the private test repository and confirmed one active ruleset with an empty bypass list, required review, and required CI check, plus solo-maintainer owner-only PR bypass verification on `grounded042/basecamp`.
- On 2026-12-01 the earlier Keychain-signed publisher completed a supervised draft trial opening one draft PR from an owner-approved one-line test patch on `basecamp/<job-id>` with the pinned `main` commit as sole parent, passing required CI, `REVIEW_REQUIRED`/`BLOCKED` merge state, and confirmed installation-token revocation.

### Superseded: Keychain signing (historical supervised & pilot path)

> **Status: Superseded** by [file-backed RSA signing](#file-backed-rsa-signing-key). `-app-keychain` and `standingPolicy.AppKeychain` have been removed from production builds; macOS Keychain probe helpers remain gated behind `-tags keychainfixture` solely to preserve historical `experiments/login-keychain` reproducibility.

For the earlier supervised Mac trial, `-app-keychain /absolute/path/to/basecamp-github.keychain-db` used one dedicated file-based Keychain with one non-exportable RSA private key (`github.com/tmc/apple` v0.6.19 / `purego` v0.11.1, `CGO_ENABLED=0`), standing ad hoc codesigned executable access (`cdhash` partition list), and disabled sleep/idle Keychain locks (`security set-keychain-settings`). That build passed synthetic Keychain refusal tests and the 2026-12-01 supervised draft trial before being retired due to locked-Keychain failures in unattended operation.
