# Trusted GitHub publishing

The [dedicated service direction](service-environment.md#github-app-file-backed-rsa-signing) uses Basecamp-managed enrollment and restricted owner-only file storage under the dedicated service account for the GitHub App RSA signing key (`agenix` is an optional operator deployment mechanism, not a Basecamp dependency), signing RS256 App JWTs with Go's standard library (`crypto/rsa`) and zero Keychain dependency in production builds. The historical Keychain and same-account `-owner-gh` sections below preserve the supervised and pilot records; a separate narrow owner-side protection lookup remains a future slice for repositories where the App lacks complete `bypass_actors` evidence.

`basecamp publish` prepares an independently reviewed patch on the trusted Mac and opens a draft pull request when GitHub supplies complete protection evidence. Use it directly for an existing patch, or use `basecamp draft-pr` to run a worker job and review its patch in one supervised command.

## Run a task through to a draft

Give `basecamp draft-pr` the full current GitHub `main` commit with `-base` and an absolute `-source` path to a local repository containing that commit. A private bare repository is sufficient. Basecamp sends only the committed tree to the disposable worker. It destroys the worker before opening the review prompt.

Review the patch at the printed path from another terminal. Basecamp keeps it in a private temporary directory and prints the target repository, job branch, pinned base and SHA-256 of the worker's original bytes. Type `publish <printed SHA-256>` into the waiting terminal only after reviewing that patch. Return cancels, and the approval expires after five minutes. The temporary patch is removed when the command exits. Copy it to private review storage while the prompt is open if you need it for later verification.

Point `-publisher` at the reviewed absolute path of the Basecamp publisher executable, pass its reviewed hash with `-publisher-sha256`, and pass `-app-key-dir` pointing to the Basecamp-managed private key store directory. The connected command checks the executable at startup and again after approval. It invokes the publisher with the pinned base and digest on a filtered host environment. The publisher validates the exact artifact, loads the RSA signing key from the restricted key store directory, and checks GitHub's base and protections using its usual policy.

For ChatGPT subscription inference, use the [supervised sign-in procedure](codex-subscription.md#connected-task-to-draft-trial). The usage confirmation authorizes inference. The later patch confirmation authorizes publication.

## Review and publish

1. Review the unapplied patch independently. Record the expected GitHub `main` commit and the patch's SHA-256. Use a trusted local repository containing that commit as the read-only source for Git objects.
2. Basecamp builds a private Git checkout with an index and no working files. It applies the patch to that index, checks the resulting tree, and removes the checkout before using GitHub credentials. The source repository's working files, index, and refs stay outside this operation. The command accepts UTF-8 text patches of at most 1 MiB and up to 8 MiB of changed text. It rejects unsafe paths, binary patches, changes to symlinks or submodules, and changes under `.github/workflows`.
3. Basecamp verifies the configured GitHub App and repository-selected installation, mints a short-lived access token for exactly the named repository ID, and checks the returned permissions and repository scope. It checks that GitHub's `main` matches the expected commit and has an active PR approval rule, the expected required CI check from a separate App, and readable bypass lists for its active rulesets.
4. Basecamp asks GitHub to create the verified tree and a single-parent commit. It checks the returned tree ID against the local result. After rechecking the protections and base, it uses GitHub's create-reference API for `basecamp/<job-id>`. It rechecks the protections and both refs before opening a draft PR against `main`.
5. The installation token is revoked at the end of the attempt, including policy refusals or cancellation. If PR creation fails after the branch is created, the CLI reports the branch. Inspect GitHub before retrying after an ambiguous network failure. The CLI has no branch-update, force-push, approval, or merge operation. [GitHub create-reference API](https://docs.github.com/en/rest/git/refs#create-a-reference) · [Token revocation](https://docs.github.com/en/rest/apps/installations#revoke-an-installation-access-token)

## App permissions

The dedicated GitHub App uses **Metadata read**, **Contents write**, and **Pull requests write**. Install it on selected repositories and scope each token to one numeric repository ID. Basecamp signs a short-lived App JWT on the trusted host and holds the resulting installation token in process memory. It sends the token only to the fixed GitHub API origin. Git subprocesses never receive either credential. Administration, Workflows, Checks, and Commit statuses permissions are excluded. [GitHub App token scoping](https://docs.github.com/en/apps/creating-github-apps/authenticating-with-a-github-app/generating-an-installation-access-token)

For the trial, register the App as **Only on this account**, with webhooks and user OAuth disabled. Use the Basecamp project page as the homepage. Install on **Only select repositories** and select the approved trial repository. Record the numeric App, installation, and repository IDs. [Register a GitHub App](https://docs.github.com/en/apps/creating-github-apps/registering-a-github-app/registering-a-github-app) · [Install your GitHub App](https://docs.github.com/en/apps/using-github-apps/installing-your-own-github-app)

## File-backed RSA signing key

Basecamp manages the GitHub App RSA private key in a restricted owner-only directory inside the dedicated service account's secrets directory (for example `/private/var/db/basecamp/secrets/github-app`), reusing the same `internal/secretstore` file-handling guarantees as SIWC:

- **Path, ownership, permission, and ACL enforcement:** Both the parent secrets directory and the key store directory must be clean absolute paths outside `/nix/store` with zero symlink ancestors, exact mode `0700`, expected non-root UID/GID ownership, and zero macOS extended ACLs (`fstatx_np`/`lstatx_np` + `filesec_query_property(FILESEC_ACL)`). Both `app-key.pem` and `app-key.lock` must be regular files with exact mode `0600`, expected UID/GID ownership, no symlinks, and zero extended ACLs. Standing policies also reject any `app_key_dir` that overlaps or nests with `subscription.store_dir`.
- **Private input channel:** `basecamp app-key enroll` and `basecamp app-key replace` accept key material exclusively over a private stdin pipe or Unix domain socket, rejecting interactive terminals (TTYs), regular files, `/dev/null`, group/world-accessible named FIFOs, CLI arguments, and environment variables. Private keys, App JWTs, and installation tokens are never written to logs, execution events, arguments, environment variables, the Nix store, or workers.
- **RSA format and strength validation:** Only unencrypted single-block PKCS#1 (`RSA PRIVATE KEY`) or PKCS#8 (`PRIVATE KEY`) PEM inputs of at most 16 KiB with no preamble/trailing garbage and no PEM headers are accepted. Keys must be mathematically valid two-prime RSA keys (`2048–8192` bits, odd exponent `>= 65537`), pass `rsa.PrivateKey.Validate()` and a PKCS#1 v1.5 SHA-256 sign/verify self-check, and are stored in canonical PKCS#1 PEM form.
- **Atomic, durable writes and locking:** Enrollment and replacement serialize via an in-process per-inode lock and OS `flock` on `app-key.lock`, stage canonical PEM bytes to an `O_EXCL` same-directory temporary file at mode `0600`, flush with `F_FULLFSYNC` on macOS (`fsync` on Linux), atomically rename onto `app-key.pem`, sync the directory, and clean stale `.app-key-*.tmp` files on open. `enroll` refuses to overwrite an existing key; `replace` requires an existing key and preserves it untouched if validation or staging fails.
- **Explicit local removal vs. remote revocation:** `basecamp app-key remove` verifies ownership, permissions, and zero ACLs, deletes `app-key.pem`, syncs the directory, and explicitly reports that **remote GitHub key revocation was NOT performed**—the owner must delete or revoke the retired private key separately in GitHub App settings.
- **Accepted security trade-off:** File-backed private keys are **exportable by processes running as the dedicated `basecamp` service identity** (as well as `root` or an administrator exercising elevation). The owner accepted losing Keychain non-exportability in exchange for reliable headless launchd operation without interactive Keychain prompts, subject to keeping untrusted workers isolated from the `basecamp` account, removing temporary key downloads after enrollment, preserving repository-scoped short-lived memory-only installation tokens, and verifying backup/snapshot exclusions before real credential enrollment.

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

## Keychain signing (historical supervised & pilot path)

The Keychain path below is superseded by file-backed RSA signing above and `-app-keychain` has been removed from production `basecamp publish` and standing policies. The macOS Security/Core Foundation Keychain probe helpers remain gated behind the opt-in `keychainfixture` build tag solely to preserve historical `experiments/login-keychain` reproducibility.

For the earlier supervised Mac trial, `-app-keychain /absolute/path/to/basecamp-github.keychain-db` used one dedicated file-based Keychain with one non-exportable RSA private key and granted standing access to the exact signed Basecamp executable. macOS performed the signature and returned it to Basecamp, rejecting locked Keychains, exportable keys, ambiguous key selection, and signing requests that would require a prompt. [Apple Keychain implementation notes](https://developer.apple.com/documentation/technotes/tn3137-on-mac-keychains)

The macOS publisher uses the Go Security and Core Foundation bindings in `github.com/tmc/apple` v0.6.19 (MIT), with `github.com/ebitengine/purego` v0.11.1 (Apache-2.0). The signing code calls macOS through those bindings and builds with cgo disabled. [Apple Go bindings](https://github.com/tmc/apple/tree/v0.6.19) · [PureGo](https://github.com/ebitengine/purego/tree/v0.11.1)

After separate approval to provision a real App, build the publisher and sign it before granting access. The tested build uses an ad hoc signature with hardened runtime. Use an owner-controlled absolute path outside the working tree and keep that exact executable for publishing.

```sh
CGO_ENABLED=0 go build -trimpath -o "$publisher" ./cmd/basecamp
/usr/bin/codesign --force --sign - --options runtime --identifier dev.basecamp.publisher "$publisher"
/usr/bin/codesign --verify --strict "$publisher"
```

Create and unlock a dedicated Keychain using Keychain Access. The owner imports the GitHub-generated PEM using the following command, then removes the browser download and any temporary copies. `$pem` is the owner's temporary file, `$keychain` is the dedicated Keychain path, and `$publisher` is the path to the signed executable. Grant access only to that publisher and keep the Keychain password out of publishing commands.

```sh
/usr/bin/security import "$pem" -k "$keychain" -t priv -f openssl -x -T "$publisher"
```

Standing access removes per-use Keychain prompts while this Keychain is unlocked. A rebuilt binary needs a new reviewed access grant. Keep the ordinary owner approval for the reviewed publish job. The separate Keychain must be available to the publishing session, and reboot recovery for headless operation remains unverified. [Apple Security tool options](https://github.com/apple-oss-distributions/Security/blob/main/SecurityTool/macOS/security.c)

The owner approved disabling automatic sleep and idle locks for the dedicated Basecamp Keychain. `/usr/bin/security set-keychain-settings "$keychain"` applied the change, and `/usr/bin/security show-keychain-info "$keychain"` confirmed `no-timeout` with sleep locking off. To restore the previous settings, run `/usr/bin/security set-keychain-settings -l -u -t 300 "$keychain"` against the same dedicated Keychain.

The live key initially listed the signed publisher in its signing access entry and only Apple tools in its separate partition entry. macOS logged a partition mismatch for the publisher. After verifying the executable and that the dedicated Keychain had exactly one signing key, the owner set the key's partition to the publisher's exact code hash. The command prompts for the Keychain password during enrollment.

```sh
publisher_cdhash=$(/usr/bin/codesign -d --verbose=4 "$publisher" 2>&1 | sed -nE 's/^CDHash=([0-9a-f]{40})$/\1/p')
test -n "$publisher_cdhash" &&
  /usr/bin/security set-key-partition-list -S "cdhash:$publisher_cdhash" -s -t private "$keychain"
```

## Live verification gate

GitHub's effective branch rules endpoint reports active rules from the repository and its parents. Its ruleset detail endpoint can omit `bypass_actors` for callers without write access to the ruleset. The publisher requires an explicit list for every effective branch ruleset. It accepts an empty list or bypass entries naming only other GitHub App integrations. An omitted list, this App's ID, or a bypass category the publisher cannot resolve blocks the next content write. The gate requires active rulesets. [Effective branch rules](https://docs.github.com/en/rest/repos/rules#get-rules-for-a-branch) · [Ruleset details](https://docs.github.com/en/rest/repos/rules#get-a-repository-ruleset)

For supervised publishing, pass `-owner-gh /absolute/path/to/gh` using the trusted GitHub CLI on the Mac. The App still reads the effective branch rules and performs all publishing. The separate `gh` process uses its existing sign-in in the owner's default profile only for fixed ruleset GET requests. Basecamp supplies the validated repository and ruleset ID, disables telemetry and prompts, and receives only bounded JSON policy data. Token environment variables, proxy settings, and custom profile overrides are excluded from the subprocess.

The publisher enumerates all effective rules pages and refuses incomplete evidence. It reads policy before uploading the commit, before creating the branch, and again before opening a draft. It compares each result with the first check and stops if GitHub returns changed policy or if the required lookup fails. The separate API operations cannot lock the repository's rules or refs across the whole transaction.

The private trial repository preflight confirmed an eligible human repository administrator, zero repository Actions secrets, and an exact match to the reviewed GitHub-hosted workflow. The workflow runs Git checks with read-only contents access. Both the baseline and the draft PR's workflow run succeeded. GitHub enforces actual reviews and successful checks at merge time. [GitHub required reviews](https://docs.github.com/en/pull-requests/how-tos/review-pull-requests/approving-a-pull-request-with-required-reviews)

Get owner approval before creating real GitHub App credentials and again before opening a real PR.

### Solo maintainers

Use a separate active ruleset for the required human review and set one approving review. Give only the personal repository owner a **For pull requests only** bypass on that ruleset. Give the Basecamp App no bypass. Keep required CI, signed commits, and other branch protections in rulesets with empty bypass lists. GitHub allows the owner to explicitly bypass the review requirement for any PR. Use GitHub's normal approval flow for Basecamp drafts. [Ruleset bypass and enforcement](https://docs.github.com/en/repositories/configuring-branches-and-merges-in-your-repository/managing-rulesets/creating-rulesets-for-a-repository)

Opt in by passing `-owner-review-ruleset-id` with the reviewed approval ruleset's numeric ID to `publish` or `draft-pr`. Basecamp confirms the pinned repository is personal, obtains its owner ID from GitHub, and accepts only that user's PR-only exception on the pinned approval ruleset. It requires the signed-commit rule and the independent CI check outside that ruleset. Any additional bypass or a policy change during publishing stops the job.

## App preflight

Run the publisher in verification mode after enrolling the App key. This mode checks the App and selected-repository installation, mints a token for the pinned repository, reads the live protections, revokes the token, and checks that GitHub refuses further use of it. Verification can also accept `-source` and `-base` together to compare the trusted local commit and tree against GitHub. The standing runner supplies both before attempt admission. Branches and PRs are handled by the separate `-confirm-publish` mode.

```sh
"$publisher" publish -verify-app \
  -repo "$repo" -repo-id "$repo_id" \
  -app-id "$app_id" -installation-id "$installation_id" \
  -app-key-dir /private/var/db/basecamp/secrets/github-app -owner-gh "$owner_gh" \
  -ci-check "$ci_check" -ci-app-id "$ci_app_id"
```

Historical evidence: the earlier Keychain-signed build completed this preflight on the private test repository from both the owner's Terminal and the publishing session, confirming the exact one-repository installation token, active protections for `main`, and rejection of the revoked token.

## Supervised draft trial

On 2026-12-01 the signed publisher used the Keychain-backed GitHub App to open one draft PR from an owner-approved one-line test patch. GitHub showed the App's bot identity, the requested job branch, the exact patch, and a commit whose only parent was the pinned `main` commit. The `main` reference matched the pre-trial value.

The PR triggered the required check on a GitHub-hosted runner. The check passed through the pinned GitHub Actions integration. The review decision was `REVIEW_REQUIRED` and merge state was `BLOCKED`. Basecamp received confirmation that the installation token was revoked. The operator removed the disposable source and patch after verification. The draft remains open for owner review.

## Verification

```sh
GOPROXY=off GOTOOLCHAIN=local go test -race -count=1 ./...
GOPROXY=off GOTOOLCHAIN=local go vet ./...
GOPROXY=off GOTOOLCHAIN=local go run ./cmd/basecamp publish -help
GOPROXY=off GOTOOLCHAIN=local go run ./cmd/basecamp app-key -help
# Owner-operated dedicated-account (UID/GID 5500) synthetic key enrollment, signing, personal denial, replacement, removal, and cleanup:
./scripts/verify-github-app-key-dedicated-account.sh
```

The deterministic tests use real disposable Git indexes, synthetic RSA keys, a GitHub API fixture, and a stand-in `gh` executable. They cover file-backed RSA key enrollment (PKCS#1 and PKCS#8 over private stdin pipes and Unix socketpairs), rejection of TTY/regular-file/`/dev/null`/group-world FIFO stdin channels, signing, atomic replacement, explicit local removal distinguishing local deletion from remote GitHub revocation, malformed/weak/non-RSA/encrypted/corrupt/multi-prime keys, unsafe paths (`/nix/store`, relative, symlinks, untrusted ancestors), incorrect `0700`/`0600`/sticky permissions, mismatched UID/GID ownership, macOS extended ACL rejection (`chmod +a`), concurrent signing and replacement plus cross-process `flock`, interrupted writes (`BeforeWrite`, `BeforeRename`, stale `.app-key-*.tmp` cleanup), patch application against an exact commit, unchanged personal Git state, branch creation, draft PRs, token scoping and revocation, pagination, and refusal when protections change or the owner lookup fails. They also cover restricted subprocess arguments and environment, oversized or malformed responses, timeouts, branch collisions, and zero leakage of private keys, JWTs, or installation tokens into output or execution events.

The preflight fixture exercised the owner-side ruleset read and confirmed zero repository writes. It also refused a token that remained usable after GitHub reported successful revocation.

A read-only runtime check exercised the compiled verifier three times with `gh` 2.96.0 and confirmed one active ruleset with an explicit empty bypass list and the expected review and CI rules. A fresh profile without a sign-in was refused. The runtime check used the owner session for both API reads. The separation between installation-token and owner requests was tested with fixtures.

Historical Keychain evidence (superseded by file-backed RSA signing): on the Mac, the earlier package-based Keychain signer built with cgo disabled and produced a verified RS256 JWT using a synthetic key with prompts disabled; the approved process could not export the test key, refused an unapproved or replaced executable, an exportable key, a locked Keychain, and a Keychain containing multiple RSA private keys, and signed again after explicit unlock, after which temporary Keychains and keys were removed.

Both ARM64 guest binaries and the production Darwin/Linux `basecamp` binaries build offline with `CGO_ENABLED=0` and zero Keychain or `github.com/tmc/apple` dependencies.
