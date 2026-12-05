# Trusted GitHub publishing

The [dedicated service direction](service-environment.md#github-owner-verification) uses Basecamp-managed enrollment and restricted owner-only file storage under the dedicated service account for the App private key (`agenix` is an optional operator deployment mechanism, not a Basecamp dependency; GitHub App file-based enrollment and storage remain a future slice). The Keychain and same-account `-owner-gh` procedures below record the supervised and pilot paths. The new service requires verified owner-only key storage and a separate owner-side protection lookup when the App lacks complete evidence.

`basecamp publish` prepares an independently reviewed patch on the trusted Mac and opens a draft pull request when GitHub supplies complete protection evidence. Use it directly for an existing patch, or use `basecamp draft-pr` to run a worker job and review its patch in one supervised command.

## Run a task through to a draft

Give `basecamp draft-pr` the full current GitHub `main` commit with `-base` and an absolute `-source` path to a local repository containing that commit. A private bare repository is sufficient. Basecamp sends only the committed tree to the disposable worker. It destroys the worker before opening the review prompt.

Review the patch at the printed path from another terminal. Basecamp keeps it in a private temporary directory and prints the target repository, job branch, pinned base and SHA-256 of the worker's original bytes. Type `publish <printed SHA-256>` into the waiting terminal only after reviewing that patch. Return cancels, and the approval expires after five minutes. The temporary patch is removed when the command exits. Copy it to private review storage while the prompt is open if you need it for later verification.

Point `-publisher` at the reviewed absolute path of the signed publisher enrolled in Keychain and pass its reviewed hash with `-publisher-sha256`. The connected command checks the executable at startup and again after approval. It invokes the existing publisher with the pinned base and digest on a filtered host environment. The publisher validates the exact artifact and checks GitHub's base and protections using its usual policy. The publisher executable keeps its existing Keychain grant.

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

## Keychain signing

For the supervised Mac trial, use `-app-keychain /absolute/path/to/basecamp-github.keychain-db`. Use one dedicated file-based Keychain with one non-exportable RSA private key and grant standing access to the exact signed Basecamp executable. macOS performs the signature and returns it to Basecamp. Basecamp rejects locked Keychains, exportable keys, ambiguous key selection, and signing requests that would require a prompt. The separate `-app-key` PEM option is explicit and mutually exclusive. [Apple Keychain implementation notes](https://developer.apple.com/documentation/technotes/tn3137-on-mac-keychains)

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

Run the signed publisher in verification mode after importing the App key. This mode checks the App and selected-repository installation, mints a token for the pinned repository, reads the live protections, revokes the token, and checks that GitHub refuses further use of it. Verification can also accept `-source` and `-base` together to compare the trusted local commit and tree against GitHub. The standing runner supplies both before attempt admission. Branches and PRs are handled by the separate `-confirm-publish` mode.

```sh
"$publisher" publish -verify-app \
  -repo "$repo" -repo-id "$repo_id" \
  -app-id "$app_id" -installation-id "$installation_id" \
  -app-keychain "$keychain" -owner-gh "$owner_gh" \
  -ci-check "$ci_check" -ci-app-id "$ci_app_id"
```

The signed build completed this preflight on the private test repository from both the owner's Terminal and the publishing session. GitHub confirmed the exact one-repository installation token, active protections for `main`, and rejection of the revoked token.

## Supervised draft trial

On 2026-12-01 the signed publisher used the Keychain-backed GitHub App to open one draft PR from an owner-approved one-line test patch. GitHub showed the App's bot identity, the requested job branch, the exact patch, and a commit whose only parent was the pinned `main` commit. The `main` reference matched the pre-trial value.

The PR triggered the required check on a GitHub-hosted runner. The check passed through the pinned GitHub Actions integration. The review decision was `REVIEW_REQUIRED` and merge state was `BLOCKED`. Basecamp received confirmation that the installation token was revoked. The operator removed the disposable source and patch after verification. The draft remains open for owner review.

## Verification

```sh
go test -race ./...
go vet ./...
go run ./cmd/basecamp publish -help
```

The tests use real disposable Git indexes, a synthetic RSA key, a GitHub API fixture, and a stand-in `gh` executable. They cover patch application against an exact commit, unchanged personal Git state, branch creation, a draft PR, token scoping and revocation, pagination, and refusal when protections change or the owner lookup fails. They also cover restricted subprocess arguments and environment, oversized or malformed responses, timeouts, and branch collisions.

The preflight fixture exercised the owner-side ruleset read and confirmed zero repository writes. It also refused a token that remained usable after GitHub reported successful revocation.

A read-only runtime check exercised the compiled verifier three times with `gh` 2.96.0 and confirmed one active ruleset with an explicit empty bypass list and the expected review and CI rules. A fresh profile without a sign-in was refused. The runtime check used the owner session for both API reads. The separation between installation-token and owner requests was tested with fixtures.

On the Mac, the package-based signer built with cgo disabled and produced a verified RS256 JWT using a synthetic key with prompts disabled. The approved process could not export the test key. Keychain refused a different executable with the same identifier, including when it was placed at the authorized path. The publisher refused an exportable key, a locked Keychain, and a Keychain containing multiple RSA private keys. It signed again after explicit unlock. Temporary Keychains and keys were removed, and the original user Keychain search list matched afterward.

Both ARM64 guest binaries also built offline from their exact Nix filesets with empty module caches. The macOS bindings stay outside the guest package graph.
