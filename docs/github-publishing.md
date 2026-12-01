# Trusted GitHub publishing

`basecamp publish` prepares an independently reviewed patch on the trusted Mac and opens a draft pull request when GitHub supplies complete protection evidence. It is a separate operator action after the offline worker returns its patch. The worker has no role in credential handling or publishing.

## Review and publish

1. Review the unapplied patch independently. Record the expected GitHub `main` commit and the patch's SHA-256. Use a trusted local repository containing that commit as the read-only source for Git objects.
2. Basecamp builds a private Git checkout with an index and no working files. It applies the patch to that index, checks the resulting tree, and removes the checkout before using GitHub credentials. The source repository's working files, index, and refs stay outside this operation. The command accepts UTF-8 text patches of at most 1 MiB and up to 8 MiB of changed text. It rejects unsafe paths, binary patches, changes to symlinks or submodules, and changes under `.github/workflows`.
3. Basecamp verifies the configured GitHub App and repository-selected installation, mints a short-lived access token for exactly the named repository ID, and checks the returned permissions and repository scope. It checks that GitHub's `main` matches the expected commit and has an active PR approval rule, the expected required CI check from a separate App, and readable bypass lists for its active rulesets.
4. Basecamp asks GitHub to create the verified tree and a single-parent commit. It checks the returned tree ID against the local result. After rechecking the protections and base, it uses GitHub's create-reference API for `basecamp/<job-id>`. It rechecks the protections and both refs before opening a draft PR against `main`.
5. The installation token is revoked at the end of the attempt, including policy refusals or cancellation. If PR creation fails after the branch is created, the CLI reports the branch. Inspect GitHub before retrying after an ambiguous network failure. The CLI has no branch-update, force-push, approval, or merge operation. [GitHub create-reference API](https://docs.github.com/en/rest/git/refs#create-a-reference) · [Token revocation](https://docs.github.com/en/rest/apps/installations#revoke-an-installation-access-token)

## App permissions

The dedicated GitHub App uses **Metadata read**, **Contents write**, and **Pull requests write**. Install it on selected repositories and scope each token to one numeric repository ID. Keep its RSA private key in an owner-only file on the trusted host. The key signs the short-lived App JWT locally. Basecamp holds the installation token in process memory and sends it only to the fixed GitHub API origin. Git subprocesses never receive either credential. Administration, Workflows, Checks, and Commit statuses permissions are excluded. [GitHub App token scoping](https://docs.github.com/en/apps/creating-github-apps/authenticating-with-a-github-app/generating-an-installation-access-token)

## Live verification gate

GitHub's effective branch rules endpoint reports active rules from the repository and its parents. Its ruleset detail endpoint can omit `bypass_actors` for callers without write access to the ruleset. The publisher requires an explicit list for every effective branch ruleset. It accepts an empty list or bypass entries naming only other GitHub App integrations. An omitted list, this App's ID, or a bypass category the publisher cannot resolve stops the operation before creating a branch. Classic protection alone does not provide the evidence this publisher uses. [Effective branch rules](https://docs.github.com/en/rest/repos/rules#get-rules-for-a-branch) · [Ruleset details](https://docs.github.com/en/rest/repos/rules#get-a-repository-ruleset)

Before approving a live trial, determine how to obtain current bypass evidence without adding Administration permission to the publishing App. Also review which identities can satisfy GitHub's approval rules, and confirm that pushes and PRs run untrusted changes in isolated CI without trusted self-hosted runners or production secrets. The CLI checks configured required reviews and the pinned CI rule. GitHub enforces actual reviews and successful checks at merge time. The separate API operations cannot lock the repository's rules or refs across the whole transaction. [GitHub required reviews](https://docs.github.com/en/pull-requests/how-tos/review-pull-requests/approving-a-pull-request-with-required-reviews)

Use synthetic fixtures until the policy evidence problem is resolved. Get owner approval before creating real GitHub credentials and again before opening a real PR.

## Verification

```sh
go test -race ./...
go vet ./...
go run ./cmd/basecamp publish -help
```

The tests use real disposable Git indexes, a synthetic RSA key, and a GitHub API fixture. They cover patch application against an exact commit, unchanged personal Git state, the expected tree and commit, a new branch and draft PR, token scoping and revocation, wrong or hidden protections, redirects, and branch collisions. No real GitHub request is needed to run them.
