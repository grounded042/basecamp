# Basecamp roadmap

This is the source of truth for project status, priorities, gates, and deferred decisions. Update it after every implementation slice. Link to the runbook or test evidence, distinguish runtime results from source review, and keep open work visible until evidence closes it or the owner explicitly retires it. The [architecture](architecture.md) describes the design. Host changes, new dependencies, and credentials require separate approval.

## Product goal

Run a secure software factory from the phone. The owner submits tasks through Rex, checks their progress, and can stop a run. Basecamp executes in disposable workers and returns draft PRs the owner can review in GitHub. Standing permissions cover routine jobs within approved repositories, network destinations, and usage limits. The owner approves changes to those limits, security permissions, merges, and deployments.

## Current position

The offline runner, supervised publishing, and live unattended Rex pilot are verified. From Rex the owner launched two real ChatGPT jobs under one standing policy and one enrollment. The jobs opened protected draft PRs without a prompt between tasks. The next capability is policy-controlled outbound networking. [Rex pilot evidence](unattended.md#live-rex-pilot)

## Verified Rex pilot

On 2026-12-01 the owner launched one batch from a regular Rex terminal. Both offline workers returned exact patches. The existing trial App opened two draft PRs. Both passed the required CI check, still required human review, and left `main` unchanged. The provider guard recorded four requests and four completed streams within the six-request batch ceiling. The launcher revoked the session and removed the temporary Keychain and worker state. Account-side usage reconciliation remains open. [Evidence and limits](unattended.md#live-rex-pilot)

The Mac verified the existing App installation, active protections, and installation-token revocation, then pinned `main` in a private bare mirror. The test repository had one read-only PR check, zero repository Actions secrets, zero deployment environments, and zero webhooks at preflight. The same App preflight passed again from the owner's Rex terminal.

The first two Rex enrollment attempts stalled in the regular Safari profile. The account chooser was inert and the alternate form reported a missing JavaScript module export before submission. Both stopped before inference. A fresh authorization link opened in Safari Private Browsing resolved that browser failure.

The first private-window sign-in reached the Keychain write, which failed with macOS status `-25293`. A read-only status check confirmed the trial Keychain was locked. Automatic revocation of that grant could not be confirmed. The owner disconnected Basecamp in ChatGPT Settings before reauthorizing the same registration.

Enrollment now verifies that the running binary can write, read, and delete a synthetic record in the unlocked Keychain before opening the browser. The corrected path passed from Rex during the live batch. Synthetic tests confirmed that the SIWC helper revokes a grant after a rejected write during enrollment or rotation. Live renewal across access-token expiry and Keychain availability after Mac logout or reboot remain open. [Unattended runbook](unattended.md)

## Completed milestones and slices

| Slice | Verified result |
| --- | --- |
| Nix bootstrap and trusted builder | The locked Apple Silicon flake supplies Tart and Softnet. The opt-in VZ builder built ARM64 Linux outputs through a loopback SSH endpoint with pinned host identity and private keys outside the store. The image build ran without KVM. The cold-start runbook verifies the installer, keeps SSH off in the temporary environment, and removes temporary trust and resources. [Builder and image runbook](worker-image.md) |
| ARM64 smoke image | Built the separate NixOS `image.repart` image, checked its digest, booted a disposable copy headlessly, and recorded the serial marker and device inventory. The built-in VirtIO network driver was disabled. The disposable copy was removed and the source digest matched afterward. [Smoke lifecycle](worker-image.md#boot-and-destroy-a-disposable-smoke-vm) |
| Scoped Softnet trials | Reconciled the host against generation 17 and used an isolated grant. Verified the allowed canary and blocked gateway, local host, peer-worker, gateway DNS, and IPv6 multicast paths with the scope and controls in the runbook. Verified fail-closed startup and helper loss, privilege drop, and rollback. Host-initiated IPv4 was blocked in the control arm. Guest-initiated vsock to host CID 2 port 8080 was rejected while the host-to-guest control worked. Generation 17 stayed active, the temporary grant was removed, and `bootpd` was restored and verified. The rollback wrapper has unprivileged regression tests. [Softnet trial record](softnet-isolation.md#second-scoped-trial-on-generation-17) |
| Credential routing review | Reviewed Codex masking and the standalone network proxy. The separate Responses API proxy passed its synthetic method, path, and header-substitution checks, then followed a `307` to a second origin and forwarded the body. Its API-key mode does not satisfy the fixed-destination gate in that release. [Credential boundary review](codex-credential-broker.md) |
| Synthetic Codex host/executor trial | Codex 0.169.0 and the matching ARM64 executor and sandbox helper ran against a synthetic model fixture. Worker commands and native patch/readback ran in the guest. The trial used private host app-server state, denied unrelated session lookup and raw host file RPCs, and found no provider value or auth file in the tested guest locations. Missing and wrong capabilities were rejected. No local execution or authentication fallback was observed after a relay disconnect. Codex needed a bounded interrupt in the repeat and reported `interrupted`. [Adapter contract and runtime results](codex-executor-contract.md) |
| Supervised GitHub publishing | The dedicated App opened one draft from a reviewed test patch. GitHub confirmed the exact change, the required CI check passed, and human review was still required. [Draft trial evidence](github-publishing.md#supervised-draft-trial) |
| Connected task-to-draft workflow | One approved real subscription job produced the patch published by the existing trial App. The GitHub diff matched the worker artifact byte for byte, required CI passed, human review was required, and `main` stayed at the pinned base. [Connected trial evidence](codex-subscription.md#connected-trial-result) |

## Offline Go CLI slice

The existing ARM64 VZ builder produced the dedicated job image. The offline job completed in Tart 2.37.0 and returned an unapplied patch that passed Git's applicability check. The committed-file collision, short provisioning deadline, and live cancellation each returned an error, removed the private VM and temporary disks, and produced no patch. A separate live smoke-image test verified cleanup after a deadline during Tart run, including exit of the private packet sink. Go race tests and vet passed. [Mock job runbook and runtime evidence](mock-job.md#runtime-verification)

## Codex adapter slice

The synthetic Codex adapter passed five live cases in Tart 2.37.0 using Codex 0.169.0 and the corrected ARM64 image. Guest shell and native file operations produced a valid unapplied patch. A controlled guest failure, transport disconnect, turn timeout, and cancellation each suppressed the patch. Every case preserved host canaries and removed the VM and private Codex state. The image checksum matched before and after testing. The separate host profile test blocked a redirect to a second reachable origin and rejected a raw host file read with the local executor disabled. Go race tests and vet passed. [Codex runbook and results](codex-job.md#runtime-results)

## Offline subscription candidate

The earlier native Codex login and ChatGPT backend prototype passed synthetic isolation and revocation checks. It was replaced by the documented SIWC public Responses route. The self-hosted VM credential-transfer procedure is unnecessary for the offline worker. The Mac owns the SIWC registration and inference and gives the VM only a disposable executor capability. [Subscription runbook](codex-subscription.md)

Codex 0.169.0 with a direct-tool Responses Lite catalog for `gpt-6.1-sol` produced a valid offline patch in three authenticated fixture requests. The synthetic provider rejected a revoked bearer without fallback, and the next worker rejected the earlier executor capability. The pinned OpenAI DevKit passed synthetic dynamic registration, identity verification, model entitlement rejection, private token handoff, and revocation checks. Codex 0.172.0 still uses a local Code Mode host, so the host and worker pins stay at 0.169.0. [Test evidence and supervised commands](codex-subscription.md)

The approved sign-in on 2026-11-30 completed and the selected account listed GPT-6.1 Sol. Go rejected Node's closed-peer Unix socket before provisioning a worker or attempting inference. The helper completed its revocation request. The subprocess regression now checks the exact Node-to-Go handoff. The first real inference still needs a separately approved follow-up. [Supervised attempt](codex-subscription.md#first-supervised-attempt)

The approved retry passed the OAuth handoff and reached worker readiness. Tart 2.37.0 crashed during an executor authentication probe. The job stopped before inference, the worker and trial state were removed, and the refresh-token revocation request completed. A synthetic subscription replay reproduced the same crash on one of two runs. [Retry evidence](codex-subscription.md#second-supervised-attempt)

The owner-approved `tart-offline` package pins Tart 2.40.1 independently of the network-enabled Softnet trial. The five Codex lifecycle cases, three consecutive synthetic subscription runs, and the host filesystem and destination checks passed. The existing image checksum matched after testing. Each subscription run verified that the next worker rejected the prior executor bearer and that synthetic provider revocation stopped inference without a patch. Terminating the live discard process also stopped the VM and withheld the patch. The separate mock image was absent from the store, so this upgrade was exercised with the Codex image. [Upgrade evidence](codex-subscription.md#tart-2401-regression-results) · [Credential provisioning](codex-job.md#per-job-executor-credential)

The third trial received HTTP `200` for one request. The host guard rejected the response format or declared size before forwarding bytes. The guard now explicitly requests an uncompressed stream and distinguishes a media-type, encoding, or declared-size rejection without recording raw headers or bodies. The operator still needs to reconcile usage for the single provider request. [Third attempt](codex-subscription.md#third-supervised-attempt)

Repeated first-time sign-ins created several ChatGPT app entries. The helper now keeps one registration per Mac for this supervised path. It stores the issued client ID, the verified account identifier, and the host ID in a private local record. Access, refresh, and ID tokens remain in memory and the helper revokes each renewable session. Twelve synthetic operator cases passed, including reuse, a pending registration, another account, a different host ID, and a concurrent start. [Registration reuse and cleanup](codex-subscription.md#keep-one-basecamp-registration)

The fourth trial saved and checked the registration metadata locally. One real inference request received HTTP `200` and failed the event-stream media-type check. No patch or provider session was retained. The specific returned media type and account usage remain unverified. [Fourth attempt](codex-subscription.md#fourth-supervised-attempt)

The approved host-only header probe reused the saved registration and received HTTP `200` with a missing media type. It closed before reading the body and completed revocation. The missing header reproduces the worker job's media-type failure without Codex or Tart. Provider response shape, usage, and stream completion remain unverified. [Header-only probe result](codex-subscription.md#header-only-probe-result)

The expanded response diagnostic adds request correlation and classifies at most 16 KiB in memory. All 26 synthetic operator cases passed. The existing offline Tart subscription, host filesystem, and redirect checks also passed. [Diagnostic commands and checks](codex-subscription.md#host-only-response-diagnostic)

One approved live diagnostic returned HTTP `200` without `Content-Type` and showed event-stream framing. It yielded no usable provider request ID, so use the privately recorded client correlation ID for support. The terminal completion event and account usage remain unverified. The helper revoked the session and removed its temporary state. [Diagnostic result](codex-subscription.md#bounded-response-diagnostic-result)

### SIWC missing-header workaround

The response guard accepts an absent `Content-Type` only on the exact SIWC inference URL and only after validating a complete `response.created` event within a 16 KiB prefix. It validates subsequent frames and requires matching `response.completed` and clean EOF. Incorrect or conflicting media types, invalid frames, and incomplete streams still fail. Existing authentication, tools, destination, isolation, and request limits apply. [Compatibility details](codex-subscription.md#missing-header-compatibility)

The synthetic Tart run returned a valid patch after three responses with no media header. Revocation, host canaries, the host sandbox and redirect checks, cleanup, and source image verification passed. Synthetic response tests cover the prefix and response limits, alternate destinations, invalid media types, malformed frames, and missing or incorrect completion.

The approved live worker job completed on 2026-11-30 with the workaround enabled. The guard streamed two of two responses, below its three-request cap. The expected `proof.txt` patch passed Git's applicability check and remained unapplied. The host fixture and canary were unchanged, and session revocation and temporary-state cleanup completed. The trial did not record individual response headers. Account usage reconciliation remains open. [Successful worker job](codex-subscription.md#first-successful-supervised-worker-job)

Remove the exception once OpenAI confirms the header is restored and a separately approved supervised job with the strict header check receives `text/event-stream` for every model response and returns the expected patch. Cover strict rejection of missing media types after removal. Reassess the workaround when the provider or Codex changes its SIWC streaming contract.

## Current implementation priorities

1. Add general-purpose, policy-controlled outbound networking as the next worker capability. Allow approved access to websites, documentation, Git repositories, and package registries through the same networking policy and standard client tools. Design for default deny, least-privilege destinations and operations, volume and time limits, and fail-closed enforcement. Cover DNS and IPv6, private network access, redirects, and bypass paths with external runtime evidence before activation. Keep the owner-approved Softnet deferral scoped to offline workers. Reconcile the Softnet pins, audit privileges, and preserve the tests and rollback procedure before changing versions.
2. Move routine work to one owner-approved repository. Prepare the [GitHub App enrollment command](#github-app-enrollment) and reconcile the recorded pilot requests with account usage. Use Rex to launch a task, check status, cancel if needed, and open its draft on the phone. Start with the existing terminal and add a fixed-policy Rex action if that improves the workflow. Verify live session renewal and Keychain recovery after logout or reboot before enabling standing production access.
3. Resume the deferred orchestration research before selecting a workflow engine or building persistent orchestration. Keep the existing bounded batch workflow until there is evidence for new scheduling or recovery infrastructure.

## Standing authorization slice

`basecamp unattended` accepts repeated task arguments and uses an owner-private policy for the repository, approved text paths, job allowance, expiry, and host tooling. It pins the committed base from the configured local source for each attempt, uses the existing offline runner, and sends the exact validated patch and digest to the enrolled publisher. A local lock serializes jobs and session rotation. The attempt ledger charges failed and interrupted work and has no automatic reset. The supervised and synthetic CLI modes remain available.

The Mac's dedicated Keychain holds the renewable SIWC session for this path. The pinned SIWC DevKit owns OAuth, identity verification, rotation, and revocation. The owner verifies included-only billing settings and authorizes the policy and enrollment. The host passes short-lived access only to its existing guarded provider adapter. API-key authentication, paid usage, and a general scheduler remain separate decisions. [Runbook and verification](unattended.md)

The live Tart integration exercised the standing policy with a synthetic provider and local publisher fixture. It verified the digest and base handoff, clean teardown, the source canary, and refusal after the budget was spent. A separate standalone `basecamp run` with closed stdin returned a valid unapplied patch and removed its VM. The provider session and publisher each passed their synthetic tests. The later Rex pilot verified two live drafts from the intended remote account. [Verification commands and evidence](unattended.md#verification)

## Trusted GitHub publishing milestone

The owner approved beginning trusted GitHub publishing after the successful supervised SIWC job. The `basecamp publish` command uses an index-only disposable checkout and the GitHub create-reference and draft PR APIs. The synthetic GitHub fixtures passed, including repository-scoped credentials and revocation, hidden bypass data, a stale base, a branch collision, and a protection change before PR creation. Local fixtures verified that the personal checkout and Git index stayed intact. [Publishing runbook and verification](github-publishing.md)

- Use a dedicated GitHub App identity with short-lived, repository-scoped credentials. Keep GitHub credentials entirely outside worker VMs. Give the App no repository administration or workflow modification permissions.
- Treat agent-produced patches as untrusted artifacts and validate them independently. Apply a patch only to a disposable checkout of the expected base commit. Keep the owner's personal working checkout outside the publishing workflow. Never execute agent-generated code on the trusted host.
- Push only to a unique `basecamp/<job-id>` branch. Disallow force pushes and automatic merging.
- Require GitHub-side protection of `main` with human approval and passing required CI checks. The Basecamp App must have no branch protection bypass. Fail closed when any required protection is absent or its status cannot be verified.

A read-only GitHub preflight through the owner's existing CLI session confirmed an active `main` ruleset with one required approval, stale approval dismissal, an explicitly empty bypass list, and a required check pinned to GitHub Actions. The baseline check passed on a GitHub-hosted runner and matched the pinned integration ID. The private trial repository had one active workflow and zero active repository webhooks.

GitHub restricts `bypass_actors` visibility to callers with ruleset write access. The approved `-owner-gh` mode uses the owner's existing GitHub CLI login for fresh ruleset details and the App token for its effective-rule reads and publishing. It verifies all pages, refuses changed protections or missing owner evidence, and excludes token overrides and telemetry from the subprocess. The compiled verifier passed three live read-only checks and refused a signed-out profile. Fixtures verified token separation and that owner ruleset changes stopped publishing before the branch or draft PR, depending on when the change occurred. The repository owner had admin access, the configured workflow matched the reviewed GitHub-hosted check, and GitHub reported zero repository Actions secrets. [Publishing verification gate](github-publishing.md#live-verification-gate)

The owner chose standing Keychain access for the signed Mac publisher. The signer uses pinned Go bindings for macOS and passed the signing and refusal checks with cgo disabled. Synthetic Keychains denied private key export and refused an unapproved or replaced executable, an exportable key, a locked Keychain, and ambiguous key selection. Cleanup restored the original search list. Both guest binaries built offline with empty module caches. Access after logout or reboot remains unverified. [Keychain signing and test evidence](github-publishing.md#keychain-signing)

The signed checkpoint publisher completed live `-verify-app` in both the owner's Terminal and the publishing session. GitHub verified the App's scope, required reviews and CI on `main`, and rejection of the revoked token. Synthetic fixtures confirmed zero repository writes in this mode and rejected a token that remained usable after revocation. [App preflight](github-publishing.md#app-preflight)

The initial live preflight stopped at Keychain signing. With owner approval, disabled sleep and five-minute idle locking for the dedicated Keychain and verified the settings. A publisher-specific macOS log query identified a partition mismatch after unlock. The owner's enrollment limited the one signing key to the exact signed executable's code hash. Keychain metadata confirmed that scope and the publisher subsequently signed without a prompt. [Keychain settings and rollback](github-publishing.md#keychain-signing)

The owner approved a one-line test patch for the first live draft. The publisher validated it against the pinned base commit fetched into a private shallow bare repository. GitHub confirmed the exact diff, sole parent, and unchanged `main` reference. The PR-triggered CI run passed on the pinned GitHub Actions integration, and review remained required. GitHub confirmed token revocation. The temporary source and patch were removed. The draft remains open for owner review. [Draft trial evidence](github-publishing.md#supervised-draft-trial)

The separate live worker and publisher trials closed the initial supervised publishing milestone. The connected `basecamp draft-pr` command now reads the tree of a pinned commit and computes the worker patch's SHA-256 before review. The exact digest is required at the approval prompt. The command delegates publication to the existing signed publisher, which independently enforces artifact, base, and branch protection checks. [Connected trial runbook](codex-subscription.md#connected-task-to-draft-trial)

Focused Go race tests verified the original patch bytes and exact base passed to the publisher, credential environment filtering, private artifact cleanup, and refusal for missing, incorrect, or timed-out approval. The synthetic SIWC child handoff passed with the existing usage flags and private input channel. An interactive macOS check reached the worker validation step and stopped on an intentionally invalid image before VM creation.

### GitHub App enrollment

When the owner selects the first repository for regular use, prepare one setup command for the trusted Mac. Keep the App private and install it only on owner-approved repositories. Use Metadata read, Contents write, and Pull requests write, with webhooks and user OAuth disabled. The owner approves App creation and repository selection in GitHub.

Start by scripting the [existing Keychain enrollment](github-publishing.md#keychain-signing). Verify the signed publisher, import the App key as non-exportable into a dedicated Keychain, and restrict signing access to the exact enrolled binary. Let macOS prompt for the Keychain password during enrollment. Keep the PEM and password out of logs and configuration, and remove any temporary PEM after import. Finish with [`basecamp publish -verify-app`](github-publishing.md#app-preflight) to check repository scope, branch protections, and token revocation before the first PR. Document re-enrollment for a replaced binary and verify logout and reboot recovery before relying on unattended publishing.

If registration needs to be repeated, evaluate a manifest to prefill the App settings and exchange the one-time code on the Mac. Pass the returned key directly to local enrollment and keep GitHub's browser confirmations for creation and installation. [GitHub App manifest flow](https://docs.github.com/en/apps/sharing-github-apps/registering-a-github-app-from-a-manifest)

## Deferred security work and credential gates

Each gate requires evidence and owner review before introducing real provider or repository credentials. Keep credentials synthetic while a gate is open. If a trustworthy boundary cannot be established, stop and record the blocker.

| Open gate | Evidence required |
| --- | --- |
| Offline worker transport | Keep the reviewed image, disabled VirtIO network driver, discard attachment, private Tart control socket, fixed vsock operations, and cleanup on success and failure. Repeat the bypass, unrelated-session, and credential-separation checks with exact pins on upgrades. Keep real jobs subject to owner approval. |
| Network-enabled worker isolation | The owner approved deferral for offline workers on 2026-11-29. Before approving guest IP networking, verify independent LAN and Tailscale peers, routed public egress, IPv6 unicast, external DNS including DoT and DoH, and peer-originated inbound. Repeat the deny arm with a matched inbound IPv4 control. Recheck peer isolation on a shared network and audit vsock registrations on upgrades. Test all broker and transport exceptions for direct bypass, unrelated host access, and listener failure. [Isolation gaps](softnet-isolation.md#remaining-isolation-gaps) |
| Dedicated host runtime and compatible model | Review the dedicated host profile, filesystem read allowlist, and private stdio RPCs. Confirm managed config on the target host. Keep the local executor, optional tools, and host Code Mode off. The pinned GPT-6.1 Sol profile passed with synthetic responses and produced the expected patch in one approved real job. Verify the selected account model catalog on future trials. |
| Executor credentials and fail-closed jobs | Use a new disposable capability per job. Preserve the tested missing/wrong credential rejection, single relay connection, independent disconnect detection, bounded interrupt and cleanup. Recheck that a previously admitted credential fails after teardown and rotation on each transport or executor upgrade. Keep provider authentication fallback and local execution disabled. |
| Provider request boundary | Keep the subscription inference route fixed to the approved HTTPS method, path, and origin. Use a separate reachable synthetic origin for redirect tests and rerun endpoint loss and bypass checks on upgrades. The operator flow uses the published SIWC issuer endpoints for sign-in and revocation and the public model list for eligibility. Verify live consent and revocation in the approved trial. Review API-key mode separately, including its method, destination, and redirect behavior. |
| Authentication and usage approval | Verify SIWC plan and workspace eligibility. Approve the operator-only browser sign-in and confirm revocation in the scoped trial. Confirm included allowance, per-app caps, app credits, automatic reload, and workspace paid overage before inference. The adapter enforces three sequential attempts, size caps, and turn and job deadlines. Provider token ceilings and real account usage reconciliation remain open. Require explicit real-credential approval and keep the API-key path separate, with least-privilege project permissions, rotation, revocation and billable limits. |
| Repository access | Verify the dedicated App's repository scope, effective GitHub-side protections, and the artifact checks in the [trusted publishing milestone](#trusted-github-publishing-milestone) before approving repository access. |

Use both positive and negative runtime tests and preserve the fixtures and procedures where practical. An uncalibrated capture or unavailable fixture is inconclusive. Image checksum checks verify preservation of the source image. Independent rebuilds are still needed to establish byte-for-byte reproducibility.

The supervised trial still signs in and revokes each session. Before granting standing access, review the dedicated Keychain and test the exact signed binary in the intended remote login context. Verify repeated live access, renewal, revocation, and refusal of a locked store, replaced binary, expired policy, and exhausted budget. The account's included usage and credit settings need owner verification before enabling standing inference. Reconcile usage during the pilot. Logout and reboot recovery remain open. [OpenAI refresh and storage guidance](https://developers.openai.com/siwc/token-sharing-open-source/profiles-and-sessions#refreshing-tokens)

## Pending evaluations

Orchestration research is deferred behind unattended operation and policy-controlled outbound networking. Pinned source and documentation snapshots were staged for a proposed offline research job. The pivot occurred before sign-in or inference, so there is no worker recommendation to review.

| Candidate | Questions to answer |
| --- | --- |
| Gas City | Assess the workflow and adapter model, whether it preserves the disposable-worker credential boundary, operational and dependency cost, recovery, and ability to replace providers. Record a recommendation and supporting evidence. |
| Symphony | Assess how it assigns and isolates work, where credentials and sessions live, how it handles approvals, cancellation, and restart, and how its interfaces fit a provider-independent adapter. Record a recommendation and supporting evidence. |
| Attractor | Compare its specification for composable steps, outcome-based routing, checkpoints, and bounded revisions with the smallest Go implementation. |
| OpenHands Software Agent SDK | Compare its typed events, workspace boundary, conversation persistence and budget handling with Basecamp's runner and provider adapters. |

## Unresolved architecture decisions

- **Execution and network policy.** Select a production worker control and artifact transport, the final narrowly scoped Softnet privileges and egress mechanism, and per-worker or shared network topology. Decide how to build and register the future Nix-enabled worker separately from the smoke, network test, and offline job images.
- **Provider and repository access.** Decide how the host owns ChatGPT and API-key authentication, audit and usage controls, and any narrowly scoped third-party broker. Continue to prefer existing implementations. Decide GitHub App permissions, branch protection, CI and independent verification before publishing PRs. Keep provider and repository credentials out of workers.
- **Artifacts.** Define bounded patch and evidence export, integrity validation, retention, and trusted isolated verification of untrusted outputs. No tool may execute arbitrary worker output on the host.
- **Orchestration.** After the candidate evaluations, decide the Go reference layout, stable adapter interface, job state schema and persistence, and cancellation, recovery, and budget enforcement. Keep experimental provider protocols replaceable. The initial services budget remains USD 100/month with explicit approval for paid usage.
- **Later worker platforms.** Keep macOS workers, signing, and release flows deferred. Production deployment and App Store submission remain human-controlled.
