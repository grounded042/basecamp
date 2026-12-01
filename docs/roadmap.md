# Basecamp roadmap

This is the source of truth for project status, priorities, gates, and deferred decisions. Update it after every implementation slice. Link to the runbook or test evidence, distinguish runtime results from source review, and keep open work visible until evidence closes it or the owner explicitly retires it. The [architecture](architecture.md) describes the design. Host changes, new dependencies, and credentials require separate approval.

## Current position

The bootstrap, scoped VM isolation trials, and synthetic Codex host/executor trial are complete. Both the offline mock job and the synthetic Codex adapter have completed end to end in disposable Tart VMs. The first supervised Sign in with ChatGPT (SIWC) worker job succeeded with two inference requests and returned a verified, unapplied patch. The trusted GitHub publisher passed synthetic tests. Live publishing awaits a way to verify complete bypass data using the approved permission boundary. Another real inference request requires fresh owner approval. There is no persistent orchestrator or provider session.

## Completed milestones and slices

| Slice | Verified result |
| --- | --- |
| Nix bootstrap and trusted builder | The locked Apple Silicon flake supplies Tart and Softnet. The opt-in VZ builder built ARM64 Linux outputs through a loopback SSH endpoint with pinned host identity and private keys outside the store. The image build ran without KVM. The cold-start runbook verifies the installer, keeps SSH off in the temporary environment, and removes temporary trust and resources. [Builder and image runbook](worker-image.md) |
| ARM64 smoke image | Built the separate NixOS `image.repart` image, checked its digest, booted a disposable copy headlessly, and recorded the serial marker and device inventory. The built-in VirtIO network driver was disabled. The disposable copy was removed and the source digest matched afterward. [Smoke lifecycle](worker-image.md#boot-and-destroy-a-disposable-smoke-vm) |
| Scoped Softnet trials | Reconciled the host against generation 17 and used an isolated grant. Verified the allowed canary and blocked gateway, local host, peer-worker, gateway DNS, and IPv6 multicast paths with the scope and controls in the runbook. Verified fail-closed startup and helper loss, privilege drop, and rollback. Host-initiated IPv4 was blocked in the control arm. Guest-initiated vsock to host CID 2 port 8080 was rejected while the host-to-guest control worked. Generation 17 stayed active, the temporary grant was removed, and `bootpd` was restored and verified. The rollback wrapper has unprivileged regression tests. [Softnet trial record](softnet-isolation.md#second-scoped-trial-on-generation-17) |
| Credential routing review | Reviewed Codex masking and the standalone network proxy. The separate Responses API proxy passed its synthetic method, path, and header-substitution checks, then followed a `307` to a second origin and forwarded the body. Its API-key mode does not satisfy the fixed-destination gate in that release. [Credential boundary review](codex-credential-broker.md) |
| Synthetic Codex host/executor trial | Codex 0.169.0 and the matching ARM64 executor and sandbox helper ran against a synthetic model fixture. Worker commands and native patch/readback ran in the guest. The trial used private host app-server state, denied unrelated session lookup and raw host file RPCs, and found no provider value or auth file in the tested guest locations. Missing and wrong capabilities were rejected. No local execution or authentication fallback was observed after a relay disconnect. Codex needed a bounded interrupt in the repeat and reported `interrupted`. [Adapter contract and runtime results](codex-executor-contract.md) |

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

1. Reconcile usage for the live SIWC trials. Keep the bounded worker configuration and require separate approval for further inference. Follow up with OpenAI on the missing header using the private client correlation ID.
2. Resolve the [trusted GitHub publishing live verification gate](github-publishing.md#live-verification-gate). Obtain owner approval before creating real GitHub credentials or publishing an actual PR. Keep the publisher's App permissions unchanged while resolving bypass visibility.
3. Apply the owner-approved Softnet deferral only to offline workers. Keep the separate network-enabled isolation gates, scoped activation, checksum checks, and rollback requirements.
4. Review converging Softnet on a single pin before the next network-enabled trial. The development shell uses locked nixpkgs and the isolation module uses `0.26.0`. Review package and policy differences, record the version decision, and rerun boundary and rollback checks before changing versions.
5. Complete the pending Gas City and Symphony evaluations before committing to orchestration architecture. Approve broader or connected workflows separately.

## Next implementation milestone

The owner approved beginning trusted GitHub publishing after the successful supervised SIWC job. The `basecamp publish` command uses an index-only disposable checkout and the GitHub create-reference and draft PR APIs. The synthetic GitHub fixtures passed, including repository-scoped credentials and revocation, hidden bypass data, a stale base, a branch collision, and a protection change before PR creation. Local fixtures verified that the personal checkout and Git index stayed intact. [Publishing runbook and verification](github-publishing.md)

- Use a dedicated GitHub App identity with short-lived, repository-scoped credentials. Keep GitHub credentials entirely outside worker VMs. Give the App no repository administration or workflow modification permissions.
- Treat agent-produced patches as untrusted artifacts and validate them independently. Apply a patch only to a disposable checkout of the expected base commit. Keep the owner's personal working checkout outside the publishing workflow. Never execute agent-generated code on the trusted host.
- Push only to a unique `basecamp/<job-id>` branch. Disallow force pushes and automatic merging.
- Require GitHub-side protection of `main` with human approval and passing required CI checks. The Basecamp App must have no branch protection bypass. Fail closed when any required protection is absent or its status cannot be verified.

GitHub documents that `bypass_actors` may be hidden from a caller without ruleset write access. The publisher fails closed when the list is hidden. Proving bypass visibility without granting Administration to the publishing App, verifying reviewer eligibility, and reviewing isolated CI are open before a real trial. No live App or PR was created. [GitHub ruleset visibility](https://docs.github.com/en/rest/repos/rules#get-a-repository-ruleset)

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
| Repository access | Verify the dedicated App's repository scope, effective GitHub-side protections, and the artifact checks in the [trusted publishing milestone](#next-implementation-milestone) before approving repository access. |

Use both positive and negative runtime tests and preserve the fixtures and procedures where practical. An uncalibrated capture or unavailable fixture is inconclusive. Image checksum checks verify preservation of the source image. Independent rebuilds are still needed to establish byte-for-byte reproducibility.

The supervised trial signs in and revokes each session. For unattended jobs, evaluate owner-approved protected storage for the renewable session on the Mac and serialize refresh-token rotation. Authorize jobs within an explicit owner-approved scope and usage budget. Stop when the grant is revoked or unusable, or when usage controls cannot be enforced. Keep browser reauthorization for cases that need fresh consent. This requires a separate credential storage and usage review after successful supervised inference. [OpenAI refresh and storage guidance](https://developers.openai.com/siwc/token-sharing-open-source/profiles-and-sessions#refreshing-tokens)

## Pending evaluations

| Candidate | Questions to answer |
| --- | --- |
| Gas City | Assess the workflow and adapter model, whether it preserves the disposable-worker credential boundary, operational and dependency cost, recovery, and ability to replace providers. Record a recommendation and supporting evidence. |
| Symphony | Assess how it assigns and isolates work, where credentials and sessions live, how it handles approvals, cancellation, and restart, and how its interfaces fit a provider-independent adapter. Record a recommendation and supporting evidence. |

## Unresolved architecture decisions

- **Execution and network policy.** Select a production worker control and artifact transport, the final narrowly scoped Softnet privileges and egress mechanism, and per-worker or shared network topology. Decide how to build and register the future Nix-enabled worker separately from the smoke, network test, and offline job images.
- **Provider and repository access.** Decide how the host owns ChatGPT and API-key authentication, audit and usage controls, and any narrowly scoped third-party broker. Continue to prefer existing implementations. Decide GitHub App permissions, branch protection, CI and independent verification before publishing PRs. Keep provider and repository credentials out of workers.
- **Artifacts.** Define bounded patch and evidence export, integrity validation, retention, and trusted isolated verification of untrusted outputs. No tool may execute arbitrary worker output on the host.
- **Orchestration.** After the candidate evaluations, decide the Go reference layout, stable adapter interface, job state schema and persistence, and cancellation, recovery, and budget enforcement. Keep experimental provider protocols replaceable. The initial services budget remains USD 100/month with explicit approval for paid usage.
- **Later worker platforms.** Keep macOS workers, signing, and release flows deferred. Production deployment and App Store submission remain human-controlled.
