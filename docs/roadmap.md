# Basecamp roadmap

This is the source of truth for project status, priorities, gates, and deferred decisions. Update it after every implementation slice. Link to the runbook or test evidence, distinguish runtime results from source review, and keep open work visible until evidence closes it or the owner explicitly retires it. The [architecture](architecture.md) describes the design. Host changes, new dependencies, and credentials require separate approval.

## Current position

The bootstrap, scoped VM isolation trials, and synthetic Codex host/executor trial are complete. Both the offline mock job and the synthetic Codex adapter have completed end to end in disposable Tart VMs. Milestone 1 remains open. Several isolation paths still need evidence, and there is no persistent orchestrator or real provider authentication.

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

## Current implementation priorities

1. Review the completed synthetic Codex adapter slice and its patch, disconnect, and cleanup evidence before expanding the workflow.
2. Close the isolation gaps with approved synthetic fixtures, positive controls, and captures on both sides of the boundary. Preserve scoped activation, checksum checks, and rollback. Request approval before any privileged host change.
3. Review converging Softnet on a single pin. The development shell takes the locked nixpkgs package and the isolation module overrides it to `0.26.0`. Review the package and policy differences, then rerun the isolation and rollback checks against the exact proposed pin. Record the decision before changing versions.
4. Evaluate one production candidate for the private worker transport and a dedicated trusted Codex profile. Keep the pinned Codex `0.169.0` baseline explicit. Test with synthetic credentials and a synthetic model until the gates below are met. Keep Codex's experimental executor protocol behind the [provider-independent adapter boundary](codex-executor-contract.md).
5. Complete the pending Gas City and Symphony evaluations before committing to orchestration architecture. Review the offline CLI artifact boundary and its synthetic job evidence. Approve any broader or connected workflow separately. GitHub publishing needs separate scoped approval.

## Deferred security work and credential gates

Each gate requires evidence and owner review before introducing real provider or repository credentials. Keep credentials synthetic while a gate is open. If a trustworthy boundary cannot be established, stop and record the blocker.

| Open gate | Evidence required |
| --- | --- |
| Worker isolation and production transport | Verify independent LAN and Tailscale peers, routed public egress, IPv6 unicast, external DNS including DoT and DoH, and peer-originated inbound. Repeat the deny arm with a matched inbound IPv4 control. Recheck peer isolation if using a shared network and audit vsock registrations on upgrades. Test any production transport or broker exception for direct bypass, unrelated host access, and listener failure. The serial relay was a trial fixture. [Isolation gaps](softnet-isolation.md#remaining-isolation-gaps) |
| Dedicated host runtime | Approve a dedicated Codex configuration and state directory independent of the owner's personal Codex installation. Keep host app-server RPCs private and the local executor disabled. Disable unnecessary MCP servers, hooks, plugins, and host-side capabilities. Repeat the command, patch, session, host-resource, and credential separation tests against the exact approved profile and transport. |
| Executor credentials and fail-closed jobs | Use a disposable capability scoped to one executor. Missing and wrong credentials were tested. Test that a **previously valid** capability is rejected after revocation or rotation, including after reconnect. Test mid-turn disconnect, external liveness detection, a bounded `turn/interrupt`, and cleanup if the app-server stalls. Prevent both local execution and provider or authentication fallback. |
| Provider request boundary | Verify the selected host-side path permits only the approved destination and operations and refuses cross-origin redirects. Include a second reachable synthetic origin, and prove neither the body nor the credential reaches it. Verify policy failure, endpoint loss, and bypass attempts with synthetic credentials. |
| Authentication and usage approval | Review ChatGPT plan eligibility, workspace policy, and host-side login and refresh support separately from API-key mode. Use explicit authentication modes with no automatic switch. For API-key mode, review minimum project permissions, rotation and revocation, and billable limits. Verify job, request, retry, and spending bounds and secret-free audit records before requesting narrowly scoped approval for a real-credential trial. |
| Repository access | Keep GitHub credentials on the trusted side. Before approving a real GitHub integration, verify minimum App permissions, scoped repository access, branch protection, required checks, and independent approval of worker output. |

Use both positive and negative runtime tests and preserve the fixtures and procedures where practical. An uncalibrated capture or unavailable fixture is inconclusive. Image checksum checks verify preservation of the source image. Independent rebuilds are still needed to establish byte-for-byte reproducibility.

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
