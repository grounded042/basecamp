# Basecamp architecture

This document describes the intended design. See the [roadmap](roadmap.md) for current status, runtime evidence, and pending decisions.

## Goal

A personal software factory for Jon Carl that continuously discovers useful work, implements small approved changes and presents evidence-backed pull requests. The owner approves larger plans, technology changes, merges and releases. Production deployment and App Store submission remain human-controlled. Optimize for simplicity, security, correctness and an initial USD 100/month AI/services budget.

## Architecture

```text
Operator (Basecamp CLI; optionally through Rex over Tailscale)
    |
Owner-local Unix socket and Go control daemon
    |-- project registry, job queue, budgets, review inbox
    |-- GitHub integration / credential broker (trusted side)
    |
Tart VM lifecycle + Softnet network enforcement
    |
Disposable, untrusted workers
    |-- ARM64 NixOS: Go, web, database development
    |-- macOS: Swift / Xcode (later)
    |
Untrusted patch + test evidence
    |
Independent review / isolated verification -> GitHub PR -> human approval
```

The orchestrator applies deterministic policy and uses narrow adapters to invoke coding agents. Codex is the first evaluated provider. The synthetic trial used a trusted app-server and a disposable executor. Keep the experimental Codex protocol behind the adapter, and keep the job model provider-independent so Claude Code, OpenCode, or other providers can be assessed later. [Codex adapter contract](codex-executor-contract.md)

### Trusted host

- Headless Apple Silicon Mac mini, managed with nix-darwin and Determinate Nix.
- Basecamp's public flake owns pinned factory tooling and an opt-in nix-darwin user LaunchAgent for the [project control server](control.md). The CLI remains the operator interface, with Rex as an optional client through the owner's existing connection.
- The daemon stores project registration and jobs in a private, bounded local snapshot. Owner-written profiles and the standing policy ledger determine execution permission. Keep the socket, provider credentials, and GitHub signing on the trusted host.
- Secrets managed separately with age/agenix. No secrets or identifying infrastructure configuration in the public repo.

### Workers and networking

- Tart is the initial virtualization backend and Softnet is the candidate for network enforcement. The [scoped isolation trial](softnet-isolation.md) records the tested policy and package versions. Tart is source-available under its own license. Limit the flake's unfree allowance to the packages it uses.
- Start with one disposable ARM64 NixOS guest: target 4 vCPU, 8 GiB RAM and a 40 GiB virtual disk (adjust if necessary). Later cap concurrency initially at two. macOS workers are a future milestone, with separate validation of build and signing workflows.
- Build or obtain a reproducible, pinned guest image through a reviewed process; document image provenance and lifecycle. Never include credentials in the image. Destroy per-job state when done; retain only explicitly selected artifacts outside the VM.
- Default-deny guest egress is the target. Deny host, LAN, tailnet, other workers and direct public egress, except narrowly authorized paths to a trusted broker or test endpoint. Verify IPv4/IPv6, DNS and relevant bypass routes. Do not treat NAT alone as isolation. Privileged Softnet setup is an explicit owner decision.
- Avoid shared host folders, SSH-agent forwarding, host sockets, personal accounts and host credential files. Any control or artifact channel must be explicit and scoped; management access must not imply arbitrary guest access to the host.

### Credential boundary

- Keep long-lived credentials in trusted infrastructure, not worker files, environment, auth caches or images. A credential-injecting proxy or narrowly scoped broker may grant specific authenticated operations without disclosing upstream secrets.
- Prefer existing implementations for proxying and credential brokerage. Validate each authentication mode and the destination and usage policies on the chosen production transport before introducing credentials.
- The [Codex credential boundary review](codex-credential-broker.md) records the synthetic tests and the candidate trusted app-server and disposable executor split.
- A network allowlist alone does not prevent misuse of allowed services. Constrain repository, request method/operation, destination, identity, expiry and usage where applicable; audit without logging secrets. Fail closed when policy or authentication is unavailable.
- Prefer trusted GitHub operations for reading inputs and publishing reviewed artifacts; do not grant arbitrary agent writes or merges. A restricted GitHub App is a later candidate. GitHub is the source of truth for issues, PRs, reviews and approvals. Configure branch protections and CI with the appropriate plan and independent identities; verify effective enforcement before enabling automation.

### Future orchestration

- Go standard library first. Revisit PostgreSQL and sqlc if future workflow state outgrows the local control snapshot. Keep separate schedulers and agent frameworks deferred pending evaluation.
- Explicit job lifecycle: queued -> policy/plan approval (if required) -> running -> verification -> PR ready -> human decision, with failed/cancelled states. Bound concurrency, retries, job duration and spending; support recovery and auditability. Never let an agent approve its own policy exception.
- Agents may discover issues and implement small fixes within approved scope. New features, architectural changes, dependencies and permissions require owner approval before implementation. Agents never merge or ship. Production Colmena and Apple release/signing remain outside the factory's authority.
- Independent reviewer and deterministic tests run in isolated environments; a reviewer agent is advisory, not a substitute for human approval. Treat generated patches, logs, test evidence and PR text as untrusted. A trusted verifier must not blindly accept worker claims or execute generated code on the host.
- Track actual billed usage where available; subscription quotas and metered API costs are different. Enforce API budgets where possible; otherwise require explicit allowances and stop on unaccounted usage. No automatic paid overage.

## Repository direction

```text
basecamp/
  AGENTS.md
  docs/architecture.md
  docs/roadmap.md
  flake.nix
  flake.lock
  nix/                 # host tooling and worker definitions as needed
  cmd/                 # Go CLI and offline guest executable
  internal/            # job lifetime, source, artifact and worker code
```

Keep the initial tree minimal. Add files only when used. Expected eventual flake outputs: host dev shell and packages, Darwin module, and worker NixOS configuration/build outputs. The worker image must be appropriate for Tart, not merely an arbitrary NixOS configuration.

## Offline mock workflow

The first CLI slice runs one local Git tree and task in a disposable Tart VM and returns an unapplied patch. The job package keeps provisioning and destruction separate from agent execution. A dedicated job image reads source from a private read-only raw disk and writes a bounded result to a second disk. Its network attachment discards all Ethernet frames outside the guest. This workflow uses a deterministic mock with no provider or model traffic. Production transports and real credentials remain subject to the roadmap gates. [CLI workflow and test](mock-job.md)

## ARM64 worker images

The [smoke image](worker-image.md) uses NixOS `image.repart` and a trusted ARM64 Linux builder. The image build does not require KVM. The smoke image uses locked passwords and disables SSH, DHCP, and the built-in VirtIO network driver. It reports devices, driver bindings, and mounts on the VirtIO serial console (`hvc0`). An eventual Nix-enabled worker will need its own configuration and store registration.

The [smoke boot procedure](worker-image.md#boot-and-destroy-a-disposable-smoke-vm) verifies the input image, imports a writable copy into a private Tart directory, captures serial output, and deletes the VM. Tart 2.37.0 attaches a NAT-backed NIC by default. The smoke checks verify the guest driver and interfaces. Host-side egress enforcement needs a separate test. [Tart network selection](https://github.com/openai/tart/blob/2.37.0/Sources/tart/Commands/Run.swift)

The [Softnet trial](softnet-isolation.md) uses a separate network-enabled test image and documents the host policy, opt-in privileges, and runtime tests. Milestone 1 exits when a disposable, restricted worker has a repeatable lifecycle and verified boundaries. The [roadmap](roadmap.md) tracks the remaining gates before autonomous orchestration or access to real projects.
