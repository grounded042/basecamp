# Basecamp architecture

Status: initial design / milestone 1. Decisions below describe intent, not verified implementation.

## Goal

A personal software factory for Jon Carl that continuously discovers useful work, implements small approved changes and presents evidence-backed pull requests. The owner approves larger plans, technology changes, merges and releases. Production deployment and App Store submission remain human-controlled. Optimize for simplicity, security, correctness and an initial USD 100/month AI/services budget.

## Architecture

```text
Operator (Rex over Tailscale; optional web UI later)
    |
Trusted Basecamp CLI / Go orchestrator
    |-- policy, job queue, budgets, audit records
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

The orchestrator is deterministic, not an AI agent. AI is an interchangeable worker invoked through narrow CLI adapters. Start with Codex (`codex exec` is a candidate); consider Claude Code and OpenCode later. Provider authentication, usage accounting, and subscription compatibility are not yet established. Avoid provider-specific assumptions in the job model.

### Trusted host

- Headless Apple Silicon Mac mini, managed with nix-darwin and Determinate Nix.
- Basecamp's public flake owns pinned factory tooling. The owner's nix-darwin configuration may later import a Basecamp Darwin module for host services and narrowly scoped privileged networking.
- Operator access via Rex and Tailscale; neither is a worker credential or a worker network entitlement. CLI first; no dashboard required for milestone 1.
- Secrets managed separately with age/agenix. No secrets or identifying infrastructure configuration in the public repo.

### Workers and networking

- Tart is the selected initial virtualization backend; Softnet is the selected candidate for network enforcement. Tart 2.37.0 ran successfully via Nix on the host. Exact pinned package and Softnet integration must still be verified. Tart is source-available under its own license; permit only the needed unfree package(s), not all unfree packages.
- Start with one disposable ARM64 NixOS guest: target 4 vCPU, 8 GiB RAM and a 40 GiB virtual disk (adjust if necessary). Later cap concurrency initially at two. macOS workers are a future milestone, with separate validation of build and signing workflows.
- Build or obtain a reproducible, pinned guest image through a reviewed process; document image provenance and lifecycle. Never include credentials in the image. Destroy per-job state when done; retain only explicitly selected artifacts outside the VM.
- Default-deny guest egress is the target. Deny host, LAN, tailnet, other workers and direct public egress, except narrowly authorized paths to a trusted broker or test endpoint. Verify IPv4/IPv6, DNS and relevant bypass routes. Do not treat NAT alone as isolation. Privileged Softnet setup is an explicit owner decision.
- Avoid shared host folders, SSH-agent forwarding, host sockets, personal accounts and host credential files. Any control or artifact channel must be explicit and scoped; management access must not imply arbitrary guest access to the host.

### Credential boundary (not yet implemented)

- Keep long-lived credentials in trusted infrastructure, not worker files, environment, auth caches or images. A credential-injecting proxy or narrowly scoped broker may grant specific authenticated operations without disclosing upstream secrets.
- Evaluate existing Codex network proxy/credential broker and alternatives before writing security-sensitive proxy code. Cross-VM operation, subscription OAuth support, policy enforcement, usage controls and provider terms remain unverified. Do not assume API-key support implies subscription support.
- A network allowlist alone does not prevent misuse of allowed services. Constrain repository, request method/operation, destination, identity, expiry and usage where applicable; audit without logging secrets. Fail closed when policy or authentication is unavailable.
- Prefer trusted GitHub operations for reading inputs and publishing reviewed artifacts; do not grant arbitrary agent writes or merges. A restricted GitHub App is a later candidate. GitHub is the source of truth for issues, PRs, reviews and approvals. Configure branch protections and CI with the appropriate plan and independent identities; verify effective enforcement before enabling automation.

### Future orchestration

- Go standard library first. PostgreSQL and sqlc for durable jobs and state once needed. No separate queue, Kubernetes, Redis or agent framework by default.
- Explicit job lifecycle: queued -> policy/plan approval (if required) -> running -> verification -> PR ready -> human decision, with failed/cancelled states. Bound concurrency, retries, job duration and spending; support recovery and auditability. Never let an agent approve its own policy exception.
- Agents may discover issues and implement small fixes within approved scope. New features, architectural changes, dependencies and permissions require owner approval before implementation. Agents never merge or ship. Production Colmena and Apple release/signing remain outside the factory's authority.
- Independent reviewer and deterministic tests run in isolated environments; a reviewer agent is advisory, not a substitute for human approval. Treat generated patches, logs, test evidence and PR text as untrusted. A trusted verifier must not blindly accept worker claims or execute generated code on the host.
- Track actual billed usage where available; subscription quotas and metered API costs are different. Enforce API budgets where possible; otherwise require explicit allowances and stop on unaccounted usage. No automatic paid overage.

## Repository direction

```text
basecamp/
  AGENTS.md
  docs/architecture.md
  flake.nix
  flake.lock
  nix/                 # host tooling and worker definitions as needed
  cmd/                 # later: Go CLI
  internal/            # later: implementation
```

Keep the initial tree minimal. Add files only when used. Expected eventual flake outputs: host dev shell and packages, Darwin module, and worker NixOS configuration/build outputs. The worker image must be appropriate for Tart, not merely an arbitrary NixOS configuration.

## Milestone 1: prove VM isolation

First implementation slice:

1. Inspect existing repository and available Nix tooling. Create a minimal flake for `aarch64-darwin` with a pinned Nixpkgs input, narrow Tart unfree allowance, and a development shell exposing Tart and Softnet. Check the actual package interface for Softnet integration; if unavailable or unsafe, report the blocker instead of silently changing approach. Commit the lockfile only if requested; otherwise leave changes for review.
2. Document the proposed ARM64 NixOS guest image build/boot path and commands, including any host privileges, network options and known limitations. Prefer declarative, reproducible tooling. Do not install privileged helpers or modify the owner's nix-darwin configuration.
3. Run nonprivileged checks where practical: flake evaluation/checks and tool version checks. Report failures and limitations. Do not download large images, boot VMs, enable networking or run privileged setup until the owner approves the proposed next slice.

Subsequent slices, each reviewed separately:

- Boot and destroy a disposable guest, without agents or secrets. Verify absence of host shares and credential exposure.
- Establish and test default-deny networking with synthetic endpoints and data; verify blocked host/LAN/tailnet/peer/public paths and intended exceptions. Document actual evidence, not just configuration.
- Evaluate a trusted credential broker with dummy credentials, including bypass and misuse tests. Verify subscription/API compatibility and usage controls before real credentials.
- Run a single bounded Codex job against a disposable, noncritical test repository; retrieve a patch for isolated verification. Add GitHub PR publishing only after scoped authorization is established.

Exit criterion: one demonstrably disposable, restricted worker with a documented, repeatable lifecycle and verified boundaries before autonomous orchestration or real project access.

### Proposed ARM64 worker image

Use the locked Nixpkgs input for both the host tools and a future `nixosConfigurations.worker`. Its `raw-efi` image variant creates a GPT disk with a systemd-boot EFI partition and an ext4 root. Set `nixpkgs.hostPlatform` to `aarch64-linux` and set `image.baseName = "basecamp-worker"` and `virtualisation.diskSize = 40960` in `image.modules.raw-efi`. Include `virtio_pci` and `virtio_blk` in the initrd. Set `boot.loader.efi.canTouchEfiVariables = false` and verify the image has `EFI/BOOT/BOOTAA64.EFI` so Tart can boot with fresh EFI variables. [Pinned NixOS image module](https://github.com/NixOS/nixpkgs/blob/d5cc6833999746cffdfe0598f7bc801a57b887a9/nixos/modules/virtualisation/disk-image.nix)

Build on an approved, trusted ARM64 Linux machine whose Nix builder has KVM access. The pinned image builder uses a Linux VM to install the bootloader. For the first smoke test, lock guest passwords, keep SSH and DHCP disabled, and emit a boot marker and device inventory on the VirtIO serial console (`hvc0`). Keep the image free of agents, keys, and site-specific configuration. [Pinned disk builder](https://github.com/NixOS/nixpkgs/blob/d5cc6833999746cffdfe0598f7bc801a57b887a9/nixos/lib/make-disk-image.nix), [Tart serial implementation](https://github.com/openai/tart/blob/2.37.0/Sources/tart/Commands/Run.swift)

After adding the reviewed worker configuration, build and record the image digest on the builder. Keep the Basecamp revision, `flake.lock`, Nix output path, and digest together. Verify the digest again after transfer to the Mac. Byte-for-byte reproducibility across independent builds remains unverified. Budget for copies to expand to the full 40 GiB until sparse transfer and storage have been verified.

```sh
nix build --no-update-lock-file .#nixosConfigurations.worker.config.system.build.images.raw-efi --out-link result-worker
shasum -a 256 result-worker/basecamp-worker.img
```

For a future approved boot, set `TART_HOME` to a dedicated scratch directory, create a uniquely named VM, and load the verified image as its writable root disk. `tart set --disk` copies the image into the VM. Check that the per-VM copy is writable before boot. [Tart disk replacement](https://github.com/openai/tart/blob/2.37.0/Sources/tart/Commands/Set.swift)

```sh
vm=basecamp-worker-smoke
disk=/path/to/verified/basecamp-worker.img
tart create --linux --disk-format raw --disk-size 40 "$vm"
tart set --cpu 4 --memory 8192 --disk "$disk" "$vm"
```

Resolve the host-side network mode before boot. Tart 2.37.0 defaults to shared NAT and exposes bridged, host-only, and Softnet modes. Its CLI has no NIC-less mode, and host-only mode uses Softnet. Disabling DHCP in the guest is a smoke-test setting. A disconnected boot requires a reviewed host-side way to omit the NIC. [Tart network selection](https://github.com/openai/tart/blob/2.37.0/Sources/tart/Commands/Run.swift)

If a later review approves Softnet, the candidate headless boot command is `tart run --no-graphics --no-audio --no-clipboard --serial --net-softnet-block=0.0.0.0/0 "$vm"` with no allow or expose rules. Softnet needs root during initialization for `vmnet` and DHCP setup, then drops privileges. Tart looks up `softnet` on `PATH`, and interactive startup can attempt to change its owner and set the setuid bit via `sudo`. Review the privilege mechanism and current Softnet fixes before enabling it. The IPv4 deny rule still requires tests of bridge and DHCP behavior, DNS, IPv6, and host, LAN, tailnet, peer, and public reachability. [Tart helper startup](https://github.com/openai/tart/blob/2.37.0/Sources/tart/Network/Softnet.swift), [Softnet release notes](https://github.com/openai/softnet/releases)

Use only the root disk and serial console for the smoke boot. Check the guest device inventory for host shares, capture the boot marker, then stop and delete the disposable instance with `tart stop "$vm"` and `tart delete "$vm"`. Keep the verified input image outside the VM directory and check that the instance is gone with `tart list`.

## Open decisions

Guest image build process; Softnet privileges and exact egress enforcement; credential broker and subscription OAuth compatibility; GitHub App permissions and branch-protection configuration; trusted artifact transfer; job state schema; existing Go reference layout; macOS worker strategy. No decision here authorizes privileged changes or new paid services.
