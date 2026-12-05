# Basecamp architecture

Status: product and architecture direction. This is not an authorization to implement or deploy changes. See [UX](ux.md) and [design](design.md) for the required experience and [roadmap](roadmap.md) for implementation status, runtime evidence, and unresolved decisions.

## Goal

Basecamp is a personal, self-hosted software factory. Initially the owner directs all work: discuss an idea, authorize an agreed plan, and receive a reviewable GitHub pull request without supervising routine execution. The owner approves significant changes to scope, technology, dependencies, permissions, merges, and releases. Continuous self-initiated work is a later capability, not the first release.

Optimize for security, correctness, simplicity, and a polished experience on iPhone and Mac. The initial AI/services budget remains USD 100/month. Development inference and factory inference are separate costs to account for.

## System boundaries

```text
Outpost (native SwiftUI for iOS and macOS)       Rex (native terminal client)
                  |                                      |
      Authenticated API and terminal relay        Existing Rex transport
                  |                                      |
                  v                                      v
          Basecamp (Go daemon) <--- session adapter ---> Rex server
                  |
          Policy, scheduling, agent adapters,
          credentials, conversations, job state,
          transcript and artifact storage, GitHub publishing
                  |
          Scoped worker control and artifact channels
                  |
          Disposable Tart workers
          |-- ARM64 NixOS (Go, web, databases)
          |-- macOS (Swift, Xcode; future)
                  |
          Untrusted changes and evidence
                  |
          Isolated verification -> trusted publisher -> GitHub PR
                                                        |
                                                   Human review
```

- **Basecamp** is the authoritative backend. It owns project state, conversations, task lifecycle, policies, usage accounting, credentials, artifacts, and publishing. It owns Outpost authentication and authorization, task-to-session mapping, and the Rex terminal relay. It remains usable through its CLI without Outpost or Rex.
- **Outpost** is the primary native SwiftUI client for iPhone and Mac. It communicates exclusively with Basecamp and receives no Rex credentials or direct access to the Rex control API. It does not orchestrate workers or hold provider or repository credentials. Both platforms are first-class. Both project and task conversations are terminal-first in v1, using the actual agent interface inside the native shell. Native chat rendering is deferred. No web frontend is planned.
- **Rex** is the preferred candidate for terminal and interactive session infrastructure, not the primary product UI. It provides an independent way to observe and interact with factory activity. Keep it replaceable because its server is proprietary and its integration contract is not yet fully validated.
- **Tart** provides VM isolation. A terminal session is not a security boundary.
- **Tailscale** is the preferred private connectivity layer. A dedicated headless Rex server has its own persistent state and is intended to enroll as a separate Tailscale node. Enrollment, identity persistence and access policy require runtime evidence. Do not embed Tailscale in Outpost or Basecamp initially.

These are architectural decisions and preferences, not claims of implemented integration. In particular, attaching to a live Basecamp-managed agent through Rex, session restoration, the remote API and Outpost itself remain unverified or unimplemented at the baseline in the roadmap.

## Trusted host and client API

- The trusted host is a headless Apple Silicon Mac mini configured with nix-darwin and Determinate Nix. The owner approved a dedicated non-admin macOS account named `basecamp`, subject to runtime verification. nix-darwin declares the account and launchd manages its system services. The account has its own private home and owns the Basecamp daemon and a dedicated headless Rex instance. Keep private host configuration and credentials outside the public repository. The [service feasibility candidate](service-environment.md) uses synthetic data and requires owner review of the exact generation and rollback before activation.
- Preserve the existing restrictive owner-local Unix socket and CLI. The [control server](control.md) currently maintains bounded private snapshots of projects and jobs, with owner-defined profiles and a standing authorization ledger. Retain these until real requirements justify a different persistence implementation.
- Proposed remote API: versioned HTTP/JSON for queries and commands, Server-Sent Events for live conversation and task events, and native Swift `URLSession` in Outpost. Keep Go `net/http` as the initial server choice. Basecamp authenticates and authorizes each terminal attachment, resolves the task's Rex session and block, and relays only the authorized terminal traffic. The client-facing stream contract and the supported Basecamp-to-Rex contract require separate validation. Do not expose Rex control or app-server APIs to clients.
- Prefer a loopback-only HTTP listener exposed through Tailscale Serve, with explicit tailnet access policy and verified client/owner authentication. The exact authentication and pairing scheme requires design and negative tests before exposure. Do not rely on network membership alone, accept spoofable identity headers, expose a public listener, or grant arbitrary shell execution through the API. Keep worker access to the API and Rex control socket denied. Evaluate embedded `tsnet` only if the external Tailscale arrangement proves insufficient.
- Clients can disconnect and reconnect without changing task lifetime. Basecamp owns durable event IDs, ordering, history, and reconnection semantics; Outpost renders that state. Design idempotent task submission and cancellation so reconnects and duplicate requests do not start additional jobs or consume unapproved inference.
- Server events, transcripts, usage and PR receipts are sensitive owner data. Authenticate and authorize access, bound storage and retention, and never return tokens or raw authentication traffic. The exact API contract, identity scheme, event replay protocol and data migration plan require review before implementation.

## Projects, conversations and orchestration

- A project has goals, policies, shared context, a primary project conversation, tasks and review history. Its lead conversation may retrieve relevant documentation, task summaries and GitHub information, plan, and delegate. It cannot directly edit code. Avoid injecting every historical conversation into every turn.
- A task has one primary conversation, an agreed scope and acceptance criteria, a stable identity, status, usage and result artifacts. Child agents and independent reviewers are execution details and expose their findings through that task.
- The owner can authorize implementation by saying “go ahead” in the project conversation. Record the agreed scope and enforce standing policy before delegation. Ambiguous or out-of-policy requests need clarification or approval; conversation text cannot itself override security policy.
- Aim for the smallest explicit workflow: plan (when needed), implement, run deterministic checks, independently review, make bounded revisions, and publish a draft. Ordinary implementation decisions do not require human interaction. Only meaningful blockers, scope or permission changes, and exhausted limits interrupt autonomous execution.
- Basecamp uses deterministic state transitions and policy checks, with bounded concurrency, retries, time and inference usage. Keep a durable record of attempts and outcome, and define crash recovery before enabling unattended production use. A reviewer is advisory; test evidence must be independently validated. Do not merge or deploy automatically.
- Keep agent and worker abstractions separate. Codex is the first verified provider, not a requirement of the job or project model. Claude Code, OpenCode and additional providers must be evaluated with their own authentication, execution, event and interactive-session boundaries. Provider-specific capabilities may differ; do not pretend every adapter supports every operation.
- Go standard library first. Preserve the existing one-job-at-a-time control implementation until concurrency is justified. Revisit PostgreSQL/sqlc or a workflow framework only if evidence warrants it. Evaluate existing orchestration approaches before adding a generic workflow engine. Future specialized areas such as marketing, product and operations provide reusable context and scoped capabilities, not permanently running agents.

## Transcripts and interactive sessions

Transcript inspection is part of Basecamp, not a feature that depends on Rex or a provider. Preserve task and project conversations, exposed agent events, and relevant execution evidence outside disposable workers. Prefer bounded append-only JSONL events and a readable text transcript initially. Retain completed, failed and canceled task history. Do not persist authorization headers, credentials, raw authentication exchanges or hidden model reasoning. Treat transcript text and command output as untrusted data; do not interpret worker output as a trusted permission or state change.

Reading or following an existing transcript must not invoke a model. The owner may observe, steer, interrupt or cancel active work; observing or disconnecting must not interrupt execution. Steering is an explicit, authorized operation associated with the same task and its remaining budget. Define behavior for races between steering, cancellation, verification and publication. Do not equate reconnecting to a terminal with restoring an agent's execution state.

Prefer a small replaceable session adapter for Rex. It can associate Basecamp task IDs with Rex session/window/block IDs, create or attach to authorized sessions, report status, and reconcile their lifecycles. Basecamp remains responsible for execution and teardown, even if Rex or Outpost disconnects. The existing private Codex app-server/guest executor arrangement must not be replaced with an unrestricted host TUI simply to make interactive access work.

Before committing to the Rex implementation, verify the installed version's documented CLI/API, terminal attachment and cross-device continuity. In particular, test that a client attaches to the same running task and cannot access unrelated sessions, host filesystem tools, credentials, or unrestricted RPC methods. No untrusted worker receives a Rex socket or general host shell. The [Codex executor contract](codex-executor-contract.md) remains the starting point for that adapter.

Rex control clients can start programs under the server's Unix account. Restrict full control to trusted Basecamp code and explicitly authorized owner administration. Give agents and Outpost only task-scoped terminal access mediated by Basecamp and deny command creation, unrelated sessions, direct socket access and shell fallback. Program resumption and shell fallback need dedicated acceptance. Keep model-directed tool execution inside the existing offline Tart worker and retain Basecamp's ownership of durable task state. [Rex access model](https://www.superlogical.com/rex/docs/linux/remote-access#who-can-connect)

Outpost v1 uses terminal-first project and task conversations. The owner approved Basecamp-mediated access to Rex-managed sessions for the intended libghostty renderer. The owner can still use the separate Rex client directly. Basecamp retains durable state and transcripts regardless of Rex availability. First validate a deterministic in-process fixture with zero inference on Mac and iPhone. The renderer can be evaluated independently of the Rex contract. Before integration, confirm the complete supported Rex stream contract and prove safe Basecamp-mediated attachment to the existing isolated agent architecture with synthetic inference. Session-specific handoff in the independent Rex client, especially on iOS, also remains unverified. See [UX spike gates](ux.md#disposable-terminal-rendering-spike-zero-inference). Do not introduce an unreviewed dependency, unrestricted session access or production changes. A native chat renderer is deferred.

## Workers and networking

- Tart is the initial VM backend. The source-available license and narrow Nix unfree allowlist remain applicable. Target one ARM64 NixOS guest with 4 vCPU, 8 GiB RAM and a 40 GiB disk initially; tune based on measurements. macOS workers are deferred and require separate validation of Xcode, simulator behavior, storage and isolation. Apple signing and release credentials remain outside workers.
- Construct pinned worker images through the reviewed trusted ARM64 Linux builder. The builder is infrastructure, not an agent environment; never give untrusted agent derivations access to it. The [image runbook](worker-image.md) records image provenance, construction and the smoke lifecycle. Keep the smoke, offline job, research and future Nix-enabled images separate as needed. A Nix-enabled worker needs its own store registration and build environment. Source-image preservation is not proof of bit-for-bit independent reproducibility.
- The existing [offline job path](mock-job.md) transfers committed source via a scoped read-only disk, exports a bounded result through a separate channel, and discards Ethernet frames outside the guest. The [Codex worker](codex-job.md) uses the reviewed private vsock transport. Keep provider credentials out of images and guest state. Destroy per-job worker state; retain only explicitly selected artifacts and transcripts on the trusted side.
- The [public research profile](worker-egress.md) keeps guest Ethernet disconnected and uses a Nix-pinned Smokescreen broker over vsock. It is for anonymous public inputs only. CONNECT destination rules authorize sockets, not necessarily exact HTTPS origins on shared addresses, and cannot prevent all data exfiltration. Do not give private project source, personal transcripts or credentials to this profile. Private-project development networking requires separate design and approval.
- Default-deny egress, including host/LAN/tailnet/peer access, remains the goal for any future guest IP networking. The [Softnet trials](softnet-isolation.md) establish scoped results, not complete network isolation. Retain unresolved IPv4/IPv6, DNS, inbound, bypass, privileges, pin reconciliation and rollback gates. The owner approved deferral of Softnet-specific tests for fully offline workers, not for future network-enabled workers.
- No shared host folders, SSH-agent forwarding, host credential files, personal account tokens or general host sockets. All control and artifact channels must be bounded, scoped and fail closed. Never execute untrusted agent output on the trusted host.

## Credentials, GitHub and usage

- Long-lived credentials remain on the trusted host. The current Codex design uses host-held SIWC authentication and a disposable guest executor capability, with fixed provider request routing and no local execution fallback. [Credential review](codex-credential-broker.md), [executor contract](codex-executor-contract.md), [subscription runbook](codex-subscription.md).
- Basecamp is a deterministic, PR-only publisher; repository governance (branch protections, rulesets, CI requirements, and review policies) belongs to the repository owner. Basecamp supports repositories regardless of their configured GitHub rulesets or branch protections, removes mandatory governance inspection and personal `gh` dependencies, and does not run an owner-side GitHub lookup service. Before worker execution, trusted Basecamp state establishes an immutable task assignment (task ID, repository name and stable numeric GitHub repository ID, target branch, exact starting commit SHA-1, and Basecamp-generated `basecamp/<task-id>` publishing branch) that workers cannot control or override. The publisher derives its destination strictly from that trusted task record, using a dedicated GitHub App (`Metadata read`, `Contents write`, `Pull requests write` only—no `Administration` or `Workflows` permissions), short-lived repository-scoped memory-only installation tokens, a Basecamp-managed file-backed RSA signing key in the service secrets directory, a disposable index, and validated patches. It publishes only to the assigned repository and `basecamp/<task-id>` branch, refuses to write to the repository's current default branch or the task's target branch, creates initial commits directly on the recorded starting commit, extends subsequent commits linearly from the recorded last-published commit with ancestry verification against the starting commit, allows normal target-branch advancement, uses race-safe ref creation (`POST /git/refs`) and non-forced fast-forward updates (`PATCH` with `force: false`), refuses unexpected existing or externally modified task branches, reconciles interrupted publishing against durably recorded publishing intent without adopting unknown commits, opens draft PRs against the assigned target branch, and never merges, enables auto-merge, force-pushes, deletes remote branches, or modifies repository settings or rules. Because GitHub's `Contents write` scope is broader than Basecamp's intended behavior, repository protections provide independent defense in depth alongside Basecamp's narrow publishing contract. GitHub remains the review and merge authority. [Publisher runbook](github-publishing.md).
- The approved direction uses Basecamp-managed enrollment and restricted owner-only file storage (`0700` directory, `0600` files, zero macOS extended ACLs, atomically replaced and `F_FULLFSYNC`/`fsync`-synced under the dedicated `basecamp` service UID via `internal/secretstore`) for both renewable SIWC credentials and GitHub App signing keys, keeping scoped GitHub installation tokens in memory only. `agenix` may be used as an optional operator deployment mechanism, but it is not a Basecamp dependency or requirement. Basecamp must not depend on JavaScript, TypeScript, Node.js, or npm for its own implementation, build, runtime, or tests (workers remain free to develop JavaScript projects), and production builds carry zero Keychain or `github.com/tmc/apple` dependencies (historical login-Keychain fixture helpers remain gated behind the opt-in `keychainfixture` build tag). Native Go SIWC protocol handling (`internal/siwc`) passed full deterministic, subprocess `SIGKILL` crash-recovery, local PTY CLI, and owner-operated dedicated-account (`scripts/verify-siwc-dedicated-account.sh`, `TestDedicatedAccountCrossContext`, UID/GID `5500`, personal Safari 27.2) verification. Basecamp-managed GitHub App file-backed RSA signing (`internal/publish/keystore.go`, `cmd/basecamp/publish.go` `app-key enroll|replace|remove`, `-app-key-dir`, `app_key_dir`) validates 2048–8192-bit two-prime PKCS#1/PKCS#8 RSA private keys over a private stdin pipe or Unix socket, persists canonical PEM atomically with `flock` serialization, explicitly distinguishes local key removal from remote GitHub key revocation, signs RS256 App JWTs using Go's standard library (`crypto/rsa`), and passed owner-operated UID/GID `5500` synthetic verification (`./scripts/verify-github-app-key-dedicated-account.sh`, `TestDedicatedAccountAppKeySigning`, 0.69s, verified cleanup). Launchd standing-daemon recovery, backup/snapshot exclusion checks, and real credential enrollment remain gated on owner review and approval. The owner accepted the trade-off that file-backed private keys are exportable by the `basecamp` service identity (and readable by `root` or an administrator exercising elevation) in exchange for headless service operation without Keychain prompts, subject to validating the Unix boundary, keeping workers isolated from the service account, and preserving existing credential scopes. Check backup, snapshot and retention behavior before introducing real credentials.
- The owner authorizes SIWC from a personal browser through an explicit service-initiated loopback handoff. Personal GitHub credentials and the owner's `gh` authentication stay in the personal account and are not used by Basecamp publishing. Fail before reserving an attempt, provisioning a worker, issuing inference or writing to GitHub when required readiness evidence (App signing, installation scope, repository identity, target branch existence, starting commit tree, or SIWC session) is missing. [Service acceptance plan](service-environment.md#source-and-synthetic-checks-for-external-credentials)
- Distinguish dollar caps for paid API use, subscription capacity and resets, and token/request limits where measurable. Default to global allowances with optional project or task overrides. No automatic credit purchases, paid resets, permission escalation or authentication fallback. Pause and resume eligible jobs within the original authorization only when supported safely. Report known usage and unknowns honestly.
- Production deployments through Colmena, release signing and App Store submission remain human-controlled. Review the exact repository/provider/transport scope and all applicable [roadmap security gates](roadmap.md#deferred-security-work-and-credential-gates) before expanding real access.

## Development discipline and repository direction

The UX defines the intended experience; architecture serves it. Design and owner-approved acceptance criteria come before implementation. Use deterministic commands and CI directly rather than consuming coding-agent inference to supervise every test. Track development inference separately from runtime inference. Bound implementation scope and retries, diagnose failures before another live attempt, and never call a milestone complete solely because isolated tests passed. No new frameworks, dependencies, privileged host changes or credential expansions without owner approval.

```text
basecamp/
  AGENTS.md
  docs/architecture.md
  docs/ux.md
  docs/roadmap.md
  flake.nix
  flake.lock
  nix/                  # host modules and worker definitions
  cmd/                  # Go CLI, control server and guest tools
  internal/             # implementation and adapters
```

The Outpost source layout and whether it lives in this repository are not decided. Keep the current tree small. No app, API, transcript or session implementation is authorized by this document alone.
