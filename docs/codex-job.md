# Run a synthetic Codex job

The Codex adapter uses the offline mock’s disposable-worker lifecycle with a streaming source and patch transport. The Mac runs Codex app-server and a scripted loopback model fixture. The ARM64 NixOS worker runs the matching executor. The fixture requests a shell command, a native patch, and a readback. Keep this workflow on synthetic repositories and tasks.

## How an offline Codex job works

**The Mac talks to the model. The VM runs the tools.** The diagram shows a subscription job. In a synthetic job, a local fixture takes the place of OpenAI.

```mermaid
sequenceDiagram
    box Trusted Mac
        participant B as Basecamp
        participant C as Codex app-server
    end
    participant V as Offline VM executor
    participant O as OpenAI

    B->>V: Boot with the job disk containing the executor bearer hash
    B->>C: Start app-server with its private per-job config
    C->>V: Open WebSocket over vsock and present the executor bearer
    C->>O: Send task via the host inference guard with the OAuth access token
    O-->>C: Request a command or file edit
    C->>V: Run the requested tool over the existing connection
    V-->>C: Return the tool result over vsock
    C->>O: Include the tool result in the next HTTPS request
    B->>V: Collect the proposed patch and destroy the VM
```

Vsock is the private connection between the Mac and its VM. It works with the VM's network off. The executor bearer is a temporary password that Basecamp generates for that connection. The OAuth access token comes from OpenAI after browser consent and authenticates the Mac's requests to OpenAI. Source excerpts and command output can reach the model through those requests. [Credential provisioning](#per-job-executor-credential) · [Subscription runbook](codex-subscription.md)

### What the worker can influence

A worker can return misleading tool output or a malicious patch. The model may act on that output, so Basecamp limits the actions it can take. Codex's local executor and host Code Mode are disabled. In subscription mode, the Mac sandbox restricts file access and process execution and allows outbound connections only to the job's two loopback ports. The inference guard limits requests to one approved HTTPS endpoint within the job budget. The CLI returns a patch for independent review.

Synthetic checks exercised guest command and file placement, blocked reads of host canaries, redirect rejection, failure on disconnect, and worker cleanup. The pinned app-server still parses messages from the worker, so a bug in that parser or the transport remains a risk beyond those tests. [Runtime results](#runtime-results)

### Where Git commits and pushes happen

The standalone job reads the tree at the local repository's committed `HEAD`; a standing job uses the pinned starting commit from its trusted assignment. The worker receives just the committed tree and its objects. It checks them out with a detached `HEAD` at one synthetic root commit so `git status`, `git log`, `git show HEAD:path`, `git diff`, and `git diff --cached` work normally. Source commits, remotes, personal Git configuration, credentials outside the tracked tree, and uncommitted changes stay outside the VM.

Basecamp exports a patch against the original tree, even if the worker makes local commits. The trusted standing publisher validates the patch against the real starting commit and can open a draft PR on the assigned job branch. The synthetic commit serves only as a local inspection baseline. [Publishing](github-publishing.md)

## Develop Basecamp in the offline worker

The Codex image uses the pinned Nixpkgs input to put Git, ripgrep, Python 3, and the same Go package as the host development shell on the worker's system PATH. Bash and the NixOS base utilities cover shell, text, filesystem and archive work. The image also supplies GCC and binutils for Go race tests, Make, curl, jq, file, and util-linux's `script` for the PTY test. A few fixed utility paths in the guest let Basecamp's self-tests exercise the same commands used by the macOS control and publishing code.

Inside a fresh Basecamp job on the rebuilt image, run `sh tests/worker/check-development` through Codex from the repository root. It checks tool discovery, Git inspection, loopback-only interfaces and no new privileges, builds `./...`, runs the race suite with its normal test and fixture gates, and runs `go vet ./...`. It verifies the worker defaults `GOPROXY=off` and `GOTOOLCHAIN=local` and uses fresh temporary Go caches. Normal job Go commands use temporary caches outside the patch workspace.

The Linux build and default Go test graph use the Go standard library. The requirements in `go.mod` are for Darwin: `purego` calls macOS APIs for ACLs and Tart storage, and `tmc/apple` is used by the optional macOS `keychainfixture` helpers. The Linux image therefore needs no downloaded project modules. Tests that use local HTTP, TLS, DNS or a synthetic module proxy use loopback fixtures and belong in the offline suite.

Checks that need macOS ACLs, APFS, Keychain, the host sandbox or dedicated macOS accounts still need their respective Mac fixtures. Live Tart, native Codex host, research proxy/public egress, and Outpost/Rex renderer checks require their respective reviewed host tools, services or network paths. Those existing gates remain in the suite; a Linux run does not establish live acceptance for them.

The standing deployment already references the Codex image from the same flake. Nix evaluation and image builds stay on the deployment side; the worker has no Nix daemon. An ordinary owner-reviewed nix-darwin rebuild installs the updated image for subsequent jobs. The tool and test check above is acceptance evidence to collect from a subsequent job; there is no separate setup step.

## Build and run

Use the existing trusted ARM64 builder to build `packages.aarch64-linux.worker-codex-image`. The image contains the official Codex 0.169.0 ARM64 executor and matching bubblewrap from the checksum-pinned release. The host `codex` executable must also be the reviewed version 0.169.0. [Builder procedure](worker-image.md#build-and-record-the-smoke-image) · [Pinned release assets](https://github.com/openai/codex/releases/expanded_assets/rust-v0.169.0)

On trusted ARM64 Linux, use the tracked project files or a reviewed staging snapshot to build and checksum the image.

```sh
nix build --no-update-lock-file .#packages.aarch64-linux.worker-codex-image \
  --out-link result-worker-codex
shasum -a 256 result-worker-codex/basecamp-worker-codex.raw
```

On Apple Silicon macOS with the pinned development tools and the reviewed Codex executable on `PATH`:

```sh
tart_offline="$(nix build --no-link --print-out-paths --no-update-lock-file .#tart-offline)"
export PATH="$tart_offline/bin:$PATH"
go build -o /tmp/basecamp ./cmd/basecamp
/tmp/basecamp run -agent codex-synthetic \
  -repo /path/to/synthetic-repository \
  -task 'Run the synthetic Codex fixture' \
  -image result-worker-codex/basecamp-worker-codex.raw \
  -image-sha256 "$reviewed_codex_image_sha256" \
  -out /path/to/new-proposed.patch
```

The fixture creates `basecamp-command.txt` and `basecamp-patch.txt` in the worker. Use a fixture repository with those paths available. Review the resulting patch independently. Use the default mock mode and its own worker image for inexpensive tests. [Mock workflow](mock-job.md)

## Isolation and failure handling

- The host starts one private stdio app-server with fresh configuration, home, and temporary directory. It disables the local executor, hooks, plugins, apps, and web search. The macOS profile limits outbound connections to the job's two loopback ports and writes to the private state directory. The provider fixture issues a synthetic bearer for the host app-server environment. The worker boots with a clean environment and a distinct, empty executor home.
- The worker inherits the offline image's disabled VirtIO network driver and Tart's discard-only packet attachment. The host opens Tart's private Unix control socket, which connects to guest vsock port 8080. The worker checks the host CID. Bubblewrap uses Netlink to configure loopback inside its private network namespace. The guest service's IP filter permits loopback and the Tart packet sink enforces the outer boundary. Fixed control operations acknowledge readiness, connect to the in-guest loopback executor, stream guest diagnostics, or export the patch. The request disk is read-only and Git restore starts after the host attaches diagnostics. [Reviewed vsock controls](softnet-isolation.md#second-scoped-trial-on-generation-17) · [Pinned Tart control socket](https://github.com/openai/tart/blob/2.40.1/Sources/tart/ControlSocket.swift)
- The adapter selects the worker workspace and checks that the thread starts there, that the worker executor is ready, and that the local executor is unavailable. It binds completion to the job's thread and turn IDs. Individual control RPCs (`initialize`, `environment/*`, `thread/start`, `turn/start`, `turn/interrupt`) remain bounded, while active turn execution (`waitTurn`) has no arbitrary turn deadline unless explicitly configured, so quiet terminals or long-running builds and tests are not treated as stalls. An independent watcher detects loss of the relay or VM. A disconnect, standing policy expiry, explicit owner-configured limit, or cancellation aborts the job, attempts a bounded 3-second interrupt for a known active turn, and tears down the host process and worker. The app-server relay accepts a single connection, so a transport interruption cannot reconnect through it. After a completed turn the worker streams the patch in fixed-size frames over the private vsock connection. It closes the stream with a success frame only after Git exits successfully. Basecamp discards incomplete exports and destroys the worker before publication. The host and worker image must come from the matching deployment revision. [Host and executor contract](codex-executor-contract.md)
- The subscription candidate adds synthetic OAuth, capability rotation, and fixed-destination tests to the same offline transport. Real subscription and API authentication have separate approval gates. [Subscription runbook](codex-subscription.md) · [Roadmap](roadmap.md#deferred-security-work-and-credential-gates)

## Per-job executor credential

1. After provisioning the disposable root disk and before booting it, the host CLI generates 32 bytes with Go's cryptographic random generator and hex-encodes them as the executor bearer. The CLI writes the SHA-256 digest of that encoded value to the header of the private request disk. The disk also carries the task and committed Git tree and is attached read-only. [Bearer generation](../internal/codex/agent.go) · [Request disk format](../internal/remotewire/remote.go)
2. On boot, the guest reads that header from `/dev/vdb` and starts `codex-exec-server` on guest loopback with the digest as its verifier. Every VM starts from the same image and gets a separate request disk with a fresh verifier. The executor requires the job capability. Disposable transport tests check HTTP `401` for an absent, incorrect, or retired capability. [Guest bootstrap](../cmd/basecamp-executor/main_linux.go) · [Executor authentication](https://github.com/openai/codex/blob/rust-v0.169.0/codex-rs/exec-server/README.md#authentication)
3. The host CLI writes the bearer to a mode-`0600` `environments.toml` in its private per-job Codex directory. Host app-server reads it and adds it as an `Authorization: Bearer` header to the WebSocket upgrade. The host loopback relay copies those bytes into Tart's Unix control socket, Tart passes them over vsock, and the guest wrapper forwards them to the guest executor on loopback. The executor sees the raw bearer, hashes it, and compares it with the preboot verifier. Only that VM's executor accepts the locally generated bearer. OpenAI issues a separate OAuth access token, which stays on the Mac and authenticates inference through the host guard. [Host configuration](../internal/codex/profile.go) · [Subscription route](codex-subscription.md)
4. A disconnect ends the job. Teardown closes the relay, stops the executor, destroys the VM and its request disk, and removes the host config. The bearer has no independent expiry field. Its practical lifetime is bounded by the job and the private listener. The next worker has a fresh bearer and rejects the previous one. [Job teardown](../internal/job/job.go) · [Live rotation check](../internal/codex/subscription_live_test.go)

## Verification

Run the unit tests and the unprivileged macOS host profile check.

```sh
go test -race ./...
go vet ./...
BASECAMP_CODEX_HOST_CHECK=1 go test -count=1 -v ./internal/codex -run '^TestLiveHostProfile$'
```

The live suite checks a successful patch, a controlled guest file collision, a transport disconnect, a turn deadline, and cancellation. Disconnect, timeout, and cancellation start during the first authenticated model request. For every case, the suite checks the tracked and untracked host canaries, VM cleanup, and removal of the private Codex state.

```sh
BASECAMP_CODEX_IMAGE="$image" BASECAMP_CODEX_SHA256="$reviewed_codex_image_sha256" \
  go test -count=1 -v -timeout 17m ./internal/codex -run '^TestLiveTart$'
```

## Runtime results

The corrected ARM64 image passed all five cases on Tart 2.37.0 with Codex 0.169.0. The job reached the synthetic model only through the host app-server. The native guest executor rejected missing and incorrect capabilities. The guest shell verified Linux, an unprivileged user, loopback-only interfaces, and the absence of the tested provider environment value, auth file, and host canary.

| Case | Observed result |
| --- | --- |
| Success | The guest shell and native `apply_patch` created the two expected files. Guest readback verified both markers. The returned patch passed `git apply --cached --check`. |
| Guest failure | A committed file at the fixture's output path triggered the expected collision error. The job returned no patch. |
| Disconnect | Closing the executor relay during the first authenticated model request returned a transport error and no patch. |
| Timeout | Holding that request past the four-second test deadline returned a deadline error and no patch. |
| Cancellation | Canceling during that request returned a cancellation error and no patch. |

The suite verified the host canary and both host working-copy canaries, as well as removal of the Tart worker and private Codex state, in every case. The corrected source image's SHA-256 matched before and after all five runs: `231234dc135c2567deb5ca67ca62306061972b1c8243c4699d5f3b812e1206db`. A checksum-matched sparse copy of the 40 GiB raw image used about 1.2 GiB on disk and was removed after testing.

The first image reached authenticated inference but failed when bubblewrap opened its Netlink routing socket. Allowing `AF_NETLINK` in the guest service enabled loopback setup inside bubblewrap's private network namespace. The passing suite kept the guest IP policy and the outer discard-only Tart attachment in place. Production isolation and credential gates remain open. [Roadmap](roadmap.md#deferred-security-work-and-credential-gates)

The same five lifecycle cases passed on Tart 2.40.1 with Codex 0.169.0 and the same image. The host profile and redirect checks passed, and the source image checksum matched after the tests. [Subscription replay and upgrade verification](codex-subscription.md#tart-2401-regression-results)
