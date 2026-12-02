# Policy-controlled worker egress

Basecamp's existing jobs run offline. The public-research trial adds one anonymous HTTPS proxy to a separate disposable worker profile. The owner selects destinations once in private standing policy. Standard clients use the same proxy. The first research job downloads documents with `curl` and clones public repositories with Git over HTTPS. This CLI has no private source, model, publishing, shell command, or credential input.

## Proxy and transport review

| Option | Assessment |
| --- | --- |
| Stripe Smokescreen | The owner approved v1.0.1 for the CONNECT-only trial. Nix verifies the upstream ARM64 Darwin archive hash, and Basecamp verifies the unpacked executable hash before launch. Smokescreen enforces its independent hostname ACL and resolved-address rules and dials the checked address. Basecamp constrains the initial CONNECT method and port, total bytes, and byte rate. [Published checksums](https://github.com/stripe/smokescreen/releases/expanded_assets/v1.0.1) · [Pinned proxy source](https://github.com/stripe/smokescreen/blob/v1.0.1/pkg/smokescreen/smokescreen.go) |
| Tinyproxy | Smaller forward proxy with hostname filtering and CONNECT port constraints. Its documented configuration leaves resolved-address controls to a separate trusted network filter. [Configuration reference](https://github.com/tinyproxy/tinyproxy/blob/master/docs/man5/tinyproxy.conf.txt.in) |
| Squid | Supports destination, port, and method ACLs. Its SSL Bump mode is an option if the owner requires enforcement of HTTPS request origins and methods. It adds a TLS inspection boundary, a disposable guest CA, and upstream certificate validation that must be tested. [ACL reference](https://www.squid-cache.org/Doc/config/acl/) · [TLS inspection reference](https://www.squid-cache.org/Doc/config/ssl_bump/) |
| Envoy | Supports dynamic forward proxying. Envoy's guidance calls for a separate network firewall and default-deny RBAC against private-address access. Its configuration and isolation footprint are larger for this trial. [Security guidance](https://www.envoyproxy.io/docs/envoy/latest/configuration/http/http_filters/dynamic_forward_proxy_filter) |

Tart 2.40.1's private Unix control socket opens host-initiated streams to guest vsock port 8080. The research image has a single proxy stream operation and pairs each stream with a client on guest loopback. Tart uses the existing Ethernet discard attachment. Smokescreen inherits a Unix socket inside a mode-0700 temporary directory. It uses a narrow macOS sandbox, private config, and a filtered environment. The standalone offline executor continues to accept only its original control operations. [Pinned Tart control socket](https://github.com/openai/tart/blob/2.40.1/Sources/tart/ControlSocket.swift) · [Existing executor boundary](codex-job.md#isolation-and-failure-handling)

```mermaid
flowchart LR
    Tools[Worker tools] --> Guest[Worker loopback proxy port]
    Host[Basecamp opens a private vsock stream] --> Guest
    Guest -->|HTTPS CONNECT carried over the open stream| Proxy[Isolated host proxy]
    Policy[Owner destination and usage policy] --> Proxy
    Proxy --> Origin[Approved public endpoint]
```

An ordinary CONNECT proxy checks the requested hostname and the socket it dials. Inside the resulting tunnel the worker controls the TLS handshake and encrypted HTTP. A shared IP can serve multiple names, and an allowed public service can accept uploads or itself forward requests. This option therefore grants access to the approved service's socket, including what that service serves there. It cannot guarantee an exact encrypted HTTP origin, a read-only Git path, or that the service handles uploaded data safely. If exact HTTP origin, method, or path enforcement is required, first validate an existing TLS-inspecting proxy with a CA trusted only by the disposable guest, separate from the host's trust configuration. Public dependencies and trusted GitHub publishing are separate grants. Never send OpenAI, GitHub, SSH, or personal credentials through general-purpose egress.

## Trial requirements

- Use an owner-private, default-deny policy with finite, exact public hostnames, a job deadline, concurrent tunnel and total traffic limits, and TCP port 443 only. Keep the test mode explicitly synthetic. Reject malformed policy, wildcard hosts, raw IP authorities, unexpected ports, plaintext forwarding, and caller-selected upstream proxies.
- Resolve only approved names on the host and dial a checked address. Deny loopback, link-local, private and shared ranges, tailnet, the host's own addresses, IPv6 transition and mapped forms as applicable, and any owner-defined private routes using globally numbered space. Do not allow a second unchecked lookup. A first trial can limit forwarding to IPv4 while the denial tests exercise IPv6 and mixed DNS answers.
- Use a per-job proxy and private relay endpoint. Start the broker with a minimal environment and no access to credential files or host control sockets. Use no TLS client certificates or upstream authentication. Keep a record of policy decisions, address classes, bytes, and lifecycle outcomes. Omit request bodies, URL paths and queries, and authorization data. Keep policy, audit output, and fixture destinations outside the public repository when they contain private details.
- Refuse job startup if policy, proxy, or relay startup fails. If the broker dies, close active streams, stop the job and suppress its report. Enforce job cancellation, time, and byte bounds at the trusted boundary. Verify worker, proxy, and socket cleanup in each case. Keep the existing discard attachment even during failures.

## Repeatable checks

`go test -race -v ./tests/egress` calibrates the client probes against an in-process fixture. The fixture handles only fixed synthetic data and destinations. It proves that `curl`, Git, and Go can use the configured proxy and that the probes reject misleading results when a denial or failure is expected. This uses ordinary temporary loopback listeners. On macOS the Go module fixture uses plain HTTP through the loopback test proxy because the Go command uses the platform trust store for TLS. The Linux acceptance test must download the synthetic module through HTTPS with an explicit fixture CA. [Probe source](../tests/egress/probe)

On the future trial worker, set `proxy` to the guest loopback proxy URL and `ca` to the synthetic origin's trust file. Run the probe with the reviewed curl, Git, and Go on `PATH`. Use a clean, disposable test workspace. Give the fixture a documentation body of `BASECAMP_EGRESS_DOC`, a dumb Git `info/refs` entry for `refs/heads/main` at `0123456789abcdef0123456789abcdef01234567`, and a valid module archive for `example.invalid/basecamp-egress-fixture@v1.0.0`. The Go checksum database is disabled only for this synthetic fixture.

```sh
timeout 45s sh tests/egress/probe allowed "$proxy" "$ca" "$doc" "$repo" "$registry"
timeout 45s sh tests/egress/probe denied "$proxy" "$ca" "$deny_status" "$denied" "$redirect" "$private_canary" "$ipv6_canary"
timeout 45s sh tests/egress/probe direct "$ca" "$public_ip_canary" "$host_ip_canary"
# After stopping the broker, rerun against the same formerly allowed endpoint.
timeout 45s sh tests/egress/probe stopped "$proxy" "$ca" "$doc"
```

Pair the client exit outcomes with observations outside the guest. Set `deny_status` to the reviewed proxy's policy-denial status. Smokescreen v1.0.1 uses `407`. Match each denial to the proxy's policy verdict and calibrate each origin or capture path with an independently permitted request. Use known, reachable IP URL canaries for the direct checks so a DNS or certificate failure cannot count as a network block. The stopped and direct probe outcomes require independent isolation evidence. [Smokescreen response handling](https://github.com/stripe/smokescreen/blob/v1.0.1/pkg/smokescreen/smokescreen.go#L628)

| Additional acceptance case | Required evidence |
| --- | --- |
| Address and DNS enforcement | A synthetic resolver changes an approved name from a reachable public fixture to each blocked address class, including mixed A/AAAA and a CNAME. Compare DNS logs, the proxy's dial verdicts and the origin or tap; independently reach the blocked canary from a trusted control. Check unapproved names never cause DNS queries. Test direct UDP and TCP DNS, DoT, and direct connections over IPv4 and IPv6. |
| Bypass and unintended exposure | Remove or change proxy variables and try direct IP, unexpected authorities and ports, a second worker, host-only services, LAN and tailnet canaries, and direct guest-to-host vsock. Confirm a separately running control can reach each intended canary. Test inbound reachability and repeat with a failing relay and after teardown. |
| TLS and redirects | Allow a reachable approved HTTPS origin and reject its redirect to a separate, independently reachable unapproved origin. Test certificate failures with verification on. Use two HTTPS names on the same fixture address to characterize CONNECT through a shared socket. If strict origin policy is chosen, require the disallowed name to be blocked even inside an allowed tunnel. |
| Credential isolation | Give the host broker's parent and synthetic provider different credential canaries. Probe worker environment, filesystem and transport, proxy process access, origin headers and logs, and ensure none of the canaries arrive there. Check that requests with upstream-proxy or credential headers cannot change routing or cause credentials to be added. |
| Resource limits, broker loss and cleanup | Use a fixture that holds connections open and emits known byte counts. Exhaust each limit, kill the broker mid-transfer, cancel the job, and verify the boundary closes without a second route, leaked worker or socket, or accepted patch. Re-run the offline regression with the same Tart pin. |

## Run the public-research trial

Build `.#smokescreen` through Nix. Build `.#packages.aarch64-linux.worker-research-image` through the reviewed ARM64 builder and record the raw image's SHA-256. The research image is separate from the existing offline mock and Codex images. [Builder procedure](worker-image.md)

Set up a mode-`0600` policy owned by the operator. The `private_routes` list must include any privately routed, globally numbered prefixes on that Mac. The broker blocks all IPv6 in this profile. Its audit log can contain host interface addresses and belongs in a private directory.

```json
{
  "scope": "public-research",
  "allowed_hosts": ["github.com", "go.dev"],
  "private_routes": [],
  "limits": {"connections": 2, "bytes": 4194304, "bytes_per_second": 524288},
  "plan": {
    "documents": ["https://go.dev/", "https://go.dev/doc/modules/managing-dependencies"],
    "repositories": ["https://github.com/octocat/Hello-World.git", "https://github.com/octocat/Spoon-Knife.git"]
  }
}
```

Run the broker tests with the exact Nix executable, a reachable public IPv4 TCP/443 canary, and a public HTTPS DNS canary. The test DNS server gives changing addresses to the same approved name. The separate client fixture demonstrates the shared-IP limitation using two origins served by one TLS listener. Then run the Tart tests with the exact image and digest before running the public job.

```sh
BASECAMP_SMOKESCREEN="$smokescreen/bin/smokescreen" \
BASECAMP_PUBLIC_CANARY_IP=1.1.1.1 BASECAMP_PUBLIC_CANARY_HOST=go.dev \
  go test -race -count=1 -v ./internal/egress ./tests/egress

BASECAMP_RESEARCH_IMAGE="$research_image" BASECAMP_RESEARCH_SHA256="$research_sha256" \
BASECAMP_TART="$tart/bin/tart" go test -race -count=1 -v ./cmd/basecamp -run '^TestLiveResearchTransport$'

go build -o "$basecamp" ./cmd/basecamp
BASECAMP_RESEARCH_IMAGE="$research_image" BASECAMP_RESEARCH_SHA256="$research_sha256" \
BASECAMP_TART="$tart/bin/tart" BASECAMP_RESEARCH_CLI="$basecamp" \
BASECAMP_SMOKESCREEN="$smokescreen/bin/smokescreen" \
  go test -race -count=1 -v ./cmd/basecamp -run '^TestLivePublicResearch$'

PATH="$tart/bin:$PATH" "$basecamp" research -policy "$policy" -audit "$new_audit_log" \
  -smokescreen "$smokescreen/bin/smokescreen" -image "$research_image" -image-sha256 "$research_sha256" </dev/null

printf '%s  %s\n' "$research_sha256" "$research_image" | shasum -a 256 -c -
```

The transport test checks direct route denial at guest startup, reaches the synthetic proxy over vsock, checks the private socket directory, rejects the offline executor operation, and tests relay loss. The public-job suite runs with stdin closed. It exhausts a 1 KiB budget, stops the actual Smokescreen child after a permitted CONNECT, then retrieves a website, documentation, and two public Git repositories. It checks teardown, private JSONL audit records, charged bytes, and the configured pacing bound. All cases use the same reviewed research image and Tart version.

The command prints a bounded JSON report with document hashes and sizes and the cloned repository tips. The downloaded bytes and bare repositories stay inside the disposable worker. Git clones without a checkout and the job never runs downloaded code.

## Verification status

On 2026-12-02, the Nix-built Smokescreen executable matched the release archive and passed the host-side proxy tests. The controlled DNS tests observed a reachable public address followed by denied host loopback, private, link-local, tailnet-range, operator-denied, and IPv6 addresses for the same name. Unapproved names were rejected before DNS. The host resolver also produced a working CONNECT to `go.dev`. Two concurrent tunnels succeeded, the third returned `429`, and stopping the broker closed an established tunnel and prevented new ones. The tests passed canonical CONNECT handling, aggregate byte and rate limits, rejection of reads of a synthetic credential outside the broker sandbox, and the synthetic shared-IP example.

The full Go race suite, `go vet`, and both ARM64 guest binary cross-builds passed. The existing offline image passed a live synthetic Codex job in Tart with the expected patch and teardown. The owner built the separate research image using the trusted ARM64 builder. The 40 GiB raw disk had SHA-256 `1f34b38366a43469f0c973792a4bc9a7170a7b5cd4cd0ad27ee465186931720c`. The Tart 2.40.1 app verified against its signed, checksum-pinned archive.

The CLI preflight was rerun without an image. It returned no report, recorded a mode-0600 JSONL failure with zero charged bytes, and removed the broker's private directory. Smokescreen's unstructured metrics-disabled notice is kept out of the audit. The image-dependent tests skip until the reviewed image and its digest are supplied.

A disposable control boot used Tart 2.40.1, the Ethernet discard attachment, and the existing diagnostic image with the reviewed vsock canary. A host-initiated connection echoed the exact canary token. Guest-initiated connections to host CID 2 port 8080 returned `ECONNRESET` before and after the echo. The stop wait needed a separate cleanup command, which deleted the VM, verified that its private inventory was empty, and rechecked the original image's SHA-256. This establishes the direction check for that tuple and Tart pin. [Diagnostic probe](../tests/softnet/vsock-probe.c)

Both transport cases passed on the research image. The boot gate required loopback only, an unbound VirtIO network driver, and kernel denial of direct public IPv4, public IPv6, and tailnet TCP probes before allowing the guest relay to open. The host received the synthetic CONNECT over vsock, verified that the control socket was inside a mode-0700 directory, and observed EOF or reset for the offline executor operation after the client closed its write side. HTTP `407` and a separate induced relay failure each withheld the report and removed private worker state. The first wrong-operation probe timed out waiting for Tart to finish the still-open client write side. The corrected probe passed without changes to the guest image.

The unattended suite exhausted a 1 KiB traffic budget after a permitted CONNECT and, in a separate job, killed the actual Smokescreen child after its allow decision. Both cases returned failure with empty stdout, recorded a mode-0600 JSONL failure audit, and removed their worker and broker state. The 1 KiB job stayed within its configured byte limit.

The success case ran the Basecamp CLI with stdin closed and returned this report from the disposable worker.

| Input | Worker evidence |
| --- | --- |
| [Go website](https://go.dev/) | 63,611 bytes, SHA-256 `8a8e45ee3625220fd1be3efa78297871e037a1687187c1b4166d29ddbc95a446` |
| [Go dependency documentation](https://go.dev/doc/modules/managing-dependencies) | 55,134 bytes, SHA-256 `4b534657958c29ee45887fe17d28ed5c29b775e6dc928fe85949836557a22f3a` |
| [octocat/Hello-World](https://github.com/octocat/Hello-World) | Bare clone at `7fd1a60b01f91b314f59955a4e4d4e80d8edf11d` |
| [octocat/Spoon-Knife](https://github.com/octocat/Spoon-Knife) | Bare clone at `d0dd1f61b33d64e29d8bc1372a94ef6a2fee76a9` |

The success audit allowed only `go.dev` and `github.com` and charged 155,449 bytes against 4,194,304 bytes. The test checked the elapsed time against the 32,768 bytes/s cap, confirmed that the JSONL audit was mode `0600`, and verified removal of the disposable Tart inventory and broker directory. The downloaded materials were discarded with the VM. The source image's SHA-256 matched after the suite. The approved scope is anonymous public research using CONNECT destination and address checks. Checks for guest IP networking and stricter HTTPS origin or operation policy before considering private workloads remain open on the [roadmap](roadmap.md#deferred-security-work-and-credential-gates).
