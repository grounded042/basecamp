# Policy-controlled worker egress

Basecamp's existing jobs run offline. The proposed trial adds one anonymous HTTPS proxy to a separate disposable worker profile. The owner would select destinations once in private standing project policy. Tools such as `curl`, Git over HTTPS, and Go's module client would use the same proxy. GitHub publishing and model inference would continue through their existing host-side paths with separate credentials.

## Proxy and transport review

| Option | Assessment |
| --- | --- |
| Stripe Smokescreen | First candidate for a CONNECT-only trial. The stable v1.0.1 release offers enforcing hostname ACLs, resolved-address rules, a host self-connection guard, and bounded CONNECT concurrency. Review and pin the release and its provenance before adoption. Independently constrain methods, ports, and total job bytes if the chosen proxy configuration cannot enforce them. [Release](https://github.com/stripe/smokescreen/releases/tag/v1.0.1) · [Pinned proxy source](https://github.com/stripe/smokescreen/blob/v1.0.1/pkg/smokescreen/smokescreen.go) |
| Tinyproxy | Smaller forward proxy with hostname filtering and CONNECT port constraints. Its documented configuration leaves resolved-address controls to a separate trusted network filter. [Configuration reference](https://github.com/tinyproxy/tinyproxy/blob/master/docs/man5/tinyproxy.conf.txt.in) |
| Squid | Supports destination, port, and method ACLs. Its SSL Bump mode is an option if the owner requires enforcement of HTTPS request origins and methods. It adds a TLS inspection boundary, a disposable guest CA, and upstream certificate validation that must be tested. [ACL reference](https://www.squid-cache.org/Doc/config/acl/) · [TLS inspection reference](https://www.squid-cache.org/Doc/config/ssl_bump/) |
| Envoy | Supports dynamic forward proxying. Envoy's guidance calls for a separate network firewall and default-deny RBAC against private-address access. Its configuration and isolation footprint are larger for this trial. [Security guidance](https://www.envoyproxy.io/docs/envoy/latest/configuration/http/http_filters/dynamic_forward_proxy_filter) |

Tart 2.40.1's private Unix control socket opens host-initiated streams to guest vsock port 8080. A separate stream operation could carry a worker's loopback proxy connection back over such a stream. This keeps guest Ethernet on the existing discard attachment and avoids adding a guest-initiated host listener, guest IP, or Softnet privileges. A fresh trial must verify that the bridge is reachable from the executor's command sandbox and that disabling or closing it cannot expose another service. The offline profile keeps the existing control operations. [Pinned Tart control socket](https://github.com/openai/tart/blob/2.40.1/Sources/tart/ControlSocket.swift) · [Existing executor boundary](codex-job.md#isolation-and-failure-handling)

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
- Refuse job startup if policy, proxy, or relay startup fails. If the broker dies, close active streams, stop the job and suppress its patch. Enforce job cancellation, time, and byte bounds at the trusted boundary. Verify worker, proxy, and socket cleanup in each case. Keep the existing discard attachment even during failures.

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

The client probes and proxy review are the first slice. Approve the proxy dependency and hostname policy semantics before implementing the Tart trial. Keep real workloads offline until the exact trial image and pins pass the runtime checks above.
