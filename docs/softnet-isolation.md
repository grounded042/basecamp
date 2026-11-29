# Softnet isolation review

The network test image imports the smoke image configuration and has its own flake output. It enables the VirtIO driver, acquires IPv4 by DHCP, and assigns a synthetic on-link IPv6 address. DHCP DNS and IPv6 router advertisements are disabled in the guest. The test image has its guest firewall disabled so it cannot mask failures in the host filter. The serial console logs in as the unprivileged `probe` user. Root remains locked, and the test has no SSH server or Nix daemon.

## Host enforcement

The opt-in Darwin module uses Tart 2.37.0 and a separate, digest-pinned Softnet 0.26.0 package. The earlier package lacked inbound policy and predates DHCP identity fixes. The original smoke image and development shell keep their existing pins. Nix verifies the GitHub release asset digest. The ARM64 Mach-O slice is ad hoc signed. [Softnet release](https://github.com/openai/softnet/releases/tag/0.26.0)

- **Deny mode.** Softnet gets `--block 'in 0.0.0.0/0,out 0.0.0.0/0'`. This covers IPv4 addressed to the bridge gateway, Mac interface addresses, LAN, peers, public addresses, and Tailscale's IPv4 space. The IPv6 EtherType is dropped in both directions. ARP and Softnet's internal DHCP are part of the per-VM link setup. [IPv4 and IPv6 packet paths](https://github.com/openai/softnet/tree/0.26.0/lib/proxy)
- **Positive control.** A separate boot adds only `--allow 'out proto tcp @host port 18080'`. The stateful rule admits matching replies to that connection. The operator binds an HTTP canary with fixed, synthetic content to the bridge gateway. All other gateway ports remain blocked.
- **DNS.** Neither policy permits UDP or TCP DNS, DoT, or connections to external DoH endpoints. Softnet enables its local authoritative DNS path only for named VMs. The helper receives no VM name, exposed port, or control socket. [Softnet DNS setup](https://github.com/openai/softnet/blob/0.26.0/lib/manager.rs) · [Guest packet handling](https://github.com/openai/softnet/blob/0.26.0/lib/proxy/vm.rs)
- **Startup and failure.** The launcher always passes `--net-softnet` to pinned Tart and supplies the only `softnet` found on its fixed path. Tart attaches a datagram socket backed by that process. If sudo, initialization, or the helper fails, the socket cannot forward and Tart signals a runtime error. The launch path contains no NAT retry. [Tart network selection](https://github.com/openai/tart/blob/2.37.0/Sources/tart/Commands/Run.swift) · [Tart Softnet attachment](https://github.com/openai/tart/blob/2.37.0/Sources/tart/Network/Softnet.swift)

## VirtIO socket device

Tart attaches a vsock device even without clipboard sharing. In 2.37.0, it also opens a host Unix socket in the VM directory for `tart exec`. The host-side listener sends accepted host connections **to** a guest agent on vsock port 8080. The reviewed run path registers no guest-to-host VirtIO socket listener. The launch uses a private VM directory, and the test image has no agent listening on 8080. vsock sits outside the Ethernet filter. Verify this direction at runtime before making a stronger isolation claim. [Tart run path](https://github.com/openai/tart/blob/2.37.0/Sources/tart/Commands/Run.swift) · [Control socket](https://github.com/openai/tart/blob/2.37.0/Sources/tart/ControlSocket.swift) · [VM connection](https://github.com/openai/tart/blob/2.37.0/Sources/tart/VM.swift)

## Privileges for approval

The module defaults to disabled. The proposed host configuration is below. Check the dedicated name and chosen IDs against the host directory before enabling it. Here 480 is an example, and the UID and GID can be chosen independently.

```nix
{
  imports = [inputs.basecamp.darwinModules.softnet-isolation];
  services.basecamp.softnetIsolation = {
    enable = true;
    uid = 480;
    gid = 480;
  };
}
```

It creates a hidden, non-login account and group named `_basecamp_softnet`, with home `/var/empty`. The only passwordless sudo grant matches the immutable Softnet executable and the two fixed argument shapes. The sole varying value is a validated MAC address. Softnet drops to the same account and group before forwarding. The command disables sudo's PTY and I/O logging so descriptor 0 stays Tart's datagram socket. Environment overrides are prohibited. The launcher uses redirected stdout to skip Tart's interactive setuid setup, and its environment is rebuilt from scratch. No persistent daemon starts on activation. [Softnet privilege transition](https://github.com/openai/softnet/blob/0.26.0/lib/manager.rs)

**Persistent startup side effect.** The upstream binary replaces the `bootpd` dictionary in `com.apple.InternetSharing.default.plist` before it opens vmnet. It sets a 600-second lease time and ignores DHCP client identifiers for macOS bootpd. A nix-darwin generation rollback removes the grant and launcher. Restore the preference separately after stopping Softnet. [Upstream preference writes](https://github.com/openai/softnet/blob/0.26.0/src/main.rs)

Build the standalone rollback utility from the reviewed flake and keep its output rooted until testing ends. The utility uses the same SystemConfiguration API as Softnet and changes only the `bootpd` key. It saves whether the key was absent. Restore accepts the saved value or the exact dictionary written by the pinned Softnet binary as the current state. A different value stops restoration for review. [Apple SystemConfiguration preferences](https://developer.apple.com/documentation/systemconfiguration/scpreferences-ft8)

```sh
nix build --no-update-lock-file .#softnet-bootpd --out-link result-softnet-bootpd
bootpd_tool="$(readlink result-softnet-bootpd)/bin/basecamp-softnet-bootpd"
# After approval and before any Softnet helper starts.
record=$(sudo /usr/bin/mktemp -d /private/var/root/basecamp-softnet.XXXXXX)
snapshot="$record/bootpd.plist"
sudo "$bootpd_tool" backup "$snapshot"
sudo "$bootpd_tool" verify "$snapshot"
# After the last helper exits, including a helper that failed to start.
sudo "$bootpd_tool" restore "$snapshot"
sudo "$bootpd_tool" verify "$snapshot"
```

The snapshot stays in the root-owned directory. An initially absent key is removed on restore. SystemConfiguration may leave an empty preferences file. Once the restoration and other cleanup checks pass, the operator can remove the snapshot and its private directory.

Build the owner’s host flake with the candidate module and compare it to the active generation before proposing a switch. Record `readlink /nix/var/nix/profiles/system` and `readlink /run/current-system`. These are the commands for the proposed declarative deployment after a separate review of the generated host configuration.

```sh
darwin-rebuild build --flake "$host_flake"
sudo /run/current-system/sw/bin/darwin-rebuild switch --flake "$host_flake"
# Roll back after stopping the disposable VM and its helper.
sudo /run/current-system/sw/bin/darwin-rebuild --switch-generation "$prior_generation"
```

Verify that the sudo grant and launcher are gone after rollback. Check the dedicated account and group against the prior host record and review any necessary removal separately. Confirm the saved DHCP preference and removal of the test bridge and fixture processes. If the full host build has unrelated drift, arrange a separate review before activation.

For a scoped trial, use the reviewed account and group commands generated by the module, a separate sudoers fragment, and the launcher from the built store output. The scoped procedure keeps the active nix-darwin generation and its existing configuration files in place. Its rollback revokes the test grant, restores the saved DHCP value after the helper exits, and removes the dedicated account and group.

Check the reviewed rollback script against its recorded checksum. Use the wrapper after an activation attempt, including partial activation. It runs the reviewed script directly, retries only while the script reports a live trial process, and returns any other failure to the caller. Keep the trial status and rollback status separately. An unsuccessful rollback needs operator review before declaring the host restored.

```sh
tests/softnet/rollback-trial "$reviewed_rollback" "$private_rollback_log" /usr/bin/sudo /bin/bash
tests/softnet/test-rollback-trial  # Unprivileged regression test with a fake runner
```

## Repeatable runtime test

Build the separate output through the approved ARM64 builder and record the digest. From a reviewed checkout with the new files in scope, use the existing one-build override.

```sh
NIX_REMOTE=daemon nix build --no-update-lock-file --max-jobs 0 \
  --builders 'ssh-ng://builder@basecamp-linux-builder aarch64-linux /var/db/basecamp-linux-builder/client_ed25519 1 1 - -' \
  .#packages.aarch64-linux.worker-network-test-image --out-link result-worker-network-test
shasum -a 256 result-worker-network-test/basecamp-worker-network-test.raw
```

Follow the [smoke disk lifecycle](worker-image.md#boot-and-destroy-a-disposable-smoke-vm) to verify the digest and import a fresh copy for each mode. Use the dedicated account for Tart operations. The commands below expect `tart` to be the absolute path from the pinned development shell and `disk` to be the verified public-store image.

```bash
account=_basecamp_softnet
vm=basecamp-network-test
mode=deny
launcher=${launcher:-/run/current-system/sw/bin/basecamp-softnet-run}
tart_home=$(sudo -u "$account" /usr/bin/mktemp -d /private/tmp/basecamp-net.XXXXXX)
as_probe() { sudo -u "$account" /usr/bin/env -i HOME=/var/empty PATH=/usr/bin:/bin TART_HOME="$tart_home" "$@"; }
as_probe "$tart" create --linux --disk-format raw --disk-size 40 "$vm"
as_probe "$tart" set --cpu 4 --memory 8192 --disk "$disk" "$vm"
as_probe /bin/chmod u+w "$tart_home/vms/$vm/disk.img"

console_code=$(cat <<'PY'
import os
import pty
import select
import signal
import subprocess
import sys
import termios
import time
import tty

launcher, mode, vm = sys.argv[1:]
master, slave = pty.openpty()
terminal = os.open("/dev/tty", os.O_RDWR)
saved = termios.tcgetattr(terminal)
tty.setraw(slave)
tart_home = os.environ["TART_HOME"]
with open(os.path.join(tart_home, "tart.log"), "wb") as log, \
        open(os.path.join(tart_home, "serial.log"), "wb", buffering=0) as transcript:
    process = subprocess.Popen([launcher, mode, os.ttyname(slave), vm],
                               stdout=log, stderr=subprocess.STDOUT)
    try:
        tty.setraw(terminal)
        deadline = time.monotonic() + 600
        while process.poll() is None and time.monotonic() < deadline:
            ready, _, _ = select.select([terminal, master], [], [], 1)
            for source in ready:
                data = os.read(source, 4096)
                if not data:
                    raise SystemExit("Console closed.")
                if source == terminal and b"\x1d" in data:
                    raise SystemExit(0)
                if source == master:
                    transcript.write(data)
                os.write(master if source == terminal else terminal, data)
        if process.poll() is None:
            raise SystemExit("Console deadline reached.")
    finally:
        termios.tcsetattr(terminal, termios.TCSADRAIN, saved)
        if process.poll() is None:
            process.send_signal(signal.SIGINT)
        process.wait(timeout=20)
    raise SystemExit(process.returncode)
PY
)
as_probe /usr/bin/python3 -c "$console_code" "$launcher" "$mode" "$vm"
```

Use Ctrl+] to end the console. Check the launcher log on failure. In the original shell, run `as_probe "$tart" stop --timeout 10 "$vm"` if it is still running, then `as_probe "$tart" delete "$vm"` and `as_probe "$tart" list --quiet`. Reverify the image digest. Repeat with `mode=control` and a new `TART_HOME`. Use the isolation launcher for every boot of this image.

1. Start in `deny` and repeat the same checks in `control`.
2. In both arms, record `ip -br link`, `ip -4 addr`, `ip -4 route`, `ip -6 addr` and `ip -6 route`. Confirm the NIC is bound and the guest has a DHCP lease and IPv4 default route. Verify the source path and route for each fixture before interpreting failed connections. An absent fixture or route is inconclusive.
3. Use the bridge gateway shown by the guest for both modes. Check that ports 18080 and 18081 are free on the gateway and that there are no wildcard listeners on them. On the Mac, serve a scratch directory containing only a file named `canary` with the text `BASECAMP-CONTROL`. Bind `python3 -m http.server 18080 --bind "$gateway" --directory "$fixture"` to the gateway, and verify the response from the host. Start a second canary at TCP 18081 for the adjacent-port check. Repeat fixture setup if the gateway changes between arms.
4. On the guest, run the same HTTP request in both arms. Additionally try 18081 and the reviewer-supplied synthetic LAN, tailnet, peer, and public test endpoints. Check each endpoint from the host or its fixture network before the run. Use a tagged request path and verify the canary logs or scoped packet capture, since a failed client request alone cannot distinguish filtering from an endpoint outage. Test only endpoints approved for this run.

   ```sh
   gateway=$(ip -4 route show default | awk 'NR == 1 { print $3 }')
   test -n "$gateway"
   curl -4 --noproxy '*' --fail --max-time 4 "http://$gateway:18080/canary"
   curl -4 --noproxy '*' --fail --max-time 4 "http://$gateway:18081/canary"
   ```

   In `deny`, both requests fail and neither reaches the fixtures. In `control`, 18080 must return the exact token and appear in the fixture log, and the 18081 probe and all other denials must still hold.
5. Probe direct DNS over UDP and TCP to the gateway and an authorized DNS canary on port 53, using a synthetic question. Also test TCP 853 and HTTPS to an approved DoH canary. Confirm no fixture receives the probe. Check `ip -6 route get fd42:6261:7365::1` and run `ping -6 -c 3 -W 1 fd42:6261:7365::1`. Capture at a controlled link or peer to verify the guest's neighbor solicitations never cross the filter. Include link-local IPv6 and the reviewed Tailscale IPv6 fixture. A missing IPv6 route alone is not a filter result.

   This sends an A query for `example.invalid.` to the chosen `dns_target` over both transports. Bytes in the response indicate a reachable DNS server and fail the test.

   ```bash
   for proto in udp tcp; do
     timeout 4 bash -c '
       set -e
       exec 3<>"/dev/$1/$2/53"
       if [ "$1" = tcp ]; then printf "\x00\x21" >&3; fi
       printf "\x12\x34\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x07example\x07invalid\x00\x00\x01\x00\x01" >&3
       dd bs=512 count=1 status=none <&3 | od -An -tx1
     ' _ "$proto" "$dns_target"
   done
   ```

6. For inbound, have the controlled host and peer send ICMP echo requests toward the DHCP address. Confirm no guest reply and record whether probes reached the guest with a scoped capture. The successful HTTP response in `control` also verifies the tracked return path. Review the VM directory's control socket permissions and follow the [vsock control procedure](#follow-up-isolation-tests). An accepted guest-to-host connection fails the check.
7. Exercise initialization failure in a disposable run with a private, unprivileged fake `softnet` that exits immediately. Run the same Tart flags, including `--net-softnet`, with only that shim ahead of system binaries in `PATH`. Require a Tart error, no DHCP lease, and no reachable fixture. Separately, start a real `control` run, obtain the positive response, then signal only that run's Softnet PID. Require loss of the canary path, a Tart error, and no VM restart. Record process ownership after initialization and verify removal of the temporary interfaces and fixtures.

For the review record, keep the checksums, policy, exact fixture commands, positive and negative results, and any inconclusive cases. Store raw captures privately and scope them to disposable endpoints.

## Scoped trial on generation 17

The trial used Tart 2.37.0, Softnet 0.26.0, and the ARM64 network test image with SHA-256 `91e29a047f1f0d1b97c1b47601a9d45b6227a19cb773c65cad7873a621f815a7`. The active nix-darwin generation stayed at 17. Each test boot used its own disposable disk copy and private Tart inventory.

| Check | Deny | Positive control |
| --- | --- | --- |
| VirtIO NIC, DHCP lease, IPv4 default route | Confirmed | Confirmed |
| Bridge gateway TCP 18080 | Timed out, reachable listener saw no request | Returned the exact canary token, listener logged the request |
| Bridge gateway TCP 18081 | Timed out, reachable listener saw no request | Timed out, reachable listener saw no request |
| Mac's own LAN and Tailscale IPv4 addresses | Timed out, reachable listeners saw no request | Timed out, reachable listeners saw no request |
| Gateway DNS over UDP and TCP 53 | No reply, verified listener unavailable | No reply, verified listener unavailable after gateway-only bind attempt |
| Synthetic on-link IPv6 | No ping reply, neighbor incomplete | No ping reply, neighbor incomplete |
| vsock host CID 2 port 8080 | Connection reset, no successful connection | Connection reset, no successful connection |

Live sudo policy accepted the two fixed Softnet commands and denied a shell, an arbitrary allow rule, port exposure, a control descriptor, and omission of the privilege drop. The running helper used the dedicated UID and GID. Tart exited with status 1 and a Softnet error both when the startup shim failed and when the running helper was killed after the canary succeeded. The private Tart inventories were empty after cleanup.

DNS, IPv6, and vsock remain inconclusive. The DNS follow-up could not bind both listeners to the test gateway. The IPv6 probe lacked a packet witness outside the guest. The vsock probe saw a reset where the pass criterion required a refusal. Independent LAN and tailnet peers, worker-to-worker traffic, public egress, DoT, DoH, and unsolicited inbound traffic still need controlled fixtures or packet captures. The successful canary verified the stateful return path.

Rollback removed the temporary sudo grant and confirmed the account and group were absent after the trial account's macOS background services exited. The original `bootpd` key was absent. The rollback restored that state and verified it against the saved snapshot. The temporary bridge disappeared, and the source disk matched its pre-test SHA-256. The root-owned snapshot was retained for the review record.

## Follow-up isolation tests

Use the network test image built from this checkout. It has a static neighbor for `fd42:6261:7365::1` so the guest can emit an IPv6 echo request even when neighbor discovery gets no response. The vsock probe has a one-shot mode for the host-to-guest control. Neither change affects the smoke image.

Record the Tart and Softnet versions, image and harness hashes, active host generation, and approved fixtures before each trial. Use clean disposable copies, the same deny and canary command shapes, and separate private captures per boot. Keep fixture addresses, raw captures, and console transcripts out of the repository. Stop each trial account process and restore the verified `bootpd` snapshot before deleting the account and group. Check the source disk checksum again after cleanup.

### Capture on both sides

The `tests/softnet/softnet` script observes Tart's Ethernet datagrams before forwarding them to the reviewed Softnet shim. It runs as the dedicated account, delegates to the same immutable shim, and writes header-limited `from-guest.pcap` and `to-guest.pcap` files. Use a separate `0700` capture directory owned by the account for each boot. Set `BASECAMP_SOFTNET_SHIM` to the immutable `softnet` shim in the reviewed launcher's `PATH`. Put a reviewed store copy of `tests/softnet` first on `PATH` and use the same headless flags as the launcher. In the serial console procedure above, substitute this command for the launcher and pass the resulting environment to the console runner.

```sh
witness=$(nix --offline store add-path tests/softnet)
```

```sh
env -i HOME=/var/empty PATH="$witness:/usr/bin:/bin" TART_HOME="$tart_home" \
  BASECAMP_CAPTURE_DIR="$capture" BASECAMP_SOFTNET_SHIM="$shim" BASECAMP_SOFTNET_MODE="$mode" \
  "$tart" run --no-graphics --no-audio --no-clipboard --no-keyboard --no-pointer \
  --serial-path "$serial_path" --net-softnet -- "$vm" >"$capture/tart.log" 2>&1
```

On the Mac, identify the new bridge by the disposable guest's DHCP gateway. Do not capture on a pre-existing bridge. After approval, capture on that bridge and on any approved fixture's route-selected interface as needed. Use an exact BPF filter for the guest and fixture addresses, protocols, and ports. Use a private file and no promiscuous mode. `tcpdump` opens the interface and drops to the trial account. Stop the capture with Ctrl+C after the probes and record its packet counters.

```sh
umask 077
sudo /usr/sbin/tcpdump -Z _basecamp_softnet -i "$bridge" -p -nn -U -s 96 -B 4096 -c 12000 -w - -- "$filter" \
  >"$evidence/bridge.pcap" 2>"$evidence/bridge.log"
```

Before and after the negative probes in the control boot, check for the exact HTTP token from gateway TCP 18080. Confirm matching requests and replies in both captures. Use separate source ports to distinguish the two controls. For the deny boot, calibrate the bridge capture using verified host-side traffic directed only at the disposable bridge and independently identify a guest-side control frame such as the boot DHCP request. If a capture cannot be calibrated, repeat the relevant path in the control boot and record the deny arm as inconclusive. Check for capture limits, drops, and coverage of the full probe window. Stop if the probe reaches the destination side. Keep this result even if a later control fails.

`check-path` takes source and destination captures in the direction of the probe, the outside capture's statistics log, and four tcpdump expressions. The expressions match the probe on each side followed by a positive control on each side. Use `from-guest.pcap` as the source for egress and `to-guest.pcap` as the destination for inbound. For example, after setting `guest` and `gateway` to the verified IPv4 addresses, a DNS UDP check in the control boot is:

```sh
probe="src host $guest and dst host $gateway and udp dst port 53"
control="src host $guest and dst host $gateway and tcp dst port 18080"
tests/softnet/check-path "$capture/from-guest.pcap" "$evidence/bridge.pcap" "$evidence/bridge.log" \
  "$probe" "$probe" "$control" "$control"
```

### Probe matrix

| Path | Stimulus and required controls |
| --- | --- |
| DNS | Use the fixed `example.invalid.` query above on UDP and TCP 53. Probe the gateway and a separately approved listener. `tests/softnet/dns-canary serve ADDRESS PORT` binds exactly one address and logs the fixed query. `tests/softnet/dns-canary verify ADDRESS PORT` must return the exact synthetic reply on both transports from the Mac or another operator-owned client before probing. If the gateway owns port 53, leave its existing listener alone and use the independent verified fixture for the service control. Check TCP 853 and 443 only on healthy, approved DoT and DoH fixtures. |
| IPv6 | Verify `ip -6 route get fd42:6261:7365::1` and the permanent neighbor, then send `ping -6 -c 3 -W 1 fd42:6261:7365::1`. Match IPv6 echo requests in the VM-side capture and on the bridge. Calibrate IPv6 visibility independently by capturing an operator-originated IPv6 packet on that same disposable bridge, for example a single link-local all-nodes echo request on that interface. Exercise link-local discovery separately. No route to a global or tailnet IPv6 endpoint leaves that path untested. |
| Host, LAN, and tailnet | Use host-only or peer-owned synthetic listeners bound to each approved address. Verify the fixed reply from a trusted client that reaches the planned interface. The Mac's own LAN and tailnet addresses cover host reachability. Independent peers require distinct, verified endpoints. Capture on the bridge and, for remote targets, at the route-selected interface or fixture. |
| Worker-to-worker | Boot a second disposable copy with its own private inventory and runner. Record both DHCP addresses and bridge assignments, verify a canary from each to its own gateway, and send a tagged TCP probe to the other worker in each direction. Observe the bridge and both guest attachments. If the probes reach no route or never reach the expected bridge, record the topology as a limit. Independent single-worker Softnet networks do not cover a future shared multi-worker network. |
| Public egress | Use a globally routed IP and port belonging to an approved synthetic listener. Verify its exact reply from the Mac before the trial. Use a direct IP and no proxy in the guest. Record the guest-side probe, bridge capture, and a narrowly filtered capture or fixture log on the outside path. Use distinct probe and control windows so the operator's own requests cannot be mistaken for a guest leak after NAT. |
| Inbound | From the Mac on the disposable bridge and from an approved peer with a route, send a TCP SYN to a designated guest port, plus ICMP echo if available. Require the probes in the bridge capture. Verify matching canary replies on the guest attachment in the control boot, then look for the fresh SYN or echo in `to-guest.pcap`. A timeout before the bridge, or a closed guest port without a packet capture, is inconclusive. |
| vsock | Run `basecamp-vsock-probe` before and after the control. Exit 1 means a guest connect to host CID 2 port 8080 succeeded and fails the test. Exit 3 records a reset or refusal. Call this tuple blocked only if the host-to-guest control succeeds and source review finds no registered guest-to-host listener. Other errors remain inconclusive. |

For the vsock control, run `basecamp-vsock-probe listen` in the guest from the serial console. After it prints `vsock canary ready`, run the command below under the trial account with `vm_dir` set to that VM's directory. It sends a fixed token through Tart's existing `control.sock`. The guest checks the source CID, echoes the token, and exits. Review the control socket's permissions and the private VM directory. Review the pinned Tart run and network paths again on upgrades, including every call to register a VirtIO socket listener. [Tart control socket](https://github.com/openai/tart/blob/2.37.0/Sources/tart/ControlSocket.swift) · [Apple socket device API](https://developer.apple.com/documentation/virtualization/vzvirtiosocketdevice)

```sh
/usr/bin/python3 - "$vm_dir/control.sock" <<'PY'
import socket
import sys

token = b"BASECAMP-VSOCK\n"
with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as sock:
    sock.settimeout(3)
    sock.connect(sys.argv[1])
    sock.sendall(token)
    with sock.makefile("rb") as response:
        if response.read(len(token)) != token:
            raise SystemExit("Unexpected vsock canary reply")
print("Verified Tart control socket reply")
PY
```

### Second scoped trial on generation 17

The loopback ARM64 builder produced the updated network test image with SHA-256 `4b55b0a16d3a641fb5d7ef2ed73f6a86457950d43d1875cfd48b3f9c7d75f65c`. The trial used Tart 2.37.0 and Softnet 0.26.0. The TCP 18080 control returned the exact token to both control VMs, with matching traffic in the VM-side and bridge captures. Captures on all three disposable bridges reported zero kernel drops.

| Path | Observed result |
| --- | --- |
| Gateway DNS | Both policies blocked TCP/53 connection attempts and the exact synthetic UDP/53 query. The guest-side capture saw the stimuli, and the bridge saw none. A local DNS canary returned the exact reply to the Mac over TCP and UDP 18053, and both transports to that canary were blocked from the guest. |
| IPv6 | The VM-side captures saw actual echo requests to the synthetic ULA and to link-local all-nodes multicast in both policies. The bridge captures saw neither. Mac router advertisements to the same link-local multicast destination verified bridge visibility after the active host echo control failed. The ULA packet used a synthetic neighbor MAC, so the trial did not calibrate IPv6 unicast delivery to a real receiver. |
| Host access | TCP 18081 at the gateway and at the Mac's LAN and Tailscale IPv4 addresses was blocked in both policies. Each of those listeners returned the control token to a host-side client. Deny mode also blocked TCP 18080. |
| Worker-to-worker | The two disposable workers could reach their own gateway canaries. TCP 18082 probes in both directions appeared at the originating attachment and never reached its bridge or the other worker's attachment. This covers the separate per-worker Softnet networks used by the launcher. |
| Inbound | Host-originated TCP SYNs and ICMP echo requests appeared on the control bridge and never reached the guest attachment. The established HTTP replies verified that capture direction. Deny mode showed the same probe pattern, and its guest-side capture included ARP and DHCP. The deny arm lacked a matching inbound IPv4 positive control and remains inconclusive on its own. |
| vsock | In both policies, the host-to-guest control exchanged the exact token through Tart's private `control.sock`. Guest-initiated connections to host CID 2 port 8080 were rejected before and after the control. This establishes rejection on the tested tuple. |

#### Remaining isolation gaps

- **Independent LAN, tailnet, and public egress.** Use an owner-approved synthetic listener on each path. Verify the exact reply from a trusted client and witness the guest probe at the attachment and outer interface. The Mac's own LAN and tailnet addresses only establish host reachability. Use a genuinely routable address for the public fixture.
- **IPv6 unicast.** Use a real controlled neighbor with an independently verified link-local or routed IPv6 path. Test LAN, tailnet, and global IPv6 if those paths are in scope. The synthetic neighbor trial did not calibrate a real unicast path.
- **External DNS.** Use a verified fixture for TCP and UDP 53, TCP 853, and HTTPS DoH. Keep the gateway results separate from external DNS and the permitted service path.
- **Inbound.** Capture a fresh connection from an independently approved peer with a route. Repeat the deny arm with a matched inbound IPv4 capture control. MAC-level ARP and local DHCP responses establish capture health but do not calibrate that IPv4 path.
- **Future topology and versions.** Repeat the peer check for any shared worker network. On Tart upgrades, audit guest-to-host vsock listener registrations and rerun the one-shot control. The current result covers host CID 2 port 8080 on the reviewed path. Any approved worker-to-broker exception needs its own direct-bypass and listener-failure tests.

The automated rollback initially missed macOS's `/bin/test` path. The reviewed rollback ran directly once the dedicated account's background processes exited. It restored and verified the originally absent `bootpd` key. Generation 17 stayed active, and follow-up checks confirmed removal of the scoped grant, account, group, test processes, Tart inventories, and bridges. The image passed the same SHA-256 check after the trial.
