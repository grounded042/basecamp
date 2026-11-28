# Building the ARM64 smoke image

The smoke image exercises Tart boot and device enumeration. It has a locked root account, no SSH service, and no Nix daemon. A separate Nix-enabled worker will need a registered Nix store and its own configuration. The trusted builder is a local development VM and uses the host's VZ NAT network and a dedicated SSH identity.

## Seed the trusted builder

The custom builder guest has a different closure from the stock cached VZ guest. On an existing trusted ARM64 Linux builder, build the guest closure from the same Basecamp revision and lockfile that the Mac will use.

```sh
nix build --no-update-lock-file .#packages.aarch64-linux.linux-builder-guest --out-link result-linux-builder
```

Make that closure available to the Mac through an approved build machine or signed binary cache. The local procedure below covers a Mac with no Linux build route.

The live installer is a cold-start path. For another Mac, use the same reviewed Basecamp files and `flake.lock`, evaluate the `linux-builder-guest` output path, and reuse that closure through an approved signed cache. Verify that the imported path matches the evaluated target before building the host configuration. Generate the persistent builder's SSH identity separately on each Mac. The one-time key used for the scratch import is specific to that run.

## Proposed local bootstrap

For approval before execution. Use a temporary Tart VM booted from the official ARM64 NixOS minimal installer. The stock cached `linux-builder-vz` guest ships its SSH host private key in public source. Making that guest suitable would require replacing its SSH identity before any connection. The installer procedure uses the local Tart window and keeps SSH disabled from boot. [Upstream builder profile](https://github.com/NixOS/nixpkgs/blob/d5cc6833999746cffdfe0598f7bc801a57b887a9/nixos/modules/profiles/nix-builder.nix) · [Tart disk and share interface](https://github.com/openai/tart/blob/2.37.0/Sources/tart/Commands/Run.swift)

The installer is NixOS `26.05.15197.5b31ff946309`, built from `5b31ff946309736077f0c4ee23bb85d0a0a1c181` by Hydra evaluation `1831874`. The official download channel redirects to this release. The SHA-256 below comes from the release index, and the ISO must match it before boot. The Basecamp build uses its own locked Nixpkgs input. [Official download](https://nixos.org/download/#nixos-iso) · [Pinned release and checksum](https://releases.nixos.org/nixos/26.05/nixos-26.05.15197.5b31ff946309)

This one-shot trusted guest uses default Tart NAT to fetch public Nix inputs. The two VirtIOFS shares are confined to a read-only snapshot of the reviewed Nix files and an initially empty writable cache directory. Approve those shares and the NAT connection for this guest. The procedure requires a local Tart VM window and enough memory for the live installer's tmpfs store.

### On the Mac, from the reviewed Basecamp checkout in Bash

```bash
set -euo pipefail
umask 077
repo=$PWD
scratch=$(mktemp -d /private/tmp/basecamp-bootstrap.XXXXXX)
printf 'Bootstrap scratch directory: %s\n' "$scratch"
export TART_HOME="$scratch/tart"
vm=basecamp-builder-bootstrap
mkdir -p "$scratch/in/source/nix" "$scratch/out"
for file in flake.nix flake.lock nix/darwin-linux-builder.nix \
  nix/linux-builder-vm.nix nix/worker-smoke.nix; do
  install -m 0644 "$file" "$scratch/in/source/$file"
done
awk '/^### In the installer.s local console/ { inGuest=1 }
  inGuest && /^```bash$/ { inScript=1; next }
  inScript && /^```$/ { exit }
  inScript { print }' docs/worker-image.md > "$scratch/in/bootstrap.sh"
test -s "$scratch/in/bootstrap.sh"
bash -n "$scratch/in/bootstrap.sh"

seed_flake="path:$scratch/in/source"
seed_target="$seed_flake#packages.aarch64-linux.linux-builder-guest"
nix eval --no-update-lock-file --raw "$seed_target.outPath" > "$scratch/in/expected"

release=26.05.15197.5b31ff946309
iso_url="https://releases.nixos.org/nixos/26.05/nixos-$release/nixos-minimal-$release-aarch64-linux.iso"
iso_sha256=70dd03b052667b32d8678e53771e9446250935d988ee611944c7fc1448ec1e1f
curl --proto '=https' --fail --show-error --silent --max-time 900 \
  --output "$scratch/installer.iso" "$iso_url"
printf '%s  %s\n' "$iso_sha256" "$scratch/installer.iso" | shasum -a 256 -c -

seed_tart() { nix develop --no-update-lock-file "$seed_flake" --command tart "$@"; }
seed_tart create --linux --disk-format raw --disk-size 2 "$vm"
seed_tart set "$vm" --cpu 4 --memory 16384
seed_tart run --no-audio --no-clipboard --root-disk-opts=ro \
  --disk="$scratch/installer.iso:ro" \
  --dir="seed-in:$scratch/in:ro,tag=basecamp-in" \
  --dir="seed-out:$scratch/out:tag=basecamp-out" "$vm"
```

At the installer's GRUB menu press `e` and append the following to the `linux` line. Boot the edited entry with Ctrl+X. This disables the default TCP service and the automatically generated SSH sockets. [NixOS boot parameter editing](https://nixos.org/manual/nixos/stable/#sec-boot-problems) · [systemd SSH generator](https://www.freedesktop.org/software/systemd/man/latest/systemd-ssh-generator.html)

```text
systemd.mask=sshd.service systemd.mask=sshd.socket systemd.ssh_auto=no
```

### In the installer's local console

After approval for guest root, run `sudo -i` inside the temporary installer and enter the commands below. Copying the script to guest `/run` lets it unmount the input share before shutdown. The script prints the public signing key's fingerprint and exports the public key to the cache directory. The private key stays in guest `/run`.

```sh
modprobe virtiofs && mkdir -p /mnt/basecamp-in &&
  mount -t virtiofs -o ro,nodev,nosuid,noexec basecamp-in /mnt/basecamp-in &&
  cp /mnt/basecamp-in/seed-in/bootstrap.sh /run/basecamp-bootstrap.sh &&
  bash /run/basecamp-bootstrap.sh
```

The staged script contains the following commands.

```bash
set -euo pipefail
trap 'printf "Bootstrap stopped at script line %s.\n" "$LINENO" >&2' ERR
umask 077
test "$(uname -m)" = aarch64
test "$(findmnt -n -o SOURCE --mountpoint /mnt/basecamp-in)" = basecamp-in
mkdir -p /mnt/basecamp-out
if ! mountpoint -q /mnt/basecamp-out; then
  mount -t virtiofs -o rw,nodev,nosuid,noexec basecamp-out /mnt/basecamp-out
fi
test "$(findmnt -n -o SOURCE --mountpoint /mnt/basecamp-out)" = basecamp-out
input=/mnt/basecamp-in/seed-in
output=/mnt/basecamp-out/seed-out
test -r "$input/expected"
test -d "$output"

ssh_disabled=true
{
  printf 'Booted systemd flags:\n'
  tr ' ' '\n' < /proc/cmdline | sed -n '/^systemd\./p'
  for option in systemd.mask=sshd.service systemd.mask=sshd.socket systemd.ssh_auto=no; do
    if ! grep -Fqw "$option" /proc/cmdline; then
      printf 'Missing: %s\n' "$option"
      ssh_disabled=false
    fi
  done
  if systemctl is-active --quiet sshd.service sshd.socket sshd-vsock.socket sshd-unix-local.socket; then
    printf 'Unexpected active SSH unit.\n'
    ssh_disabled=false
  fi
} > "$output/boot-check.txt"
chmod 0644 "$output/boot-check.txt"
if [ "$ssh_disabled" != true ]; then
  cat "$output/boot-check.txt" >&2
  exit 1
fi

export NIX_CONFIG='extra-experimental-features = nix-command flakes'
printf 'SSH disabled. Building the reviewed ARM64 guest closure.\n' >&2
built=$(nix build --no-update-lock-file --no-link --print-out-paths \
  --max-jobs 1 --cores 4 --timeout 1800 --max-silent-time 600 \
  --option substituters https://cache.nixos.org \
  "path:$input/source#packages.aarch64-linux.linux-builder-guest")
test "$built" = "$(cat "$input/expected")"
printf 'Built %s. Exporting the signed cache.\n' "$built" >&2

seed_key=$(mktemp /run/basecamp-cache-key.XXXXXX)
nix key generate-secret --key-name basecamp-bootstrap-1 > "$seed_key"
nix copy --to "file://$output/cache?secret-key=$seed_key" "$built"
nix key convert-secret-to-public < "$seed_key" > "$output/cache.pub"
chmod 0644 "$output/cache.pub"
rm -- "$seed_key"
printf 'Public cache key fingerprint: '
sha256sum "$output/cache.pub" | cut -d ' ' -f 1
read -r -p 'Press Return to shut down: ' _
sync
umount /mnt/basecamp-out /mnt/basecamp-in
systemctl poweroff
```

### Back in the same Mac shell, after guest shutdown

Compare the exported public key's fingerprint to the guest console. The single administrator command supplies the key only for this import. Nix verifies signatures and checks the NARs as it imports them. [Nix local binary cache signing](https://nix.dev/manual/nix/2.34/store/types/local-binary-cache-store) · [Nix signature policy](https://nix.dev/manual/nix/2.34/command-ref/conf-file#conf-require-sigs)

```bash
expected=$(cat "$scratch/in/expected")
cache="file://$scratch/out/cache"
test ! -e "$repo/result-linux-builder-bootstrap"
test ! -L "$repo/result-linux-builder-bootstrap"
shasum -a 256 "$scratch/out/cache.pub"
seed_public=$(cat "$scratch/out/cache.pub")
[[ "$seed_public" =~ ^basecamp-bootstrap-1:[A-Za-z0-9+/]{43}=$ ]]
nix --option trusted-public-keys "$seed_public" store verify \
  --no-contents --recursive --sigs-needed 1 --store "$cache" "$expected"
sudo -- /nix/var/nix/profiles/default/bin/nix \
  --store daemon \
  --option extra-trusted-public-keys "$seed_public" \
  --option require-sigs true copy --from "$cache" "$expected"
nix --offline build --no-update-lock-file --out-link "$repo/result-linux-builder-bootstrap" "$seed_target"
test "$(readlink "$repo/result-linux-builder-bootstrap")" = "$expected"
```

### Remove temporary state

Confirm the guest has shut down. If the Mac shell exited after an error, restore its variables with the printed scratch path before inspecting or removing the VM. The result symlink outside the scratch directory keeps the imported closure live for review.

```bash
scratch=/private/tmp/basecamp-bootstrap.XXXXXX  # substitute the printed path
export TART_HOME="$scratch/tart"
vm=basecamp-builder-bootstrap
seed_flake="path:$scratch/in/source"
seed_tart() { nix develop --no-update-lock-file "$seed_flake" --command tart "$@"; }
```

If the scratch VM is still running, stop it with `seed_tart stop "$vm"`. Run `delete` and verify the scratch VM list is empty if creation reached Tart. Remove the scratch directory after ensuring the VM has stopped.

```bash
seed_tart delete "$vm"
seed_tart list
case "$scratch" in
  /private/tmp/basecamp-bootstrap.??????) /bin/rm -rf -- "$scratch" ;;
  *) echo 'Unexpected bootstrap directory' >&2; exit 1 ;;
esac
```

Keep the release digest, Basecamp lockfile revision, and retained store path with the build record. The VM disk, downloaded ISO, staged sources, and cache are removed with the scratch directory. The temporary signing key is removed in the guest and its public key is supplied only to the verification and import commands.

## Builder permissions

- **Scheduling scope.** The builder is selected by a per-build override from an administrator shell. The module leaves the existing Darwin daemon's caller permissions and machine list alone. Only Nix-trusted clients can supply a nonempty builder override, and the client private key is readable only by root. [Nix daemon implementation](https://github.com/NixOS/nix/blob/2.34.6/src/libstore/daemon.cc#L276-L288)
- **Credential share.** The pinned VZ runner is rebuilt with its share constructor set to read-only. The guest also mounts `/var/keys` read-only. The Mac's SSH client private key and pinned `known_hosts` are outside the share. Keep the shared directory limited to the guest's host key and the dedicated client public key. [VZ share semantics](https://github.com/applicative-systems/vzvm/tree/v1.1.0#configuration)
- **Guest features.** The custom guest disables the inherited nspawn test settings, including automatic UID allocation and the `/dev/net` sandbox path. It retains the forced SSH command and guest-only Nix trust needed by `ssh-ng`. [Upstream builder settings](https://github.com/NixOS/nixpkgs/blob/d5cc6833999746cffdfe0598f7bc801a57b887a9/nixos/modules/profiles/nix-builder.nix)

## Configure nix-darwin

Import `basecamp.darwinModules.linux-builder` in the owner's nix-darwin configuration and enable it on the Apple Silicon host. Leave Nix daemon management with Determinate.

```nix
{
  imports = [inputs.basecamp.darwinModules.linux-builder];
  nix.enable = false;
  services.basecamp.linuxBuilder.enable = true;
}
```

The module adds an SSH alias through `/etc/ssh/ssh_config.d`. Check that the main SSH configuration includes that directory and that port `31022` is free before activation. A root launchd service starts VZ with access to the guest's key directory. The builder publishes SSH over vsock through `127.0.0.1:31022`, with Rosetta and nested virtualization disabled. The guest's `builder` account is trusted by its own Nix daemon for the distributed build protocol, and its SSH key can invoke only `nix-daemon --stdio`. The module adds no trusted users on macOS.

Run `darwin-rebuild build` with the owner's host flake and review the generated service and SSH configuration. The remaining steps require approval to provision local keys and activate the service.

## Record the rollback target

Before the switch, record the current generation and store path:

```sh
readlink /nix/var/nix/profiles/system
readlink /run/current-system
```

To stop the builder immediately, run `sudo launchctl bootout system/org.nixos.basecamp-linux-builder`. To restore the host, replace `<generation>` with the number recorded above and run:

```sh
sudo /run/current-system/sw/bin/darwin-rebuild --switch-generation <generation>
readlink /run/current-system
lsof -nP -iTCP:31022 -sTCP:LISTEN
```

Verify the store path matches the recorded path, port `31022` has no listener, and the Basecamp SSH alias and launchd plist are gone. The rollback retains the root-only SSH state in `/var/db/basecamp-linux-builder`. Remove the module enablement from the host configuration before rebuilding again if the builder should stay disabled.

For a scoped activation that installed the two generated files directly, use the following rollback from a root shell. Compare the installed files with the reviewed store output before removing them. The SSH identity and any build outputs remain in the state directory.

```sh
set -eu
state=/var/db/basecamp-linux-builder
artifacts=$(readlink "$state/service-files")
plist=/Library/LaunchDaemons/org.nixos.basecamp-linux-builder.plist
ssh_config=/etc/ssh/ssh_config.d/100-basecamp-linux-builder.conf
cmp "$artifacts$plist" "$plist"
cmp "$artifacts$ssh_config" "$ssh_config"
launchctl bootout system/org.nixos.basecamp-linux-builder
rm "$plist" "$ssh_config" "$state/service-files"
readlink /run/current-system
if lsof -nP -iTCP:31022 -sTCP:LISTEN; then
  echo 'Port 31022 still has a listener.' >&2
  exit 1
fi
```

## Provision the local SSH identity after approval

Run this once from a root shell for a fresh builder. The first `mkdir` fails if state already exists, so a second run cannot replace the pinned identity. The keys are specific to this builder.

```sh
set -eu
umask 077
state=/var/db/basecamp-linux-builder
mkdir "$state"
mkdir "$state/guest-keys"
ssh-keygen -q -t ed25519 -N '' -f "$state/client_ed25519"
ssh-keygen -q -t ed25519 -N '' -f "$state/guest-keys/host_ed25519"
install -m 0600 "$state/client_ed25519.pub" "$state/guest-keys/builder_ed25519.pub"
mv "$state/guest-keys/host_ed25519.pub" "$state/host_ed25519.pub"
printf 'basecamp-linux-builder ' > "$state/known_hosts"
cat "$state/host_ed25519.pub" >> "$state/known_hosts"
```

The Mac's Nix daemon reads `client_ed25519` and the pinned `known_hosts` file. The trusted builder VM receives only `guest-keys` via a read-only VirtIOFS share. This directory holds the guest's host key and the Mac's public client key. Keep both private keys and the pin in this local state directory, outside the flake and Nix store. Pin changes and key rotation require explicit replacement of the corresponding local files.

After approved activation, verify `nix store info --store ssh-ng://builder@basecamp-linux-builder` from a root shell, which can read the client identity. `vzvm` starts the guest on the first connection and stops it when idle.

## Build and record the smoke image

On the Mac after approved activation, use a one-build override from an administrator shell. It advertises one ARM64 slot and no special features. For review before the Nix files are tracked, use `path:.` in a checkout containing only project files.

```sh
NIX_REMOTE=daemon nix build --no-update-lock-file --max-jobs 0 \
  --builders 'ssh-ng://builder@basecamp-linux-builder aarch64-linux /var/db/basecamp-linux-builder/client_ed25519 1 1 - -' \
  .#packages.aarch64-linux.worker-smoke-image --out-link result-worker-smoke
shasum -a 256 result-worker-smoke/basecamp-worker-smoke.raw
```

With Determinate Nix 3.21.0, the explicit `--store daemon` build flag stalled the import of a successful remote build. Using `NIX_REMOTE=daemon` allowed the result to be imported. [Upstream Nix issue](https://github.com/NixOS/nix/issues/16615)

On trusted ARM64 Linux, build the same target directly.

```sh
nix build --no-update-lock-file .#packages.aarch64-linux.worker-smoke-image --out-link result-worker-smoke
shasum -a 256 result-worker-smoke/basecamp-worker-smoke.raw
```

NixOS `image.repart` writes a 40 GiB raw GPT image with the ARM64 EFI fallback loader, a unified kernel image, and an ext4 root. The Linux builder needs unprivileged user namespaces for `systemd-repart` and runs without KVM. Record the Basecamp revision, lockfile, Nix output path, and image digest. Budget for copies to expand to the full disk size. Matching digests across independent builds need separate verification. [Pinned image builder](https://github.com/NixOS/nixpkgs/blob/d5cc6833999746cffdfe0598f7bc801a57b887a9/nixos/modules/image/repart-image.nix)

## Boot and destroy a disposable smoke VM

Use the image built with `initcall_blacklist=virtio_net_driver_init`. The pinned ARM64 kernel builds in `virtio_net`, so the kernel parameter skips driver registration during boot. Tart still presents its default NAT-backed VirtIO NIC. The smoke service lists device bindings and prints `BASECAMP_SMOKE_READY` only when the network driver is unregistered and loopback is the sole interface. These are guest-side checks. [Linux kernel parameter](https://www.kernel.org/doc/html/v6.18/admin-guide/kernel-parameters.html) · [Tart network configuration](https://github.com/openai/tart/blob/2.37.0/Sources/tart/Commands/Run.swift)

From the Basecamp checkout, enter `nix develop --command bash`. Set the image path and its recorded SHA-256 before running this block. Tart copies the disk into a private VM directory. The inode check confirms the copy can be made writable independently of the original. [Tart disk replacement](https://github.com/openai/tart/blob/2.37.0/Sources/tart/Commands/Set.swift)

```bash
set -euo pipefail
umask 077
disk=/absolute/path/to/basecamp-worker-smoke.raw
expected=replace-with-the-recorded-sha256
verify_image() { printf '%s  %s\n' "$expected" "$disk" | shasum -a 256 -c -; }
verify_image

scratch=$(mktemp -d /private/tmp/basecamp-smoke.XXXXXX)
export TART_HOME="$scratch/tart"
vm=basecamp-worker-smoke
printf 'Smoke scratch directory: %s\n' "$scratch"
tart create --linux --disk-format raw --disk-size 40 "$vm"
tart set --cpu 4 --memory 8192 --disk "$disk" "$vm"
copy="$TART_HOME/vms/$vm/disk.img"
test -f "$copy"
test ! -L "$copy"
test "$(stat -f '%d:%i' "$disk")" != "$(stat -f '%d:%i' "$copy")"
chmod u+w "$copy"
```

Use the host's Python 3 standard library to open a serial PTY before boot. The following captures serial output without sending guest input and stops the VM after the marker or after two minutes. Tart gets only its root disk and the serial connection, with clipboard and host audio disabled.

```bash
python3 - "$(command -v tart)" "$vm" "$scratch/serial.log" "$scratch/tart.log" <<'PY'
import os
import pty
import select
import subprocess
import sys
import time
import tty

tart, vm, serial_log, tart_log = sys.argv[1:]
reader, serial = pty.openpty()
tty.setraw(serial)
with open(serial_log, "wb") as output, open(tart_log, "wb") as diagnostics:
    process = subprocess.Popen(
        [tart, "run", "--no-graphics", "--no-audio", "--no-clipboard",
         "--no-pointer", "--no-keyboard", "--serial-path", os.ttyname(serial), vm],
        stdout=diagnostics, stderr=subprocess.STDOUT,
    )
    try:
        deadline = time.monotonic() + 120
        tail = b""
        while time.monotonic() < deadline and process.poll() is None:
            if not select.select([reader], [], [], 1)[0]:
                continue
            chunk = os.read(reader, 65536)
            output.write(chunk)
            output.flush()
            tail += chunk
            if b"BASECAMP_SMOKE_NETWORK_UNEXPECTED" in tail:
                sys.exit("The guest reported an unexpected network device.")
            if b"BASECAMP_SMOKE_READY" in tail:
                break
            tail = tail[-128:]
        else:
            sys.exit("No boot marker. Inspect the serial and Tart logs.")
    finally:
        if process.poll() is None:
            subprocess.run([tart, "stop", "--timeout", "10", vm], check=True, timeout=25)
            process.wait(timeout=15)
PY
```

Review the serial log for the marker, the unbound `0x0001` NIC, the loopback-only interface list, and the block and mount inventory. Verify that the VirtIO inventory has no `0x001a` filesystem device and the mount inventory has no host shares. Tart also supplies a default vsock device. This test configures no service on that transport. [VirtIO device IDs](https://github.com/torvalds/linux/blob/v6.18/include/uapi/linux/virtio_ids.h) · [Tart device defaults](https://github.com/openai/tart/blob/2.37.0/Sources/tart/VM.swift)

Run the following cleanup even if boot fails. If the shell exited, restore `scratch`, `TART_HOME`, `vm`, `disk`, `expected`, and `verify_image` using the recorded path and the setup above. If the VM is still running, stop it first with `tart stop --timeout 10 "$vm"`. The evidence stays in the scratch directory.

```bash
tart delete "$vm"
test -z "$(tart list --quiet)"
test ! -e "$TART_HOME/vms/$vm"
verify_image
printf 'Smoke logs are in %s\n' "$scratch"
```

The smoke test on Tart 2.37.0 reached the marker after 6.28 seconds. The guest mounted ext4 from `vda2` and the EFI system partition from `vda1`, saw only `lo`, and reported the NIC as unbound. The inventory also included two consoles, graphics, entropy, a vsock device, and a sound device. Tart provides an unused sound output stream when host audio is disabled. The guest reported no VirtIOFS or 9p devices or mounts. [Tart device defaults](https://github.com/openai/tart/blob/2.37.0/Sources/tart/VM.swift)
