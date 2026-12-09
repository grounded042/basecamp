# Signed macOS daemon rollout

The signed option runs the existing system LaunchDaemon directly from `/Library/Basecamp/BasecampDaemon.app`. It keeps the dedicated `basecamp` UID/GID, Unix socket, state, credentials, and standing policies at their existing locations. The bundle accepts no operator arguments. Its only secondary invocation is Tart's validated offline packet sink. The general CLI remains a separate package and client. Console sign-in after reboot is sufficient for the SSD to mount. The daemon starts from internal storage and reports a blocked storage preflight whenever the required volume is unavailable. [Lab evidence and FDA scope](tart-storage.md#evaluate-a-signed-headless-service)

The signed daemon checks that standing policies use the root-owned Tart, Codex, and publisher paths selected by the host deployment. `/usr/bin/git` and the system sandbox tool retain their existing fixed paths. Policy publisher digests and all existing admission, inference, cleanup, and publishing checks still apply. macOS may attribute approved child operations to the daemon. A CLI invoked independently in an operator terminal does not receive the daemon's grant.

Full Disk Access removes macOS privacy restrictions for the daemon across protected locations its UID can otherwise reach. The dedicated UID remains subject to file ownership, mode bits, and ACLs. Tart continues to run under that UID with the existing offline attachment and no host directory shares. The installed app and configuration contain no enrollment secrets or signing keys.

## Prepare an artifact on the signing Mac

Use an Apple Silicon signing Mac other than the deployment host. Create or import a durable code-signing identity into the owner's Keychain there. Back up the private key with owner-only access off the deployment host. Record the corresponding certificate's 40-character fingerprint for the host configuration. Authorize `/usr/bin/codesign` in the signing identity's Keychain access controls and keep that Keychain available to the owner-run signing workflow. A local certificate is sufficient for this private deployment. [Apple signing certificate guidance](https://developer.apple.com/library/archive/technotes/tn2206/_index.html)

From a checkout at the reviewed source commit on the signing Mac, use the same certificate on each release:

```bash
git rev-parse HEAD
export BASECAMP_SIGNING_KEYCHAIN="$HOME/Library/Keychains/basecamp-signing.keychain-db"
security find-identity -p codesigning "$BASECAMP_SIGNING_KEYCHAIN"
signer='REPLACE_WITH_APPROVED_40_CHARACTER_FINGERPRINT'
version=$(git rev-list --count HEAD)
archive="$HOME/BasecampDaemon-$(git rev-parse --short HEAD).tar.gz"
./scripts/sign-daemon.sh "$signer" "$version" "$archive"
```

Set the Keychain path to the one that contains your signing identity. The helper builds `.#basecamp-daemon` from that exact commit using its locked Nix inputs, signs the complete bundle, verifies the signature against the specified certificate, and prints the archive SHA-256. Sign only reviewed source. The helper can run in an existing owner-controlled release workflow with access to the signing identity. It requires no manual signing commands per build. Transfer the archive and its digest through the owner's existing file-transfer path. Keep signed builds as archives on the Mini so System Settings resolves the single installed app.

## Review and activate on the Mini

Use the private host flake checkout. Copy the archive next to the module that refers to it and verify its SHA-256 with `/usr/bin/shasum -a 256`. In a Git-backed host flake, add the archive to the private repository's index so Nix includes it. Pin the reviewed Basecamp source revision in the host flake. Add this to the existing `services.basecamp` block and retain its existing account, standing, Rex, and APFS settings:

```nix
signedDaemon = {
  archive = ./basecamp-daemon.tar.gz;
  sha256 = "REPLACE_WITH_REVIEWED_ARCHIVE_SHA256";
  signerFingerprint = "REPLACE_WITH_APPROVED_CERTIFICATE_FINGERPRINT";
  tools = {
    # Tart defaults to this flake's pinned executable. Set tools.tart only
    # when the approved policies use a different reviewed executable path.
    codex = "/absolute/path/to/the/reviewed/codex";
    publisher = "/nix/store/REPLACE_WITH_REVIEWED_PUBLISHER/bin/basecamp";
  };
};
```

Use the exact paths already approved in the existing policies. The files and their parents must be root-controlled, with no symbolic links on these paths. The module derives Tart's default path from the pinned package. Explicit Codex and publisher pins are required when standing execution is enabled. Keep their store closures rooted with the host's existing pinned inputs. An artifact update does not change the policy's tool paths or publisher digest.

Build and review the candidate with no activation:

```bash
host=mac-mini                  # use the host's existing flake output name
before=$(/bin/realpath /run/current-system)
nix build --no-write-lock-file ".#darwinConfigurations.$host.system" --out-link ./result-basecamp
candidate=$(/bin/realpath ./result-basecamp)
nix store diff-closures "$before" "$candidate"
plutil -p "$candidate/Library/LaunchDaemons/org.basecamp.daemon.plist"
```

Require a direct `ProgramArguments` entry for `/Library/Basecamp/BasecampDaemon.app/Contents/MacOS/basecamp-daemon` and the existing `basecamp` service user and group. The archive digest is checked during the Nix build. Activation verifies the complete bundle and approved signing certificate before replacing the app in a root-owned staging directory.

After separate owner approval of the exact closure, pause the affected projects and wait for active jobs to finish and clean up. Keep the previous system generation available for rollback. Activate the reviewed closure:

```bash
sudo nix-env -p /nix/var/nix/profiles/system --set "$candidate"
sudo "$candidate/activate"
sudo launchctl print system/org.basecamp.daemon
basecamp-ctl status -format text
```

With separate owner approval for FDA, open **System Settings → Privacy & Security → Full Disk Access → +** and select **`/Library/Basecamp/BasecampDaemon.app`**. While projects are still paused, restart the daemon to pick up the grant:

```bash
sudo launchctl kickstart -k system/org.basecamp.daemon
basecamp-ctl status -format text
```

Confirm that it reports the expected SSD and standing readiness. Keep projects paused until you have verified the deployment against the [service acceptance procedure](service-environment.md#owner-operated-dotfiles-integration).

## Upgrade, rotate, and roll back

- For a normal upgrade, prepare an archive from the next reviewed commit with the same signing identity, update the archive and digest, and repeat the build and activation review. nix-darwin restarts the service when the artifact or daemon configuration changes. The bundle ID, signing certificate, and installed path remain stable across those upgrades.
- For certificate rotation, sign with the new identity on the signing Mac and review a new archive digest and fingerprint. After approved activation, remove the old **Basecamp Daemon** Full Disk Access entry, add the installed bundle again, and restart the daemon. Treat loss or compromise of the self-signed private key as a rotation. The owner can revoke FDA in System Settings and stop the system job while reviewing recovery.
- For a same-certificate rollback, pause and drain work and use the [approved nix-darwin rollback procedure](service-environment.md#rollback). The previous signed generation restages its reviewed archive and configuration. A rollback across certificates requires updating the grant for the installed certificate. If reverting to the legacy unsigned generation, remove the signed app's FDA entry and have the owner move `/Library/Basecamp/daemon.json` out of the active path after the rollback. Keep the state, credentials, and standing policy files in place.

To activate the prior closure after approval, use the `before` path recorded during review:

```bash
sudo nix-env -p /nix/var/nix/profiles/system --set "$before"
sudo "$before/activate"
sudo launchctl print system/org.basecamp.daemon
basecamp-ctl status -format text
```
