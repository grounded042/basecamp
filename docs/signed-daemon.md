# Signed macOS daemon

When `services.basecamp.tartStorage` is configured, nix-darwin runs the existing system LaunchDaemon directly from `/Library/Basecamp/BasecampDaemon.app`. It retains the dedicated `basecamp` UID/GID, private socket, state, credentials, and standing policies. The daemon accepts no operator arguments. Its secondary invocation is Tart's validated offline packet sink. The general CLI and administrative commands have their own executable and stay outside the daemon's Full Disk Access grant.

The nix-darwin generation selects Tart, the pinned Codex release, the Basecamp publisher, and the matching offline worker image. The daemon checks root ownership, permissions, ACLs, and protected parent directories before using these paths. The flake pins the Codex release archives by checksum and Nix builds the worker image from the pinned inputs. Standing policies and profile digests still govern project authorization. Existing software fields in those policies remain readable for compatibility with older generations and the standalone CLI.

Full Disk Access removes macOS privacy restrictions for the daemon across protected locations its UID can otherwise reach. File ownership, mode bits, and ACLs still constrain the dedicated account. macOS can attribute approved child operations to the daemon. Tart retains its offline attachment and launches with no host directory shares. [Lab evidence and FDA scope](tart-storage.md#evaluate-a-signed-headless-service)

## Deploy and upgrade

After owner review and deployment approval, update the Basecamp input in the existing host flake and run the normal nix-darwin rebuild. Retain the existing APFS volume, UID, and standing settings.

```bash
nix flake update basecamp
sudo darwin-rebuild switch --flake ".#mac-mini"  # use your existing host output name
basecamp-ctl status -format text
```

On first activation, the installer creates a local code-signing key and self-signed certificate in `/Library/Basecamp/.daemon-signing`. It builds the application bundle from the Nix-built daemon executable, verifies the signature, and installs the bundle and daemon config. Subsequent upgrades reuse the identity. Identical binary and configuration inputs keep the existing bundle and launchd plist.

The normal rebuild includes the ARM64 worker image when standing execution is enabled and uses the host's configured ARM64 Linux builder. The default launchd generation updates the deployed software references together. Existing project registrations, authorization expiry, and the cumulative attempt ledger carry forward without policy or profile edits. Deployment-owned overrides under `services.basecamp.signedDaemon.tools` still select the paths specified in the host configuration.

With separate owner approval, add **`/Library/Basecamp/BasecampDaemon.app`** in **System Settings → Privacy & Security → Full Disk Access → +**. This is the one-time manual authorization. Confirm that `basecamp-ctl status -format text` reports the expected SSD. Check offline execution and cleanup before resuming standing work. After a reboot, the daemon reports storage unavailable until macOS mounts the expected SSD. [Service acceptance procedure](service-environment.md#owner-operated-dotfiles-integration)

## Recover or rotate the identity

The signing directory is root-only (mode `0700`), and the private key and certificate have mode `0400`. The fingerprint in `/Library/Basecamp/.daemon-signer` identifies the established certificate. The Nix store contains the unsigned build, installer, and public service settings. The private key stays on the Mac; activation uses it from a root-only staging directory.

Activation stops if the established identity is missing, invalid, expired, or inconsistent with the installed bundle. Signing and verification happen before replacing the running installation. Restore the original `.daemon-signing` directory and `.daemon-signer` fingerprint from an owner-controlled backup with their root ownership and permissions, then rebuild. Restoring the same identity preserves its FDA grant.

Rotate only when you intend to establish a new identity. Pause and drain the affected work, revoke the old **BasecampDaemon** FDA entry, and stop only `system/org.basecamp.daemon`. Move `.daemon-signing`, `.daemon-signer`, `BasecampDaemon.app`, and `daemon.json` from `/Library/Basecamp` into a root-only retirement directory. Rebuild to provision a new certificate, then grant FDA to the freshly installed bundle. If launchd still has the same plist on disk after rotation, load it with `sudo launchctl bootstrap system /Library/LaunchDaemons/org.basecamp.daemon.plist`. The system activation may already have loaded it if the binary or configuration changed.

## Roll back

Use the [nix-darwin rollback procedure](service-environment.md#rollback). The previous signed generation rebuilds its bundle with the same local certificate and reuses the existing grant. Keep `.daemon-signing` and `.daemon-signer` when reverting to a generation from before the signed installer so returning to a signed generation can reuse the identity. Account state, standing policies, and credentials stay in their existing directories.

## Disposable verification

Run `sudo /bin/bash tests/tart/fda-probe/local-signing` from the Basecamp checkout to exercise identity creation, unattended signing, no-op activation, upgrade, rollback, and failures against disposable inputs. Add `--fda` to use a small, separate APFS volume on the mounted SSD and check one grant across two signed builds and a rollback. The command identifies the disposable app at its prompt and removes the lab job, artifacts, and volume on exit.
