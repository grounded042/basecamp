# Dedicated Tart execution storage

The `services.basecamp.tartStorage` option in `basecamp.darwinModules.default` moves disposable Tart inventories to a dedicated APFS volume. The control database, standing policies, attempt ledger, task records, account home, Rex state, and credentials stay under `/private/var/db/basecamp`. Basecamp keeps its small host-side request and result disk files in the normal private job scratch directory. Guests receive their existing virtual disks and offline attachment. There is no guest directory share for the SSD.

## Provision the volume

Use an existing APFS volume dedicated to Basecamp. These are owner-operated steps for after review. Pause standing projects and let active jobs finish and clean up before changing storage.

1. Check the disk's physical identity and the exact mount path with `/usr/sbin/diskutil info /Volumes/Basecamp`. Confirm the volume is on the intended external SSD, is APFS, is mounted read/write at `/Volumes/Basecamp`, and record **Volume UUID**. Disk and container identifiers are separate fields. Arrange for the volume to mount at that path before login if jobs must run headless after reboot.
2. If ownership is disabled, enable it with `sudo /usr/sbin/diskutil enableOwnership /Volumes/Basecamp`. Verify the mount again before writing to it. `/Volumes` and the volume root must be real root-owned directories without group/other write access or extended ACLs. For a new dedicated volume, set its root to `root:wheel` and mode `0755` if needed. Keep any directory beneath the mount when the disk is absent inaccessible to service writes. Basecamp never provisions the mount or the `tart` directory.
3. If `tart` is absent on the verified volume, create it with `sudo /usr/bin/install -d -o basecamp -g basecamp -m 0700 /Volumes/Basecamp/tart`. An existing `tart` directory must already be a real directory owned by `basecamp:basecamp`, mode `0700`, without extended ACLs. Use `/bin/ls -lde` to inspect the mount path and directory and `/usr/bin/stat -f '%Su:%Sg:%Lp' /Volumes/Basecamp/tart` to confirm `basecamp:basecamp:700`.
4. Pin a reviewed Basecamp revision that includes the module and worker changes. Add the options to the Mac mini's existing `services.basecamp` declaration in your host flake. Keep the recorded UUID in the host configuration.

   ```nix
   services.basecamp.tartStorage = {
     mountPoint = "/Volumes/Basecamp";
     volumeUUID = "REPLACE-WITH-THE-APFS-VOLUME-UUID";
     warnFreeGB = 150;
     minFreeGB = 100;
   };
   ```

The module supplies `TART_HOME` to `org.basecamp.daemon` through the root-owned daemon configuration in signed mode. Each worker gets its own `job-<id>` child as `TART_HOME` for every Tart command, including cleanup. The private child holds Tart's VM disk, control socket, cache and temporary files. Tart receives only the existing allowlisted environment variables. Its [pinned configuration implementation](https://github.com/openai/tart/blob/2.40.1/Sources/tart/Config.swift) uses `TART_HOME` for its own cache and temporary files.

Before new Tart work, Basecamp checks the mount path and APFS Volume UUID, ownership enforcement, directory ownership and permissions, and available filesystem blocks. The default thresholds are decimal GB. Below 150 GB the daemon records a warning in the job history. Below 100 GB or with a missing or invalid mount, it refuses new Tart work. A direct CLI run reports the warning on stderr or returns the error. Capacity thresholds apply to admission. Cleanup can still run on the expected volume at low capacity. Keep the drive mounted until all jobs finish cleanup.

## Diagnose headless access

Run `basecamp-ctl status -format text` or `basecamp-ctl status -json`. The daemon checks storage in its own security context. `temporary` means the external inventory is unconfigured, `ready` means the read-only preflight passed, `warning` reports low capacity above the minimum, and `blocked` includes the failed check and makes standing readiness false. The status command can run while the SSD is unavailable. The offline mock separately verifies actual writes, Tart subprocess access, and cleanup.

On macOS 27.2.1 the owner confirmed that interactive dedicated-account access succeeded while the system LaunchDaemon received `EPERM`. TCC logged a background-session denial for `kTCCServiceSystemPolicyRemovableVolumes`. Rebooting with the SSD attached reproduced the denial and both failed jobs consumed zero attempts. Check the TCC attribution chain when status reports `EPERM`. Use the responsible and accessing code identities in the log when evaluating a policy match. Apple documents that Files and Folders consent is per user and that an unknown request outside a GUI login session defaults to denial. [Apple Developer Technical Support](https://developer.apple.com/forums/thread/678819) · [Apple PPPC services](https://developer.apple.com/documentation/devicemanagement/privacypreferencespolicycontrol/services-data.dictionary)

## Evaluate a signed headless service

Apple Developer Technical Support recommends putting the native command-line executable in an application bundle and invoking it directly. The chosen candidate uses one manual Full Disk Access (FDA) grant for that bundle. Stage the complete bundle at a stable root-owned path on the internal filesystem, with no service-writable parent directories. Keep the dedicated non-admin system LaunchDaemon and point it directly at `Contents/MacOS/<executable>`. The bundle provides a code identity for macOS without a GUI launcher. The owner declined MDM enrollment. [Apple DTS bundling guidance](https://developer.apple.com/forums/thread/806187)

On macOS 27.2.1, two different bundled Basecamp builds signed with one locally created, self-signed code-signing certificate launched from the same path and satisfied one designated requirement. The requirement matched the bundle identifier and leaf certificate. A second certificate with the same common name and bundle identifier failed the original requirement. Two signed builds of the offline-only fixture passed the same requirement check and correctly refused an absent mount. The wrong-UID control failed before storage access. The tests used disposable keychains and left certificate trust unchanged. The system LaunchDaemon trial confirmed that the FDA grant survived replacement and reboot. The owner accepts console sign-in after reboot for SSD availability. Basecamp runs under the dedicated non-admin account and can start Tart work once the expected volume is mounted. Developer ID is a distribution and notarization option if later needed. [Mac mini lab evidence](tart-fda-lab.md#evidence-and-cleanup) · [Apple code signing requirements](https://developer.apple.com/documentation/technotes/tn3127-inside-code-signing-requirements) · [Apple guidance on non-Apple certificates](https://developer.apple.com/documentation/technotes/tn3161-inside-code-signing-certificates/)

nix-darwin signs the Nix-built daemon during activation with the Mac's persistent root-owned identity. It verifies the staged bundle before installing it at the proven path. The key stays outside the Nix store and is accessible only to root. A self-signed identity has no issuer revocation service. Replacing the certificate changes the tested requirement and requires new approval. Remove the grant and stop the daemon if the signing key is compromised. [Signed daemon rollout](signed-daemon.md) · [Apple code signing trust model](https://developer.apple.com/library/archive/technotes/tn2206/_index.html)

### Full Disk Access under the service UID

FDA removes a broad class of TCC file-access checks. It covers protected internal locations, backup data, and other removable volumes where the process already has Unix access. Basecamp's UUID check restricts job placement within Basecamp. The effective UID, supplementary groups, file modes, and ACLs still constrain filesystem access. A personal `0700` directory or a `0600` file owned by another UID remains protected by those permissions. SIP and VM isolation stay in force. The grant is system-wide for the matching code, and a child can benefit when macOS attributes its access to that code. Check attribution across the pinned Tart shell wrapper and vendor-signed native executable during the trial. [Apple Privacy & Security settings](https://support.apple.com/en-lk/guide/mac-help/mchl211c911f/mac) · [Apple DTS on system-wide grants and responsible code](https://developer.apple.com/forums/thread/678819)

Root ownership protects the staged bundle from replacement by the service account. The FDA identity may also match a copy, so a production grant needs a daemon entry point that rejects other UIDs and caller-selected commands, executable paths, or environment. Keep the general operator CLI outside the FDA identity. In particular, the current standalone CLI can resolve tools from the caller's `PATH`. This design can use the existing daemon and account. It requires owner review before implementation. [Current executable lookup](../cmd/basecamp/main.go)

### Synthetic acceptance trial

The owner approved a trial on the existing Mac mini with a separate APFS volume, account, bundle, and system job. The guided command handles setup, the pre-grant denial, same-certificate replacement, different-certificate rejection, and offline Tart checks. The owner makes one lab grant and reboots after the upgrade checks. The report verifies boot recovery and records the login time for review. [Mac mini lab](tart-fda-lab.md)

## Copy existing images

- Basecamp creates its disposable Tart VMs from the reviewed raw image pinned in the standing policy. Completed jobs have no inventory to migrate. Keep reviewed Nix store source images and their GC roots in place. If you want to relocate a separately staged reviewed raw image, copy it as `basecamp` to a new filename in a private directory such as `/Volumes/Basecamp/tart/images`. Leave the original intact. Verify the destination is a regular 40 GiB image and compare its `shasum -a 256` with the digest already recorded in the policy. Point `image` at the copy, keep `image_sha256`, and re-pin the reviewed policy and project profile using the [control runbook](control.md). Budget room for the source image and the job copy on the SSD.
- Inventory left behind by an interrupted job is recovery state. Reconcile it in its original private `TART_HOME` using the [scoped worker recovery procedure](mock-job.md#build-and-run-the-cli-on-apple-silicon) before switching storage. Keep it out of the new worker inventories.
- For separately maintained named Tart VMs, stop them and inventory their exact old Tart home as the owning account. Use the pinned Tart `export <name> <new-archive>.tvm` with that `TART_HOME`, then `import <archive>.tvm <unused-name>` with `TART_HOME` set to a separate private destination such as `/Volumes/Basecamp/tart/migrated`. Use fresh archive paths and VM names. Compare `tart list` and image details under both homes and retain the originals until rollback is no longer needed. Basecamp workers continue to use their pinned raw image inputs. [Tart export](https://github.com/openai/tart/blob/2.40.1/Sources/tart/Commands/Export.swift) · [Tart import](https://github.com/openai/tart/blob/2.40.1/Sources/tart/Commands/Import.swift)

## Verify after approved activation

For the signed option, follow the [signed daemon rollout](signed-daemon.md). Its storage environment comes from the root-owned daemon configuration.

1. Evaluate the host flake and inspect the `TART_HOME`, `BASECAMP_TART_VOLUME_UUID`, `BASECAMP_TART_WARN_FREE_GB`, and `BASECAMP_TART_MIN_FREE_GB` values in `/Library/Basecamp/daemon.json` for the signed daemon. Verify the service account home and its control and credential paths are on the internal SSD. [Service integration](service-environment.md#owner-operated-dotfiles-integration)
2. Check storage from `basecamp-ctl status`. Run the [synthetic acceptance trial](#synthetic-acceptance-trial) with the deployed launch and signing layout. Observe the worker disk under `/Volumes/Basecamp/tart` and confirm cleanup before patch export.
3. In the lab, build a synthetic probe with a deliberately different UUID and repeat with an absent mount. Both must refuse before Tart starts. Compare the deployment's configured capacity thresholds with `/bin/df -k /Volumes/Basecamp`, using decimal GB for the thresholds.
4. Verify reboot recovery and an actual software upgrade with the same privacy grant. Resume standing work after those checks pass. The LaunchDaemon can still serve control requests while the volume is unavailable. Standing jobs refused by the storage preflight retain their attempt allowance.

## Roll back

Pause standing projects and drain active jobs with the original SSD attached. Reconcile any interrupted worker under its recorded private Tart home. In the reviewed host flake, remove `services.basecamp.tartStorage` or switch to the previous nix-darwin generation using the [existing rollback procedure](service-environment.md#rollback). If a policy's raw image path was changed, restore and re-pin the previous reviewed policy and project profile before resuming. Verify the LaunchDaemon storage variables are absent, then run the same offline mock to verify the original private temporary inventory behavior. Retain both image copies and the external volume for recovery.
