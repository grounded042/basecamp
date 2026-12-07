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

The module sets `TART_HOME` on `org.basecamp.daemon`. Each worker gets its own `job-<id>` child as `TART_HOME` for every Tart command, including cleanup. The private child holds Tart's VM disk, control socket, cache and temporary files. Tart receives only the existing allowlisted environment variables. Its [pinned configuration implementation](https://github.com/openai/tart/blob/2.40.1/Sources/tart/Config.swift) uses `TART_HOME` for its own cache and temporary files.

Before new Tart work, Basecamp checks the mount path and APFS Volume UUID, ownership enforcement, directory ownership and permissions, and available filesystem blocks. The default thresholds are decimal GB. Below 150 GB the daemon records a warning in the job history. Below 100 GB or with a missing or invalid mount, it refuses new Tart work. A direct CLI run reports the warning on stderr or returns the error. Capacity thresholds apply to admission. Cleanup can still run on the expected volume at low capacity. Keep the drive mounted until all jobs finish cleanup.

## Copy existing images

- Basecamp creates its disposable Tart VMs from the reviewed raw image pinned in the standing policy. Completed jobs have no inventory to migrate. Keep reviewed Nix store source images and their GC roots in place. If you want to relocate a separately staged reviewed raw image, copy it as `basecamp` to a new filename in a private directory such as `/Volumes/Basecamp/tart/images`. Leave the original intact. Verify the destination is a regular 40 GiB image and compare its `shasum -a 256` with the digest already recorded in the policy. Point `image` at the copy, keep `image_sha256`, and re-pin the reviewed policy and project profile using the [control runbook](control.md). Budget room for the source image and the job copy on the SSD.
- Inventory left behind by an interrupted job is recovery state. Reconcile it in its original private `TART_HOME` using the [scoped worker recovery procedure](mock-job.md#build-and-run-the-cli-on-apple-silicon) before switching storage. Keep it out of the new worker inventories.
- For separately maintained named Tart VMs, stop them and inventory their exact old Tart home as the owning account. Use the pinned Tart `export <name> <new-archive>.tvm` with that `TART_HOME`, then `import <archive>.tvm <unused-name>` with `TART_HOME` set to a separate private destination such as `/Volumes/Basecamp/tart/migrated`. Use fresh archive paths and VM names. Compare `tart list` and image details under both homes and retain the originals until rollback is no longer needed. Basecamp workers continue to use their pinned raw image inputs. [Tart export](https://github.com/openai/tart/blob/2.40.1/Sources/tart/Commands/Export.swift) · [Tart import](https://github.com/openai/tart/blob/2.40.1/Sources/tart/Commands/Import.swift)

## Verify after approved activation

1. Evaluate the host flake and inspect the `TART_HOME`, `BASECAMP_TART_VOLUME_UUID`, `BASECAMP_TART_WARN_FREE_GB`, and `BASECAMP_TART_MIN_FREE_GB` LaunchDaemon environment values for `org.basecamp.daemon`. Verify the service account home and its control and credential paths are on the internal SSD. [Service integration](service-environment.md#owner-operated-dotfiles-integration)
2. As `basecamp`, run the [offline mock](mock-job.md#build-and-run-the-cli-on-apple-silicon) with the configured storage variables, pinned Tart binary, reviewed mock image, and synthetic repository. Use a fresh patch output path. The test uses neither provider nor publishing credentials. While it runs, check for `job-*/vms/basecamp-job/disk.img` under `/Volumes/Basecamp/tart`. After it exits, verify the private inventory was removed before patch export.
3. Repeat the mock invocation with a deliberately different UUID under the same mount path, then with an absent mount path. Both must refuse before Tart starts. To exercise the capacity thresholds without filling a disk, set the test command's warning threshold above current free space and its minimum below free space, then set both thresholds above free space for a refusal. Use the configured values again for the valid trial. Compare free space with `/bin/df -k /Volumes/Basecamp`, using decimal GB for the thresholds.
4. After a reboot, confirm the volume is mounted at the same path with ownership enabled and that the service recovers headlessly. Resume standing work after these checks pass. The launchd daemon can still serve control requests while the volume is unavailable. Standing jobs refused by the storage preflight retain their attempt allowance.

## Roll back

Pause standing projects and drain active jobs with the original SSD attached. Reconcile any interrupted worker under its recorded private Tart home. In the reviewed host flake, remove `services.basecamp.tartStorage` or switch to the previous nix-darwin generation using the [existing rollback procedure](service-environment.md#rollback). If a policy's raw image path was changed, restore and re-pin the previous reviewed policy and project profile before resuming. Verify the LaunchDaemon storage variables are absent, then run the same offline mock to verify the original private temporary inventory behavior. Retain both image copies and the external volume for recovery.
