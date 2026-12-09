# Mac mini Full Disk Access lab

From the Basecamp checkout on the Mac mini, run one guided command:

```bash
/bin/bash tests/tart/fda-probe/lab
```

The command uses `sudo` to set up the lab account, a separate APFS volume on the existing SSD, and a lab-only LaunchDaemon. It builds and signs the two lab versions and the different-signer control and checks the pre-grant denial. It uses the already reviewed worker image and pinned tools. [FDA scope and service isolation](tart-storage.md#full-disk-access-under-the-service-uid)

When the command pauses, add **`/Library/Basecamp/BasecampFDALab.app`** in **System Settings → Privacy & Security → Full Disk Access**. Press Return in the terminal and authenticate with `sudo` again if prompted. The command checks UID isolation, physical SSD write and readback, the offline worker and cleanup, restart, and the second build under that same grant. The signed candidates are archived outside the installation path. Run an alternate-signer control separately after collecting the upgrade and reboot evidence. [Apple Full Disk Access settings](https://support.apple.com/en-lk/guide/mac-help/mchl211c911f/mac)

For the existing trial, TCC logged that the earlier Settings action resolved the staged alternate-signer bundle. Use `/bin/bash tests/tart/fda-probe/lab rebaseline` to archive those copies and reinstall V1. At the prompt, remove and re-add only the lab entry using the installed path. The command then tests the direct V1-to-V2 upgrade with that grant.

When it reports that the upgrade passed, reboot when the Mac is idle. Sign in to let macOS mount the SSD, then collect the result:

```bash
/bin/bash tests/tart/fda-probe/lab report
```

The report checks for a fresh V2 result from the new boot, verifies cleanup and the image digest, and records console login times. Share its output for review. If setup stops after creating the account and volume, rerun the first command. It checks and reuses those resources. Share any new error before removing or resetting lab resources.

## Evidence and cleanup

A clean V1-to-V2 replacement and a reboot preserved the local-certificate FDA grant. The lab completed two V2 SSD and offline worker runs after reboot, removed the worker inventories, and verified the source image digest. The two launches before console sign-in both received `ENOENT` for `/Volumes/BasecampFDALab/tart`. The path was available at 14:03:05 local time, the same second console sign-in succeeded.

On the next boot, the owner could see the unmounted volume over SSH from the login window. The lab later recorded SSD read/write at 15:50:05 local time and completed the offline worker and cleanup at 15:51:02, before console sign-in at 15:55:23. The system LaunchDaemon ran as UID/GID 5501. The owner accepts console sign-in after reboot for SSD availability in normal operation. Automatic mounting before sign-in is deferred.

A successful patch proves the reviewed guest saw loopback as its only interface. The command also records the live Tart attachment arguments and checks that the guest received only the two expected auxiliary virtual disks and no directory shares. The separate guest-side block device and mount inventory check remains available in the [lab image extension](../tests/tart/fda-probe/guest.nix). It needs an existing trusted ARM64 Linux builder and is outside the guided run.

After review, remove the **Basecamp FDA Lab** FDA entry and retire the lab job. Keep the artifacts for review until cleanup is authorized.

```bash
sudo launchctl bootout system/org.basecamp.fda-lab
sudo mv /Library/LaunchDaemons/org.basecamp.fda-lab.plist /private/var/db/bc-fda/retired-launchd.plist
```
