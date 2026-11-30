# Run a disposable offline mock job

Basecamp takes a local repository and a task, checks out the committed `HEAD` tree inside a disposable ARM64 NixOS VM, and returns a patch for review. The mock writes the task verbatim to a new `BASECAMP_TASK.md`. Use a synthetic, noncritical repository and task for this slice. The committed tree and task text are intentionally visible inside the worker.

## Build and verify the job image

On trusted ARM64 Linux, run this from the Basecamp checkout. On the Mac, use the [existing approved VZ builder](worker-image.md#build-and-record-the-smoke-image) with the same job-image target. While reviewing untracked files, build from an explicit snapshot of the Basecamp Nix and Go sources. Keep any unrelated files and local state out of the snapshot.

```sh
nix build --no-update-lock-file .#packages.aarch64-linux.worker-job-image \
  --out-link result-worker-job
shasum -a 256 result-worker-job/basecamp-worker-job.raw
```

Record the Basecamp revision, lockfile, store path, and digest. Use the recorded digest when running the CLI. The job image is distinct from the boot smoke and network trial images. It inherits the smoke image's disabled VirtIO network driver, locked root account, and disabled SSH and Nix. The service runs as a locked system user and requires loopback to be the only interface before reading the request.

## Build and run the CLI on Apple Silicon

Use the pinned development shell and the separate Tart package for offline jobs. Run as an ordinary user. The output path must be new. Allow enough time and disk space for a 40 GiB root disk copy and checksum.

```sh
nix develop --no-update-lock-file
tart_offline="$(nix build --no-link --print-out-paths --no-update-lock-file .#tart-offline)"
export PATH="$tart_offline/bin:$PATH"
go build -o /tmp/basecamp ./cmd/basecamp
/tmp/basecamp run \
  -repo /path/to/synthetic-git-repository \
  -task 'Review the synthetic fixture' \
  -image result-worker-job/basecamp-worker-job.raw \
  -image-sha256 "$reviewed_job_image_sha256" \
  -out /path/to/new-proposed.patch
```

Read the patch as untrusted data and verify it independently in an isolated checkout. The CLI writes it only after Tart exits and the private VM and temporary disks have been deleted. An agent error, timeout, Ctrl+C, SIGTERM, or cleanup error returns a nonzero exit and withholds the patch. Cleanup uses its own deadline. If Tart cannot delete a VM, the error identifies its private Tart home. Inspect it with `TART_HOME=/path/from/error tart list`, stop the named worker if necessary with `tart stop --timeout 10 basecamp-job` under that same `TART_HOME`, and delete it with `tart delete basecamp-job`. Remove the private job directory after confirming the inventory is empty. An uncatchable kill or host crash can require the same manual recovery.

## Boundaries

- The host reads Git tree and blob objects for `HEAD` only. It sends no history, remotes, refs, index, working files outside that tree, or host environment. Git runs with global and system configuration, credential prompts, lazy fetching, and network transports disabled. A file committed in `HEAD` is included even if it appears in an archive exclusion rule. Submodules are rejected. LFS pointer blobs stay as committed text.
- The host attaches two private, fixed-format raw disks. The request disk is read-only; the second disk is a bounded result mailbox. The VM receives no host directory, serial shell, forwarded agent, credential, or broker connection. The host reads only the versioned patch record, checks its length and checksum, and never mounts a guest filesystem or runs guest code.
- Tart 2.40.1 selects a Unix datagram socket attachment with `--net-softnet`. The executable named `softnet` on Tart's private `PATH` is Basecamp's unprivileged packet sink. It opens no network connection and sends no replies. Tart receives pipes instead of a terminal and the private path contains no `sudo`. There is no NAT retry. Tart still presents its default vsock device and a private local control socket. Basecamp registers no host service for the guest, and the offline mock service can create only Unix sockets. Review the pinned paths again on upgrade. [Tart attachment and interactive privilege path](https://github.com/openai/tart/blob/2.40.1/Sources/tart/Commands/Run.swift) · [Tart socketpair and child lifecycle](https://github.com/openai/tart/blob/2.40.1/Sources/tart/Network/Softnet.swift)
- The job package separates worker provisioning and destruction from agent execution. The mock adapter uses the attached disks and waits for the guest to power off. A later provider adapter must independently enforce private transport, host-only model authentication, explicit remote executor selection, bounded liveness and interruption, and no local fallback. [Codex adapter contract](codex-executor-contract.md)
- Limits are 64 MiB for the packed source, 16 KiB for the task, and 1 MiB for the patch. The VM uses 4 vCPU and 4 GiB RAM. The job deadline defaults to five minutes with a separate 45-second cleanup budget. Compressed objects expand on the disposable root disk. This slice does not establish production resource policy or approve credentials.

## Repeat the synthetic test

```sh
go test -race ./...
go vet ./...
tests/tart/mock-job "$image" "$reviewed_job_image_sha256"
```

The live test uses a disposable repository, checks the source image before and after, checks that the returned patch applies to the committed index, and confirms the working tree canaries are untouched. It also exercises a committed-file collision inside the mock, a short deadline, and cancellation after Tart creates its control socket. It checks that no private Tart VM or disk remains in its temporary worker directory on each outcome. The printed test directory retains the synthetic patch and logs for review.

## Runtime verification

The owner built the ARM64 job image through the existing VZ builder. The test matched the output to the reviewed Nix derivation and verified SHA-256 `ed53235ad76b3ea4d8b24cfdbc92d411cd849dda4cb1dd4451e45176b2e7c2d6` before and after the test suite. Tart 2.37.0 booted and ran the guest for the success and guest failure cases. The test verified cleanup after every case.

| Case | Observed result |
| --- | --- |
| Success | The guest returned a patch adding `BASECAMP_TASK.md` with the synthetic task. `git apply --cached --check` passed, the host fixture files retained their contents, and the VM directory was gone before patch export. |
| Guest failure | A committed file at the mock's output path produced a stage 4 error. No patch or VM state remained. |
| Provisioning timeout | A one-second deadline interrupted Tart while staging the disk. No patch or VM state remained. |
| Live cancellation | SIGTERM arrived after Tart created its private control socket. The job reported cancellation and removed the worker and its disks. No patch was exported. |
