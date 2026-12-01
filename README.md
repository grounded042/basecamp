# Basecamp

Basecamp is a self-hosted software development factory for Apple Silicon. It is designed to run approved coding jobs in disposable ARM64 NixOS workers and bring patches back for independent verification and human review.

The CLI runs mock and supervised Codex jobs in disposable offline workers. It can return a patch for review or open a GitHub draft after you approve the exact patch. Unattended jobs are still ahead.

## Start here

- [Offline mock job](docs/mock-job.md) for building the CLI and running a job against a synthetic local repository.
- [How an offline Codex job works](docs/codex-job.md#how-an-offline-codex-job-works) for the Mac, the VM, and what each can access.
- [Run a supervised task through to a draft](docs/github-publishing.md#run-a-task-through-to-a-draft) for patch review and GitHub publishing.
- [Roadmap](docs/roadmap.md) for project status, next priorities, and the gates before real credentials.
- [Architecture](docs/architecture.md) for how the trusted host and disposable workers fit together.
- [Worker image runbook](docs/worker-image.md) for building and booting the smoke image.

On an Apple Silicon Mac with Nix, `nix develop` opens the development shell. The offline job runbooks select a separate, pinned Tart package.

Basecamp is [MIT-licensed](LICENSE).
