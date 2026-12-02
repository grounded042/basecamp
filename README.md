# Basecamp

Basecamp is a self-hosted software development factory for Apple Silicon. It is designed to run approved coding jobs in disposable ARM64 NixOS workers and bring patches back for independent verification and human review.

The CLI runs jobs in disposable offline workers and returns patches or opens draft pull requests. The project control server adds a persistent job queue, progress, and a review inbox. Try it with mock jobs from the CLI or the optional Rex action.

## Start here

- [Project control server](docs/control.md) for the mock demo, opt-in nix-darwin setup, and Rex action.
- [Offline mock job](docs/mock-job.md) for building the CLI and running a job against a synthetic local repository.
- [How an offline Codex job works](docs/codex-job.md#how-an-offline-codex-job-works) for the Mac, the VM, and what each can access.
- [Run a supervised task through to a draft](docs/github-publishing.md#run-a-task-through-to-a-draft) for patch review and GitHub publishing.
- [Run jobs without per-job approvals](docs/unattended.md) for the standing policy and one-time enrollment.
- [Roadmap](docs/roadmap.md) for project status, next priorities, and the gates before real credentials.
- [Architecture](docs/architecture.md) for how the trusted host and disposable workers fit together.
- [Worker image runbook](docs/worker-image.md) for building and booting the smoke image.

On an Apple Silicon Mac with Nix, `nix develop` opens the development shell. The offline job runbooks select a separate, pinned Tart package.

Basecamp is [MIT-licensed](LICENSE).
