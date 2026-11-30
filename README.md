# Basecamp

Basecamp is a self-hosted software development factory for Apple Silicon. It is designed to run approved coding jobs in disposable ARM64 NixOS workers and bring patches back for independent verification and human review.

The ARM64 builder and smoke image work. Scoped network trials and a synthetic Codex job have verified parts of the worker boundary. The first CLI slice provides a deterministic offline mock workflow that returns a patch for review. Production credentials, autonomous jobs, and GitHub publishing are still ahead.

## Start here

- [Offline mock job](docs/mock-job.md) for building the CLI and running a job against a synthetic local repository.
- [Synthetic Codex job](docs/codex-job.md) for the isolated host and worker adapter.
- [Roadmap](docs/roadmap.md) for project status, next priorities, and the gates before real credentials.
- [Architecture](docs/architecture.md) for how the trusted host and disposable workers fit together.
- [Worker image runbook](docs/worker-image.md) for building and booting the smoke image.

On an Apple Silicon Mac with Nix, `nix develop` opens the development shell. The offline job runbooks select a separate, pinned Tart package.

Basecamp is [MIT-licensed](LICENSE).
