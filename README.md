# Basecamp

Basecamp is a self-hosted software development factory for Apple Silicon. It is designed to run approved coding jobs in disposable ARM64 NixOS workers and bring patches back for independent verification and human review.

The ARM64 builder and smoke image work. Scoped network trials and a synthetic Codex job have verified parts of the worker boundary. Production credentials, automated jobs, and GitHub publishing are still ahead.

## Start here

- [Roadmap](docs/roadmap.md) for project status, next priorities, and the gates before real credentials.
- [Architecture](docs/architecture.md) for how the trusted host and disposable workers fit together.
- [Worker image runbook](docs/worker-image.md) for building and booting the smoke image.

On an Apple Silicon Mac with Nix, `nix develop` opens the pinned Tart and Softnet development shell.

Basecamp is [MIT-licensed](LICENSE).
