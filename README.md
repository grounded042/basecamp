# Basecamp

Basecamp is a self-hosted software development orchestrator. The first milestone establishes a repeatable build and verifies isolation for disposable ARM64 NixOS workers on Apple Silicon.

## Development shell

On an Apple Silicon Mac with Nix, enter the pinned development shell to use Tart and Softnet.

```sh
nix develop
tart --version
softnet --help
```

See the [architecture](docs/architecture.md) for the current milestone and worker image proposal.

Basecamp is [MIT-licensed](LICENSE).
