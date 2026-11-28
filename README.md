# Basecamp

Basecamp is a self-hosted software development orchestrator. The first milestone establishes a repeatable build and verifies isolation for disposable ARM64 NixOS workers on Apple Silicon.

## Development shell

On an Apple Silicon Mac with Nix, enter the pinned development shell to use Tart and Softnet.

```sh
nix develop
tart --version
softnet --help
```

See [building the smoke image](docs/worker-image.md) for the opt-in Linux builder and build commands. The [architecture](docs/architecture.md) describes the isolation milestone.

Basecamp is [MIT-licensed](LICENSE).
