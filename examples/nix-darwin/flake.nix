# Minimal external nix-darwin flake integration example for Basecamp.
# Copy the relevant input, module import, and `services.basecamp` block into
# your existing dotfiles flake; do not use this file as a standalone host config.
{
  description = "Minimal external nix-darwin integration example consuming Basecamp";

  inputs = {
    nixpkgs.url = "github:NixOS/nixpkgs/nixpkgs-unstable";
    nix-darwin = {
      url = "github:nix-darwin/nix-darwin";
      inputs.nixpkgs.follows = "nixpkgs";
    };
    # Pin to an owner-reviewed commit of Basecamp.
    basecamp.url = "github:grounded042/basecamp";
  };

  outputs = {
    nix-darwin,
    basecamp,
    ...
  }: {
    darwinConfigurations.mac-mini = nix-darwin.lib.darwinSystem {
      system = "aarch64-darwin";
      modules = [
        basecamp.darwinModules.default
        {
          # Determinate Nix manages the Nix daemon on macOS.
          nix.enable = false;

          # Replace with your host's existing primary user and stateVersion.
          system.primaryUser = "owner";
          system.stateVersion = 6;

          services.basecamp = {
            enable = true;

            # Default UID/GID is 5500; override only if your host reserved another ID.
            # accountId = 5500;

            # Keep standing execution disabled until credentials and a reviewed
            # standing policy are enrolled and explicitly authorized.
            allowStanding = false;

            # Optional owner-signed daemon. See docs/signed-daemon.md for
            # offline signing, review, activation, and the lab acceptance.
            # signedDaemon = {
            #   archive = ./basecamp-daemon.tar.gz;
            #   sha256 = "REVIEWED-ARCHIVE-SHA256";
            #   signerFingerprint = "APPROVED-CERTIFICATE-FINGERPRINT";
            #   tools.codex = "/absolute/path/to/reviewed/codex";
            #   tools.publisher = "/nix/store/.../bin/basecamp";
            # };

            # Optional dedicated APFS storage, provisioned before activation.
            # tartStorage = {
            #   mountPoint = "/Volumes/Basecamp";
            #   volumeUUID = "REPLACE-WITH-THE-APFS-VOLUME-UUID";
            #   warnFreeGB = 150;
            #   minFreeGB = 100;
            # };

            # Dedicated headless Rex LaunchDaemon (org.basecamp.rex) is enabled
            # by default using Basecamp's pinned, vendor-signed rex-server
            # package (Rex 1.0.1, API revision 31). It runs strictly under the
            # dedicated basecamp account and private socket and never touches
            # your personal Rex installation. Set rex.enable = false to opt out.
            # rex.enable = false;
          };
        }
      ];
    };
  };
}
