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

            # Optional dedicated headless Rex LaunchDaemon. Requires the locally
            # staged, vendor-signed /Library/Basecamp/RexServer.rex helper bundle
            # and its owner-verified SHA-256 digest.
            # rex = {
            #   enable = true;
            #   sha256 = "da5c8d4e3fc4ffbe9c0443091fef9e31491ce49dd599da741f3f8d685aa9b2a9";
            # };
          };
        }
      ];
    };
  };
}
