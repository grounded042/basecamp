{vm}: {
  config,
  lib,
  pkgs,
  ...
}: let
  cfg = config.services.basecamp.linuxBuilder;
  state = "/var/db/basecamp-linux-builder";
in {
  options.services.basecamp.linuxBuilder.enable = lib.mkEnableOption "the trusted Basecamp ARM64 Linux builder";

  config = lib.mkIf cfg.enable {
    assertions = [
      {
        assertion = pkgs.stdenv.hostPlatform.system == "aarch64-darwin";
        message = "The Basecamp VZ builder requires Apple Silicon.";
      }
      {
        assertion = !config.nix.enable;
        message = "Use the Basecamp builder with the Determinate-managed Nix daemon (nix.enable = false).";
      }
    ];

    environment.etc."ssh/ssh_config.d/100-basecamp-linux-builder.conf".text = ''
      Host basecamp-linux-builder
        HostName 127.0.0.1
        Port 31022
        User builder
        IdentityFile ${state}/client_ed25519
        IdentityAgent none
        IdentitiesOnly yes
        BatchMode yes
        HostKeyAlias basecamp-linux-builder
        HostKeyAlgorithms ssh-ed25519
        StrictHostKeyChecking yes
        UserKnownHostsFile ${state}/known_hosts
        GlobalKnownHostsFile /dev/null
        UpdateHostKeys no
    '';

    launchd.daemons.basecamp-linux-builder = {
      path = ["/usr/bin" "/bin"];
      script = ''
        set -eu
        umask 077
        cd ${state}
        export KEYS="$PWD/guest-keys"
        export TMPDIR="$PWD"
        for directory in "$PWD" "$KEYS"; do
          if [ -L "$directory" ] || [ "$(stat -f '%u:%Lp' "$directory")" != 0:700 ]; then
            echo "Builder directories must be root-owned with mode 0700: $directory" >&2
            exit 1
          fi
        done
        for file in client_ed25519 known_hosts guest-keys/host_ed25519 guest-keys/builder_ed25519.pub; do
          if [ ! -s "$file" ] || [ -L "$file" ] || [ "$(stat -f '%u:%Lp' "$file")" != 0:600 ]; then
            echo "Provision a root-owned builder file with mode 0600: $file" >&2
            exit 1
          fi
        done
        exec ${lib.getExe vm}
      '';
      serviceConfig = {
        KeepAlive = true;
        RunAtLoad = true;
        UserName = "root";
      };
    };
  };
}
