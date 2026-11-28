{
  config,
  lib,
  ...
}: {
  # Even a false value is rejected when its experimental feature is disabled.
  options.nix.settings = lib.mkOption {
    apply = settings: builtins.removeAttrs settings ["auto-allocate-uids"];
  };

  config = {
    virtualisation = {
      vz.rosetta.enable = false;
      vz.nestedVirtualization = false;
      # Enforce read-only access outside the guest as well as in its mount table.
      vz.package = config.virtualisation.host.pkgs.vzvm.overrideAttrs (old: {
        postPatch =
          (old.postPatch or "")
          + ''
            substituteInPlace Sources/vzvm/VirtualMachineBuilder.swift \
              --replace-fail 'VZSharedDirectory(url: URL(fileURLWithPath: share.path), readOnly: false)' \
                             'VZSharedDirectory(url: URL(fileURLWithPath: share.path), readOnly: true)'
          '';
      });
      useHostCerts = lib.mkForce false;
      darwin-builder = {
        diskSize = 80 * 1024;
        memorySize = 8 * 1024;
      };
    };
    fileSystems."/var/keys" = lib.mkVMOverride {
      options = ["ro" "nodev" "nosuid" "noexec"];
    };

    # The upstream profile ships a shared host identity. Stage our own at boot.
    environment.etc."ssh/ssh_host_ed25519_key".enable = false;
    environment.etc."ssh/ssh_host_ed25519_key.pub".enable = false;
    systemd.services.copy-builder-keys.script = lib.mkForce ''
      install -d -m 0755 /run/builder-keys
      install -m 0600 /var/keys/host_ed25519 /run/builder-keys/host_ed25519
      install -m 0644 /var/keys/builder_ed25519.pub /run/builder-keys/builder_ed25519.pub
    '';

    # The upstream VZ runner connects to the guest's sshd-vsock socket.
    systemd.services.sshd.enable = false;
    systemd.services."sshd-vsock@" = {
      wants = lib.mkForce ["network-online.target"];
      after = lib.mkForce ["copy-builder-keys.service" "network-online.target"];
    };
    services.getty.autologinUser = lib.mkForce null;
    services.openssh = {
      openFirewall = false;
      generateHostKeys = false;
      hostKeys = [
        {
          path = "/run/builder-keys/host_ed25519";
          type = "ed25519";
        }
      ];
      settings = {
        AllowUsers = ["builder"];
        AuthenticationMethods = "publickey";
        DisableForwarding = true;
        KbdInteractiveAuthentication = false;
        PasswordAuthentication = false;
        PermitRootLogin = "no";
        PermitTTY = false;
      };
      extraConfig = ''
        ForceCommand ${lib.getExe' config.nix.package "nix-daemon"} --stdio
      '';
    };

    # ssh-ng needs trust on this daemon to build and import the host's derivations.
    nix.settings = {
      allowed-users = ["root" "builder"];
      trusted-users = lib.mkForce ["root" "builder"];
      max-jobs = 1;
      sandbox = true;
      experimental-features = lib.mkForce ["nix-command" "flakes"];
      extra-system-features = lib.mkForce [];
      extra-sandbox-paths = lib.mkForce [];
    };
  };
}
