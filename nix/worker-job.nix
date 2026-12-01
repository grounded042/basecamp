{
  lib,
  pkgs,
  ...
}: let
  guest = pkgs.buildGoModule {
    pname = "basecamp-guest";
    version = "0.1.0";
    src = lib.fileset.toSource {
      root = ../.;
      fileset = lib.fileset.unions [
        ../go.mod
        ../cmd/basecamp-guest/main.go
        ../internal/diskio/disk.go
        ../internal/gitinput/source.go
        ../internal/guestrepo/repo.go
        ../internal/job/job.go
        ../internal/mock/guest.go
      ];
    };
    vendorHash = null;
    # Build the guest's standard-library packages offline in module mode.
    proxyVendor = true;
    subPackages = ["cmd/basecamp-guest"];
    env.CGO_ENABLED = "0";
    doCheck = false;
  };
in {
  imports = [./worker-smoke.nix];

  image.repart.name = lib.mkOverride 90 "basecamp-worker-job";
  boot.kernelParams = ["systemd.ssh_auto=no"];
  systemd.services.basecamp-smoke.enable = false;

  users.groups.basecamp-job = {};
  users.users.basecamp-job = {
    isSystemUser = true;
    group = "basecamp-job";
    hashedPassword = "!";
  };
  services.udev.extraRules = ''
    SUBSYSTEM=="block", ENV{DEVTYPE}=="disk", KERNEL=="vdb", GROUP="basecamp-job", MODE="0440"
    SUBSYSTEM=="block", ENV{DEVTYPE}=="disk", KERNEL=="vdc", GROUP="basecamp-job", MODE="0660"
  '';

  systemd.services.basecamp-job = {
    description = "Basecamp offline mock job";
    wantedBy = ["multi-user.target"];
    requires = ["dev-vdb.device" "dev-vdc.device"];
    after = ["local-fs.target" "dev-vdb.device" "dev-vdc.device"];
    unitConfig = {
      SuccessAction = "poweroff";
      FailureAction = "poweroff";
    };
    serviceConfig = {
      Type = "oneshot";
      ExecStart = "${guest}/bin/basecamp-guest ${pkgs.gitMinimal}/bin/git";
      User = "basecamp-job";
      Group = "basecamp-job";
      StateDirectory = "basecamp-job";
      StateDirectoryMode = "0700";
      DevicePolicy = "closed";
      DeviceAllow = ["/dev/vdb r" "/dev/vdc rw"];
      RestrictAddressFamilies = ["AF_UNIX"];
      NoNewPrivileges = true;
      ProtectSystem = "strict";
      ProtectHome = true;
      PrivateTmp = true;
      TimeoutStartSec = "135s";
    };
  };
}
