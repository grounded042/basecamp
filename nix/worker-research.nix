{
  lib,
  pkgs,
  ...
}: let
  guest = pkgs.buildGoModule {
    pname = "basecamp-research";
    version = "0.1.0";
    src = lib.fileset.toSource {
      root = ../.;
      fileset = lib.fileset.unions [
        ../go.mod
        ../cmd/basecamp-research/main_linux.go
        ../internal/research/wire.go
        ../internal/vsock/vsock_linux.go
      ];
    };
    vendorHash = null;
    proxyVendor = true;
    subPackages = ["cmd/basecamp-research"];
    env.CGO_ENABLED = "0";
    doCheck = false;
  };
in {
  imports = [./worker-job.nix];

  image.repart.name = lib.mkForce "basecamp-worker-research";
  security.pki.installCACerts = true;
  systemd.services.basecamp-job = {
    description = lib.mkForce "Basecamp public research job";
    serviceConfig = {
      ExecStart = lib.mkForce "${guest}/bin/basecamp-research ${pkgs.curl}/bin/curl ${pkgs.gitMinimal}/bin/git";
      RestrictAddressFamilies = lib.mkForce ["AF_UNIX" "AF_INET" "AF_VSOCK" "AF_NETLINK"];
      IPAddressDeny = "any";
      IPAddressAllow = "localhost";
      TimeoutStartSec = lib.mkForce "160s";
      StandardError = "journal+console";
    };
  };
}
