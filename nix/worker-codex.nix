{
  lib,
  pkgs,
  codexVersion,
  ...
}: let
  version = codexVersion;
  target = "aarch64-unknown-linux-musl";
  asset = name: hash:
    pkgs.fetchurl {
      url = "https://github.com/openai/codex/releases/download/rust-v${version}/${name}-${target}.tar.gz";
      inherit hash;
    };
  executor = pkgs.runCommand "basecamp-codex-executor-${version}" {} ''
    mkdir -p "$out/bin/codex-resources"
    tar -xzOf ${asset "codex-exec-server" "sha256-XlFlXFCvgx5d4RAuMT+XljzbmgoD1sGAByq1b9Nkez8="} \
      codex-exec-server-${target} > "$out/bin/codex-exec-server"
    tar -xzOf ${asset "bwrap" "sha256-vqf2TXXrk5MVNVQsYbGNqexww12wRNTUPsbTQCf1P7A="} \
      bwrap-${target} > "$out/bin/codex-resources/bwrap"
    chmod 0555 "$out/bin/codex-exec-server" "$out/bin/codex-resources/bwrap"
  '';
  guest = pkgs.buildGoModule {
    pname = "basecamp-executor";
    version = "0.1.0";
    src = lib.fileset.toSource {
      root = ../.;
      fileset = lib.fileset.unions [
        ../go.mod
        ../cmd/basecamp-executor/main_linux.go
        ../internal/vsock/vsock_linux.go
        ../internal/diskio/disk.go
        ../internal/gitinput/source.go
        ../internal/guestrepo/repo.go
        ../internal/job/job.go
        ../internal/remotewire/remote.go
      ];
    };
    vendorHash = null;
    # Build the guest's standard-library packages offline in module mode.
    proxyVendor = true;
    subPackages = ["cmd/basecamp-executor"];
    env.CGO_ENABLED = "0";
    doCheck = false;
  };
in {
  imports = [./worker-job.nix];

  # The executor and NixOS login shells both use /run/current-system/sw/bin.
  # Keep these in the system profile as well as in the image closure.
  environment.systemPackages = with pkgs; [
    gitMinimal
    ripgrep
    python3
    go
    stdenv.cc
    binutils
    gnumake
    curl
    file
    jq
    util-linux
  ];

  # Exercise Basecamp's fixed trusted-side Git path and the existing test
  # fixtures in this NixOS guest, where /usr/bin normally only has env.
  systemd.tmpfiles.rules =
    [
      "L /bin/cat - - - - ${pkgs.coreutils}/bin/cat"
      "L /usr/bin/git - - - - ${pkgs.gitMinimal}/bin/git"
    ]
    ++ map (name: "L /usr/bin/${name} - - - - ${pkgs.coreutils}/bin/${name}") [
      "false"
      "id"
      "printenv"
      "touch"
      "true"
    ];

  image.repart.name = lib.mkForce "basecamp-worker-codex";
  systemd.services.basecamp-job.requires = lib.mkForce ["dev-vdb.device"];
  systemd.services.basecamp-job.after = lib.mkForce ["local-fs.target" "dev-vdb.device"];
  systemd.services.basecamp-job.serviceConfig = {
    ExecStart = lib.mkForce "${guest}/bin/basecamp-executor ${pkgs.gitMinimal}/bin/git ${executor}/bin/codex-exec-server ${pkgs.bashInteractive}/bin/bash";
    # Bubblewrap configures loopback inside its new network namespace via rtnetlink.
    RestrictAddressFamilies = lib.mkForce ["AF_UNIX" "AF_INET" "AF_VSOCK" "AF_NETLINK"];
    IPAddressDeny = "any";
    IPAddressAllow = "localhost";
    DeviceAllow = lib.mkForce ["/dev/vdb r"];
    TimeoutStartSec = lib.mkForce "infinity";
  };
}
