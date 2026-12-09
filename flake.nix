{
  description = "Basecamp host tooling and ARM64 smoke image";

  inputs.nixpkgs.url = "github:NixOS/nixpkgs/d5cc6833999746cffdfe0598f7bc801a57b887a9";

  outputs = {nixpkgs, ...}: let
    system = "aarch64-darwin";
    pkgs = import nixpkgs {
      inherit system;
      config.allowUnfreePredicate = pkg: builtins.elem (nixpkgs.lib.getName pkg) ["tart" "softnet" "rex-server"];
    };
    linuxBuilder = pkgs.darwin.linux-builder-vz.override {
      modules = [./nix/linux-builder-vm.nix];
    };
    workerSmoke = nixpkgs.lib.nixosSystem {
      modules = [./nix/worker-smoke.nix];
    };
    workerNetworkTest = nixpkgs.lib.nixosSystem {
      modules = [./nix/worker-network-test.nix];
    };
    workerJob = nixpkgs.lib.nixosSystem {
      modules = [./nix/worker-job.nix];
    };
    codexVersion = "0.169.0";
    workerCodex = nixpkgs.lib.nixosSystem {
      specialArgs = {inherit codexVersion;};
      modules = [./nix/worker-codex.nix];
    };
    workerResearch = nixpkgs.lib.nixosSystem {
      modules = [./nix/worker-research.nix];
    };
    basecamp = pkgs.buildGoModule {
      pname = "basecamp";
      version = "0.1.0";
      src = pkgs.lib.fileset.toSource {
        root = ./.;
        fileset = pkgs.lib.fileset.unions [./go.mod ./go.sum ./cmd ./internal];
      };
      vendorHash = "sha256-MUbmbjsM04D/rBF9ifcATLMLi4gVe/V8ei5KaxTv/Pw=";
      subPackages = ["cmd/basecamp"];
      env.CGO_ENABLED = "0";
      # The standalone tests bind sockets and exercise macOS sandboxing.
      doCheck = false;
      meta.mainProgram = "basecamp";
    };
    basecampDaemon = basecamp.overrideAttrs (_: {
      pname = "basecamp-daemon";
      tags = ["basecampdaemon"];
      postInstall = ''mv "$out/bin/basecamp" "$out/bin/basecamp-daemon"'';
      meta.mainProgram = "basecamp-daemon";
    });
    tartOffline = pkgs.tart.overrideAttrs (final: _: {
      version = "2.40.1";
      src = pkgs.fetchurl {
        url = "https://github.com/openai/tart/releases/download/${final.version}/tart.tar.gz";
        hash = "sha256-Nj4nARVKgVXLwbtthFQwybQml9KhhrxJV0Rxyih320Y=";
      };
    });
    codexHost =
      pkgs.runCommand "basecamp-codex-${codexVersion}" {
        src = pkgs.fetchurl {
          url = "https://github.com/openai/codex/releases/download/rust-v${codexVersion}/codex-aarch64-apple-darwin.tar.gz";
          hash = "sha256-f0xJyAuuHQtONHrPzfEfqjR12Hrl5lpesSYdPDWBRe4=";
        };
      } ''
        mkdir -p "$out/bin"
        tar -xzOf "$src" codex-aarch64-apple-darwin > "$out/bin/codex"
        chmod 0555 "$out/bin/codex"
      '';
    softnetIsolation = pkgs.softnet.overrideAttrs (final: _: {
      version = "0.26.0";
      src = pkgs.fetchurl {
        url = "https://github.com/openai/softnet/releases/download/${final.version}/softnet.tar.gz";
        hash = "sha256-hGl1n5zfqrpSoVC2KYd5hRKTCEYXArwHTDrXcng324I=";
      };
    });
    rexServer = pkgs.callPackage ./nix/rex-server.nix {};
  in {
    devShells.${system}.default = pkgs.mkShellNoCC {
      packages = [pkgs.tart pkgs.softnet pkgs.go pkgs.git];
    };

    darwinModules.default = import ./nix/darwin-basecamp.nix {
      inherit basecamp basecampDaemon codexHost tartOffline rexServer;
      workerImage = "${workerCodex.config.system.build.image}/basecamp-worker-codex.raw";
    };
    darwinModules.linux-builder = import ./nix/darwin-linux-builder.nix {
      vm = linuxBuilder.nixosConfig.system.build.vm;
    };
    darwinModules.control = import ./nix/darwin-control.nix basecamp;
    darwinModules.service-feasibility = import ./nix/darwin-service-feasibility.nix {
      inherit basecamp tartOffline;
      inherit (pkgs) git;
    };
    darwinModules.softnet-isolation = import ./nix/darwin-softnet-isolation.nix {
      inherit (pkgs) tart;
      softnet = softnetIsolation;
    };

    packages.${system} = {
      inherit basecamp;
      basecamp-daemon = basecampDaemon;
      codex-host = codexHost;
      tart-offline = tartOffline;
      softnet-isolation = softnetIsolation;
      rex-server = rexServer;
      smokescreen = pkgs.stdenvNoCC.mkDerivation {
        pname = "smokescreen";
        version = "1.0.1";
        src = pkgs.fetchurl {
          url = "https://github.com/stripe/smokescreen/releases/download/v1.0.1/smokescreen_v1.0.1_darwin_arm64.tar.gz";
          hash = "sha256-l422sCnnh496MqiHdHv7pi5guAP4tOaeyYg4xGy9C0M=";
        };
        dontBuild = true;
        dontStrip = true;
        installPhase = ''
          install -Dm0555 smokescreen "$out/bin/smokescreen"
          install -Dm0444 LICENSE.txt "$out/share/licenses/smokescreen/LICENSE.txt"
        '';
        meta.license = pkgs.lib.licenses.mit;
      };
      softnet-bootpd =
        pkgs.runCommandCC "basecamp-softnet-bootpd" {
          nativeBuildInputs = [pkgs.swift];
        } ''
          mkdir -p "$out/bin"
          swiftc -O ${./nix/softnet-bootpd.swift} -o "$out/bin/basecamp-softnet-bootpd"
        '';
    };

    packages.aarch64-linux = {
      linux-builder-guest = linuxBuilder.nixosConfig.system.build.toplevel;
      worker-smoke-image = workerSmoke.config.system.build.image;
      worker-network-test-image = workerNetworkTest.config.system.build.image;
      worker-job-image = workerJob.config.system.build.image;
      worker-codex-image = workerCodex.config.system.build.image;
      worker-research-image = workerResearch.config.system.build.image;
    };
    nixosConfigurations.worker-smoke = workerSmoke;
    nixosConfigurations.worker-network-test = workerNetworkTest;
    nixosConfigurations.worker-job = workerJob;
    nixosConfigurations.worker-codex = workerCodex;
    nixosConfigurations.worker-research = workerResearch;
  };
}
