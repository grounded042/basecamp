{
  description = "Basecamp host tooling and ARM64 smoke image";

  inputs.nixpkgs.url = "github:NixOS/nixpkgs/d5cc6833999746cffdfe0598f7bc801a57b887a9";

  outputs = {nixpkgs, ...}: let
    system = "aarch64-darwin";
    pkgs = import nixpkgs {
      inherit system;
      config.allowUnfreePredicate = pkg: builtins.elem (nixpkgs.lib.getName pkg) ["tart" "softnet"];
    };
    linuxBuilder = pkgs.darwin.linux-builder-vz.override {
      modules = [./nix/linux-builder-vm.nix];
    };
    workerSmoke = nixpkgs.lib.nixosSystem {
      modules = [./nix/worker-smoke.nix];
    };
  in {
    devShells.${system}.default = pkgs.mkShellNoCC {
      packages = [pkgs.tart pkgs.softnet];
    };

    darwinModules.linux-builder = import ./nix/darwin-linux-builder.nix {
      vm = linuxBuilder.nixosConfig.system.build.vm;
    };

    packages.aarch64-linux = {
      linux-builder-guest = linuxBuilder.nixosConfig.system.build.toplevel;
      worker-smoke-image = workerSmoke.config.system.build.image;
    };
    nixosConfigurations.worker-smoke = workerSmoke;
  };
}
