{
  description = "Basecamp host tooling";

  inputs.nixpkgs.url = "github:NixOS/nixpkgs/d5cc6833999746cffdfe0598f7bc801a57b887a9";

  outputs = {nixpkgs, ...}: let
    system = "aarch64-darwin";
    pkgs = import nixpkgs {
      inherit system;
      config.allowUnfreePredicate = pkg: builtins.elem (nixpkgs.lib.getName pkg) ["tart" "softnet"];
    };
  in {
    devShells.${system}.default = pkgs.mkShellNoCC {
      packages = [pkgs.tart pkgs.softnet];
    };
  };
}
