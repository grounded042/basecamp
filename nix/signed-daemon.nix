{
  basecampDaemon,
  cfg,
  lib,
  pkgs,
  tartEnvironment,
}: let
  directory = "/Library/Basecamp";
  name = "BasecampDaemon";
  executable = lib.getExe basecampDaemon;
  configFile = pkgs.writeText "basecamp-daemon.json" (builtins.toJSON {
    inherit (cfg) accountId allowStanding;
    inherit (cfg.signedDaemon) tools;
    storage = tartEnvironment;
  });
in {
  program = "${directory}/${name}.app/Contents/MacOS/basecamp-daemon";

  # nix-darwin reloads the daemon when the plist changes.
  generation = "${executable}:${configFile}";

  stage = ''
    /bin/bash ${../scripts/install-signed-daemon.sh} ${lib.escapeShellArgs [
      directory
      name
      "org.basecamp.service"
      executable
      configFile
    ]}
  '';
}
