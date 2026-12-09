{
  basecampDaemon,
  deployment,
  lib,
}: let
  directory = "/Library/Basecamp";
  name = "BasecampDaemon";
  executable = lib.getExe basecampDaemon;
in {
  program = "${directory}/${name}.app/Contents/MacOS/basecamp-daemon";

  # nix-darwin reloads the daemon when the plist changes.
  generation = "${executable}:${deployment}";

  stage = ''
    /bin/bash ${../scripts/install-signed-daemon.sh} ${lib.escapeShellArgs [
      directory
      name
      "org.basecamp.service"
      executable
      deployment
    ]}
  '';
}
