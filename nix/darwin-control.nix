basecamp: {
  config,
  lib,
  ...
}: let
  cfg = config.services.basecamp.control;
in {
  options.services.basecamp.control = {
    enable = lib.mkEnableOption "the Basecamp owner-local project control server";
    package = lib.mkOption {
      type = lib.types.package;
      default = basecamp;
      description = "Package providing the Basecamp CLI and control server.";
    };
    stateDirectory = lib.mkOption {
      type = lib.types.str;
      default = "";
      description = "Absolute private state directory under the primary user's home.";
    };
    allowStanding = lib.mkEnableOption "execution using separately registered standing policies";
  };

  config = lib.mkIf cfg.enable {
    assertions = [
      {
        assertion = lib.hasPrefix "/" cfg.stateDirectory;
        message = "Basecamp control requires an absolute services.basecamp.control.stateDirectory.";
      }
    ];
    environment.systemPackages = [cfg.package];
    launchd.user.agents.basecamp-control.serviceConfig = {
      Label = "org.basecamp.control";
      ProgramArguments =
        [(lib.getExe' cfg.package "basecamp") "serve" "-state" cfg.stateDirectory]
        ++ lib.optional cfg.allowStanding "-allow-standing";
      RunAtLoad = true;
      KeepAlive = true;
      Umask = 63;
      ExitTimeOut = 60;
    };
  };
}
