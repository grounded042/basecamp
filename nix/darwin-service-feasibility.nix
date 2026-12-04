{
  basecamp,
  tartOffline,
  git,
}: {
  config,
  lib,
  pkgs,
  ...
}: let
  cfg = config.services.basecamp.feasibility;
  user = "basecamp";
  home = "/private/var/db/basecamp";
  rex = "/Library/Basecamp/bin/rex";
  sha256 = lib.types.strMatching "[0-9a-f]{64}";
  id = toString cfg.accountId;
  service = {
    UserName = user;
    GroupName = user;
    WorkingDirectory = home;
    Umask = 63;
    ExitTimeOut = 60;
    EnvironmentVariables = {
      HOME = home;
      USER = user;
      LOGNAME = user;
      SHELL = "/usr/bin/false";
      PATH = "/usr/bin:/bin:/usr/sbin:/sbin";
    };
  };
  persistent =
    service
    // {
      RunAtLoad = true;
      KeepAlive = true;
      ThrottleInterval = 15;
    };
  rexConfig = pkgs.writeText "basecamp-rex-init.lua" ''
    rex.set("resume.defaults", false)
  '';
  startRex = pkgs.writeShellScript "basecamp-start-rex" ''
    set -eu
    printf '%s  %s\n' ${cfg.rexSHA256} ${rex} | /usr/bin/shasum -a 256 -c - >/dev/null
    mkdir -p -m 0700 "$REX_HOME" "$REX_RUNTIME_DIR" ${home}/rex-state
    exec ${rex} --autostart=false server run --listen unix://${home}/rex.sock \
      --socket-mode 0600 --state-dir ${home}/rex-state --config ${rexConfig} \
      --no-fs --max-sessions 1 --max-blocks 1 --max-windows 1 --max-panes 1
  '';
  checkWorker = pkgs.writeShellScript "basecamp-check-offline-worker" ''
    set -eu
    mkdir -m 0700 "$HOME/worker-check"
    exec >"$HOME/worker-check/result.log" 2>&1
    exec /bin/bash ${../tests/tart/mock-job} \
      ${lib.escapeShellArg cfg.workerImage.path} ${cfg.workerImage.sha256} ${lib.getExe basecamp}
  '';
in {
  options.services.basecamp.feasibility = {
    enable = lib.mkEnableOption "the synthetic Basecamp system-service candidate";
    accountId = lib.mkOption {
      type = lib.types.ints.between 502 59999;
      description = "Owner-reviewed free UID and GID for the dedicated account.";
    };
    rexSHA256 = lib.mkOption {
      type = sha256;
      description = "Reviewed SHA-256 of the locally staged /Library/Basecamp/bin/rex.";
    };
    workerImage = lib.mkOption {
      type = lib.types.nullOr (lib.types.submodule {
        options = {
          path = lib.mkOption {
            type = lib.types.strMatching "/nix/store/[a-z0-9]{32}-[a-zA-Z0-9._+-]+/basecamp-worker-job[.]raw";
            description = "Exact path to an existing reviewed offline job image.";
          };
          sha256 = lib.mkOption {
            type = sha256;
            description = "Recorded SHA-256 of that image.";
          };
        };
      });
      default = null;
      description = "Register the on-demand synthetic Tart check against an existing store image.";
    };
  };

  config = lib.mkIf cfg.enable {
    users.knownUsers = [user];
    users.knownGroups = [user];
    users.users.${user} = {
      uid = cfg.accountId;
      gid = cfg.accountId;
      description = "Basecamp service";
      inherit home;
      shell = "/usr/bin/false";
    };
    users.groups.${user}.gid = cfg.accountId;

    system.activationScripts.preActivation.text = lib.mkBefore ''
      (
        set -eu
        for directory in . /Search; do
          users=$(dscl "$directory" -search /Users UniqueID ${id})
          groups=$(dscl "$directory" -search /Groups PrimaryGroupID ${id})
          for entries in "$users" "$groups"; do
            if [[ -n "$entries" && "$(awk '{print $1}' <<< "$entries")" != ${user} ]]; then
              echo "Basecamp UID or GID is already in use" >&2
              exit 1
            fi
          done
        done
        if id ${user} >/dev/null 2>&1; then
          [[ "$(id -u ${user}):$(id -g ${user})" == ${id}:${id} ]]
          [[ "$(dscl . -read /Users/${user} NFSHomeDirectory)" == "NFSHomeDirectory: ${home}" ]]
        else
          [[ ! -e ${home} && ! -L ${home} ]]
          for directory in . /Search; do
            users=$(dscl "$directory" -search /Users RecordName ${user})
            groups=$(dscl "$directory" -search /Groups RecordName ${user})
            [[ -z "$users" && -z "$groups" ]]
          done
        fi
        # Rex is an existing proprietary executable. Keep it outside the public store.
        for path in /private/var/db /Library /Library/Basecamp /Library/Basecamp/bin ${rex}; do
          [[ ! -L "$path" && "$(stat -f %u "$path")" == 0 ]]
          writable=$(find "$path" -prune \( -perm -020 -o -perm -002 \) -print)
          [[ -z "$writable" ]]
          [[ "$(ls -lde "$path" | wc -l | tr -d ' ')" == 1 ]]
        done
        [[ -f ${rex} && -x ${rex} ]]
        printf '%s  %s\n' ${cfg.rexSHA256} ${rex} | /usr/bin/shasum -a 256 -c -
      )
    '';

    system.activationScripts.launchd.text = lib.mkBefore ''
      if [[ ! -e ${home} && ! -L ${home} ]]; then
        /usr/bin/install -d -o ${user} -g ${user} -m 0700 ${home}
      fi
      if [[ ! -d ${home} || -L ${home} || "$(stat -f '%Su:%Sg:%Lp' ${home})" != ${user}:${user}:700 ]] ||
         [[ "$(ls -lde ${home} | wc -l | tr -d ' ')" != 1 ]] ||
         [[ "$(id -Gn ${user})" =~ (^|[[:space:]])admin([[:space:]]|$) ]]; then
        echo "Unexpected Basecamp home permissions or group membership" >&2
        exit 1
      fi
    '';

    launchd.daemons.basecamp-feasibility-control.serviceConfig =
      persistent
      // {
        Label = "org.basecamp.feasibility.control";
        ProgramArguments = [(lib.getExe basecamp) "serve" "-state" "${home}/control"];
      };
    launchd.daemons.basecamp-feasibility-rex.serviceConfig =
      persistent
      // {
        Label = "org.basecamp.feasibility.rex";
        ProgramArguments = ["${startRex}"];
        EnvironmentVariables =
          service.EnvironmentVariables
          // {
            REX_HOME = "${home}/rex-home";
            REX_RUNTIME_DIR = "${home}/rex-runtime";
          };
      };
    launchd.daemons.basecamp-feasibility-worker = lib.mkIf (cfg.workerImage != null) {
      serviceConfig =
        service
        // {
          Label = "org.basecamp.feasibility.worker";
          ExitTimeOut = 75;
          EnvironmentVariables =
            service.EnvironmentVariables
            // {
              PATH = "${lib.makeBinPath [tartOffline git]}:/usr/bin:/bin:/usr/sbin:/sbin";
            };
          ProgramArguments = ["${checkWorker}"];
        };
    };
  };
}
