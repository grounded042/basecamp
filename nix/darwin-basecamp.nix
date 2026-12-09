{
  basecamp,
  basecampDaemon,
  codexHost,
  workerImage,
  tartOffline,
  rexServer,
}: {
  config,
  lib,
  pkgs,
  ...
}: let
  cfg = config.services.basecamp;
  user = "basecamp";
  home = "/private/var/db/basecamp";
  rexBundle = "${cfg.rex.package}/libexec/RexServer.rex";
  rex = "${rexBundle}/Contents/MacOS/rex";
  id = toString cfg.accountId;
  storage = cfg.tartStorage;
  tartEnvironment = lib.optionalAttrs (storage != null) {
    TART_HOME = "${storage.mountPoint}/tart";
    BASECAMP_TART_VOLUME_UUID = storage.volumeUUID;
    BASECAMP_TART_WARN_FREE_GB = toString storage.warnFreeGB;
    BASECAMP_TART_MIN_FREE_GB = toString storage.minFreeGB;
  };
  overrides =
    if cfg.signedDaemon == null
    then {}
    else cfg.signedDaemon.tools;
  codex = overrides.codex or "";
  publisher = overrides.publisher or "";
  deployment = pkgs.writeText "basecamp-daemon.json" (builtins.toJSON {
    inherit (cfg) accountId allowStanding;
    storage = tartEnvironment;
    tools = lib.optionalAttrs cfg.allowStanding {
      tart = overrides.tart or (lib.getExe tartOffline);
      codex =
        if codex == ""
        then "${codexHost}/bin/codex"
        else codex;
      publisher =
        if publisher == ""
        then lib.getExe cfg.package
        else publisher;
      image = workerImage;
    };
  });
  signed = lib.optionalAttrs (cfg.signedDaemon != null) (import ./signed-daemon.nix {
    inherit basecampDaemon deployment lib;
  });

  requiredDirs =
    [
      home
      "${home}/control"
      "${home}/control/profiles"
      "${home}/secrets"
      "${home}/secrets/siwc"
      "${home}/secrets/github-app"
      "${home}/standing"
    ]
    ++ lib.optionals cfg.rex.enable [
      "${home}/rex-home"
      "${home}/rex-runtime"
      "${home}/rex-state"
    ];

  service = {
    UserName = user;
    GroupName = user;
    WorkingDirectory = home;
    Umask = 63;
    ExitTimeOut = 60;
    RunAtLoad = true;
    KeepAlive = true;
    ThrottleInterval = 15;
    EnvironmentVariables = {
      HOME = home;
      USER = user;
      LOGNAME = user;
      SHELL = "/usr/bin/false";
      PATH = "/usr/bin:/bin:/usr/sbin:/sbin";
    };
  };

  controlExec =
    "/bin/wait4path /nix/store && exec ${lib.getExe cfg.package} serve -state ${home}/control -secrets ${home}/secrets"
    + lib.optionalString cfg.allowStanding " -deployment ${deployment}";

  rexConfig = pkgs.writeText "basecamp-rex-init.lua" ''
    rex.set("resume.defaults", false)
  '';

  startRex = pkgs.writeShellScript "basecamp-start-rex" ''
    set -eu
    mkdir -p -m 0700 "$REX_HOME" "$REX_RUNTIME_DIR" ${home}/rex-state
    exec ${rex} --autostart=false server run --listen unix://${home}/rex.sock \
      --socket-mode 0600 --state-dir ${home}/rex-state --config ${rexConfig} \
      --no-fs --max-sessions 1 --max-blocks 1 --max-windows 1 --max-panes 1
  '';

  # Minimal unprivileged local operator wrapper for routine control commands.
  # Preserves the existing macOS sudo boundary (zero sudoers rules, zero setuid,
  # zero socket permission widening). Its subcommand allowlist is an ergonomic
  # guardrail rather than an independent security boundary (any caller able to
  # authenticate to `sudo -u basecamp` can invoke basecamp directly).
  operatorWrapper = pkgs.writeShellScriptBin "basecamp-ctl" ''
    set -eu
    usage() {
      /bin/cat >&2 <<'EOF'
usage: basecamp-ctl {status|project|job|reviews} [args...]

Routine local operator wrapper for the dedicated Basecamp service.
Uses standard interactive sudo authentication with a scrubbed environment.
Grant renewal and scope updates (basecamp standing renew|scope) and credential
enrollment remain separate explicit administrative commands.
EOF
    }
    if [ "$#" -eq 0 ]; then
      usage
      exit 2
    fi
    case "$1" in
      -h|-help|--help)
        usage
        exit 0
        ;;
      status|project|job|reviews)
        ;;
      *)
        printf 'basecamp-ctl: unsupported subcommand "%s" (only routine control commands status, project, job, and reviews are permitted)\n' "$1" >&2
        exit 2
        ;;
    esac
    if [ "$(/usr/bin/id -u)" -eq ${id} ]; then
      exec /usr/bin/env -i \
        HOME=${home} USER=${user} LOGNAME=${user} \
        SHELL=/usr/bin/false PATH=/usr/bin:/bin:/usr/sbin:/sbin \
        BASECAMP_STATE=${home}/control \
        BASECAMP_OPERATOR_COMMAND=basecamp-ctl \
        BASECAMP_SERVICE_USER=${user} \
        BASECAMP_SERVICE_HOME=${home} \
        BASECAMP_ADMIN_BIN=/run/current-system/sw/bin/basecamp \
        ${lib.getExe cfg.package} "$@"
    fi
    exec /usr/bin/sudo -u ${user} -- /usr/bin/env -i \
      HOME=${home} USER=${user} LOGNAME=${user} \
      SHELL=/usr/bin/false PATH=/usr/bin:/bin:/usr/sbin:/sbin \
      BASECAMP_STATE=${home}/control \
      BASECAMP_OPERATOR_COMMAND=basecamp-ctl \
      BASECAMP_SERVICE_USER=${user} \
      BASECAMP_SERVICE_HOME=${home} \
      BASECAMP_ADMIN_BIN=/run/current-system/sw/bin/basecamp \
      ${lib.getExe cfg.package} "$@"
  '';
in {
  options.services.basecamp = {
    enable = lib.mkEnableOption "the dedicated Basecamp macOS system service";

    package = lib.mkOption {
      type = lib.types.package;
      default = basecamp;
      description = "Pinned Basecamp package providing the control daemon and CLI.";
    };

    accountId = lib.mkOption {
      type = lib.types.ints.between 502 59999;
      default = 5500;
      description = "Reserved non-admin UID and GID for the dedicated basecamp service account.";
    };

    allowStanding = lib.mkEnableOption "standing job execution using explicitly registered, SHA-256-pinned standing policies";

    signedDaemon = lib.mkOption {
      default = if storage == null then null else {};
      defaultText = lib.literalExpression "if services.basecamp.tartStorage == null then null else {}";
      description = "Locally signed daemon bundle installed for one-time Full Disk Access. Enabled by default for external Tart storage.";
      type = lib.types.nullOr (lib.types.submodule {
        options = {
          tools = {
            tart = lib.mkOption {
              type = lib.types.strMatching "/.+";
              default = lib.getExe tartOffline;
              description = "Root-owned Tart executable for this deployment.";
            };
            codex = lib.mkOption {
              type = lib.types.strMatching "(/.+)?";
              default = "";
              description = "Optional root-owned Codex override. Defaults to the packaged Codex release.";
            };
            publisher = lib.mkOption {
              type = lib.types.strMatching "(/.+)?";
              default = "";
              description = "Optional root-owned publisher override. Defaults to the installed Basecamp package.";
            };
          };
        };
      });
    };

    tartStorage = lib.mkOption {
      default = null;
      description = "Dedicated mounted APFS volume for private Tart job inventories. Omit to use the existing per-job temporary storage.";
      type = lib.types.nullOr (lib.types.submodule {
        options = {
          mountPoint = lib.mkOption {
            type = lib.types.strMatching "/Volumes/[^/:]+";
            default = "/Volumes/Basecamp";
            description = "Exact APFS mount point. The operator provisions the private tart directory directly beneath it.";
          };
          volumeUUID = lib.mkOption {
            type = lib.types.strMatching "[0-9A-Fa-f]{8}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{12}";
            description = "APFS Volume UUID to verify at the configured mount point before Tart execution.";
          };
          warnFreeGB = lib.mkOption {
            type = lib.types.ints.between 1 18446744073;
            default = 150;
            description = "Warn below this much available execution space in decimal GB.";
          };
          minFreeGB = lib.mkOption {
            type = lib.types.ints.between 1 18446744073;
            default = 100;
            description = "Refuse new Tart execution below this much available space in decimal GB.";
          };
        };
      });
    };

    rex = {
      enable = lib.mkOption {
        type = lib.types.bool;
        default = true;
        description = "Whether to enable the dedicated headless Rex server LaunchDaemon when Basecamp is enabled.";
      };

      package = lib.mkOption {
        type = lib.types.package;
        default = rexServer;
        description = "Pinned Basecamp Rex server package providing the vendor-signed RexServer.rex bundle.";
      };
    };
  };

  config = lib.mkIf cfg.enable {
    assertions = [
      {
        assertion = pkgs.stdenv.hostPlatform.system == "aarch64-darwin";
        message = "The Basecamp macOS service requires Apple Silicon (aarch64-darwin).";
      }
      {
        assertion = config.system.primaryUser != user;
        message = "The dedicated Basecamp service account must not be configured as system.primaryUser.";
      }
      {
        assertion = storage == null || storage.minFreeGB <= storage.warnFreeGB;
        message = "Basecamp tartStorage.minFreeGB must not exceed tartStorage.warnFreeGB.";
      }
    ];

    environment.systemPackages = [cfg.package operatorWrapper];

    users.knownUsers = [user];
    users.knownGroups = [user];
    users.users.${user} = {
      uid = cfg.accountId;
      gid = cfg.accountId;
      isHidden = true;
      description = "Basecamp service";
      inherit home;
      shell = "/usr/bin/false";
    };
    users.groups.${user}.gid = cfg.accountId;

    system.activationScripts.preActivation.text = lib.mkBefore ''
      (
        set -eu
        check_root_path() {
          local path=$1 writable acl
          [[ ! -L "$path" && "$(/usr/bin/stat -f %u "$path")" == 0 ]]
          writable=$(/usr/bin/find "$path" -prune \( -perm -020 -o -perm -002 \) -print)
          [[ -z "$writable" ]]
          acl=$(/bin/ls -lde "$path")
          [[ -n "$acl" && "$acl" != *$'\n'* ]]
        }
        check_service_dir() {
          local dir=$1 acl
          acl=$(/bin/ls -lde "$dir" 2>/dev/null || true)
          if [[ ! -d "$dir" || -L "$dir" || "$(/usr/bin/stat -f '%Su:%Sg:%Lp' "$dir")" != ${user}:${user}:700 ]] ||
             [[ -z "$acl" || "$acl" == *$'\n'* ]]; then
            echo "Refusing unsafe existing Basecamp directory: $dir" >&2
            exit 1
          fi
        }

        for path in /private /private/var /private/var/db; do
          check_root_path "$path"
        done

        for directory in . /Search; do
          users=$(/usr/bin/dscl "$directory" -search /Users UniqueID ${id})
          groups=$(/usr/bin/dscl "$directory" -search /Groups PrimaryGroupID ${id})
          for entries in "$users" "$groups"; do
            if [[ -n "$entries" && "$(/usr/bin/awk '/^[^[:space:])]/ {print $1}' <<< "$entries")" != ${user} ]]; then
              echo "Basecamp UID or GID ${id} is already in use by another account or group" >&2
              exit 1
            fi
          done
        done

        if /usr/bin/id ${user} >/dev/null 2>&1; then
          if [[ "$(/usr/bin/id -u ${user}):$(/usr/bin/id -g ${user})" != ${id}:${id} ]] ||
             [[ "$(/usr/bin/dscl . -read /Groups/${user} PrimaryGroupID)" != "PrimaryGroupID: ${id}" ]] ||
             [[ "$(/usr/bin/dscl . -read /Users/${user} NFSHomeDirectory)" != "NFSHomeDirectory: ${home}" ]] ||
             [[ "$(/usr/bin/dscl . -read /Users/${user} UserShell)" != "UserShell: /usr/bin/false" ]] ||
             [[ "$(/usr/bin/id -Gn ${user})" =~ (^|[[:space:]])(admin|wheel|com\.apple\.access_ssh)([[:space:]]|$) ]]; then
            echo "Refusing conflicting or unsafe existing Basecamp account configuration" >&2
            exit 1
          fi
          for dir in ${lib.escapeShellArgs requiredDirs}; do
            if [[ -e "$dir" || -L "$dir" ]]; then
              check_service_dir "$dir"
            fi
          done
        else
          if [[ -e ${home} || -L ${home} ]]; then
            echo "Refusing to create Basecamp account because ${home} already exists" >&2
            exit 1
          fi
          for directory in . /Search; do
            users=$(/usr/bin/dscl "$directory" -search /Users RecordName ${user})
            groups=$(/usr/bin/dscl "$directory" -search /Groups RecordName ${user})
            if [[ -n "$users" || -n "$groups" ]]; then
              echo "Basecamp user or group name already exists in Directory Services" >&2
              exit 1
            fi
          done
        fi
        ${lib.optionalString cfg.rex.enable ''
        [[ -f ${lib.escapeShellArg rex} && -x ${lib.escapeShellArg rex} ]]
        /usr/bin/codesign --verify --strict -R '=identifier "com.superlogical.rex.server" and anchor apple generic and certificate leaf[subject.OU] = "AG92C3PT77"' ${lib.escapeShellArg rexBundle}
      ''}
      )
    '';

    system.activationScripts.launchd.text = lib.mkBefore ''
      (
        set -eu
        if [[ "$(/usr/bin/id -u ${user}):$(/usr/bin/id -g ${user})" != ${id}:${id} ]] ||
           [[ "$(/usr/bin/dscl . -read /Users/${user} NFSHomeDirectory)" != "NFSHomeDirectory: ${home}" ]] ||
           [[ "$(/usr/bin/dscl . -read /Users/${user} UserShell)" != "UserShell: /usr/bin/false" ]] ||
           [[ "$(/usr/bin/id -Gn ${user})" =~ (^|[[:space:]])(admin|wheel|com\.apple\.access_ssh)([[:space:]]|$) ]]; then
          echo "Unexpected Basecamp account attributes or group membership" >&2
          exit 1
        fi
        for dir in ${lib.escapeShellArgs requiredDirs}; do
          if [[ ! -e "$dir" && ! -L "$dir" ]]; then
            /usr/bin/install -d -o ${user} -g ${user} -m 0700 "$dir"
          fi
          acl=$(/bin/ls -lde "$dir" 2>/dev/null || true)
          if [[ ! -d "$dir" || -L "$dir" || "$(/usr/bin/stat -f '%Su:%Sg:%Lp' "$dir")" != ${user}:${user}:700 ]] ||
             [[ -z "$acl" || "$acl" == *$'\n'* ]]; then
            echo "Unexpected Basecamp directory permissions or ACL: $dir" >&2
            exit 1
          fi
        done
      )
      ${lib.optionalString (cfg.signedDaemon != null) signed.stage}
    '';

    launchd.daemons.basecamp-daemon.serviceConfig =
      service
      // {
        Label = "org.basecamp.daemon";
        ProgramArguments =
          if cfg.signedDaemon != null
          then [signed.program]
          else [
            "/bin/sh"
            "-c"
            controlExec
          ];
        EnvironmentVariables =
          if cfg.signedDaemon != null
          then {BASECAMP_DAEMON_GENERATION = signed.generation;}
          else
            service.EnvironmentVariables
            // {
              PATH = "${lib.makeBinPath [tartOffline]}:/usr/bin:/bin:/usr/sbin:/sbin";
            }
            // tartEnvironment;
      };

    launchd.daemons.basecamp-rex = lib.mkIf cfg.rex.enable {
      serviceConfig =
        service
        // {
          Label = "org.basecamp.rex";
          ProgramArguments = [
            "/bin/sh"
            "-c"
            "/bin/wait4path /nix/store && exec ${startRex}"
          ];
          EnvironmentVariables =
            service.EnvironmentVariables
            // {
              REX_HOME = "${home}/rex-home";
              REX_RUNTIME_DIR = "${home}/rex-runtime";
            };
        };
    };
  };
}
