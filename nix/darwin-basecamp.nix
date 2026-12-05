{
  basecamp,
  tartOffline,
}: {
  config,
  lib,
  pkgs,
  ...
}: let
  cfg = config.services.basecamp;
  user = "basecamp";
  home = "/private/var/db/basecamp";
  rexBundle = "/Library/Basecamp/RexServer.rex";
  rex = "${rexBundle}/Contents/MacOS/rex";
  sha256 = lib.types.strMatching "[0-9a-f]{64}";
  id = toString cfg.accountId;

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
    + lib.optionalString cfg.allowStanding " -allow-standing";

  rexConfig = pkgs.writeText "basecamp-rex-init.lua" ''
    rex.set("resume.defaults", false)
  '';

  startRex = pkgs.writeShellScript "basecamp-start-rex" ''
    set -eu
    printf '%s  %s\n' ${lib.optionalString (cfg.rex.sha256 != null) cfg.rex.sha256} ${rex} | /usr/bin/shasum -a 256 -c - >/dev/null
    mkdir -p -m 0700 "$REX_HOME" "$REX_RUNTIME_DIR" ${home}/rex-state
    exec ${rex} --autostart=false server run --listen unix://${home}/rex.sock \
      --socket-mode 0600 --state-dir ${home}/rex-state --config ${rexConfig} \
      --no-fs --max-sessions 1 --max-blocks 1 --max-windows 1 --max-panes 1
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

    rex = {
      enable = lib.mkEnableOption "the dedicated headless Rex server LaunchDaemon";

      sha256 = lib.mkOption {
        type = lib.types.nullOr sha256;
        default = null;
        description = "Reviewed SHA-256 digest of the locally staged /Library/Basecamp/RexServer.rex/Contents/MacOS/rex executable.";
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
        assertion = !cfg.rex.enable || cfg.rex.sha256 != null;
        message = "services.basecamp.rex.enable requires services.basecamp.rex.sha256 matching the staged /Library/Basecamp/RexServer.rex executable.";
      }
    ];

    environment.systemPackages = [cfg.package];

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
          # Rex is an existing proprietary signed helper bundle. Keep it outside the public Nix store.
          for path in /Library /Library/Basecamp ${rexBundle} ${rexBundle}/Contents ${rexBundle}/Contents/MacOS ${rexBundle}/Contents/_CodeSignature ${rexBundle}/Contents/Resources ${rex} ${rexBundle}/Contents/Info.plist ${rexBundle}/Contents/_CodeSignature/CodeResources "${rexBundle}/Contents/Resources/App Icon.icns"; do
            check_root_path "$path"
          done
          [[ -f ${rex} && -x ${rex} ]]
          printf '%s  %s\n' ${cfg.rex.sha256} ${rex} | /usr/bin/shasum -a 256 -c -
          /usr/bin/codesign --verify --strict -R '=identifier "com.superlogical.rex.server" and anchor apple generic and certificate leaf[subject.OU] = "AG92C3PT77"' ${rexBundle}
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
    '';

    launchd.daemons.basecamp-daemon.serviceConfig =
      service
      // {
        Label = "org.basecamp.daemon";
        ProgramArguments = [
          "/bin/sh"
          "-c"
          controlExec
        ];
        EnvironmentVariables =
          service.EnvironmentVariables
          // {
            PATH = "${lib.makeBinPath [tartOffline]}:/usr/bin:/bin:/usr/sbin:/sbin";
          };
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
