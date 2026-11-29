{
  tart,
  softnet,
}: {
  config,
  lib,
  pkgs,
  ...
}: let
  cfg = config.services.basecamp.softnetIsolation;
  account = "_basecamp_softnet";
  binary = "${softnet}/bin/softnet";
  block = "in 0.0.0.0/0,out 0.0.0.0/0";
  control = "out proto tcp @host port 18080";
  mac = "([0-9A-Fa-f]{2}\\:){5}[0-9A-Fa-f]{2}";
  sudoBlock = "in 0[.]0[.]0[.]0/0\\,out 0[.]0[.]0[.]0/0";
  drop = "--user ${account} --group ${account}";
  shim = pkgs.writeShellScriptBin "softnet" ''
    set -eu
    if [[ $# != 4 || "$1" != --vm-fd || "$2" != 0 || "$3" != --vm-mac-address ]]; then
      exit 64
    fi
    case "$BASECAMP_SOFTNET_MODE" in
      deny) set -- "$@" --block ${lib.escapeShellArg block} ;;
      control) set -- "$@" --block ${lib.escapeShellArg block} --allow ${lib.escapeShellArg control} ;;
      *) exit 64 ;;
    esac
    exec /usr/bin/sudo -n -u root -g wheel -- ${binary} "$@" ${drop}
  '';
  launcher = pkgs.writeShellScriptBin "basecamp-softnet-run" ''
    set -eu
    if [[ $# != 3 || ( "$1" != deny && "$1" != control ) || "$2" != /dev/tty* ]]; then
      echo 'Usage: basecamp-softnet-run deny|control /dev/tty... VM_NAME' >&2
      exit 64
    fi
    if [[ "$(/usr/bin/id -un)" != ${account} || -t 1 || "''${TART_HOME:-}" != /* ]]; then
      echo 'Use the dedicated account, a private absolute TART_HOME, and redirect stdout.' >&2
      exit 64
    fi
    if [[ -L "$TART_HOME" || "$(/usr/bin/stat -f '%u:%Lp' "$TART_HOME")" != "$(/usr/bin/id -u):700" ]]; then
      echo 'TART_HOME must be a private directory owned by the dedicated account.' >&2
      exit 64
    fi
    exec /usr/bin/env -i PATH=${shim}/bin:/usr/bin:/bin HOME=/var/empty \
      TART_HOME="$TART_HOME" BASECAMP_SOFTNET_MODE="$1" \
      ${tart}/bin/tart run --no-graphics --no-audio --no-clipboard \
      --no-keyboard --no-pointer --serial-path "$2" --net-softnet -- "$3"
  '';
in {
  options.services.basecamp.softnetIsolation = {
    enable = lib.mkEnableOption "the dedicated Basecamp Softnet test account and launch command";
    uid = lib.mkOption {
      type = lib.types.ints.positive;
      description = "Unused local UID assigned to the Softnet test account.";
    };
    gid = lib.mkOption {
      type = lib.types.ints.positive;
      description = "Unused local GID assigned to the Softnet test group.";
    };
  };

  config = lib.mkIf cfg.enable {
    assertions = [
      {
        assertion = pkgs.stdenv.hostPlatform.system == "aarch64-darwin";
        message = "The Basecamp Softnet test requires Apple Silicon.";
      }
    ];
    users.knownUsers = [account];
    users.knownGroups = [account];
    users.users.${account} = {
      inherit (cfg) uid;
      gid = cfg.gid;
      home = "/var/empty";
      shell = "/usr/bin/false";
      isHidden = true;
    };
    users.groups.${account}.gid = cfg.gid;
    security.sudo.extraConfig = ''
      Cmnd_Alias BASECAMP_SOFTNET_TEST = \
        ${binary} ^--vm-fd 0 --vm-mac-address ${mac} --block ${sudoBlock} ${drop}$, \
        ${binary} ^--vm-fd 0 --vm-mac-address ${mac} --block ${sudoBlock} --allow ${control} ${drop}$
      Defaults!BASECAMP_SOFTNET_TEST env_reset, !use_pty, env_keep -= "SENTRY_DSN CIRRUS_SENTRY_TAGS"
      ${account} ALL=(root:wheel) NOPASSWD:NOSETENV:NOLOG_INPUT:NOLOG_OUTPUT: BASECAMP_SOFTNET_TEST
    '';
    environment.systemPackages = [launcher];
  };
}
