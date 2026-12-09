{
  cfg,
  lib,
  pkgs,
  tartEnvironment,
}: let
  signed = cfg.signedDaemon;
  directory = "/Library/Basecamp";
  app = "${directory}/BasecampDaemon.app";
  configFile = pkgs.writeText "basecamp-daemon.json" (builtins.toJSON {
    inherit (cfg) accountId allowStanding;
    inherit (signed) tools;
    storage = tartEnvironment;
  });
  # Keep a plain directory in the store so the installed bundle is the only
  # app with this identifier that System Settings can discover.
  bundle =
    pkgs.runCommandLocal "basecamp-signed-daemon" {
      inherit (signed) archive sha256;
    } ''
      printf '%s  %s\n' "$sha256" "$archive" | sha256sum -c -
      mkdir -p "$out/bundle"
      tar -xzf "$archive" -C "$out/bundle" --strip-components=1 --no-same-owner --no-same-permissions
      actual=$(find "$out/bundle" -mindepth 1 -printf '%y %P\n' | sort)
      expected='d Contents
      d Contents/MacOS
      d Contents/_CodeSignature
      f Contents/Info.plist
      f Contents/MacOS/basecamp-daemon
      f Contents/_CodeSignature/CodeResources'
      if [ "$actual" != "$expected" ]; then
        echo 'Unexpected files or types in the signed Basecamp bundle' >&2
        exit 1
      fi
      chmod 0555 "$out/bundle/Contents/MacOS/basecamp-daemon"
    '';
  requirement = ''=identifier "org.basecamp.service" and certificate leaf = H"${signed.signerFingerprint}"'';
in {
  program = "${app}/Contents/MacOS/basecamp-daemon";

  # launchd compares plists during activation. Force a reload when either the
  # signed bytes or root-owned service configuration changes.
  generation = "${configFile}:${signed.sha256}:${signed.signerFingerprint}";

  stage = ''
    (
      set -eu
      directory=${directory}
      app=${app}
      config="$directory/daemon.json"
      check_root_path() {
        local item=$1 acl
        [[ ! -L "$item" && "$(/usr/bin/stat -f %u "$item")" == 0 ]]
        [[ -z "$(/usr/bin/find "$item" -prune \( -perm -020 -o -perm -002 \) -print)" ]]
        acl=$(/bin/ls -lde "$item")
        [[ -n "$acl" && "$acl" != *$'\n'* ]]
      }

      check_root_path /Library
      if [[ ! -e "$directory" && ! -L "$directory" ]]; then
        /usr/bin/install -d -m 0755 -o root -g wheel "$directory"
      fi
      [[ -d "$directory" ]]
      check_root_path "$directory"
      if [[ -e "$app" || -L "$app" ]]; then
        [[ -d "$app" ]]
        for item in "$app" "$app/Contents" "$app/Contents/MacOS" "$app/Contents/_CodeSignature" \
          "$app/Contents/Info.plist" "$app/Contents/MacOS/basecamp-daemon" "$app/Contents/_CodeSignature/CodeResources"; do
          check_root_path "$item"
        done
        [[ "$(/usr/bin/plutil -extract CFBundleIdentifier raw "$app/Contents/Info.plist")" == org.basecamp.service ]]
      fi
      if [[ -e "$config" || -L "$config" ]]; then
        [[ -f "$config" ]]
        check_root_path "$config"
      fi

      scratch=$(/usr/bin/mktemp -d "$directory/.daemon-install.XXXXXX")
      installed=false
      # Invoked by the EXIT trap in this subshell.
      # shellcheck disable=SC2329
      cleanup() {
        if [[ $installed == true || ! -d "$scratch/previous" ]]; then
          /bin/rm -rf "$scratch"
        else
          printf 'Previous Basecamp bundle retained for recovery at %s\n' "$scratch/previous" >&2
        fi
      }
      trap cleanup EXIT
      candidate="$scratch/BasecampDaemon.app"
      /usr/bin/ditto ${bundle}/bundle "$candidate"
      /usr/sbin/chown -R root:wheel "$candidate"
      /bin/chmod -RN "$candidate"
      /bin/chmod -R a+rX,go-w "$candidate"
      /usr/bin/codesign --verify --strict -R ${lib.escapeShellArg requirement} "$candidate"
      [[ "$(/usr/bin/plutil -extract CFBundleIdentifier raw "$candidate/Contents/Info.plist")" == org.basecamp.service ]]
      [[ "$(/usr/bin/plutil -extract CFBundleExecutable raw "$candidate/Contents/Info.plist")" == basecamp-daemon ]]
      /usr/bin/install -m 0444 -o root -g wheel ${configFile} "$scratch/daemon.json"

      if [[ -d "$app" ]] && /usr/bin/diff -qr "$app" "$candidate" >/dev/null &&
        /usr/bin/cmp -s "$config" "$scratch/daemon.json"; then
        exit 0
      fi
      if [[ -d "$app" ]]; then
        /bin/mv "$app" "$scratch/previous"
      fi
      if ! /bin/mv "$candidate" "$app"; then
        if [[ -d "$scratch/previous" ]]; then /bin/mv "$scratch/previous" "$app"; fi
        exit 1
      fi
      if ! /bin/mv -f "$scratch/daemon.json" "$config"; then
        /bin/mv "$app" "$candidate"
        if [[ -d "$scratch/previous" ]]; then /bin/mv "$scratch/previous" "$app"; fi
        exit 1
      fi
      installed=true
    )
  '';
}
