#!/bin/bash
# Runs from nix-darwin activation. The arguments also let the isolated lab
# exercise the same installer with a different bundle and identity.
set -euo pipefail
umask 077

fail() { printf 'Basecamp signing: %s\n' "$*" >&2; exit 1; }
exists() { [[ -e $1 || -L $1 ]]; }

[[ $EUID == 0 && $# == 5 ]] || fail 'expected root and five installer arguments'
directory=$1 name=$2 identifier=$3 executable=$4 source_config=$5
[[ $directory =~ ^/Library/[[:alnum:]._-]+$ && $directory != /Library/. && $directory != /Library/.. &&
   $name =~ ^[[:alnum:]][[:alnum:]._-]*$ && $identifier =~ ^[[:alnum:].-]+$ &&
   $executable == /* && -f $executable && -x $executable && -f $source_config ]] ||
  fail 'invalid installer arguments'

app="$directory/$name.app"
config="$directory/daemon.json"
identity="$directory/.daemon-signing"
signer="$directory/.daemon-signer"
generation="$executable:$source_config"

check_root_path() {
  local item=$1 acl
  [[ ! -L $item && $(/usr/bin/stat -f %u "$item") == 0 &&
     -z $(/usr/bin/find "$item" -prune \( -perm -020 -o -perm -002 \) -print) ]] ||
    fail "unsafe root-owned path: $item"
  acl=$(/bin/ls -lde "$item")
  [[ -n $acl && $acl != *$'\n'* ]] || fail "unexpected ACL: $item"
}

check_root_path /Library
if ! exists "$directory"; then
  /usr/bin/install -d -m 0755 -o root -g wheel "$directory"
fi
[[ -d $directory ]] || fail "expected a directory at $directory"
check_root_path "$directory"
lock="$directory/.daemon-install.lock"
if exists "$lock"; then
  check_root_path "$lock"
  [[ -f $lock ]] || fail "invalid lock file: $lock"
fi
exec 9>>"$lock"
/usr/bin/lockf -t 0 9 || fail 'another activation is signing the daemon'

if exists "$app"; then
  [[ -d $app ]] || fail "expected a bundle at $app"
  for item in "$app" "$app/Contents" "$app/Contents/MacOS" "$app/Contents/_CodeSignature" \
    "$app/Contents/Info.plist" "$app/Contents/MacOS/${executable##*/}" "$app/Contents/_CodeSignature/CodeResources"; do
    check_root_path "$item"
  done
fi
if exists "$config"; then
  check_root_path "$config"
  [[ -f $config ]] || fail "expected a regular configuration at $config"
fi

scratch=$(/usr/bin/mktemp -d "$directory/.daemon-install.XXXXXX")
candidate="$scratch/$name.app"
keychain="$scratch/signing.keychain-db"
installing=false

restore_installation() {
  if [[ -d $scratch/previous ]]; then
    if [[ -d $app ]]; then /bin/mv "$app" "$scratch/rejected" || return; fi
    /bin/mv "$scratch/previous" "$app" || return
  elif [[ ! -d $candidate ]]; then
    /bin/mv "$app" "$scratch/rejected" || return
  fi
  if [[ -f $scratch/previous.json ]]; then
    /bin/mv -f "$scratch/previous.json" "$config" || return
  elif [[ ! -f $scratch/daemon.json ]]; then
    /bin/rm -f "$config" || return
  fi
}

cleanup() {
  if [[ $installing == true ]] && ! restore_installation; then
    printf 'Basecamp activation backup retained at %s\n' "$scratch" >&2
    return 1
  fi
  if [[ -f $keychain ]]; then
    /usr/bin/security delete-keychain "$keychain" >/dev/null || return
  fi
  /bin/rm -rf "$scratch"
}
trap cleanup EXIT
trap 'exit 1' HUP INT TERM

certificate_fingerprint() {
  local value
  value=$(/usr/bin/openssl x509 -in "$1" -noout -fingerprint -sha1) || return
  value=${value#*=}
  value=${value//:/}
  [[ $value =~ ^[0-9A-Fa-f]{40}$ ]] || return 1
  printf '%s\n' "$value"
}

if ! exists "$identity" && ! exists "$signer" && ! exists "$app" && ! exists "$config"; then
  /bin/mkdir "$scratch/identity"
  /bin/cat >"$scratch/openssl.cnf" <<'EOF'
[req]
distinguished_name = dn
prompt = no
x509_extensions = signing
[dn]
CN = Basecamp Daemon
[signing]
basicConstraints = critical,CA:FALSE
keyUsage = critical,digitalSignature
extendedKeyUsage = codeSigning
EOF
  if ! /usr/bin/openssl req -x509 -newkey rsa:3072 -nodes -sha256 -days 3650 \
      -config "$scratch/openssl.cnf" -keyout "$scratch/identity/key.pem" \
      -out "$scratch/identity/cert.pem" >"$scratch/openssl.log" 2>&1; then
    fail 'could not generate a local code-signing identity'
  fi
  /bin/chmod 0400 "$scratch/identity/"*.pem
  certificate_fingerprint "$scratch/identity/cert.pem" >"$scratch/signer"
  /bin/chmod 0400 "$scratch/signer"
  /bin/mv "$scratch/identity" "$identity"
  /bin/mv "$scratch/signer" "$signer"
fi

[[ -d $identity && -f $signer ]] || fail 'the established identity is missing; restore the original signing files'
check_root_path "$identity"
[[ $(/usr/bin/stat -f %Lp "$identity") == 700 ]] || fail 'the signing directory must have mode 0700'
certificate="$identity/cert.pem"
private_key="$identity/key.pem"
for item in "$signer" "$certificate" "$private_key"; do
  [[ -f $item ]] || fail 'the established identity is incomplete; restore the original signing files'
  check_root_path "$item"
  [[ $(/usr/bin/stat -f %Lp "$item") == 400 ]] || fail "expected mode 0400 at $item"
done
fingerprint=$(certificate_fingerprint "$certificate") || fail 'invalid signing certificate'
[[ $fingerprint == "$(<"$signer")" ]] || fail 'signing certificate differs from the established identity'
/usr/bin/openssl x509 -in "$certificate" -checkend 0 -noout >/dev/null ||
  fail 'the signing certificate has expired; restore or explicitly rotate the identity'
not_before=$(/usr/bin/openssl x509 -in "$certificate" -noout -startdate)
valid_from=$(LC_ALL=C /bin/date -ju -f '%b %e %T %Y GMT' "${not_before#notBefore=}" +%s) ||
  fail 'could not read the local signing certificate validity'
[[ $(/bin/date +%s) -ge $valid_from ]] || fail 'the signing certificate is not valid yet; check the system clock'
cert_public_key=$(/usr/bin/openssl x509 -in "$certificate" -pubkey -noout)
key_public_key=$(/usr/bin/openssl pkey -passin pass: -in "$private_key" -pubout) ||
  fail 'could not read the local signing key'
[[ $cert_public_key == "$key_public_key" ]] || fail 'the local signing key and certificate do not match'

requirement="=identifier \"$identifier\" and certificate leaf = H\"$fingerprint\""
if [[ -d $app ]]; then
  /usr/bin/codesign --verify --strict -R "$requirement" "$app"
  if [[ $(/usr/bin/plutil -extract BasecampGeneration raw "$app/Contents/Info.plist" 2>/dev/null) == "$generation" ]] &&
    /usr/bin/cmp -s "$config" "$source_config"; then
    exit 0
  fi
fi

program=${executable##*/}
/bin/mkdir -p "$candidate/Contents/MacOS"
/usr/bin/install -m 0555 "$executable" "$candidate/Contents/MacOS/$program"
info="$candidate/Contents/Info.plist"
/usr/bin/plutil -create xml1 "$info"
/usr/bin/plutil -insert CFBundleIdentifier -string "$identifier" "$info"
/usr/bin/plutil -insert CFBundleExecutable -string "$program" "$info"
/usr/bin/plutil -insert CFBundleName -string "$name" "$info"
/usr/bin/plutil -insert CFBundlePackageType -string APPL "$info"
/usr/bin/plutil -insert CFBundleVersion -string 1 "$info"
/usr/bin/plutil -insert LSBackgroundOnly -bool true "$info"
/usr/bin/plutil -insert BasecampGeneration -string "$generation" "$info"

# The temporary keychain and import are private to root inside the staging
# directory. security requires a nonempty one-use PKCS#12 import passphrase.
import_password=$(/usr/bin/openssl rand -hex 24)
BASECAMP_IMPORT_PASSWORD=$import_password /usr/bin/openssl pkcs12 -export \
  -inkey "$private_key" -in "$certificate" \
  -out "$scratch/identity.p12" -passout env:BASECAMP_IMPORT_PASSWORD
/usr/bin/security create-keychain -p '' "$keychain"
/usr/bin/security unlock-keychain -p '' "$keychain"
/usr/bin/security import "$scratch/identity.p12" -k "$keychain" -P "$import_password" -x -T /usr/bin/codesign
unset import_password
/usr/bin/codesign --force --sign "$fingerprint" --keychain "$keychain" \
  --options runtime --timestamp=none "$candidate"
/usr/bin/security delete-keychain "$keychain"
/bin/rm "$scratch/identity.p12"
/usr/sbin/chown -R root:wheel "$candidate"
/bin/chmod -R a+rX,go-w "$candidate"
/usr/bin/codesign --verify --strict -R "$requirement" "$candidate"
/usr/bin/install -m 0444 -o root -g wheel "$source_config" "$scratch/daemon.json"

if [[ -f $config ]]; then
  /bin/cp -p "$config" "$scratch/previous.json"
fi
installing=true
if [[ -d $app ]]; then
  /bin/mv "$app" "$scratch/previous"
fi
/bin/mv "$candidate" "$app"
/bin/mv -f "$scratch/daemon.json" "$config"
installing=false
