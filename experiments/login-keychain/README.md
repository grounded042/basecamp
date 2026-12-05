# Synthetic login Keychain and LaunchAgent verification

Run on the intended Mac as the owner while logged in normally. The fixture creates only two uniquely labeled synthetic items per version. It uses the system login Keychain, a separate Aqua LaunchAgent, and absolute paths to two ad hoc signed executables. The fixture binaries contain no provider or GitHub command. They start no worker and access no attempt ledger. The publisher child uses closed stdin, working directory `/` and the standing publisher's reduced environment. The LaunchAgent runs once per load so it cannot continually repeat a failed check. Only the optional lifecycle procedure installs a temporary user LaunchAgent plist for automatic execution at normal login.

The initial synthetic test was refused in the GUI domain. The following steps are verification gates. Stop on an unexpected authorization dialog or failed positive access check. The explicit Apple tool password prompts in the partition enrollment step are one-time owner enrollment operations. Keep login and Keychain passwords out of command arguments, files, environments and logs.

## Prepare and seed

From a clean or reviewed checkout, pick a fresh directory in a private, persistent location under your home. Keep it in place through all lifecycle cases. The fixture script requires simple path characters for plist generation and refuses existing directories on preparation.

```sh
fixture="$PWD/experiments/login-keychain/fixture.sh"
trial="$HOME/basecamp-login-fixture-$(/usr/bin/uuidgen)"
"$fixture" prepare "$trial"
"$fixture" seed "$trial" 1
```

Each role gets an explicit per-item ACL with one trusted app. The signing fixture imports a generated synthetic 2048-bit RSA key as sensitive and non-exportable. Its private bytes are disposable fixture input generated in memory. The fixture confirms the stored key by its exact label and refuses an unconfirmed export restriction. The helper reads and replaces only the exact synthetic generic password. The admin executable accepts only fixture labels. If preparation fails, use the targeted cleanup below.

For the exact-partition verification, set the partition on the **individual synthetic items** after successful seeding. Run this in an interactive owner terminal so Apple Security can request and consume the password directly for the enrollment operation. Read the selectors back from this snippet before executing either command. If an item or binary fingerprint cannot be confirmed, stop.

```sh
nonce=$(cat "$trial/nonce")
label="dev.basecamp.fixture.$nonce"
login_chain="$HOME/Library/Keychains/login.keychain-db"
version=1
item="$label-$version"
cdhash() {
  /usr/bin/codesign -d --verbose=4 "$1" 2>&1 |
    /usr/bin/sed -nE 's/^CDHash=([0-9a-f]{40})$/\1/p'
}
helper_hash=$(cdhash "$trial/helper-$version")
publisher_hash=$(cdhash "$trial/publisher-$version")
test -n "$helper_hash" && test -n "$publisher_hash" &&
  /usr/bin/security set-generic-password-partition-list \
    -a synthetic -s "$item" -S "cdhash:$helper_hash" "$login_chain" &&
  /usr/bin/security set-key-partition-list \
    -l "$item" -s -t private -S "cdhash:$publisher_hash" "$login_chain"
```

The Apple commands require exact service/account or private key label selectors. Keep the partitions at the specific CDHashes used during enrollment. These commands have not been applied to the synthetic login items in this implementation pass. [Apple Security tool manual](https://github.com/apple-oss-distributions/Security/blob/main/SecurityTool/macOS/security.1)

## Verify service identity, access, and denial

```sh
agent="gui/$(/usr/bin/id -u)/$label"
"$fixture" load "$trial" 1
# After the one-shot probe exits
"$fixture" check "$trial"
```

Keep the macOS build number, sanitized per-case output, both CDHashes, the GUI domain, service exit result and whether any dialog appeared. The positive cases prove token rotation and RSA signing by verifying a fresh challenge. They attempt export with the same authorized signer against the same key. The negative cases try the other role's item, an unrelated binary, changed builds with the same identifiers, and missing items. A full successful run ends with `PASS suite complete`. An unavailable executable or timeout is a failed test.

Repeat after stopping and loading the same agent. For a screen-lock check, use a 30-second delay and lock the screen normally immediately after loading. Wait for the probe to finish before unlocking. Compare its timestamp with the locked interval and record any dialog.

```sh
"$fixture" stop "$trial"
"$fixture" load "$trial" 1 30
# Owner locks and later unlocks the screen.
"$fixture" check "$trial"
```

For idle, leave the owner session logged in for the normal idle interval and rerun the probe without re-enrollment. For sleep/wake, use the Mac's normal sleep and wake controls and run the same probe again without any Keychain operation in between. Record whether the GUI session was locked during sleep and wake. If verifying while locked after wake, schedule the delayed case and capture its timestamp before unlocking. Record any wake-time dialog separately.

## Verify logout, reboot and normal login

Complete the immediate and restart probes first. From an owner terminal, install only the generated fixture plist as a temporary user LaunchAgent. Its label is unique to this directory and `RunAtLoad` starts the probe at the next normal login. Keep the fixture directory and both synthetic items in place.

```sh
local_plist="$HOME/Library/LaunchAgents/$label.plist"
mkdir -p "$HOME/Library/LaunchAgents"
test ! -e "$local_plist" &&
  /usr/bin/install -m 600 "$trial/$label.plist" "$local_plist"
```

1. Log out normally. If an independently available owner terminal can inspect launchd while the GUI session is logged out, verify `/bin/launchctl print "$agent"` fails. Count any run before normal login as a failure. Use timestamps to reconcile the last probe.
2. Log in normally as the owner. Run `"$fixture" check "$trial"` and look for a new PID and timestamp with all assertions passing and zero extra dialogs or manual unlocks.
3. Reboot normally. Repeat the logged-out observation when available. Log in normally and rerun `check`. Record the new boot time with `/usr/sbin/sysctl -n kern.boottime` and compare it with the probe timestamp.
4. Remove the temporary fixture LaunchAgent plist before retiring the fixture. Verify its filename matches the unique fixture label.

If the logged-out observation is unavailable, mark that observation unverified. The positive checks require a fresh post-login run in each case.

## Rotate the fixture and test upgrade and rollback

Compare the two signed binaries for each role. The first CDHash requirement must match the first build and fail on the second build. Use the same checks for the publisher.

```sh
/usr/bin/codesign --verify --strict "$trial/helper-1"
/usr/bin/codesign --verify --strict "$trial/helper-2"
old_hash=$(cdhash "$trial/helper-1")
test -n "$old_hash" &&
  /usr/bin/codesign --verify -R "=cdhash H\"$old_hash\"" "$trial/helper-1"
if /usr/bin/codesign --verify -R "=cdhash H\"$old_hash\"" "$trial/helper-2"; then
  echo "FAIL changed build matched old requirement"
fi
```

For the same-path negative check, use the loaded fixture. Atomically replace **one** fixture binary with its changed counterpart under the original path. Kickstart the fixture and expect its positive assertion for that role to fail with an access refusal. A successful probe, authorization dialog, launch error or timeout fails this case. Restore the original bytes and rerun before testing the other role. Example for the publisher:

```sh
test ! -e "$trial/publisher-original" &&
  /bin/cp -p "$trial/publisher-1" "$trial/publisher-original" &&
  /bin/cp -p "$trial/publisher-2" "$trial/publisher-swap" &&
  /bin/mv -f "$trial/publisher-swap" "$trial/publisher-1" &&
  /bin/launchctl kickstart -k "$agent"
# Inspect the newest probe in probe.log. Expect signing access denial.
```

Restore the original after inspecting the denial and before running another case.

```sh
/bin/mv -f "$trial/publisher-original" "$trial/publisher-1"
(cd "$trial" && /usr/bin/shasum -a 256 -c SHA256)
```

For handover, stop the first probe, seed version 2 with `"$fixture" seed "$trial" 2`, and repeat the exact partition enrollment with `version=2`. Load and check version 2. The new binaries must work with their new, separately named items. The old executables must be denied on the new items and version 2's executables must have failed on version 1's items. Stop and retire version 1 explicitly. For rollback, prove the old items are missing, then reenroll a fresh synthetic credential under an explicitly approved old identity and repeat the same cross-access checks. Use a separate fixture directory if testing overlap. Never grant both identities to make this step pass.

For an actual Nix package comparison, build each reviewed checkout without switching the system and inspect the two outputs and their executables. Repeat the synthetic identity tests using the exact installed-form signed candidates before considering any real access.

```sh
package=$(nix build --no-link --print-out-paths .#basecamp)
/usr/bin/codesign --verify --strict "$package/bin/basecamp"
/usr/bin/codesign -d --verbose=4 "$package/bin/basecamp" 2>&1 |
  /usr/bin/sed -nE '/^(Identifier|CDHash)=/p'
/usr/bin/shasum -a 256 "$package/bin/basecamp"
```

## Cleanup

Boot out only this fixture. If you installed the optional persistent plist, remove that one file. Retire each version you seeded. Each Keychain deletion uses an exact synthetic reference with interaction disabled. If a deletion fails, record the failure and use the exact item label for owner cleanup in Keychain Access. Keep the sanitized result log if needed for review.

```sh
"$fixture" stop "$trial"
if [ -n "${local_plist:-}" ] && [ -f "$local_plist" ]; then
  /bin/rm -- "$local_plist"
fi
"$fixture" retire "$trial" 1
# Also retire version 2 if it was seeded.
```

See the [acceptance matrix](../../docs/standing-reliability.md#independent-acceptance-matrix) for evidence already collected and remaining gates.
