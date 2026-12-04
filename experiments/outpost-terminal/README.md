# Outpost terminal fixture

This disposable macOS and iOS SwiftUI app feeds deterministic bytes to the pinned `GhosttyTerminal` view. The package handles rendering, keys, the iOS keyboard accessory, scrolling, and selection. The fixture responds to input with hex bytes and to resize events with the renderer's current grid. The workspace adds a help rail at 720 points and keeps the terminal mounted as that rail comes and goes. The native toolbar controls sit outside the opaque terminal.

## Build and launch

Run from the repository root with full Xcode, an installed iOS simulator runtime, and access to the public GitHub package and asset URLs for the first build. These commands use Xcode 27.2 at its installed path. Change `DEVELOPER_DIR` only if your installation is elsewhere. The app targets macOS and iOS 26 or later for native Liquid Glass. Builds use the checked-in SwiftPM pins and require no signing identity.

```sh
cd experiments/outpost-terminal
export DEVELOPER_DIR=/Applications/Xcode.app/Contents/Developer
export GIT_CONFIG_GLOBAL=/dev/null GIT_CONFIG_SYSTEM=/dev/null GIT_TERMINAL_PROMPT=0
build_dir=$(mktemp -d "${TMPDIR:-/tmp}/outpost-terminal.XXXXXX")

xcodebuild -project OutpostTerminal.xcodeproj -scheme OutpostTerminal \
  -onlyUsePackageVersionsFromResolvedFile -scmProvider system \
  -derivedDataPath "$build_dir" -destination 'generic/platform=macOS' \
  CODE_SIGNING_ALLOWED=NO build
open "$build_dir/Build/Products/Debug/OutpostTerminal.app"

xcodebuild -project OutpostTerminal.xcodeproj -scheme OutpostTerminal \
  -onlyUsePackageVersionsFromResolvedFile -scmProvider system \
  -derivedDataPath "$build_dir" -destination 'generic/platform=iOS Simulator' \
  CODE_SIGNING_ALLOWED=NO build
xcrun simctl list devices available
```

Set `simulator` to the UUID of an existing iOS 26 or later simulator from that list. Run `boot` only if that device is shut down.

```sh
simulator='PASTE-SIMULATOR-UUID'
xcrun simctl boot "$simulator"
xcrun simctl bootstatus "$simulator" -b
open -a "$DEVELOPER_DIR/Applications/Simulator.app" --args -CurrentDeviceUDID "$simulator"
xcrun simctl install "$simulator" \
  "$build_dir/Build/Products/Debug-iphonesimulator/OutpostTerminal.app"
xcrun simctl launch "$simulator" dev.basecamp.outpost-terminal-fixture
```

## Evaluate the fixture

1. Inspect red and green text, a blue background, bold, italic and underline. Compare the two cell rulers to check that `界` and `山` occupy two cells. Check that the combining accent and emoji render, and that the cursor-motion sample reads `Cursor: [OK   ]`.
2. Focus the terminal and type `a`, then try Return, Tab, Escape, the up arrow and Control-C. The fixture prints the bytes per callback. Typical results are `61`, `0D`, `09`, `1B`, `1B 5B 41`, and `03`. On iOS use the terminal's keyboard accessory and try a hardware keyboard separately.
3. Scroll up through numbered lines. On iOS, drag to scroll and double-tap or long-press a word to select it. Drag a selection handle and try the native edit menu. Use the replay button and check that the numbered history is restored from the fixture and can be scrolled again.
4. Toggle the alternate screen, type and resize, then toggle back or press `q`. The cursor is hidden on the alternate screen and returns with the main screen and its scrollback.
5. Resize the Mac window across the 720-point layout threshold. On iOS, try a compact phone simulator and a wider iPad simulator or an expanded device when available. Check that the grid updates and that existing history stays available. Check software keyboard insets, both system appearances, and toolbar readability around the opaque terminal.

See the [spike report](../../docs/outpost-terminal-spike.md) for dependency review and platform evidence.
