# Outpost

Outpost is a native SwiftUI app for macOS and iOS. This build uses deterministic local projects, tasks, and terminal sessions. Changes and terminal input are held for the current app run.

## Open in Xcode

Run from the repository root with Xcode selected. Xcode 27.2 was used for this slice. The deployment targets are macOS 26 and iOS 26. The pinned GhosttyNextKit supports iOS Simulator on Apple Silicon.

```sh
bash apps/outpost/prepare-ghostty.sh
open apps/outpost/Outpost.xcodeproj
```

The first command verifies and stages the pinned GhosttyNextKit binary. It accepts the path to the previously verified ZIP as an optional argument for offline setup. See the [pin, license and provenance](../../docs/outpost-terminal-spike.md#dependency-and-source-inspection). Select the Outpost scheme and a Mac or iOS Simulator destination, then press Run. Running on a physical iPhone requires selecting your signing team in Xcode.

## Build and launch from Terminal

```sh
project=apps/outpost/Outpost.xcodeproj
build_dir="$PWD/apps/outpost/.build"

xcodebuild -project "$project" -scheme Outpost -derivedDataPath "$build_dir" \
  -destination 'platform=macOS' build
open "$build_dir/Build/Products/Debug/Outpost.app"

xcodebuild -project "$project" -scheme Outpost -derivedDataPath "$build_dir" \
  -destination 'generic/platform=iOS Simulator' build
xcrun simctl list devices available
```

Use an installed simulator UUID. Skip `boot` if it is already running.

```sh
simulator='PASTE-SIMULATOR-UUID'
xcrun simctl boot "$simulator"
xcrun simctl bootstatus "$simulator" -b
xcrun simctl install "$simulator" \
  "$build_dir/Build/Products/Debug-iphonesimulator/Outpost.app"
xcrun simctl launch "$simulator" dev.basecamp.outpost
```

Use Xcode’s Device Hub to interact with the simulator and open or close the iPhone Duo. On iOS Simulator, switch appearance with `xcrun simctl ui "$simulator" appearance dark` or `light`. Run the workspace UI test with **Product → Test** in Xcode. Its test report includes captures of Projects, Workspace, Terminal, Review, Blocked and Settings for reviewing Liquid Glass and artwork continuity.

## Review the fixture

- In Basecamp, open Project Conversation, focus the terminal, enter a line, and press Return. The fixture echoes submitted text. On iOS, the keyboard toolbar button focuses the terminal. Use the keyboard-down button directly above the keys to hide the keyboard. The terminal menu provides Escape, Tab, arrows, and Control-C.
- Open **Native terminal workspace** and use the status menu for the review summary and sample PR link. Open **Publishing preflight** for its blocker and next step. Open **Transcript export** to try interrupting or canceling a local task.
- Open Settings to see connection status. Resize the Mac window and open or close the iPhone Duo while a conversation is selected. Check the artwork in both appearances and compare with the [design system](../../docs/design.md). The [Outpost design skill](../../skills/outpost-design/SKILL.md) points to the project’s UI guidance.
