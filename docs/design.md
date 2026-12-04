# Outpost design system

Status: owner-approved visual direction and terminal-first product direction, 2026-12-03. Exact layout, colors and materials are starting points to refine in running SwiftUI views, not pixel-perfect requirements. See [UX](ux.md), [architecture](architecture.md), and [roadmap](roadmap.md). This document does not authorize dependencies, implementation or deployment.

## Identity

Outpost is the native iPhone and Mac client for Basecamp, the self-hosted software factory. The app should feel like a quiet mountain lookout: calm, purposeful, warm and distinctly native. Twilight Lodge is the first theme. Follow system light/dark appearance by default. Keep theme artwork, palette and semantic styling separate from application logic so Alpine Dawn and Snowfield can be added later. No theme picker, theme engine or custom font is needed for v1.

The approved direction is dramatic alpine scenery, generous project spacing, native Liquid Glass navigation and real agent terminals. Avoid generic mountain-outline branding in navigation, decorative gradients, excessive glowing borders, nested cards, unnecessary badges, dashboard metrics and invented AI-chat surfaces. The artwork supplies the character; the UI supplies the clarity.

## Native materials and typography

Use platform SwiftUI navigation, toolbars, sheets, menus, lists, controls and SF Symbols. Use system Liquid Glass where appropriate for navigation and floating interactive controls, rather than drawing a simulated glass effect. Do not indiscriminately apply glass to every content row. Use native materials or sufficiently opaque content surfaces when needed for readability. Respect Dynamic Type, VoiceOver, Increase Contrast, Reduce Transparency, Reduce Motion, keyboard navigation and platform input conventions. Native controls and actual device behavior take precedence over generated mockups.

Use system SF typography and semantic text styles. Favor whitespace over separators; use 4/8/12/16/24/32 pt spacing as a starting scale, not a rigid grid. On compact screens start with approximately 76–84 pt project tiles and 12–16 pt separation, adjusting for content and accessibility. Avoid hard-coded row heights that clip larger text. Aim for at least standard platform touch targets. Use native sidebar rows on Mac and expanded layouts rather than forcing phone tiles into every column.

## Twilight Lodge palette

These are proposed artwork and accent tokens; native semantic foreground and background colors retain precedence. Validate contrast on actual devices before locking exact values.

| Role | Dark | Light |
| --- | --- | --- |
| Base | Midnight `#101820` | Morning Fog `#F2F1ED` |
| Secondary | Mountain Slate `#243440` | Glacier `#D9E1E5` |
| Supporting | Alpine Pine `#344940` | Stone `#A4B1B8` |
| Foreground reference | Snow `#E8E4DC` | Mountain Slate `#243440` |
| Ember accent | `#D9A66B` | `#A66D36` |

Ember is a restrained signature accent for active work and selected actions, not a requirement to tint every system control. Use semantic system colors for errors and warnings, and a clear label or symbol in addition to any status color. Working is not the same as connected; disconnected or stale state must be visible. An optional subtle ember animation may be considered later, respecting Reduce Motion; no motion is required in v1.

## Artwork

Use original, painterly alpine landscapes with recognizable rugged peaks, alpenglow, layered blue ridges, misty valleys and restrained evergreen silhouettes. More mountains, not vague hills. No text, branding, UI, people or busy hero objects in the background. The artwork should be visible and intentional on the project screen while content remains legible. Use subdued overlays or native materials as needed, not heavy permanent blur. Do not put mountain artwork behind terminal text.

Use distinct portrait and landscape compositions for both appearances. Select by available window geometry rather than device model or orientation alone; crop proportionally, never stretch or tile. Start with aspect-fill and an artwork-specific focal point, and check compact iPhone, expanded Duo, intermediate widths, Mac resizing, keyboard, safe areas and accessibility. For very small or content-dense views, a solid semantic surface is acceptable. The wide light artwork is more saturated than the portrait light artwork; adjust presentation during real device iteration rather than claiming exact visual parity. Source files are raster artwork, not final optimized Retina assets. Assess resolution, memory and packaging before production; do not upscale and claim new detail.

### Asset inventory

The following names describe the supplied source assets. The accompanying artwork archive uses these stable filenames; final Xcode asset catalog layout is intentionally undecided. Preserve originals separately from resized or compressed derivatives. Actual source dimensions are listed.

| Asset | File | Dimensions |
| --- | --- | --- |
| Dark portrait | `twilight-lodge-dark-portrait.png` | 863 × 1822 |
| Light portrait | `twilight-lodge-light-portrait.png` | 863 × 1822 |
| Dark landscape | `twilight-lodge-dark-landscape.png` | 1672 × 941 |
| Light landscape | `twilight-lodge-light-landscape.png` | 1672 × 941 |
| Outpost — Lookout | `outpost-lookout.png` | 1254 × 1254 |
| Range alternative | `outpost-range.png` | 1254 × 1254 |
| Camp alternative / future Basecamp identity | `basecamp-camp.png` | 1254 × 1254 |

The owner accepted the regenerated left-side lookout with warm windows and prominent mountains, the revised detailed Range landscape, and the Camp concept. Lookout is the intended default for Outpost; alternate app icons and a Basecamp icon are not v1 features. The assets are flat square illustrations, not layered Icon Composer projects. Export the required app-icon dimensions and let Apple apply the appropriate masks and effects. Evaluate legibility at small sizes and system dark/tinted appearances in the real app. Layered Icon Composer artwork is optional later, not a prerequisite for the terminal spike.

## Layout and navigation

- Compact iPhone: native navigation stack, a spacious project list, a native add-project toolbar action and system tab navigation for Projects, Activity and Settings where useful. Do not duplicate a Projects menu in the header. Push into the selected project and its conversations/tasks. Keep terminal space maximal; avoid persistent navigation chrome that competes with input.
- Expanded Duo and other regular-width layouts: adaptive sidebar and detail navigation, optionally a third column where the available width and task justify it. Keep selection and conversation identity across size changes. Verify the owner's actual device, do not assume a fixed hinge or screen geometry.
- Mac: native resizable sidebar, toolbar and detail workspace, keyboard shortcuts and standard window behavior. Use shared SwiftUI components where they fit, not a stretched iPhone UI.

The project workspace makes its primary planning conversation and task list easy to find. Each task has one primary conversation, a stable identity and status. Show only useful activity and actionable attention. Activity and Settings are proposed labels, not justification to build extra dashboard features before a real need. No duplicate navigation destinations.

## Terminal-first conversations

Both project-level planning and task-level conversations use the actual agent's interactive terminal interface in v1. Outpost provides the native shell. The intended embedded terminal uses libghostty and connects exclusively to Basecamp, which authenticates and authorizes the client, maps tasks to Rex sessions, and relays the terminal stream. Outpost receives no Rex credentials or direct control API access. The renderer and safe task attachment have separate feasibility gates. Native chat can be added later using durable Basecamp conversation state and provider events. Do not create fake chat bubbles or terminal-output cards that imply a live integration.

Use a stable task view with a native title/status toolbar, an opaque readable terminal occupying the available space and minimal actions. Provide iPhone terminal input support (Escape, Control, Tab, arrows as a starting set), software and hardware keyboard, resizing and accessible status. Opening/viewing a terminal does not start inference or restart work. Preserve history and let the owner reconnect without canceling an accepted job. A direct Rex handoff is useful but session-specific iOS deep links are unverified; never promise a one-tap exact handoff until tested.

Working tasks open directly to the live terminal. For a PR ready for review, show a compact native banner or toolbar action leading to a concise summary, verification status and GitHub link. For blocked/failed work, expose the stage, known cause, last activity, available usage and appropriate next action. Keep terminal/history accessible; no silent retry or automatic merge. Completed and canceled tasks retain readable history even if the underlying terminal has ended. Basecamp owns the outcome and permissions; terminal text is not trusted state.

## Iteration and acceptance

The original dark-mode concepts are mood and layout references, not a specification of Apple controls or implemented behavior. The later mockups with native chat bubbles, purple accents, or artificial terminal cards are superseded. No more high-fidelity mockups are required before the technical spike. Iterate with actual SwiftUI previews, simulator and the owner's devices after the small integration proof. Keep visual slices independently reviewable. Check light/dark appearances, varying sizes, terminal responsiveness, readable states and accessibility. Do not use a screenshot as evidence of transport, isolation or real job success.

Apple references: [Human Interface Guidelines](https://developer.apple.com/design/human-interface-guidelines/), [Liquid Glass](https://developer.apple.com/documentation/TechnologyOverviews/liquid-glass), [NavigationSplitView](https://developer.apple.com/documentation/swiftui/navigationsplitview). External design/SwiftUI skills may be reviewed and pinned later; none is required or approved as a new dependency. This file is the project's design authority.
