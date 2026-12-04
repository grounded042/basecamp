# Basecamp and Outpost — Product and UX design

Status: Agreed product direction. Outpost is the chosen primary interface; Rex is the preferred candidate for interactive terminal infrastructure. The owner approved the visual direction and terminal-first conversations on 2026-12-03; technical integration remains unverified. See [design](design.md). This document does not authorize implementation.

## Product goal

Manage software projects from an iPhone or Mac, direct work through conversation, and return to reviewable pull requests rather than supervise agents. Both devices are first-class. Switching devices must preserve task state and conversation history.

Outpost is a native SwiftUI application for iPhone and Mac. The experience must be polished, restrained, and project-centric, with platform-appropriate navigation, typography, accessibility, touch interactions and keyboard support. Both devices are first-class, not a primary app and a reduced companion. No web frontend, terminal-based imitation of the primary UI, or pixel-streamed substitute for native screens. The approved visual concepts establish direction; refine native controls and adaptive layouts on actual devices, including the owner’s expanded Duo, after the feasibility spike. No further speculative mockups are required.

Basecamp is the backend and source of truth. Rex is a separate, preferred candidate for persistent terminal sessions and transparent access to work in progress. The owner may open Rex directly to inspect or interact with a task. Do not duplicate terminal infrastructure if Rex can supply it securely. Outpost v1 is terminal-first for both project planning and task conversations. Embedded terminals using libghostty with Rex-managed sessions are the intended primary conversation interface, subject to the feasibility and security gates. Native chat rendering is deferred. Keep Basecamp state and transcript inspection independent of Rex; if the live terminal is unavailable, surface the failure and retain authorized history. Direct Rex access is an independent fallback, not the primary daily workflow. A task-specific iOS handoff is not verified.

## Information architecture

- **Projects:** A clean list of projects with relevant activity and items needing attention.
- **Project conversation:** A persistent conversation with an engineering lead that can retrieve relevant project documentation, task conversations, decisions, GitHub information, and job history. It plans, answers questions, and delegates; it does not directly edit code. Retrieve relevant context rather than indiscriminately loading all history.
- **Task list:** Individual tasks with meaningful status, including queued, working, blocked, ready for review, failed, and completed.
- **Task conversation:** One primary conversation per task. Delegated agents are implementation details, not separate conversations the owner must manage. Use the existing agent terminal (Codex first) for both project and task conversations, embedded in native Outpost navigation if the integration passes its gates. The project-level conversation delegates rather than directly editing code. A unified native chat renderer is deferred for both conversation types.

Future areas of responsibility (engineering, product, marketing, operations) may supply reusable context, instructions and permissions to agents spun up as needed. Permanent specialized agents and non-engineering workflows are out of scope for the first version.

## Interaction and autonomy

1. The owner starts a project conversation and brainstorms an idea. The assistant may ask clarifying questions and delegate research within standing policy.
2. Natural language such as “go ahead” authorizes an agreed implementation scope and acceptance criteria. No separate approval UI is required initially.
3. Basecamp delegates execution, testing, independent review, and bounded revisions. The owner should not have to supervise routine work or approve individual commands, fetches, or draft publication within standing policy.
4. The normal next interaction is a PR ready for human review. If a genuine blocker, security boundary, or exhausted limit prevents completion, surface it clearly instead of repeatedly spending inference on speculative fixes.
5. The owner may inspect a running task, join its conversation, steer it, interrupt it, or cancel it. Merely viewing it must not interrupt the task. Disconnecting a client must not cancel accepted work.

Initially all work is owner-directed. Proactive, continuous project work is deferred. Security-sensitive changes and actions outside standing authorization still require explicit approval. No automatic merging or deployment.

## Results and notifications

Outpost shows a concise completion summary, verification status, and a link to the GitHub PR. Detailed implementation and verification information belongs in the PR description. No built-in diff viewer or merge interface is required. GitHub remains the code-review and merge authority. The owner can request revisions in a task conversation or comment on code in GitHub; synchronizing GitHub review feedback into task context is an intended capability, not yet verified.

Notify only for actionable events (notification delivery remains to be designed): PR ready for review, genuine blocker requiring input, or a usage/budget limit that prevents progress. No routine progress notifications. Progress remains available on demand.

## Transcript and session access

Transcript visibility is a backend capability independent of the client.

- Inspect running, completed, and failed tasks, including after worker destruction.
- Follow live activity without creating a model turn or consuming inference.
- Join an existing active agent conversation (Codex first) and steer it without starting a separate task. Joining does not confer additional permissions.
- Preserve conversation and execution history across device changes and client disconnects.
- Prefer durable, append-only structured events and a readable text transcript initially. Task inspection and following work even when a Rex session is unavailable. Exclude credentials and other sensitive authentication material. Do not claim access to hidden model reasoning; retain the conversation and execution events the provider actually exposes.

## Usage and reliability

- API-backed inference: enforce monetary budgets where supported.
- Subscription-backed inference: respect shared usage allowances and reset windows; pause and resume eligible work within existing authorization, where safe and supported.
- Token and request limits: enforce bounded task consumption where measurable; avoid requiring a manually assigned budget for every task. Use global defaults with optional overrides.
- Bound retries and stop on repeated failures. Explain failures and report available usage information.
- No automatic purchases, paid resets, or permission escalation.
- Normal operation must not require recurring Keychain prompts or interactive shell approvals. Preserve worker isolation, credential separation, and protected GitHub publishing.

Development consumes inference too. Keep development and operational usage distinct. Approve the UX, implementation scope, acceptance criteria, development inference allowance and stopping conditions before using coding agents. Exact token caps may not be available; use enforceable limits where supported, otherwise bound the work and require a new decision before expanding it. Prefer deterministic scripts and CI that run directly, without a model supervising every command. Do not repeat completed tests or make speculative live inference retries. A technical test is not a substitute for a user-facing acceptance test.

## Primary screens

The visual direction is approved in [design](design.md). These are functional requirements, not pixel-perfect layouts. Use actual SwiftUI controls and iterate on compact iPhone, expanded Duo and Mac after the integration proof.

| Screen | Required experience |
| --- | --- |
| Projects | A clean list with project names, meaningful activity and items needing attention. |
| Project | Prominent entry to its project conversation; a list of individual tasks with clear status and results. |
| Project conversation | Actual interactive planning-agent terminal. Brainstorm naturally, retrieve relevant context, delegate research, and authorize an agreed plan by saying “go ahead.” No native chat renderer in v1. |
| Task | Open directly into the actual live agent terminal, with native title/status toolbar and minimal actions. Provide terminal keyboard support, steering, interrupt, cancellation and direct Rex access where verified. Keep history available when the session ends. |
| Ready for review | Keep the task view and history accessible; show a native banner or action leading to a concise summary, verification status and GitHub PR link. No code diff viewer or merge controls. |
| Failure or blocked task | Plain-language reason, last known activity, available usage, and an appropriate next action. Never silently restart or consume more inference. |
| Attention and settings | Actionable items across projects; connection, authorization and usage status. Keep normal operation free of repeated login or Keychain prompts. |

Design offline/disconnected, reconnecting, loading, empty, running, failed, canceled and budget-paused states. Preserve drafts and conversation continuity across devices where feasible. Do not promise background notifications or automatic agent recovery until their mechanisms are verified.

## Next feasibility work

The owner has chosen Outpost as the primary client and embedded terminals as the v1 direction. First validate Rex + libghostty + SwiftUI in a disposable, deterministic prototype; separately verify actual Basecamp-managed task attachment and transcript persistence. The approved design is not proof of either integration. No production implementation, host activation or model inference is needed for the first prototype.

### Disposable terminal rendering spike (zero inference)

Use a disposable local Rex session running a deterministic harmless terminal fixture, not a real agent, shell with unrestricted commands, or production session. First review the exact Rex API/stream contract, libghostty renderer vs. emulation scope, build support on iOS/macOS, dependency versions and licenses. Obtain separate approval before fetching/building any new dependency. Use existing Tailscale only if needed and separately approved for testing; no production API exposure. The prototype has no project management, model credentials, GitHub publisher or real jobs.

| Scenario | Pass condition |
| --- | --- |
| Stream | Render the same fixture session in Rex and native SwiftUI on Mac and iPhone; use scoped authenticated access, not unrestricted Rex control credentials. |
| Input | Send deterministic fixture input with keyboard, touch, special keys and hardware keyboard where available; verify the expected bytes and response. |
| Display | Correct ANSI colors, Unicode, cursor, alternate screen, scrollback and resize behavior on compact and expanded layouts. Validate the renderer, not only a VT parser. |
| Continuity | Disconnect/reconnect and switch clients without restarting the fixture; observe consistent session identity and current output. Define resize ownership and concurrent input behavior. |
| Experience | Owner evaluates scrolling, typing, latency, selection and keyboard behavior on real devices, including expanded Duo; record measurable findings and limitations rather than asserting fluidity. |
| Failure | Missing or revoked access, server loss and unrelated session access are refused or clearly reported; no new Keychain prompts, host privilege changes or fallback host shell. |

Stop on unsupported protocols, missing rendering support, unsafe access or exhausted development allowance. Keep results per platform; do not assume a Mac success establishes iOS feasibility. No production changes, real inference, package installation scripts or automatic retries. The next slice requires a new owner decision. A failure may justify a smaller supported alternative, not a silent return to native chat or a new custom terminal stack.

### Disposable interaction and transcript spike

| Scenario | Pass condition |
| --- | --- |
| Transcript | Inspect running, completed, canceled and failed task conversations and exposed execution events. History survives VM cleanup. |
| Follow | Watch existing task activity without a new model request or interruption. |
| Attach | Open the existing Basecamp-managed agent conversation in Rex, not a new unrelated host agent session. |
| Steer | Send a message to the same active task with synthetic inference, under its existing permissions and limits. |
| Disconnect | Close Rex and reconnect from Mac or iPhone without interrupting the job; observe the same task and history. |
| Session failure | Rex failure does not silently grant host execution or restart a model turn; Basecamp reports state and retains its transcript. |
| Security | No host execution, unrestricted app-server exposure, unrelated session access or credential disclosure. Existing isolation remains intact. |
| Authentication | No new or recurring Keychain prompts during the demonstration. |

Use synthetic inference only, no production changes or new privileges or dependencies, and no automatic retries. Prefer manually observing the experience and running deterministic tests directly. Stop and report unsupported or unsafe interfaces rather than inventing a workaround. Record development inference if a coding agent is needed, and obtain owner approval for that bounded work first. A transcript-only result is useful even if live Rex attachment is unsupported.

### Product acceptance before routine use

A real owner-directed task must be submitted from the intended native interface, continue when the app is closed, and produce a reviewable PR without routine owner involvement. The owner must be able to understand a failed task without an AI troubleshooting session. Verify the exact deployed service, credential environment and both client platforms, not only a terminal or mock demo. Use synthetic and direct deterministic checks before approving one bounded real trial. No recurring Keychain prompts; no new permissions or automatic merge/deploy. Do not equate backend component tests with this end-to-end acceptance.

The owner reviews the technical spike scope and evidence and the implementation budget before further work is authorized. Refine the approved visual direction with live SwiftUI iteration, not additional speculative mockups. See [architecture](architecture.md) for component boundaries and [roadmap](roadmap.md) for sequencing and outstanding security gates.
