# Basecamp and Outpost — Product and UX design

Status: Agreed product direction. Outpost is the chosen primary interface; Rex is the preferred candidate for interactive terminal infrastructure. Visual design and technical integration remain unverified. This document does not authorize implementation.

## Product goal

Manage software projects from an iPhone or Mac, direct work through conversation, and return to reviewable pull requests rather than supervise agents. Both devices are first-class. Switching devices must preserve task state and conversation history.

Outpost is a native SwiftUI application for iPhone and Mac. The experience must be polished, restrained, and project-centric, with platform-appropriate navigation, typography, accessibility, touch interactions and keyboard support. Both devices are first-class, not a primary app and a reduced companion. No web frontend, terminal-based imitation of the primary UI, or pixel-streamed substitute for native screens. Design and review high-fidelity iPhone and Mac screens before implementation.

Basecamp is the backend and source of truth. Rex is a separate, preferred candidate for persistent terminal sessions and transparent access to work in progress. The owner may open Rex directly to inspect or interact with a task. Do not duplicate terminal infrastructure if Rex can supply it securely. The native app remains useful without Rex, and embedded terminals using libghostty are deferred pending a concrete need and verified integration.

## Information architecture

- **Projects:** A clean list of projects with relevant activity and items needing attention.
- **Project conversation:** A persistent conversation with an engineering lead that can retrieve relevant project documentation, task conversations, decisions, GitHub information, and job history. It plans, answers questions, and delegates; it does not directly edit code. Retrieve relevant context rather than indiscriminately loading all history.
- **Task list:** Individual tasks with meaningful status, including queued, working, blocked, ready for review, failed, and completed.
- **Task conversation:** One primary conversation per task. Delegated agents are implementation details, not separate conversations the owner must manage. Initially, entering the existing agent session (Codex first) through Rex is sufficient for task-level interaction; a unified native task conversation renderer is deferred. The project-level conversation is a primary Outpost experience and delegates rather than directly editing code.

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

## Primary screens to design

These are design requirements, not approved layouts. Create and review high-fidelity designs for both Apple platforms before authorizing implementation.

| Screen | Required experience |
| --- | --- |
| Projects | A clean list with project names, meaningful activity and items needing attention. |
| Project | Prominent entry to its project conversation; a list of individual tasks with clear status and results. |
| Project conversation | Brainstorm naturally, retrieve relevant context, delegate research, and authorize an agreed plan by saying “go ahead.” |
| Task | Show status, useful summary, transcript access, and the ability to open the existing agent session in Rex. Allow steering, interrupt and cancellation where appropriate. |
| Ready for review | Concise summary, verification status and GitHub PR link. No code diff viewer or merge controls. |
| Failure or blocked task | Plain-language reason, last known activity, available usage, and an appropriate next action. Never silently restart or consume more inference. |
| Attention and settings | Actionable items across projects; connection, authorization and usage status. Keep normal operation free of repeated login or Keychain prompts. |

Design offline/disconnected, reconnecting, loading, empty, running, failed, canceled and budget-paused states. Preserve drafts and conversation continuity across devices where feasible. Do not promise background notifications or automatic agent recovery until their mechanisms are verified.

## Next design and feasibility work

The owner has chosen Outpost as the intended primary client. The Rex spike now answers whether Rex can be reused as an interactive session backend, not whether Rex should replace Outpost. Product visual design and technical feasibility can be reviewed independently. Neither requires a production implementation at this point.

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

The owner reviews high-fidelity designs, technical spike scope and evidence, and the implementation budget before further work is authorized. See [architecture](architecture.md) for component boundaries and [roadmap](roadmap.md) for sequencing and outstanding security gates.
