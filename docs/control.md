# Project control server

Basecamp runs one owner-local daemon. Register projects by name, submit tasks to a project, and use its job history and review inbox. Closing a CLI or Rex pane leaves accepted jobs with the daemon. Merge, deployment, and policy changes remain owner actions.

```mermaid
flowchart LR
    Phone[Rex on the phone] --> Rex[Optional Lua action on the Mac]
    Rex --> CLI[Basecamp CLI]
    Local[Local terminal] --> CLI
    CLI -->|Private Unix socket| Daemon[Basecamp daemon]
    Policy[Owner-private project profiles] --> Daemon
    Daemon --> State[Projects, jobs, and review inbox]
    Daemon --> Mock[Deterministic mock]
    Daemon -->|Explicit standing opt-in| Runner[Existing offline runner and signed publisher]
```

## Run the mock demo

Build `nix build .#basecamp` from a tracked checkout or `go build -o /tmp/basecamp ./cmd/basecamp`. Start an unprivileged daemon in a spare terminal. A short absolute path keeps the Unix socket within macOS's path limit.

```sh
basecamp=/tmp/basecamp
state=$(mktemp -d /tmp/bc-control.XXXXXX)
printf 'Use this state directory in the next terminal: %s\n' "$state"
"$basecamp" serve -state "$state"
```

Use the printed path as `state` in a second terminal. The daemon creates `profiles` with mode `0700`.

```sh
basecamp=/tmp/basecamp
state=/tmp/bc-control.REPLACE
(umask 077; printf '%s\n' '{"mode":"mock"}' > "$state/profiles/demo.json")
"$basecamp" project -state "$state" register demo
"$basecamp" project -state "$state" list
"$basecamp" project -state "$state" inspect demo
"$basecamp" job -state "$state" submit demo 'Check the project workflow'
```

Copy the returned job ID into `job`. `watch` prints progress as it arrives and ends when the job reaches a terminal state. Other commands return JSON. The mock does local bookkeeping, waits briefly so it can be canceled, and creates a clearly labeled mock review. It uses zero inference requests and starts no VM or child process.

```sh
job=REPLACE_WITH_RETURNED_ID
"$basecamp" job -state "$state" watch demo "$job"
"$basecamp" job -state "$state" logs demo "$job"
"$basecamp" project -state "$state" reviews demo
"$basecamp" job -state "$state" ack demo "$job"
"$basecamp" project -state "$state" pause demo
"$basecamp" project -state "$state" resume demo
```

Submit another task and use `job -state "$state" cancel demo "$job"` with the new ID to request cancellation. Pause holds queued work and refuses new submissions. A running job continues until it finishes or is canceled. Press Ctrl+C in the daemon terminal for a graceful stop. Start it again at the same path to inspect the saved projects, logs, and job status.

## State and authorization

- `control.sock` uses mode `0600` inside the owner-only state directory. One daemon holds an exclusive lock on that directory. The HTTP JSON API listens on that Unix socket. Rex and standalone CLI calls use the same owner identity. Keep the socket on the Mac and outside worker VMs and forwarded Rex sockets.
- The daemon persists a versioned JSON snapshot by syncing and atomically replacing the state file. The snapshot holds project registrations, queued and finished jobs, bounded lifecycle events, and local review acknowledgements. History is capped at 1,024 jobs, with up to 64 projects and 32 active or queued jobs. The service dispatches one job at a time. Control events omit raw subprocess output, patches, and credentials. Task text is stored with its job, so use tasks that contain no secrets.
- A restart preserves queued jobs. An in-flight job is marked interrupted and its project is paused. Check for a leftover Tart worker or draft branch after a hard stop before resuming. Interrupted jobs are never replayed automatically. Cancellation may arrive after the publisher created a branch or draft. Any confirmed draft receipt remains in the inbox for reconciliation.
- Registration requires an owner-written `profiles/<project>.json`. The daemon pins that file at registration. To change a profile, pause its project, clear pending jobs, edit the owner-private file, register again, and resume. The socket can register an existing grant. It cannot write a project profile, set an execution mode, or change the daemon's startup policy.
- The inbox records draft receipts returned by the enrolled publisher and pending mock reviews. `ack` records local acknowledgement. GitHub continues to own review, CI, and merge state.

### Standing execution

The daemon starts in mock-only mode. A future owner-approved standing trial requires `serve -allow-standing` or the matching explicit nix-darwin option. In addition, set up the existing [standing authorization](unattended.md) and register a separate project profile in the private state directory.

```json
{
  "mode": "standing",
  "standing_policy": "/absolute/path/to/reviewed/policy.json",
  "standing_sha256": "REPLACE_WITH_THE_POLICY_SHA256"
}
```

Standing jobs use the same policy lock and attempt ledger as `basecamp unattended`. The daemon job ID carries through to the existing `basecamp/<job-id>` publishing branch. The existing runner pins the source base, bounds inference, runs the offline worker, validates the patch, and hands it to the enrolled, hash-verified publisher. The publisher rechecks branch protections before creating a draft. The daemon shows the policy expiry, used and allowed standing attempts, and per-job worker and inference ceilings. Account allowance and billing still need verification in ChatGPT Settings. The daemon never enrolls credentials or changes repository permissions.

## Opt-in nix-darwin service

Import `basecamp.darwinModules.control` into the owner's configuration. The user LaunchAgent runs as the nix-darwin primary user. It starts in that user's login session and uses the same local CLI and owner-private state directory. Confirm `system.primaryUser` and the state path before activating an owner-reviewed host configuration. [nix-darwin LaunchAgent options](https://nix-darwin.github.io/nix-darwin/manual/#opt-launchd.user.agents)

```nix
services.basecamp.control = {
  enable = true;
  stateDirectory = "/Users/your-user/.basecamp";
  allowStanding = false;
};
```

To roll back, set `enable = false` in the owner's nix-darwin configuration and apply the reviewed change. The daemon receives a termination signal and keeps the persisted state in the owner's directory. The profile files, socket, and jobs are local runtime data outside the Nix store.

## Optional Rex action

Copy `integrations/rex/basecamp.lua` next to the Rex server owner's `init.lua`. Add the following to that config and reload it from the Mac when ready. The CLI remains usable without Rex.

```lua
require("basecamp"){
  binary = "/absolute/path/to/basecamp",
  state = "/Users/your-user/.basecamp",
}
```

Use **Basecamp: Projects…** in the Rex command palette. Pick a project, then inspect usage, submit a task, watch or cancel a job, pause or resume the project, or view its pending reviews. Choose a trusted Rex server and connected clients. Rex prompts can appear on multiple clients connected to that server, and the first response wins. [Rex Custom UI](https://www.superlogical.com/rex/docs/customize/custom-ui)

The Lua action invokes the CLI with a direct argument list, and opens readouts and monitors in the current Rex session with `shell = "none"`. An optional `rex do basecamp_projects project=demo view=inspect` opens a readout directly. The daemon owns job lifetime and durable state. Rex session restore does not schedule or replay work. [Rex custom actions](https://www.superlogical.com/rex/docs/customize/actions) · [Rex Lua session and command interfaces](https://www.superlogical.com/rex/docs/reference/lua) · [Rex resume rules](https://www.superlogical.com/rex/docs/customize/resume-rules)

## Verification

The Nix-built Basecamp executable ran the mock demo against a temporary owner-only socket. The CLI registered two projects, refused submission while paused, completed and canceled tasks, and inspected logs and job budgets. A restart preserved the project registry, job state, and pending mock review. Acknowledging the entry removed it from the inbox.

An isolated Rex `0.1.0-preview.27` server with control API revision 31 loaded the optional action and opened a new terminal in a disposable Rex session. The terminal displayed project and budget data through the same CLI and socket. Live phone prompts remain to be checked in the owner's intended session. The nix-darwin package built, and evaluation verified that the LaunchAgent is absent by default and that standing execution adds an argument only with explicit opt-in. The LaunchAgent has yet to be activated on the host.

The reused standing execution entry point passed a live offline Tart test with a synthetic model and a local publisher fixture. The expected job ID appeared in both the standing ledger and publisher invocation. The test verified the base, patch digest, draft receipt, progress, cleanup, and refusal after the attempt allowance was exhausted. The daemon's live standing path with real provider and publishing credentials remains a separate trial.
