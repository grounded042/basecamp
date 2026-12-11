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
"$basecamp" status -state "$state"
"$basecamp" project -state "$state" register demo
"$basecamp" project -state "$state" list
"$basecamp" project -state "$state" inspect demo
"$basecamp" job -state "$state" submit demo 'Check the project workflow'
```

Copy the returned job ID into `job`. `watch` prints progress as it arrives and ends when the job reaches a terminal state. Most control commands default to human-readable output at a terminal and JSON when piped. `watch` streams text by default even when redirected; pass `-json` (`-format json`) for newline-delimited events. State directory resolution checks `-state`, then `BASECAMP_STATE`, then `$HOME/control` (when a service socket or control directory exists there), and finally `$HOME/.basecamp`. Flags (`-state`, `-json`, `-format`) may appear before or after subcommands (task text in `job submit` is never parsed as flags). The mock does local bookkeeping, waits briefly so it can be canceled, and creates a clearly labeled mock review. It uses zero inference requests and starts no VM or child process.

```sh
export BASECAMP_STATE="$state"
job=REPLACE_WITH_RETURNED_ID
"$basecamp" job watch demo "$job"
"$basecamp" job logs demo "$job"
"$basecamp" project reviews demo
"$basecamp" reviews
"$basecamp" job ack demo "$job"
"$basecamp" project pause demo
"$basecamp" project resume demo
```

Acknowledging a review in Basecamp (`basecamp job ack <project> <job-id>`) updates only Basecamp's local inbox and leaves GitHub review state unchanged. For rejected submissions and blocked projects, the daemon returns structured error codes, allowlisted reason lists (for example distinguishing `standing_authorization_expired`, `standing_allowance_exhausted`, `standing_scope_invalid`, `project_paused`, `profile_modified`, `standing_policy_modified`, and missing/unsafe files), and concise remediation hints. See [Local Operator Experience](operator-experience.md) for the complete CLI, scope, and renewal workflow.

Submit another task and use `job -state "$state" cancel demo "$job"` with the new ID to request cancellation. Pause holds queued work and refuses new submissions. A running job continues until it finishes or is canceled. Press Ctrl+C in the daemon terminal for a graceful stop. Start it again at the same path to inspect the saved projects, logs, and job status.

## Submit tasks from the shell

Pass task text as one argument, or omit it to read standard input. These examples use the dedicated service wrapper; the same forms work with `basecamp` when it can reach the control socket.

```sh
basecamp-ctl job submit demo 'Check the project workflow'
basecamp-ctl job submit demo < task.txt
printf '%s\n' 'Review the tests.' 'Record any gaps in the PR.' | basecamp-ctl job submit demo
basecamp-ctl job submit demo <<'TASK'
Update the control guide.

Keep `$HOME` literal in the example.
TASK
```

An explicit task argument takes precedence over stdin. With redirected input, Basecamp reads the task through EOF and preserves whitespace and line endings, including a final newline. Tasks must be nonempty UTF-8 text without NUL and at most 16 KiB. An omitted task with terminal stdin or empty input prints usage on stderr and exits nonzero.

Submission prints the job receipt on stdout. Terminal stdout defaults to text; redirected stdout defaults to the existing JSON job object. Use `-json` before the project name to request JSON explicitly. For example, capture the receipt only if submission succeeds, then extract its job ID:

```sh
receipt=$(basecamp-ctl job submit -json demo < task.txt) &&
  printf '%s\n' "$receipt" | jq -r '.id'
```

The wrapper passes the open input stream through `sudo`. If authentication is required, `sudo` prompts on the controlling terminal. Without one, the wrapper invokes `sudo` in noninteractive mode, so it fails if authentication would require a prompt.

## Follow a job

`basecamp-ctl job watch <project> <job-id>` streams plain lines with time elapsed since submission, including time in the queue. `Agent commentary:` and `Agent plan:` show Codex's updates as they arrive. Plan step statuses are the agent's reports. `Basecamp:` identifies job state and lifecycle evidence, such as patch validation and a confirmed draft PR. Worker command failures and missing exit codes appear under `Reported activity:`; use `job logs` for their retained diagnostic output. Routine command starts, successful exits, and individual inference dispatches and forwards do not appear in text watch.

When you attach or reattach, watch shows the current state, the latest retained milestone, commentary and plan, and retained problems before following new activity. Pressing Ctrl+C stops the watch client; the job continues with the daemon. If the connection is lost, rerun the same watch command. Watch summarizes cumulative inference usage on attach when available, at most once a minute as it changes, and at completion. On quiet jobs it prints an elapsed status line about once a minute. The final status and draft link are independent: a draft receipt can still be present if a later stage fails.

Use `basecamp-ctl job watch <project> <job-id> -json` for the unchanged stream of live-window event objects, one per line. Use `basecamp-ctl job logs <project> <job-id> -format text` to read the retained history, including progress that has left the live window and diagnostic details. `job inspect` shows the current job record and detailed cumulative usage.

## State and authorization

- `control.sock` uses mode `0600` inside the owner-only state directory. One daemon holds an exclusive lock on that directory. The HTTP JSON API listens on that Unix socket. Rex and standalone CLI calls use the same owner identity. Keep the socket on the Mac and outside worker VMs and forwarded Rex sockets.
- The daemon persists a versioned JSON snapshot by syncing and atomically replacing the state file. The snapshot holds project registrations, queued and finished jobs, bounded lifecycle events, and local review acknowledgements. History is capped at 1,024 jobs, with up to 64 projects and 32 active or queued jobs. The service dispatches one job at a time. Control events omit raw subprocess output, patches, and credentials. Task text is stored with its job, so use tasks that contain no secrets.
- A restart preserves queued jobs. An in-flight job is marked interrupted and its project is paused. Check for a leftover Tart worker or draft branch after a hard stop before resuming. Interrupted jobs are never replayed automatically. Cancellation may arrive after the publisher created a branch or draft. Any confirmed draft receipt remains in the inbox for reconciliation.
- Registration requires an owner-written `profiles/<project>.json`. The daemon pins that file at registration. To change a profile, pause its project, clear pending jobs, edit the owner-private file, register again, and resume. The socket can register an existing grant. It cannot write a project profile, set an execution mode, or change the daemon's startup policy. For routine standing expiry or attempt-allowance renewals without manual JSON editing or digest calculation, run the separate local administrative command `basecamp standing inspect <project>` / `basecamp standing renew <project> [-extend DURATION | -expires RFC3339] [-add-attempts N] [-dry-run]` in the service account context; to explicitly switch standing proposal scope between constrained explicit paths (`paths`) and repository-wide draft-PR proposals (`repository`), run `basecamp standing scope <project> (-repository | -paths PATH[,PATH...]) [-dry-run]`. Both administrative commands require interactive owner confirmation, preserve cumulative `attempt-*` accounting, fail closed on digest drift or active jobs, leave registered projects paused after re-registration pending explicit owner `project resume`, and never run over `control.sock`.
- The inbox records draft receipts returned by the enrolled publisher and pending mock reviews. `ack` records local acknowledgement. GitHub continues to own review, CI, and merge state.

### Standing execution

The daemon starts in mock-only mode. Standing execution requires `serve -allow-standing` or the matching explicit nix-darwin option. For a new public or private repository on the deployed service, use [guided enrollment](#enroll-a-github-repository). Existing projects and standalone setups can continue to use their owner-written [standing authorization](unattended.md) and private project profile:

```json
{
  "mode": "standing",
  "standing_policy": "/absolute/path/to/reviewed/policy.json",
  "standing_sha256": "REPLACE_WITH_THE_POLICY_SHA256"
}
```

Standing jobs use the same policy lock and attempt ledger as `basecamp unattended`. A queued standing submission records its immutable job ID, repository name/ID, target branch, and `basecamp/<job-id>` publishing branch, and enters `checking` while the daemon checks the pinned publisher, GitHub App scope, repository identity, starting commit tree, and the SIWC session. It enters `running` after durable attempt admission, persisting `task-<job-id>.json` before worker execution. A pause or cancellation before reservation blocks admission. A failed prerequisite during `checking` uses no attempt.

Job history includes the first recorded failure and durable per-job inference analytics. `project inspect` reports retained aggregate usage across project history. Missing or partial token data is labeled `unavailable` or `partial`. `job logs` includes bounded execution evidence and retained diagnostic details from Codex RPC, subprocess stderr, per-response inference usage, worker export, and publication. Read these logs over the owner-only socket after a failure, including after worker cleanup or daemon restart. Job diagnostics redact known capabilities and common credential formats and omit raw prompts, inference responses, authorization headers, and credentials. Provider usage exhaustion (including HTTP `200` SSE `response.failed` / `error` quota codes such as `subscription_sharing_usage_limit_exceeded`) records `provider_usage_limit_reached` and immediately stops further upstream dispatch for that job. On interrupted admission or publishing, reconcile the ledger and remote branch or draft using the job ID before resuming. [Evidence and recovery](standing-reliability.md#approved-architecture-and-implementation) · [Remaining inference restrictions](codex-subscription.md#remaining-inference-restrictions)

The daemon job ID carries through to the immutable `task-<job-id>.json` trusted task record and `basecamp/<job-id>` publishing branch. The existing runner pins the starting commit before worker execution, runs the offline worker with bounded startup/readiness/export/cleanup safeguards and no arbitrary execution deadline or inference request cap (enforcing optional owner-configured `max_task_seconds` and `max_inference_requests` only when present, plus standing `expires_at`), renews expiring SIWC tokens mid-task through `internal/siwc`, validates the patch, and hands it with `-task-record` to the pinned publisher. The publisher enforces the deterministic PR-only publishing contract without mandatory ruleset inspection or personal `gh` authentication. The daemon shows the policy expiry, used and allowed standing attempts, durable per-job `inference_dispatched` and `inference_forwarded` counts, and any explicitly configured optional limits (omitting unset limits rather than reporting obsolete pilot ceilings; routine provider events compact cleanly past 512 events so long-running jobs never fail on an event cap while keeping `state.json` bounded). Account allowance and billing still need verification in ChatGPT Settings. The daemon never enrolls credentials or changes repository permissions.

## Opt-in nix-darwin service

For the dedicated non-admin `basecamp` system service (recommended production path), import `basecamp.darwinModules.default` and configure `services.basecamp` as documented in [the dedicated service runbook](service-environment.md#production-nix-darwin-module-darwinmodulesdefault) and [examples/nix-darwin/flake.nix](../examples/nix-darwin/flake.nix). That module runs `basecamp serve -state /private/var/db/basecamp/control -secrets /private/var/db/basecamp/secrets` under system LaunchDaemon `org.basecamp.daemon` (UID/GID `5500`), starts cleanly without enrolled credentials, installs an unprivileged routine operator wrapper `basecamp-ctl` (restricted to `status`, `project`, `job`, and `reviews` over standard interactive `sudo` with a scrubbed environment), and exposes read-only status diagnostics through `basecamp-ctl status` (or `basecamp status -state /private/var/db/basecamp/control` in the `basecamp` account context).

The legacy personal LaunchAgent below describes the earlier deployed pilot path (`basecamp.darwinModules.control`). Import `basecamp.darwinModules.control` into the owner's configuration only if maintaining that personal LaunchAgent. The user LaunchAgent runs as the nix-darwin primary user. It starts in that user's login session and uses the same local CLI and owner-private state directory. Confirm `system.primaryUser` and the state path before activating an owner-reviewed host configuration. [nix-darwin LaunchAgent options](https://nix-darwin.github.io/nix-darwin/manual/#opt-launchd.user.agents)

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

Use **Basecamp: Projects…** in the Rex command palette. When Rex exposes the Lua picker and input APIs to the action, pick a project to inspect usage, submit a task, watch or cancel a job, pause or resume the project, or view its pending reviews. Choose a trusted Rex server and connected clients. Rex prompts can appear on multiple clients connected to that server, and the first response wins. [Rex Custom UI](https://www.superlogical.com/rex/docs/customize/custom-ui)

When the action cannot use the picker, it opens the project list in a read-only Rex tab. Select that tab manually if the client stays on its current tab. A regular Rex terminal on the same Mac can run commands such as `basecamp project inspect <project>` and `basecamp job submit <project> '<task>'`.

The Lua action invokes the CLI with a direct argument list, and opens readouts and monitors in the current Rex session with `shell = "none"`. An optional `rex do basecamp_projects project=demo view=inspect` opens a readout directly. The daemon owns job lifetime and durable state. Rex session restore does not schedule or replay work. [Rex custom actions](https://www.superlogical.com/rex/docs/customize/actions) · [Rex Lua session and command interfaces](https://www.superlogical.com/rex/docs/reference/lua) · [Rex resume rules](https://www.superlogical.com/rex/docs/customize/resume-rules)

## First standing project

The first docs-only pilot exhausted both attempts without opening a draft and remains closed. The current [production nix-darwin deployment](service-environment.md#production-nix-darwin-module-darwinmodulesdefault) runs Basecamp and dedicated headless Rex as system LaunchDaemons under the non-admin `basecamp` account, not the owner's LaunchAgent. Standing execution is enabled and real credentials have been enrolled. Follow the [runtime acceptance procedure](service-environment.md#owner-operated-runtime-acceptance-procedure) before seeking approval for another live trial.

1. Keep `services.basecamp.allowStanding = false` during setup. Use the dedicated account's private control directory (`state=/private/var/db/basecamp/control`); the personal Rex session does not have access to that socket.
2. With separate owner approval, enroll the OpenAI SIWC session and GitHub App RSA key as `basecamp` using the [service enrollment procedure](service-environment.md#owner-operated-dotfiles-integration). Both are stored in account-private files under `/private/var/db/basecamp/secrets`, not in login Keychains or the Nix store. Installation tokens stay in memory. Keep credentials, policy and any explicitly configured mirror outside worker VMs.
3. Scope the App to `grounded042/basecamp` with Metadata read, Contents write and Pull requests write only. Run the [read-only App preflight](github-publishing.md#live-verification-gate). The deterministic PR-only publisher validates the patch and writes only to `basecamp/<task-id>` for a draft PR against the assigned target. It refuses writes to the default or target branch and never force-pushes, deletes branches, or merges. CI requirements, branch protections and human review remain owner responsibilities; Basecamp does not inspect rulesets or use personal `gh` authentication.
4. Use [guided enrollment](#enroll-a-github-repository) for a new deployed project. Leave existing policies and profiles in place when upgrading. Pause the project or revoke the grant to stop future admissions. Cancel an active job from the CLI.

For a separately approved trial, submit in the dedicated account context with `basecamp job -state "$state" submit basecamp '<task>'`. The historical docs-only smoke task was:

> In docs/control.md only, add a short CLI example for opening the review inbox across projects with `basecamp reviews -state "$state"` and for opening just the basecamp project's inbox with `basecamp project -state "$state" reviews basecamp`. Explain that acknowledging a review in Basecamp leaves the GitHub review state unchanged.

Watch with `basecamp job -state "$state" watch basecamp <job-id>` and check `basecamp project -state "$state" reviews basecamp` for the draft. Verify the expected file and CI result, and arrange human review in GitHub. If cancellation overlaps publication, reconcile any draft receipt in job history and check Tart inventory before retrying.

See [Follow a job](#follow-a-job) for watch output, reattaching, and the diagnostic history.

### Enroll a GitHub repository

Run as the dedicated service account from an interactive owner terminal, with a running nix-darwin Basecamp daemon and an existing GitHub App installation scoped to the repository. Use the existing SIWC session and approved model. Replace the example identifiers and expiry with the approved values:

```sh
basecamp standing enroll -repo owner/repository \
  -app-id 456 -installation-id 789 \
  -model gpt-6.2-sol -attempts 2 -expires 2026-12-31T18:00:00Z \
  -paths docs/usage.md,docs/faq.md example
```

The same command enrolls public and private repositories. The command takes the service's existing secret-store paths from daemon status. It uses the `standing/siwc-registration.json` file beside the control directory unless `-registration` specifies the existing file at another absolute path. Basecamp uses the specified App and installation to look up the repository's canonical name, numeric ID, and default branch. The installation must already have access to that repository and use selected repositories. Enrollment does not change installation access. When repository-wide draft proposals have been approved, use `-repository` in place of `-paths` (see [repository owner guidance](github-publishing.md#owner-verification-before-repository-wide-proposals)).

Review the canonical repository name and numeric ID, its default branch, App installation permissions, proposal scope, model, expiry, and attempt allowance. Type `enroll example` to save the policy and register it paused. The displayed default branch is recorded as the target; a later GitHub default branch change does not retarget the grant. Review the registered project and run `basecamp project resume example` explicitly when ready. Enrollment cannot overwrite an existing registration, policy, or attempt ledger.

Each job fetches the approved branch over HTTPS on the trusted host into a fresh disposable bare repository. The short-lived installation token is scoped to the enrolled repository ID and has only Metadata read and Contents read. The token goes to the host Git process as a repository-scoped HTTP header via its command environment. Basecamp checks the fetched commit against the authenticated branch head and confirms revocation before the offline worker can start. The publisher independently verifies the repository identity, branch, and committed tree before subscription access, attempt reservation, or worker startup, using its existing, separate publishing credentials.

If a project has no `source` and Git cannot fetch, the job stops. An existing policy with an explicit `source` can use its local mirror after a Git transport failure only if the read token's revocation is confirmed and the mirror matches the authenticated branch head. Authorization failures, commit mismatches, cancellation, and unconfirmed token cleanup stop the job before admission.

`basecamp-ctl job inspect <project> <job-id> -format text` shows the retained Codex final response under **Agent summary (reported by Codex)**. The existing job inspection endpoint and `job inspect -json` expose it as the optional `agent_summary` string. Basecamp retains the redacted, multiline response for the job even if execution subsequently fails or is canceled. This is the agent's report; Basecamp records lifecycle, verification and publishing evidence separately. A historical job or a job without retained final text shows `unavailable` and omits the JSON field. Inspection uses saved state and makes no inference request.

## CLI execution restrictions

The standing CLI streams committed Git objects to the offline worker, streams a framed patch back, and builds the GitHub tree request in a private file. The host never mounts a guest disk. Source and patch transfer, guest restore, active Codex turns, and GitHub tree upload use the job context rather than transfer-duration budgets. Publication still waits for the complete patch and validates its digest and resulting tree.

| Remaining restriction | Concrete purpose | Effect when reached |
| --- | --- | --- |
| Standing expiry, explicit owner cancellation, included-usage policy, cumulative attempt allowance, and optional owner-set task duration and request count | Enforce the owner's authority and account budget. The grant accepts 1–100 authorized attempts and charges the same ledger through software upgrades. | Refuses admission or stops the active job as appropriate. Limits absent from the grant do not apply. |
| One active job, 32 pending and active jobs, 64 registered projects, and 1,024 stored jobs | Bound VM concurrency and persistent control metadata. | Requests wait or submission is refused before execution. An admitted job continues. |
| 16 KiB UTF-8 task metadata, its JSON escape envelope, 4 KiB control headers, 64 MiB control snapshot/ordinary reply, and bounded 4 KiB/16 KiB profile and policy files | Protect the private control parser and atomic state writes. Task text and authorization are persisted for restart. Logs use a streaming response. | Oversized or invalid control input is refused. Unsupported/corrupt snapshots or unwritable accounting state stop admission or execution safely. |
| Private socket deadlines (1 second connect, 5 seconds read/idle, 10 seconds ordinary writes/client call, 5 seconds HTTP shutdown) | Reclaim control connections and bound shutdown. The log stream has no overall read/write deadline. | The local control operation can fail independently. Explicit daemon shutdown interrupts the job. |
| Host and worker platform, selected image, and storage admission | Tart uses reviewed Apple Silicon binaries and a 40 GiB Linux raw image with 4 vCPUs and 4 GiB guest RAM. Dedicated storage must match the configured APFS volume/ownership and meet its configured free-space floor. Root-owned deployed assets and private VM storage preserve isolation. | A mismatch or insufficient actual memory, disk space, or filesystem capacity fails the relevant operation and withholds publishing. |
| Host work file headroom | Artifact writers sample available filesystem space and reserve room for one maximum-size atomic control snapshot. File and offset limits also come from the real filesystem and signed 64-bit lengths. | Actual space exhaustion stops artifact staging or export and withholds publishing. There is no fixed cumulative artifact size. |
| Source instance | Fetch only the approved branch, shallow, over fixed HTTPS with redirects and credential helpers disabled. An approved local fallback must match the authenticated head. Export committed tree objects only, with SHA-1/SHA-256 object IDs and no submodules. The native Git and guest filesystem resource limits still apply. | Source verification failures or unsupported entries stop the job. Pack size and tree listing length alone do not. |
| VM, executor, and app-server control | Tart creation and the connection to the guest's startup control socket each get 45 seconds. Native executor listen readiness gets 10 seconds after Git restore. The Unix control dial and operation byte have 1-second deadlines, and the guest limits concurrent short-lived control clients to four with a 3-second operation-byte deadline. Codex version check, initialization/selection, turn-start response, interrupt and process drain retain 5-, 20-, 20-, 3-, and 3-second safeguards respectively. VM cleanup gets 45 seconds. | Broken setup/control or unconfirmed cleanup can fail a job. Write or restore progress after connection does not consume an export or transfer deadline. |
| Executor isolation and export | Only the host can initiate the admitted vsock operations. One authenticated, job-specific WebSocket connects Codex to the worker. A readiness reply, fixed operation byte, and 64 KiB patch frame buffers bound framing memory. A success frame is required after a complete nonempty patch. | Invalid authentication, transport loss during work, an incomplete patch, or an invalid frame stops the relevant job. A full frame is normal and never stops a stream. |
| Inference endpoint, credentials, and accounting | One authenticated request at a time to the fixed HTTPS SIWC Responses route. The guard validates method, approved model, stateless streaming (`stream: true`, `store: false`, no `previous_response_id`/`conversation`/`background`), non-priority service tier, and client-defined tools only (blocking provider-hosted tools and host Code Mode without policing ordinary worker tool names) while preserving native Codex request bytes (`prompt_cache_key`, `client_metadata`, `reasoning`, `parallel_tool_calls`, `tool_choice`, etc.) and cache-routing/rate-limit headers. Request/response headers have 16/32 KiB bounds and TCP/TLS establishment gets 10 seconds each. SIWC credential input (8 KiB), token expiry/rotation rules, and bounded credential RPCs protect credential handling. | Invalid requests or credentials, explicit provider quota refusals (HTTP `429` or in-stream SSE `response.failed`/`error` quota codes), and unaccounted outcomes stop dispatch. Recoverable connection/HTTP/stream failures use native Codex retries, while native Codex app-server notifications (`thread/tokenUsage/updated`, `account/rateLimits/updated`) supply authoritative token, context, and rate-limit analytics. [Detailed restriction table](codex-subscription.md#remaining-inference-restrictions) |
| Inference validation and native context | Go stream-validates JSON tokens (rejecting duplicate keys at validated object scopes) while spooling exact request bytes verbatim into an unlinked private file; the decode window derives from OS-reported available RAM. The pinned bundled Codex catalog supplies native instructions, reasoning defaults, verbosity, truncation, and (for bundled slugs) context/compaction metadata, with minimal overrides (`tool_mode: "direct"`, no `default_service_tier`, no `tool_search`, no multi-agent v2). Unlisted entitled slugs reuse the bundled workhorse template without inventing a context window. | Actual memory/disk pressure can refuse staging. Native tool truncation and compaction shorten retained model context without ending a job. Provider context or quota errors stop it cleanly. |
| Saved evidence and diagnostic storage | The live status view compacts at 512 execution events and retains durable inference counters and outcomes. The diagnostic stream appends redacted terminal, stderr, and structured details to owner-only files. Under filesystem pressure it removes the oldest job log first, then rotates the active log if needed to preserve control storage. | Status compaction and diagnostic eviction, incomplete writes, or diagnostic sink failures do not terminate a job. Failure to persist required admission or publishing evidence remains a job failure. |
| Retained agent summary | Completed native Codex final messages associated with the job's thread and turn are redacted and saved atomically in the private state directory with the job. This result is outside the rotating diagnostic logs and leaves room for the control snapshot on disk and job metadata in the existing inspection response envelope. | A summary that does not fit or cannot be saved is reported in job diagnostics. Summary retention does not determine job outcome. |
| Patch, GitHub API, and authorization | Enforce digest, plain UTF-8 text, regular Git entries, safe paths, repository ID and owner scope, and exclude workflow changes, binary changes, symlinks and submodules. The Git tree upload and response stream; small GitHub control RPCs retain 30-second deadlines, 2 MiB metadata replies and 16 KiB error message reads. GitHub's own file/request size, rate, and permission limits still apply. | A scope, Git validation or upstream rejection stops publishing. The Basecamp tree upload has no cumulative changed-content ceiling. |
| Publication and credential cleanup | The private trusted task record is limited to 64 KiB of structured evidence and reserves space for the next confirmed ref before writing it. The publisher requires a linearly verified SHA-1 ancestry and writes only the task ref and draft PR. Bounded child event lines (512 bytes) validate trusted evidence. GitHub installation-token revocation/verification has its own 10-second window, and publisher shutdown allows 15 seconds after cancellation to revoke credentials. | Invalid evidence or unconfirmed cleanup fails safely. An already confirmed draft remains in history. |
| Fixtures and probes | The legacy mock worker keeps its fixed 1 MiB result mailbox, 32-bit request length, and synthetic timeout. Synthetic provider and verify-only fixtures retain small payload/deadline safeguards. Local approval expects a digest-sized answer. | These apply to fixture or operator-control paths, never to a standing engineering transfer. |

Identifier and credential envelopes are control data. GitHub branch names are limited to 255 bytes, task record basenames to 220 bytes, and the Unix socket path must fit Darwin's 104-byte address field. The path-scoped grant accepts 1–10 explicit non-executable Markdown/text paths. The RSA enrollment accepts supported 2,048–8,192-bit keys in a 16 KiB key file. SIWC uses a 64 KiB private session record, 256 KiB ordinary authentication response, 4 MiB model-catalog response, and per-operation discovery, access, and revocation safeguards. These checks protect paths, credentials and scope. A failure in a required grant or credential check blocks admission or stops dispatch, while enrollment and diagnostic probe limits affect only those commands.

## Verification

### Streaming follow-up to PR #18

- Go race tests and vet passed on macOS. Regressions exercised a compressed Git pack above 64 MiB, a tree listing with 180,000 entries, an export larger than 1 MiB, preservation of more than 8 MiB of changed UTF-8 blob content in a GitHub tree body, a single inference value above 2 MiB, and over 128 KiB of private logs across daemon restart. Authorization and publisher-failure checks ran in the same suite.
- The Linux ARM64 executor cross-built, the macOS host packages built with Nix, and the revised worker image derivation evaluated. The installed Codex 0.169.0 binary passed the sandbox, bundled catalog, and synthetic provider redirect tests.
- The revised host and guest protocol still need a paired Tart boot. The earlier builder refusal on this host is documented below. A substantial live task to draft PR and an ordinary rebuild followed by a second authorized task also remain open.

### CLI reliability candidate (2026-12-09)

- `go test -race -count=1 ./...` and `go vet ./...` passed on Apple Silicon macOS. Focused cases covered a multi-item request above 2 MiB, large RPC notifications, command failure details and credential redaction, diagnostics after restart, stale mirror rejection, and preservation of existing policy bytes and charged attempts across software selections. The ARM64 Linux executor and signed Darwin daemon cross-built.
- Nix built the CLI, signed-daemon input binary, and checksum-pinned host Codex package. The host flake evaluated the signed daemon using the candidate source. A fresh credential-free HTTPS fetch in a disposable bare repository returned the current Basecamp main commit.
- The packaged Codex passed the live app-server and sandbox tests with synthetic providers. The disposable Tart subscription test used the existing reviewed ARM64 image and recovered from HTTP 503 and a dropped headerless stream, relayed over 2 MiB, produced an applicable patch, and rejected a retired capability. The run used synthetic inference.
- The revised worker image evaluated. Its local build failed with an ARM64 Linux platform mismatch. The daemon refused the one-build builder override for the untrusted client. The revised guest's diagnostic record passed Go tests and still needs an image build and disposable boot on the approved builder.
- Production acceptance remains open for a substantial authorized CLI job ending in a draft on GitHub, an owner merge and ordinary rebuild with a usable ARM64 builder or the exact trusted image already realized, and a second job using the same project registration and ledger.

### Earlier CLI trials

The Nix-built Basecamp executable ran the mock demo against a temporary owner-only socket. The CLI registered two projects, refused submission while paused, completed and canceled tasks, and inspected logs and job budgets. A restart preserved the project registry, job state, and pending mock review. Acknowledging the entry removed it from the inbox.

An isolated Rex `0.1.0-preview.27` server with control API revision 31 loaded the optional action and opened a new terminal in a disposable Rex session. The terminal displayed project and budget data through the same CLI and socket. The nix-darwin package built, and evaluation verified that the LaunchAgent is absent by default and that standing execution adds an argument only with explicit opt-in.

On 2026-12-02 the approved mock-only LaunchAgent went live on the Mac mini. The state directory and socket had modes `0700` and `0600`, respectively. One running mock job ended as canceled with a zero-inference budget and no review. Restarting the idle LaunchAgent changed its PID and preserved the complete job record. The fixture profile was removed, leaving the paused `rollout-check` project and its audit history. The installed Rex server accepted the Home Manager configuration on reload.

The iPhone invoked the menu action on a running Rex server with API revision 11. That server lacked `rex.ui`. Generation 19 deployed a read-only fallback. The bundled Rex server `0.1.0-preview.27` exposed the picker and input functions in an isolated API revision 31 test. After the owner restarted Rex, the live server reported `1.0.0-preview.1` with API revision 31 and the owner confirmed the updated interface. A full phone mock run covering task entry, watch and cancellation, along with standing credential reuse under launchd, remains open.

The reused standing execution entry point passed a live offline Tart test with a synthetic model and a local publisher fixture. The expected job ID appeared in both the standing ledger and publisher invocation. The test verified the base, patch digest, draft receipt, progress, cleanup, and refusal after the attempt allowance was exhausted. The daemon's live standing path with real provider and publishing credentials remains a separate trial.
