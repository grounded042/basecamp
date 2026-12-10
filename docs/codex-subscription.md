# Run a supervised ChatGPT subscription trial

The [dedicated service direction](service-environment.md#siwc-handoff-and-file-storage) calls for an explicit handoff to the owner's browser and durable, owner-only files for renewable credentials. Basecamp's SIWC protocol implementation is now native Go (`internal/siwc`) with zero JavaScript, TypeScript, Node.js, npm, or DevKit dependencies; the earlier DevKit/Node commands and trial results below are preserved as historical verification evidence.

The supervised path uses Sign in with ChatGPT (SIWC) on the trusted Mac, with Codex 0.169.0, the `tart-offline` package, and the reviewed offline ARM64 image. The owner has approved deferring Softnet packet-policy tests for offline workers. Those tests remain mandatory before enabling IP networking in a worker. [How the Mac, VM, and OpenAI communicate](codex-job.md#how-an-offline-codex-job-works) · [Roadmap](roadmap.md#deferred-security-work-and-credential-gates)

Real trials require fresh owner approval after the offline transport regression checks. [Second supervised attempt](#second-supervised-attempt)

## Keep one Basecamp registration

ChatGPT assigns an app its own client ID on first sign-in. Earlier trials registered a new client every time, so several entries can have the same `basecamp` name. Revoking each trial's sign-in session still leaves its app registration in ChatGPT. [OpenAI account and session docs](https://developers.openai.com/siwc/token-sharing-open-source/profiles-and-sessions)

Basecamp now keeps the issued client ID and verified account identifier in a private file beside this Mac's stable host ID. Returning sign-ins reuse the same registration and verify the account. Every trial still starts a fresh browser sign-in and revokes the resulting session at teardown. The file holds only identifiers. The tokens stay in memory on the Mac.

The old helper discarded its client IDs. The first trial with the new helper therefore needs one initial registration. If ChatGPT offers a name field, use a recognizable label such as `Basecamp (Mac)`. Keep that registration and review usage on the older entries before disconnecting them in **Settings → Security and login → Login connections → Sign in with ChatGPT**. Some sign-in-only entries may lack a Disconnect control. [OpenAI connection controls](https://help.openai.com/en/articles/20001542-using-your-chatgpt-plan-in-other-apps-and-sites)

## Integration decision

The [self-hosted VM guide](https://developers.openai.com/siwc/token-sharing-open-source/self-hosted-vms) assumes the registered app runs in the VM and receives the selected account's access and refresh tokens. Basecamp's registered app stays on the Mac. The VM is an offline executor with a disposable vsock capability. The host app-server uses the app-issued SIWC access token and the public `POST https://api.openai.com/v1/responses` operation. This replaces the earlier native Codex login experiment and its ChatGPT backend route. [SIWC app-server integration](https://developers.openai.com/siwc/token-sharing-open-source/codex-app-server)

The proposed model is `gpt-6.1-sol`, named in OpenAI's SIWC example. The pinned client defaults to Code Mode for that model. Basecamp supplies a narrow local catalog entry that keeps Responses Lite's `additional_tools` envelope and selects the direct worker shell and patch tools. It disables host Code Mode and its in-process fallback. The synthetic model endpoint validated the resulting wire format and remote execution using the exact host profile. The supervised helper checks the selected account's own `GET /v1/models` response before inference. A completed real turn will establish provider acceptance for that account and request. [Models and inference](https://developers.openai.com/siwc/token-sharing-open-source/models-and-inference) · [Preview tool restrictions](https://developers.openai.com/siwc/token-sharing-open-source/preview-limitations)

Codex 0.172.0 was the latest stable release at review. Its GPT-6.2 Sol catalog still defaults to Code Mode, and its built-in Code Mode host starts a local child process. Updating alone does not establish guest placement for that process. Keep the existing host and guest pins for this trial. Recheck protocol negotiation, credentials, and placement before upgrading either end. [0.172.0 release](https://github.com/openai/codex/releases/tag/rust-v0.172.0) · [0.172.0 catalog](https://github.com/openai/codex/blob/rust-v0.172.0/codex-rs/models-manager/models.json) · [0.172.0 Code Mode host](https://github.com/openai/codex/blob/rust-v0.172.0/codex-rs/core/src/code_mode_host.rs)

## Current inference transport

Basecamp follows the principle **Basecamp controls authority; native Codex controls intelligence.**

The host inference guard stages each `POST /v1/responses` request verbatim into an unlinked private spool file while streaming JSON validation across the request body. It does not reorder, reserialize, or strip native Codex fields (`prompt_cache_key`, `client_metadata`, `reasoning`, `parallel_tool_calls`, `tool_choice`, `include`, `text`, `instructions`, `stream_options`, `prompt_cache_options`). It preserves native Codex session and cache-routing headers (`Session-Id`, `Thread-Id`, `X-Client-Request-Id`, `X-Codex-Turn-State`, `X-Openai-Internal-Codex-Responses-Lite`, `Originator`, `User-Agent`, etc.) outbound and forwards OpenAI's sticky routing, reasoning-accounting, request correlation, and rate-limit headers (`X-Codex-Turn-State`, `X-Reasoning-Included`, `Openai-Model`, `X-Request-Id`, `Retry-After`, `X-Codex-*`, `X-Ratelimit-*`) back to Codex.

Model metadata derives from the pinned Codex binary's bundled catalog (`codex debug models --bundled`), preserving native instructions, reasoning levels/defaults, verbosity, truncation policy, and (for bundled slugs) context/compaction metadata. Unlisted SIWC-entitled slugs reuse the bundled workhorse template without inventing a context window.

Basecamp relays successful SSE responses with a fixed 32 KiB flushing copy buffer while watching SSE `data:` lines strictly for `response.failed` / `error` refusal codes in O(1) memory. Native Codex app-server notifications (`thread/tokenUsage/updated`, `account/rateLimits/updated`, `thread/start`, and `item/completed` `contextCompaction`) are the primary authoritative source of token accounting, context window/utilization across compaction, and provider rate-limit snapshots; the host guard tracks only transport dispatch/outcome/retry counts and terminal refusal codes without duplicating SSE token or header parsers. Missing or incomplete usage is represented explicitly (`unavailable` / `partial`) and never reported as zero consumption.

Codex owns native retry behavior for genuinely transient failures: pre-send connect failures, transient HTTP responses (`408`, `500`, `502`, `503`, `504`), mid-stream drops, and transient in-stream errors (`subscription_sharing_usage_unavailable`, `subscription_sharing_user_unavailable`, `server_is_overloaded`, `policy_capacity_unavailable`, `rate_limit_exceeded`, `slow_down`). Each dispatch is durably accounted for. Documented terminal provider quota refusals—whether HTTP `429` or inside an HTTP `200` SSE `response.failed`/`error` event (such as `subscription_sharing_usage_limit_exceeded`, `insufficient_quota`, `usage_not_included`, `credit_balance_exhausted`, `organization_spend_limit_exceeded`, `project_spend_limit_exceeded`)—immediately latch `provider_usage_limit_reached` and block all further upstream dispatches for that job without switching billing paths or accounts. [Pinned Codex retry defaults](https://github.com/openai/codex/blob/rust-v0.169.0/codex-rs/model-provider-info/src/lib.rs) · [Responses streaming](https://developers.openai.com/siwc/token-sharing-open-source/models-and-inference#3-wait-for-completed-inference) · [SIWC errors](https://developers.openai.com/siwc/token-sharing-open-source/errors-and-recovery#structured-responses-errors)

## Remaining inference restrictions

| Restriction | What it enforces | Why it is necessary | Category |
| --- | --- | --- | --- |
| Fixed endpoint (`POST https://api.openai.com/v1/responses`), no redirects, no query/Upgrade | Only the exact public SIWC Responses route can receive the SIWC bearer. | Prevents bearer leakage, SSRF, or routing to unapproved endpoints/origins. | Security boundary + Provider requirement |
| Loopback per-job proxy bearer; real SIWC OAuth token stays on trusted host | Host `codex app-server` never receives the real SIWC token; worker VMs have zero credentials or network. | Confines long-lived renewable credentials to the trusted host and enables durable mid-task renewal. | Security boundary |
| Request/response header filtering | Strips `Authorization`, `Cookie`, `Proxy-Authorization`, `X-Forwarded-*`, `Chatgpt-Account-Id`, `Openai-Organization`, `Openai-Project`, `Location`, `Set-Cookie`, and unknown private headers; preserves documented Codex routing/caching/rate-limit headers. | Prevents credential/tenant override, redirect injection, and header smuggling while keeping prompt caching and rate-limit telemetry intact. | Security boundary |
| Exact approved `model` match + duplicate JSON key rejection | Request `model` must equal `subscription.model`; duplicate keys in top-level request, `input` items, and tool specs are rejected. | Prevents unapproved/more-expensive model selection and JSON key-smuggling bypasses. | Owner policy + Security boundary |
| `store: false`, `stream: true`, no `previous_response_id` / `conversation` | Stateless streaming HTTP requests only. | Mandated by SIWC preview for HTTP Responses requests and avoids persisting private repository context server-side. | Provider requirement + Security boundary |
| No priority/alternate `service_tier` (`priority`, `fast`, `flex`); `fast_mode = false`; delete `default_service_tier` | Rejects fast/priority spending-multiplier tiers in both catalog and request guard. | Protects owner's included-usage budget against silent usage multipliers (e.g., models defaulting to `priority`). | Owner policy |
| `background: false` (or omitted) | Rejects asynchronous background inference. | Unsupported in SIWC preview and prevents work outliving owner cancellation or job lifecycle. | Provider requirement + Security boundary |
| Client-defined tools only; `tool_mode = "direct"`; `code_mode_host` disabled; no provider-hosted tools | Permits client-defined `"function"`, `"custom"`, and non-`code_mode` `"namespace"` tools (without policing ordinary worker tool names) while rejecting all OpenAI provider-hosted tools (`web_search`, `code_interpreter`, `mcp`, `file_search`, `image_generation`, `tool_search`, etc.) and host-side Code Mode; disables `multi_agent_v2`, `web_search`, `image_generation`, `apps`, `plugins`, `hooks`, and `tool_search` in config/catalog. | Prevents code execution on the trusted Mac (host Code Mode V8 runtime), blocks provider-hosted network/data/billing tools that expand external service authority, keeps one active request for deterministic accounting, and avoids SIWC-unsupported `tool_search` without micromanaging worker tool selection inside the isolated VM. | Security boundary + Provider requirement |
| Uncompressed loopback JSON (`Content-Encoding` empty, `enable_request_compression = false`), bounded header/decode memory, one in-flight request per job | Enables streaming validation over loopback without compression ambiguity or unbounded memory allocation, and serializes durable accounting. | Protects trusted host memory and guarantees exact per-dispatch accounting and cancellation ordering. | Security boundary |
| `supports_websockets = false` | Selects HTTP/SSE transport between app-server and guard. | Documented SIWC `codex app-server` configuration and keeps per-request inspection and renewal simple and auditable. | Provider requirement |
| Terminal failure latching (HTTP `401`/`403`/`429`, unknown POST outcome after connect, in-stream quota/credential/policy refusal, explicit owner request cap, standing expiry, owner cancel) | Stops further upstream dispatch for the job once a definitive refusal, limit, or unknown-consumption failure occurs. | Prevents runaway quota retry loops, silent billing fallback, or unaccounted requests while preserving native retries for transient failures. | Owner policy + Security boundary |

## Native Codex vs. Basecamp inference comparison procedure

**Do not execute live inference without explicit owner authorization.** Confirm included-plan settings in [ChatGPT Usage](https://chatgpt.com/settings/usage) before running any live comparison.

To measure whether Basecamp's simplified inference integration matches native Codex in actual token consumption and prompt-cache effectiveness (rather than judging by request counts or elapsed time alone):

1. **Fix identical test inputs:**
   - Pin one exact repository commit SHA (e.g., a clean checkout of `grounded042/basecamp` at commit `<SHA>`).
   - Select one exact model slug (e.g., `gpt-6.1-sol` or `gpt-6.2-sol`) and verify the exact reasoning effort reported by both runs.
   - Choose one deterministic, bounded engineering task (for example, adding a targeted unit test and small refactor in one Go package where success is objectively checked by `go test -race ./...`).
2. **Run native Codex baseline (isolated `CODEX_HOME` on a disposable copy of the pinned commit):**
   ```sh
   baseline_home=$(mktemp -d /tmp/codex-baseline-home.XXXXXX)
   baseline_repo=$(mktemp -d /tmp/codex-baseline-repo.XXXXXX)
   git clone --no-hardlinks /path/to/repo "$baseline_repo"
   git -C "$baseline_repo" checkout --detach <SHA>
   # Use the same pinned Codex binary, model, and default reasoning effort:
   CODEX_HOME="$baseline_home" /path/to/pinned/codex exec \
     -C "$baseline_repo" -m <MODEL> "<TASK>"
   ```
   Extract actual cumulative token usage, cached input tokens, reasoning tokens, and per-response cache progression from the session rollout JSONL under `"$baseline_home/sessions/"` (inspect `token_count` / `total_token_usage` / `last_token_usage` records and count model responses).
3. **Run Basecamp on the exact same commit, model, and task:**
   - Ensure the project's standing policy pins the same `<MODEL>` and targets the same `<SHA>` (with `scope: "repository"` or matching `allowed_paths`).
   - Submit the exact same `<TASK>` via `basecamp-ctl job submit <project> '<TASK>'` and watch via `basecamp-ctl job watch <project> <job-id>`.
   - Collect structured analytics via:
     ```sh
     basecamp-ctl job inspect <project> <job-id> -json
     basecamp-ctl job logs <project> <job-id> -format text
     ```
4. **Compare objective metrics side by side:**
   - `model` and `reasoning_effort` (confirm they match; note any difference).
   - `requests_dispatched`, `responses_completed`, `responses_failed`, `responses_interrupted`, `retries`.
   - `input_tokens`, `cached_input_tokens`, `uncached_input_tokens`, and `input_cache_hit_rate`.
   - `output_tokens`, `reasoning_tokens` (if reported), and `total_tokens`.
   - `peak_context_tokens` / `peak_context_utilization` and `context_compactions`.
   - Per-response cache progression in `job logs` (verify cache hits rise across turns 2..N rather than resetting to 0% on every request).
   - Provider-reported `rate_limits` delta and [ChatGPT Usage](https://chatgpt.com/settings/usage) delta before and after each run, plus engineering outcome (`git diff` quality and test pass).
5. **Clean up** `"$baseline_home"` and `"$baseline_repo"`, and record measured results in the roadmap before claiming any efficiency change.

## Historical trial approval scope and usage controls

- Approve one personal, noncommercial trial using the pinned OpenAI DevKit on the Mac. Its local SDK is optional operator tooling and remains outside Basecamp's Go runtime and worker. The DevKit license requires separate rights for commercial use. [Pinned DevKit license](https://github.com/openai/sign-in-with-chatgpt-devkit/blob/0a36fefeb913055c8c7a1a29b63d82b96b2e841a/LICENSE)
- Before signing in, use [ChatGPT Usage](https://chatgpt.com/settings/usage) to verify included allowance on the selected eligible account. Automatic credit reload and any workspace paid overage must be off. After first consent, use the same page to review the `basecamp` app's plan and credit limits. Confirm the app uses included allowance only. If the account cannot establish those controls, cancel at the terminal prompt. A provider usage or authorization rejection ends the run. [Per-app usage controls](https://developers.openai.com/siwc/token-sharing-open-source/profiles-and-sessions#tracking-usage) · [Automatic credit purchases](https://help.openai.com/en/articles/12642688-using-credits-for-flexible-usage-in-chatgpt-plus-pro) · [Paid resets](https://help.openai.com/en/articles/20001507-paid-weekly-work-and-codex-rate-limit-resets)
- The trial helper paused after OAuth. Typing `run` confirmed the account-side controls and authorized one attempt. The guard used experimental limits of three sequential inference requests with zero retries, 256 KiB of JSON and 1 MiB of response data per request, a 45-second turn, and a two-minute job deadline. It rejects alternate bearers, fast tiers, background work, hosted tools, redirects, and all routes other than the fixed POST. The helper performs one model-list read. Account changes, purchases, reset redemption, refresh during inference, and API-key fallback are outside the executable operations. The SIWC preview excludes `max_output_tokens`, so the provider-side token and credit ceilings come from the account controls. [Preview limitations](https://developers.openai.com/siwc/token-sharing-open-source/preview-limitations)
- The DevKit uses a browser and loopback callback, verifies state, PKCE and signed identity with the registered client and nonce, and checks the granted scope. OpenAI discovery confirms the authorize, exchange, JWKS and revocation routes are all on `auth.openai.com`. The helper retains the grant in memory for the trial, hands only the access token to Basecamp through the child input channel, and requests refresh-token revocation at teardown. The Go preflight rejects a wrong issuer, audience, credential type, scope, or near-expiry token. That preflight classifies the input. OpenAI verifies the bearer for model listing and inference. The app-server starts with a fresh host directory, its filesystem read allowlist, and only the job's two loopback destinations. The worker receives no provider token, auth files or host mounts. [SIWC sign-in](https://developers.openai.com/siwc/token-sharing-open-source/sign-in) · [OpenAI discovery](https://auth.openai.com/.well-known/openid-configuration)

## Prepare the pinned DevKit

Run from the reviewed Basecamp checkout on the Mac. These commands only fetch and build the pinned operator tooling. They use integrity-locked dependencies with lifecycle hooks disabled.

```sh
set -eu
umask 077
checkout="$(pwd -P)"
trial="$(mktemp -d /private/tmp/basecamp-siwc.XXXXXX)"
node_bin="$(command -v node)"
devkit_rev=0a36fefeb913055c8c7a1a29b63d82b96b2e841a

test "$("$node_bin" --version)" = 'v24.16.0'
mkdir "$trial/npm-home"
fixture_git() {
  env -i HOME="$trial/npm-home" PATH=/usr/bin:/bin GIT_CONFIG_NOSYSTEM=1 \
    GIT_CONFIG_GLOBAL=/dev/null GIT_TERMINAL_PROMPT=0 /usr/bin/git "$@"
}
fixture_git clone --quiet --no-checkout --template= \
  https://github.com/openai/sign-in-with-chatgpt-devkit.git "$trial/devkit"
fixture_git -C "$trial/devkit" checkout --quiet --detach "$devkit_rev"
test "$(fixture_git -C "$trial/devkit" rev-parse HEAD)" = "$devkit_rev"
(
  cd "$trial/devkit"
  : > "$trial/npm-home/user-npmrc"
  : > "$trial/npm-home/global-npmrc"
  env -i PATH="$PATH" HOME="$trial/npm-home" npm ci --ignore-scripts --no-audit --no-fund \
    --userconfig "$trial/npm-home/user-npmrc" --globalconfig "$trial/npm-home/global-npmrc" \
    --cache "$trial/npm-cache" --workspace @siwc/local --include-workspace-root
  env -i PATH="$PATH" HOME="$trial/npm-home" ./node_modules/.bin/tsc -p packages/local/tsconfig.json
)
```

## Host-only response diagnostic

**Get explicit owner approval before signing in or sending this request.** Use [ChatGPT Usage](https://chatgpt.com/settings/usage) to reconcile previous attempts and verify included allowance with app credits, automatic reload, and paid overage off.

The probe uses the already verified registration. After a fresh browser sign-in, type `probe` to confirm the usage controls for one request. The helper checks the account model catalog for the same `gpt-6.1-sol` used in the failed job. It sends the documented greeting as a streaming request with low reasoning effort and `store: false`. It uses the same endpoint and response negotiation headers as the worker job. It sends no repo, tools, or job prompt and starts no worker or app-server. The request has a 20-second deadline, with zero retries or redirects. [Official inference example](https://developers.openai.com/siwc/token-sharing-open-source/models-and-inference#2-call-the-responses-api)

From the DevKit preparation shell, run the following after approval.

```sh
state_dir="${XDG_STATE_HOME:-$HOME/.local/state}/basecamp"
host_id="$(cat "$state_dir/siwc-host-id")"
probe_status=0
env -i HOME="$HOME" PATH=/usr/bin:/bin \
  "$node_bin" "$checkout/scripts/siwc-trial.mjs" --probe-response \
  "$trial/devkit/packages/local/dist" "$host_id" "$state_dir/siwc-registration.json" \
  || probe_status=$?
printf 'Response probe exit status %s\n' "$probe_status"
case "$trial" in
  /private/tmp/basecamp-siwc.*) /bin/rm -rf -- "$trial" ;;
esac
```

The probe examines at most 16 KiB of the response body in memory, then closes the connection. It reports the HTTP status, a fixed media-type category, and a body classification such as empty, event-stream framing, JSON error, or HTML. It records no response content and decompresses nothing. It reports a sanitized `x-request-id` when present and sends a random `X-Client-Request-Id` so support can correlate a response missing a provider ID. Keep the request IDs in the private diagnostic record, outside version control. [OpenAI request IDs](https://developers.openai.com/api/reference/overview#debugging-requests)

An HTTP `200` with SSE media type and framing shows that the response opened as expected. Stream completion remains untested by the probe. An HTTP `200` without the SSE media type shows the mismatch also occurs without Codex or Tart. The helper revokes the renewable session on exit. Review the request in ChatGPT Usage after any outcome.

All 26 synthetic operator cases passed. The fixture confirmed one POST, discarded the body after the cap, rejected redirects, and distinguished an empty response, SSE framing without a media type, and errors without logging raw values. Cancellation, a missing model, and a missing verified registration made zero inference requests. The existing offline Tart subscription test produced a valid patch with its synthetic provider, and its revoked-token, host filesystem, and redirect checks passed.

### Header-only probe result

The approved probe reauthorized the existing registration, confirmed the model was listed, and sent one inference request. It returned HTTP `200` with no usable `Content-Type` header and closed before consuming the body. The worker job's media-type failure is reproducible without the VM, Codex app-server, or worker request. The probe recorded no response body or request ID, so the cause of the missing header and inference completion remain unknown.

The session revocation request completed, the registration lock was released, and the temporary DevKit was removed. Account usage still needs reconciliation. [OpenAI error diagnostics](https://developers.openai.com/siwc/token-sharing-open-source/errors-and-recovery#errors-and-connection-recovery)

### Bounded response diagnostic result

On 2026-11-30, the approved diagnostic reused the saved registration and sent one host-only request. HTTP `200` again arrived without a `Content-Type`. The body showed event-stream framing within the 16 KiB cap. No usable provider request ID was available. The operator has the client correlation ID for support. The probe retained no body and did not validate a terminal `response.completed` event. Revocation and temporary-state cleanup completed.

The evidence supports investigating the missing response header with OpenAI. The operator can use the private client correlation ID for that investigation. [OpenAI request correlation](https://developers.openai.com/api/reference/overview#supplying-your-own-request-id-with-x-client-request-id)

### Historical missing-header compatibility

For HTTP `200` from the exact authenticated SIWC destination `https://api.openai.com/v1/responses`, the guard can accept an absent `Content-Type`. Before sending its own SSE header or forwarding bytes, it requires a complete, blank-line-delimited `response.created` frame with JSON and a nonempty response ID within the first 16 KiB. It accepts LF and CRLF framing and preserves the validated bytes. Empty, incorrect, and conflicting header values are rejected.

The exception validates subsequent SSE frames, rejects provider failure and incomplete events, and withholds `response.completed` until clean EOF. Completion must refer to the opening response ID. Invalid or interrupted responses fail the job and withhold the patch. The existing 1 MiB response limit and request deadlines apply throughout. The workaround is scoped to response validation for the fixed destination. [Responses streaming](https://developers.openai.com/siwc/token-sharing-open-source/models-and-inference#3-wait-for-completed-inference) · [Removal criteria](roadmap.md#siwc-missing-header-workaround)

The earlier synthetic Tart run omitted the media header on all three inference responses and returned an unapplied patch that passed Git's applicability check. It preserved the host canaries, removed the temporary workers, and denied a revoked bearer. The host filesystem and redirect checks passed, and the original image checksum matched after the run.

## Exact worker job commands for the owner's review

From a fresh DevKit preparation shell, obtain the reviewed offline Tart package, build the CLI, and create the disposable Git repository and sparse copy of the worker image. The Codex and image store paths refer to artifacts tested on the current host.

```sh
native_codex=/nix/store/j8wdpzxj1v8y5cml8a8j75dkc6x965wk-codex-0.169.0/bin/codex
tart_bin_dir="$(nix build --no-link --print-out-paths --no-update-lock-file .#tart-offline)/bin"
source_image=/nix/store/010iwgk12bljzr24zibzl5vy41ld9ilw-basecamp-worker-codex/basecamp-worker-codex.raw
image_sha256=231234dc135c2567deb5ca67ca62306061972b1c8243c4699d5f3b812e1206db

mkdir "$trial/version-home"
test "$(env -i PATH=/usr/bin:/bin HOME="$trial/version-home" \
  CODEX_HOME="$trial/version-home" TMPDIR="$trial/version-home" \
  "$native_codex" --version)" = 'codex-cli 0.169.0'
test "$(env -i PATH=/usr/bin:/bin HOME="$trial/version-home" \
  TART_HOME="$trial/version-home" "$tart_bin_dir/tart" --version)" = '2.40.1'
source_sum="$(/usr/bin/openssl dgst -sha256 -r "$source_image")"
test "${source_sum%% *}" = "$image_sha256"
/bin/dd if="$source_image" of="$trial/worker.raw" bs=1m conv=sparse
go build -o "$trial/basecamp" ./cmd/basecamp

mkdir "$trial/repo"
fixture_git -C "$trial/repo" init --quiet --template=
printf 'Disposable Basecamp subscription fixture.\n' > "$trial/repo/README.md"
fixture_git -C "$trial/repo" add -- README.md
fixture_git -C "$trial/repo" -c user.name='Basecamp Fixture' \
  -c user.email='fixture@example.invalid' -c commit.gpgsign=false \
  -c core.hooksPath=/dev/null commit --quiet -m 'test: initialize disposable fixture'
printf 'Trial directory %s\n' "$trial"
```

**Pause for explicit owner approval before the next block.** Confirm the account settings first. Use a browser on this Mac so the loopback callback reaches the helper. The host UUID and app registration identifiers stay in the private state directory outside the repository. The helper keeps the issued credentials in memory and opens the browser for the dedicated registration. After sign-in, check the app's credit and usage settings and type `run` only when they match the approved scope.

```sh
state_dir="${XDG_STATE_HOME:-$HOME/.local/state}/basecamp"
mkdir -p -m 700 "$state_dir"
if [ ! -e "$state_dir/siwc-host-id" ]; then
  (set -C; printf 'urn:uuid:%s\n' "$(/usr/bin/uuidgen)" > "$state_dir/siwc-host-id")
fi
host_id="$(cat "$state_dir/siwc-host-id")"
trial_status=0
env -i HOME="$HOME" PATH="$tart_bin_dir:/usr/bin:/bin" \
  "$node_bin" "$checkout/scripts/siwc-trial.mjs" \
  "$trial/devkit/packages/local/dist" "$host_id" "$trial/basecamp" \
  "$native_codex" "$trial/repo" "$trial/worker.raw" "$image_sha256" "$trial/result.patch" \
  "$state_dir/siwc-registration.json" \
  || trial_status=$?
printf 'Trial exit status %s\n' "$trial_status"
```

On success, check the patch and compare the account's usage view to the approved trial. Expected change is a new `proof.txt` containing `BASECAMP_SIWC_OK`. The patch is kept outside the fixture working copy.

```sh
if [ "$trial_status" -eq 0 ]; then
  fixture_git -C "$trial/repo" apply --cached --check "$trial/result.patch"
  fixture_git -C "$trial/repo" apply --stat "$trial/result.patch"
  /usr/bin/sed -n 'l' "$trial/result.patch"
fi
case "$trial" in
  /private/tmp/basecamp-siwc.*) /bin/rm -rf -- "$trial" ;;
esac
```

Keep the saved registration after successful revocation. Disconnect it in ChatGPT if revocation failed, sign-in stopped after consent before the helper could revoke, or the host process was killed. If ChatGPT no longer accepts the saved registration, the helper stops. Replace the saved registration only after confirming in ChatGPT that the previous one is disconnected. If an uncatchable kill leaves `siwc-registration.json.lock`, verify that no trial is still running before removing the lock directory. Use the account's usage controls to investigate any usage rejection before proposing another trial. [SIWC session teardown](https://developers.openai.com/siwc/token-sharing-open-source/profiles-and-sessions)

## Connected task-to-draft trial

Prepare the pinned DevKit, offline image, and CLI as above. Fetch the approved repository's current `main` into a disposable bare repository. Set `source` to its absolute path and `base` to that full commit ID. Set the repository, App, installation, CI, and signed publisher inputs from the [publishing runbook](github-publishing.md). Use the reviewed SHA-256 of the signed publisher and a unique job ID.

With separate owner approval for real inference, run this in a foreground Terminal session. The helper passes the access token privately to one `basecamp draft-pr` invocation, enforces the same inference limits and usage confirmation, and revokes the provider session when the invocation ends.

```sh
env -i HOME="$HOME" PATH="$tart_bin_dir:/usr/bin:/bin" \
  "$node_bin" "$checkout/scripts/siwc-trial.mjs" --draft-pr \
  "$trial/devkit/packages/local/dist" "$host_id" "$trial/basecamp" \
  "$native_codex" "$source" "$source_image" "$image_sha256" "$state_dir/siwc-registration.json" \
  -- -task "$task" -repo "$repo" -repo-id "$repo_id" -base "$base" -job-id "$job_id" \
  -publisher "$publisher" -publisher-sha256 "$publisher_sha256" \
  -app-id "$app_id" -installation-id "$installation_id" -app-keychain "$keychain" \
  -owner-gh "$owner_gh" -ci-check "$ci_check" -ci-app-id "$ci_app_id"
```

Review the worker patch before authorizing the draft. For verification, save a private copy during the review prompt, confirm its SHA-256, and apply it to a disposable index loaded with the pinned base. Compare the resulting tree with the GitHub PR head and check its sole parent. Read GitHub's draft status, required CI result, review decision, and `main` reference independently. [Patch approval and publishing policy](github-publishing.md#run-a-task-through-to-a-draft)

### Connected trial result

On 2026-12-01, one approved `basecamp draft-pr` job used the existing SIWC registration, the reviewed offline Tart worker, and the existing Keychain-backed trial App. The worker added only `basecamp-connected-proof.txt` with the line `BASECAMP_CONNECTED_OK`. The VM was destroyed before review. A disposable index independently applied the worker's patch to the pinned base, and publication followed confirmation of the worker patch's SHA-256 at the terminal prompt.

GitHub reported an open draft authored by the trial App and a head commit with the independently computed tree and the pinned base as its sole parent. The GitHub diff matched the worker patch byte for byte. The required `Basecamp patch check` passed from the pinned GitHub Actions integration, GitHub reported `REVIEW_REQUIRED` and `BLOCKED`, and `main` retained its original commit. The CLI exited successfully after both revocation requests completed. The worker, host Codex state, publication scratch, patch staging, and registration lock were gone after the command.

## Synthetic verification

From the worker preparation shell, use the pinned programs and the reviewed digest. The Node tests replace the browser and external OAuth and model-list requests. A loopback fixture receives the media probe and verifies its request and response handling. The Go tests use local TLS fixtures for inference.

```sh
PATH="$tart_bin_dir:$PATH" BASECAMP_SIWC_TEST_CLI="$trial/basecamp" \
  BASECAMP_SIWC_DEVKIT_DIST="$trial/devkit/packages/local/dist" \
  "$node_bin" --test tests/siwc/trial.test.mjs
PATH="$tart_bin_dir:$PATH" BASECAMP_CODEX_NATIVE="$native_codex" \
  BASECAMP_CODEX_IMAGE="$trial/worker.raw" BASECAMP_CODEX_SHA256="$image_sha256" \
  BASECAMP_CODEX_HOST_CHECK=1 \
  go test -count=1 -v -timeout 8m ./internal/codex -run '^TestLive(Subscription|Tart|HostProfile)'
PATH="$tart_bin_dir:$PATH" BASECAMP_CODEX_NATIVE="$native_codex" \
  BASECAMP_CODEX_IMAGE="$trial/worker.raw" BASECAMP_CODEX_SHA256="$image_sha256" \
  go test -count=3 -v -timeout 12m ./internal/codex -run '^TestLiveSubscriptionTart$'
go test -race ./...
go vet ./...
```

| Check | Observed result |
| --- | --- |
| OAuth and operator handoff | Six synthetic DevKit cases passed. The app used dynamic registration, the issued client, loopback state validation, PKCE, signed identity and nonce, and the requested scopes. The helper rejected canceled consent to run, missing scope, missing model, and a wrong nonce. A revocation failure required manual disconnection. The actual child handoff used a private Unix socket and contained the access token only. |
| Remote model profile | Three SIWC-format HTTPS inference calls with the `gpt-6.1-sol` model name and direct-tool catalog produced a valid unapplied patch in an offline Tart worker. The fixture verified the bearer header and absence of the bearer in the body. Guest checks found loopback only and no provider variable, auth file, or host canary. |
| External boundary | A separate reachable TLS origin received the positive control and no redirect request, credential or body. The strict sandbox blocked direct access around the guard and denied an external file canary. |
| Failure and budgets | A revoked synthetic bearer failed after one provider attempt and returned no patch. The previous executor capability was rejected on a fresh worker. Unit tests blocked a fourth attempt, usage-limit retries, tier changes and alternate bearers. The existing five-case synthetic Tart suite passed. |

## First supervised attempt

On 2026-11-30, the approved browser sign-in completed and the account catalog listed GPT-6.1 Sol. Basecamp stopped before VM creation or inference because macOS returned an error when the CLI queried the peer address after Node closed its end of the socketpair. The helper completed its revocation request. The corrected CLI checks the local socket family and can read the buffered token after the sender closes. A subprocess test exercises that handoff with the built Go CLI and a synthetic token. A separate test covers launching the JavaScript entry point through a filesystem alias. Any further real sign-in requires fresh owner approval.

## Second supervised attempt

The approved retry on 2026-11-30 passed OAuth, model selection, and the local token handoff. The ARM64 worker signaled readiness, then an executor authentication probe returned `unexpected EOF`. Basecamp stopped before starting the Codex app-server. It sent zero inference requests and produced no patch. The helper completed its revocation request, and the disposable worker and trial files were removed.

One of two subsequent live synthetic subscription runs passed, including three fixture requests, a valid guest patch, and rejection of the revoked synthetic bearer. The other run received `connection refused` from the Tart control socket after the guest signaled readiness. The macOS crash reports for the real and synthetic failures both recorded `SIGTRAP` in SwiftNIO's `fcntl` call under Tart's `ControlSocket.handleClient`. This matches the upstream descriptor ownership race. Retrying an incomplete authentication probe cannot recover an exited Tart process. [Upstream descriptor fix](https://github.com/openai/tart/pull/1333)

The owner approved pinning Tart 2.40.1 for offline jobs. It includes the descriptor ownership fix and recovery from a separate accept-loop failure. The Nix package uses the release's published SHA-256, and the app passed macOS strict signature verification against the Apple chain and Cirrus Labs team `9M2P8L4D89`. [Tart 2.40.1 release](https://github.com/openai/tart/releases/tag/2.40.1) · [Upstream accept-loop fix](https://github.com/openai/tart/pull/1351)

## Tart 2.40.1 regression results

Three consecutive synthetic subscription runs passed. Each completed one job in three fixture requests, verified the guest patch and host canaries, and started a second worker that rejected the previous executor bearer. The simulated provider revocation stopped that second job after one request and yielded no patch. Session and worker cleanup passed on all six boots. The host filesystem and destination checks passed, and both the test copy and source image matched the reviewed SHA-256 after the runs. The live tests used local fixtures. Real inference and account usage reconciliation await a separately approved trial.

A separate disposable boot verified the live packet-discard child of Tart. Its descriptor 0 was a Unix socket and it had no IP socket. After the private control socket appeared, terminating only that discard process made Tart exit with `Softnet process terminated prematurely`. The job stopped before executor readiness, returned no patch, and removed its temporary state.

## Third supervised attempt

The approved attempt on 2026-11-30 completed sign-in, model selection, and executor authentication on Tart 2.40.1. The host sent one HTTPS inference request and received HTTP `200`. The guard rejected the response before it streamed any data to Codex. The diagnostic grouped invalid event-stream media type, unexpected content encoding, and declared lengths above 1 MiB under one message. The exact condition remains unknown. The job exited without a patch, removed the worker and trial files, and completed the refresh-token revocation request. Account usage still requires operator reconciliation.

The host now explicitly requests an uncompressed event stream and reports each of those three rejections separately using fixed strings. The event-stream check, size limits, route, and request budget still apply. Regression tests passed for one permitted stream and all three rejection cases. A Tart replay passed with three synthetic inference responses and a valid patch, followed by a revoked-token test without a patch. The Mac filesystem and redirect checks also passed. The next real attempt requires fresh approval.

## Fourth supervised attempt

The revised helper saved one verified registration on the Mac. The private record contained only the host ID, client ID, and account identifier. A returning sign-in reused the client in the synthetic tests. Live reauthorization awaits a separately approved sign-in.

The disposable worker authenticated, and the Mac made one inference request. The response had HTTP `200`, but its media type was missing, invalid, or something other than `text/event-stream`. The guard forwarded zero responses, and the job produced no patch. The helper completed the refresh-token revocation request and removed the disposable trial state. Token revocation preserves the app registration.

The exact media type was not recorded. The [host-only response diagnostic](#host-only-response-diagnostic) compares this result with a minimal request based on OpenAI's documented Responses example after separate approval. It keeps the event-stream requirement in place and helps distinguish a provider response issue from a request-shape difference in the Codex integration.

## First successful supervised worker job

On 2026-11-30, the approved job reused the saved registration and confirmed GPT-6.1 Sol in the account catalog. Codex 0.169.0 and Tart 2.40.1 completed one job with the bounded missing-header workaround enabled. The host guard recorded two inference attempts and two completed streams within the three-request limit. The trial did not record the responses' individual media headers.

The offline VM returned exactly one new line in `proof.txt`, `BASECAMP_SIWC_OK`. The patch passed `git apply --cached --check`. The tracked fixture, host-only canary, and host Git index remained unchanged. The patch stayed unapplied. Basecamp destroyed the VM, removed temporary state, and completed the refresh-token revocation request. The source image checksum matched after the run. The saved app registration remains available for future approved sign-ins. Review the two requests in ChatGPT Usage to reconcile provider-side usage.
