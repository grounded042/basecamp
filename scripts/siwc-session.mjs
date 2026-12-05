// Host-only bridge to the pinned SIWC DevKit. stdin/stdout are private pipes
// owned by Basecamp. Only the parent can read or replace the credential file.
import { join, isAbsolute } from "node:path";
import { createInterface } from "node:readline";
import { pathToFileURL } from "node:url";

const model = "gpt-6.1-sol";
const scopes = ["chatgpt.tokens.use.direct", "resource.invoke"];
const minimumLifetime = 4 * 60_000; // leaves room for the Go adapter's 3m preflight
const permanentRefreshErrors = new Set([
  "invalid_grant",
  "invalid_refresh_token",
  "token_expired",
  "refresh_token_expired",
  "refresh_token_invalidated",
  "refresh_token_reused",
  "account_mismatch",
  "invalid_id_token",
]);

// Exit codes are the only failure detail sent to the Go parent.
class SessionFailure extends Error {
  constructor(code, message, options) {
    super(message, options);
    this.code = code;
  }
}

async function revokeRejectedGrant(sdk, record, cause) {
  await sdk.revokeConnection(record);
  throw new SessionFailure(2, "rejected grant revoked", { cause });
}

function usable(record, registration) {
  return record?.clientId === registration.clientId && record.subject === registration.subject &&
    record.status === "connected" && scopes.every((scope) => record.scopes?.includes(scope)) &&
    typeof record.credentials?.refreshToken === "string" && record.credentials.refreshToken.length > 0;
}

export async function useSession({ record, registration }, action, sdk, emit, signal, now = Date.now) {
  if (!/^urn:uuid:[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}$/i.test(registration?.hostId) ||
      !/^oaiapp_[a-zA-Z0-9_-]{1,193}$/.test(registration.clientId) ||
      typeof registration.subject !== "string" || !registration.subject) {
    throw new Error("verified registration required");
  }
  if (action === "enroll" && !record) {
    const issued = await sdk.authorize({
      appName: "basecamp", appId: "basecamp", redirectPort: 0, sendHostId: true,
      openBrowser: async (url) => {
        await emit({ authorizeUrl: url });
      },
    }, { clientId: registration.clientId, subject: registration.subject }, registration.hostId, signal);
    try {
      if (!usable(issued, registration)) throw new Error("unexpected subscription grant");
      await emit({ record: issued });
    } catch (err) {
      await revokeRejectedGrant(sdk, issued, err);
    }
    return;
  }

  if (!usable(record, registration)) throw new SessionFailure(3, "enrolled subscription required");
  if (action === "revoke") {
    await sdk.revokeConnection(record);
    return;
  }
  if (action !== "access") throw new Error("unknown subscription operation");

  if (record.pendingRefresh || !(record.credentials.expiresAt > now() + minimumLifetime)) {
    const earliest = record.credentials.earliestRefreshAt;
    const eligible = typeof earliest === "number" ? earliest * 1000 : Date.parse(earliest);
    if (!record.pendingRefresh && Number.isFinite(eligible) && eligible > now()) throw new SessionFailure(4, "renewal not ready");
    const save = async (replacement) => {
      try {
        await emit({ record: replacement });
      } catch (err) {
        await revokeRejectedGrant(sdk, replacement, err);
      }
    };
    try {
      record = await sdk.refreshConnection(record, signal, (pendingRefresh) => save({ ...record, pendingRefresh }));
    } catch (cause) {
      if (cause instanceof SessionFailure) throw cause;
      if (permanentRefreshErrors.has(cause?.code)) {
        throw new SessionFailure(8, "subscription session revoked or invalid", { cause });
      }
      throw new SessionFailure(5, "subscription renewal failed", { cause });
    }
    if (!usable(record, registration) || record.pendingRefresh) throw new SessionFailure(8, "unexpected renewed subscription grant");
    await save(record);
  }
  const { accessToken, expiresAt } = record.credentials;
  if (typeof accessToken !== "string" || !accessToken || !(expiresAt > now() + minimumLifetime)) {
    throw new SessionFailure(6, "fresh subscription access token required");
  }
  let models;
  try {
    models = await sdk.listModels(accessToken, signal);
  } catch (cause) {
    if (cause?.status === 401 || cause?.code === "invalid_token") {
      throw new SessionFailure(3, "subscription credentials rejected", { cause });
    }
    throw new SessionFailure(7, "subscription eligibility check failed", { cause });
  }
  if (!models.some(({ slug }) => slug === model)) throw new SessionFailure(7, "configured model is unavailable");
  await emit({ access: accessToken });
}

if (import.meta.main) {
  let input;
  try {
    const [dist, action] = process.argv.slice(2);
    if (!isAbsolute(dist) || process.stdin.isTTY || process.stdout.isTTY) throw new Error("private host pipes required");
    input = createInterface({ input: process.stdin, crlfDelay: Infinity });
    const lines = input[Symbol.asyncIterator]();
    const request = (await lines.next()).value;
    if (!request || Buffer.byteLength(request) > 128 * 1024) throw new Error("invalid subscription record");
    const oauth = await import(pathToFileURL(join(dist, "oauth.js")));
    const models = await import(pathToFileURL(join(dist, "models.js")));
    await useSession(JSON.parse(request), action, { ...oauth, ...models }, async (message) => {
      await new Promise((resolve, reject) => {
        process.stdout.write(JSON.stringify(message) + "\n", (error) => error ? reject(error) : resolve());
      });
      if (message.authorizeUrl && (await lines.next()).value !== "opened") {
        throw new Error("host rejected browser authorization handoff");
      }
      if (message.record && (await lines.next()).value !== "stored") {
        throw new Error("credential store rejected the record");
      }
    }, AbortSignal.timeout(action === "enroll" ? 4.5 * 60_000 : 50_000));
  } catch (error) {
    process.exitCode = error instanceof SessionFailure ? error.code : 1;
  } finally {
    input?.close();
    process.stdin.pause();
  }
}
