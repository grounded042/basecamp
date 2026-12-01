// Optional host-only operator for the supervised SIWC trial.
// OAuth and signed identity validation are owned by the pinned OpenAI DevKit.
import { spawn } from "node:child_process";
import { randomUUID } from "node:crypto";
import { once } from "node:events";
import { constants } from "node:fs";
import { access, mkdir, readFile, rename, rm, writeFile } from "node:fs/promises";
import https from "node:https";
import { isAbsolute, join } from "node:path";
import { createInterface } from "node:readline/promises";
import { pathToFileURL } from "node:url";
import { MIMEType } from "node:util";

const model = "gpt-6.1-sol";
const usageURL = "https://chatgpt.com/settings/usage";
const issuedClientId = /^oaiapp_[a-zA-Z0-9_-]{1,193}$/;

async function readRegistration(path, hostID) {
  let contents;
  try {
    contents = await readFile(path, "utf8");
  } catch (error) {
    if (error.code === "ENOENT") return undefined;
    throw error;
  }
  const record = JSON.parse(contents);
  if (record?.hostId !== hostID || typeof record.clientId !== "string" || !issuedClientId.test(record.clientId) ||
      (record.subject !== undefined && (typeof record.subject !== "string" || !record.subject))) {
    throw new Error("invalid registration record");
  }
  // Pass only registration identity into the SDK. Tokens are always issued
  // anew and revoked by the trial that obtains them.
  return { clientId: record.clientId, subject: record.subject };
}

async function confirmIncludedUsage(signal, word) {
  const prompt = createInterface({ input: process.stdin, output: process.stderr });
  try {
    return (await prompt.question(
      `Review the basecamp app limit at ${usageURL}. Confirm included allowance, app credits disabled or zero, and automatic reload and paid usage off. Type ${word} to start once: `,
      { signal },
    )) === word;
  } finally {
    prompt.close();
  }
}

async function launchBasecamp(args, token, signal, draftArgs) {
  const [binary, codex, repo, image, digest, patch] = args;
  const job = draftArgs ? ["draft-pr", ...draftArgs, "-source", repo] : [
    "run", "-repo", repo, "-out", patch,
    "-task", "Use the worker tools to create proof.txt containing exactly BASECAMP_SIWC_OK followed by a newline. Leave other files alone.",
  ];
  const env = { PATH: process.env.PATH ?? "/usr/bin:/bin", TMPDIR: "/private/tmp" };
  if (draftArgs && process.env.HOME) env.HOME = process.env.HOME;
  const child = spawn(binary, [
    ...job, "-agent", "codex-subscription", "-codex-bin", codex,
    "-confirm-included-usage", "-timeout", "2m",
    "-image", image, "-image-sha256", digest,
  ], {
    env,
    stdio: ["pipe", "inherit", "inherit"],
  });
  const stop = () => child.kill("SIGTERM");
  signal.addEventListener("abort", stop, { once: true });
  const done = once(child, "close");
  // Handle an early child exit without displaying the failed write or token.
  child.stdin.on("error", stop);
  child.stdin.end(token);
  try {
    const [code] = await done;
    return code === 0;
  } finally {
    signal.removeEventListener("abort", stop);
  }
}

function mediaCategory(header) {
  if (!header) return "missing";
  try {
    const { essence } = new MIMEType(header);
    return ["text/event-stream", "application/json", "application/problem+json", "text/html", "text/plain"]
      .includes(essence) ? essence : "other";
  } catch {
    return "invalid";
  }
}

async function probeBodyShape(response) {
  if (response.headers["content-encoding"]) {
    response.destroy();
    return "encoded";
  }
  const prefix = Buffer.alloc(16 << 10);
  let length = 0;
  let boundary;
  try {
    for await (const chunk of response) {
      length += chunk.copy(prefix, length);
      if (length === prefix.length) {
        boundary = "prefix limit";
        break;
      }
    }
  } catch {
    boundary = "interrupted";
  } finally {
    response.destroy();
  }
  const text = prefix.toString("utf8", 0, length).trimStart();
  if (/^(?::[^\r\n]*(?:\r\n|\n|\r))*(?:event|data):[^\r\n]*[\r\n]/.test(text)) {
    return boundary ? `event-stream framing (${boundary})` : "event-stream framing";
  }
  if (boundary) return boundary;
  if (length === 0) return "empty";
  if (/^<(?:!doctype\s+html\b|html\b)/i.test(text)) return "HTML";
  try {
    const value = JSON.parse(text);
    if (value && typeof value === "object" && ("error" in value || "detail" in value)) return "JSON error";
    return value?.object === "response" ? "JSON response" : "JSON";
  } catch {
    return "other";
  }
}

async function probeResponse(token, signal, report) {
  const clientId = randomUUID();
  const body = JSON.stringify({
    model, input: [{ role: "user", content: "Say exactly: Hello, world!" }],
    reasoning: { effort: "low" }, store: false, stream: true,
  });
  signal.throwIfAborted();
  report(`SIWC response probe client request ID ${clientId}.`);
  const response = await new Promise((resolve, reject) => {
    // One fresh HTTPS request. The core client does not follow redirects.
    const request = https.request("https://api.openai.com/v1/responses", {
      method: "POST",
      agent: false,
      signal: AbortSignal.any([signal, AbortSignal.timeout(20_000)]),
      headers: {
        Authorization: "Bearer " + token,
        Originator: "basecamp",
        "Content-Type": "application/json",
        "Content-Length": Buffer.byteLength(body),
        Accept: "text/event-stream",
        "Accept-Encoding": "identity",
        "X-Client-Request-Id": clientId,
      },
    }, (incoming) => {
      incoming.once("error", reject);
      resolve(incoming);
    });
    request.once("error", reject);
    request.end(body);
  });
  const status = response.statusCode;
  const media = mediaCategory(response.headers["content-type"]);
  const providerId = response.headers["x-request-id"];
  const id = typeof providerId === "string" && /^req_[a-zA-Z0-9_-]{1,96}$/.test(providerId) ? providerId : "unavailable";
  const shape = await probeBodyShape(response);
  report(`SIWC response probe: HTTP ${status}, media type ${media}, body ${shape}, provider request ID ${id}.`);
  return status === 200 && media === "text/event-stream" && shape === "event-stream framing";
}

export async function runTrial(args, {
  confirm = confirmIncludedUsage, launch = launchBasecamp, openBrowser,
  signal = new AbortController().signal, report = console.error,
} = {}) {
  const probeOnly = args[0] === "--probe-response";
  const draft = args[0] === "--draft-pr";
  const separator = draft ? args.indexOf("--") : args.length;
  const inputs = args.slice(probeOnly || draft ? 1 : 0, separator);
  const [dist, hostID] = inputs;
  const registration = inputs.at(-1);
  const workerArgs = probeOnly ? [] : inputs.slice(2, -1);
  const draftArgs = draft ? args.slice(separator + 1) : undefined;
  const [binary, codex, repo, image, digest, patch] = workerArgs;
  if (inputs.length !== (probeOnly ? 3 : draft ? 8 : 9) ||
      (draft && (separator < 0 || draftArgs.length === 0)) ||
      !/^urn:uuid:[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}$/i.test(hostID) ||
      ![dist, registration].every(isAbsolute) ||
      (!probeOnly && (![binary, codex, repo, image].every(isAbsolute) || (!draft && !isAbsolute(patch)) ||
        !/^[a-f0-9]{64}$/.test(digest)))) {
    report(probeOnly ? "Expected --probe-response, absolute DevKit dist, host UUID, and absolute registration path." :
      draft ? "Expected --draft-pr, DevKit dist, host UUID, Basecamp, Codex, source repo, image, SHA-256, registration, --, and draft options." :
        "Expected DevKit dist, host UUID, Basecamp, Codex, fixture repo, image, SHA-256, new patch path, and registration path.");
    return false;
  }
  const lock = registration + ".lock";
  let locked = false;
  async function saveRegistration(clientId, subject) {
    if (!issuedClientId.test(clientId)) throw new Error("invalid issued client ID");
    const next = join(lock, "next");
    await writeFile(next, JSON.stringify({ hostId: hostID, clientId, subject }) + "\n", { flag: "wx", mode: 0o600 });
    await rename(next, registration);
  }
  let connection;
  let revoke;
  let succeeded = false;
  let phase = "check the reviewed operator inputs";
  try {
    if (!probeOnly) {
      await Promise.all([access(binary, constants.X_OK), access(codex, constants.X_OK),
        access(repo, constants.R_OK), access(image, constants.R_OK)]);
    }
    const { authorize, revokeConnection } = await import(pathToFileURL(join(dist, "oauth.js")));
    const { listModels } = await import(pathToFileURL(join(dist, "models.js")));
    revoke = revokeConnection;
    phase = "lock the basecamp registration for this trial";
    await mkdir(lock, { mode: 0o700 });
    locked = true;
    phase = "read the basecamp registration for this Mac";
    const previous = await readRegistration(registration, hostID);
    if (probeOnly && !previous?.subject) {
      report("The response probe requires the saved, verified basecamp registration.");
      return false;
    }
    phase = "authorize the dedicated basecamp registration";
    connection = await authorize({
      appName: "basecamp", appId: "basecamp", redirectPort: 0, sendHostId: true, openBrowser,
    }, previous, hostID, AbortSignal.any([signal, AbortSignal.timeout(5 * 60_000)]), {
      // Registration can succeed even if the one-time code exchange fails.
      onRegistration: previous ? undefined : (clientId) => saveRegistration(clientId),
    });
    phase = "save the verified basecamp registration";
    if (!previous?.subject) await saveRegistration(connection.clientId, connection.subject);
    if (!connection.scopes.includes("chatgpt.tokens.use.direct") ||
        !connection.scopes.includes("resource.invoke") || !connection.credentials?.refreshToken) {
      report("The dedicated registration did not grant ChatGPT plan usage and revocation access.");
    } else if (await confirm(AbortSignal.any([signal, AbortSignal.timeout(5 * 60_000)]), probeOnly ? "probe" : "run")) {
      phase = "verify the account model catalog";
      const token = connection.credentials.accessToken;
      const models = await listModels(token, AbortSignal.any([signal, AbortSignal.timeout(15_000)]));
      if (!models.some(({ slug }) => slug === model)) {
        report(`The selected account does not list ${model}. The trial stopped before inference.`);
      } else if (probeOnly) {
        phase = "complete the host-only response probe";
        succeeded = await probeResponse(token, signal, report);
      } else {
        phase = draft ? "complete the supervised draft job" : "complete the disposable worker job";
        signal.throwIfAborted();
        succeeded = await launch(workerArgs, token, signal, draftArgs);
      }
    }
  } catch {
    report(`Could not ${phase}.`);
    if (!connection && phase === "authorize the dedicated basecamp registration") {
      report("If you granted browser access, disconnect basecamp in ChatGPT settings.");
    }
  } finally {
    if (connection?.credentials) {
      try {
        await revoke(connection);
      } catch {
        succeeded = false;
        report("Revocation could not be confirmed. Disconnect basecamp in ChatGPT settings.");
      }
    }
    if (locked) {
      try {
        await rm(lock, { recursive: true });
      } catch {
        succeeded = false;
        report("Could not remove the basecamp registration lock.");
      }
    }
  }
  return succeeded;
}

if (import.meta.main) {
  if (!process.stdin.isTTY) {
    console.error("Use an interactive host terminal for the supervised trial.");
    process.exitCode = 1;
  } else {
    const controller = new AbortController();
    const stop = () => controller.abort();
    process.once("SIGINT", stop);
    process.once("SIGTERM", stop);
    process.exitCode = await runTrial(process.argv.slice(2), { signal: controller.signal }) ? 0 : 1;
    process.removeListener("SIGINT", stop);
    process.removeListener("SIGTERM", stop);
  }
}
