// Optional host-only operator for the supervised SIWC trial.
// OAuth and signed identity validation are owned by the pinned OpenAI DevKit.
import { spawn } from "node:child_process";
import { once } from "node:events";
import { constants } from "node:fs";
import { access, mkdir, readFile, rename, rm, writeFile } from "node:fs/promises";
import { isAbsolute, join } from "node:path";
import { createInterface } from "node:readline/promises";
import { pathToFileURL } from "node:url";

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

async function confirmIncludedUsage(signal) {
  const prompt = createInterface({ input: process.stdin, output: process.stderr });
  try {
    return (await prompt.question(
      `Review the basecamp app limit at ${usageURL}. Confirm included allowance, app credits disabled or zero, and automatic reload and paid usage off. Type run to start once: `,
      { signal },
    )) === "run";
  } finally {
    prompt.close();
  }
}

async function launchBasecamp(args, token, signal) {
  const [binary, codex, repo, image, digest, patch] = args;
  const child = spawn(binary, [
    "run", "-agent", "codex-subscription", "-codex-bin", codex,
    "-confirm-included-usage", "-timeout", "2m",
    "-repo", repo, "-image", image, "-image-sha256", digest, "-out", patch,
    "-task", "Use the worker tools to create proof.txt containing exactly BASECAMP_SIWC_OK followed by a newline. Leave other files alone.",
  ], {
    env: { PATH: process.env.PATH ?? "/usr/bin:/bin", TMPDIR: "/private/tmp" },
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

export async function runTrial(args, {
  confirm = confirmIncludedUsage, launch = launchBasecamp, openBrowser,
  signal = new AbortController().signal, report = console.error,
} = {}) {
  const [dist, hostID, binary, codex, repo, image, digest, patch, registration] = args;
  if (args.length !== 9 ||
      !/^urn:uuid:[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}$/i.test(hostID) ||
      ![dist, binary, codex, repo, image, patch, registration].every(isAbsolute) ||
      !/^[a-f0-9]{64}$/.test(digest)) {
    report("Expected DevKit dist, host UUID, Basecamp, Codex, fixture repo, image, SHA-256, new patch path, and registration path.");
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
    await Promise.all([access(binary, constants.X_OK), access(codex, constants.X_OK),
      access(repo, constants.R_OK), access(image, constants.R_OK)]);
    const { authorize, revokeConnection } = await import(pathToFileURL(join(dist, "oauth.js")));
    const { listModels } = await import(pathToFileURL(join(dist, "models.js")));
    revoke = revokeConnection;
    phase = "lock the basecamp registration for this trial";
    await mkdir(lock, { mode: 0o700 });
    locked = true;
    phase = "read the basecamp registration for this Mac";
    const previous = await readRegistration(registration, hostID);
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
    } else if (await confirm(AbortSignal.any([signal, AbortSignal.timeout(5 * 60_000)]))) {
      phase = "verify the account model catalog";
      const token = connection.credentials.accessToken;
      const models = await listModels(token, AbortSignal.any([signal, AbortSignal.timeout(15_000)]));
      if (!models.some(({ slug }) => slug === model)) {
        report(`The selected account does not list ${model}. The trial stopped before inference.`);
      } else {
        signal.throwIfAborted();
        phase = "complete the disposable worker job";
        succeeded = await launch([binary, codex, repo, image, digest, patch], token, signal);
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
