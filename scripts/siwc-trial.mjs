// Optional host-only operator for the supervised SIWC trial.
// OAuth and signed identity validation are owned by the pinned OpenAI DevKit.
import { spawn } from "node:child_process";
import { once } from "node:events";
import { constants } from "node:fs";
import { access } from "node:fs/promises";
import { isAbsolute, join } from "node:path";
import { createInterface } from "node:readline/promises";
import { pathToFileURL } from "node:url";

const model = "gpt-6.1-sol";
const usageURL = "https://chatgpt.com/settings/usage";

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
  const [dist, hostID, binary, codex, repo, image, digest, patch] = args;
  if (args.length !== 8 ||
      !/^urn:uuid:[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}$/i.test(hostID) ||
      ![dist, binary, codex, repo, image, patch].every(isAbsolute) ||
      !/^[a-f0-9]{64}$/.test(digest)) {
    report("Expected absolute DevKit dist, host UUID, Basecamp, Codex, fixture repo, image, SHA-256, and new patch path.");
    return false;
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
    phase = "authorize the dedicated basecamp registration";
    connection = await authorize({
      appName: "basecamp", appId: "basecamp", redirectPort: 0, sendHostId: true, openBrowser,
    }, undefined, hostID, AbortSignal.any([signal, AbortSignal.timeout(5 * 60_000)]));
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
  }
  return succeeded;
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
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
