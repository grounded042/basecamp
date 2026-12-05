// Deterministic synthetic OAuth verifier for file-backed SIWC persistence,
// refresh-token rotation, and cross-account browser authorization handoff.
//
// Usage (unprivileged local check, zero sudo):
//   node tests/siwc/cross-account-verify.mjs \
//     --devkit /path/to/devkit/packages/local/dist \
//     --basecamp /path/to/basecamp
//
// Usage (owner-operated dedicated service account check, requires owner sudo):
//   node tests/siwc/cross-account-verify.mjs \
//     --devkit /path/to/devkit/packages/local/dist \
//     --basecamp /path/to/basecamp \
//     --helper /path/to/siwc-session.mjs \
//     --service-user basecamp \
//     --service-home /private/var/db/basecamp \
//     --open-personal-browser
import assert from "node:assert/strict";
import { spawn, spawnSync } from "node:child_process";
import { createHash, generateKeyPairSync, randomBytes, sign } from "node:crypto";
import { once } from "node:events";
import { chmod, mkdir, mkdtemp, readdir, readFile, realpath, rm, stat, writeFile } from "node:fs/promises";
import { createServer, request as httpRequest } from "node:http";
import { join, resolve } from "node:path";
import { fileURLToPath } from "node:url";

function parseArgs(argv) {
  const opts = { serviceUser: "", serviceHome: "", devkit: "", basecamp: "", helper: "", openBrowser: false };
  for (let i = 0; i < argv.length; i++) {
    switch (argv[i]) {
    case "--devkit": opts.devkit = argv[++i] ?? ""; break;
    case "--basecamp": opts.basecamp = argv[++i] ?? ""; break;
    case "--helper": opts.helper = argv[++i] ?? ""; break;
    case "--service-user": opts.serviceUser = argv[++i] ?? ""; break;
    case "--service-home": opts.serviceHome = argv[++i] ?? ""; break;
    case "--open-personal-browser": opts.openBrowser = true; break;
    default:
      throw new Error(`unknown argument: ${argv[i]}`);
    }
  }
  if (!opts.devkit || !opts.basecamp) {
    throw new Error("expected --devkit <dist> and --basecamp <binary>");
  }
  if ((opts.serviceUser !== "") !== (opts.serviceHome !== "")) {
    throw new Error("specify both --service-user and --service-home together");
  }
  return opts;
}

function rawHTTP(port, { method = "GET", path = "/auth/callback", host }) {
  return new Promise((resolveReq, rejectReq) => {
    const req = httpRequest({
      hostname: "127.0.0.1",
      port,
      method,
      path,
      headers: host ? { host } : undefined,
    }, (res) => {
      res.resume();
      res.once("end", () => resolveReq(res.statusCode));
    });
    req.once("error", rejectReq);
    req.end();
  });
}

async function runAs(opts, cmd, args, { input } = {}) {
  const child = opts.serviceUser
    ? spawn("/usr/bin/sudo", [
      "-n", "-u", opts.serviceUser, "--",
      "/usr/bin/env", "-i",
      `HOME=${opts.serviceHome}`,
      `USER=${opts.serviceUser}`,
      `LOGNAME=${opts.serviceUser}`,
      "SHELL=/usr/bin/false",
      "PATH=/usr/bin:/bin:/usr/sbin:/sbin",
      cmd, ...args,
    ], { cwd: "/", stdio: ["pipe", "pipe", "pipe"] })
    : spawn(cmd, args, { cwd: "/", stdio: ["pipe", "pipe", "pipe"] });
  let stdout = "";
  let stderr = "";
  child.stdout.setEncoding("utf8").on("data", (d) => { stdout += d; });
  child.stderr.setEncoding("utf8").on("data", (d) => { stderr += d; });
  if (input !== undefined) child.stdin.end(input);
  else child.stdin.end();
  const [status] = await once(child, "close");
  return { status, stdout, stderr };
}

function spawnInPTY(opts, cmd, args) {
  // Run sudo on the caller's already-authenticated controlling TTY (preserving
  // macOS tty_tickets), then allocate a dedicated PTY inside the service UID
  // so basecamp subscription sees a real interactive terminal.
  const py = [
    "import fcntl, os, pty, select, subprocess, sys, termios",
    "m, s = pty.openpty()",
    "def setup():",
    "  os.setsid()",
    "  fcntl.ioctl(s, termios.TIOCSCTTY, 0)",
    "p = subprocess.Popen(sys.argv[1:], stdin=s, stdout=s, stderr=s, preexec_fn=setup, close_fds=True)",
    "os.close(s)",
    "while True:",
    "  r, _, _ = select.select([m], [], [], 0.1)",
    "  if m in r:",
    "    try:",
    "      data = os.read(m, 4096)",
    "    except OSError:",
    "      break",
    "    if not data: break",
    "    sys.stdout.buffer.write(data); sys.stdout.buffer.flush()",
    "  elif p.poll() is not None:",
    "    break",
    "os.close(m)",
    "sys.exit(p.wait())",
  ].join("\n");
  if (!opts.serviceUser) {
    return spawn("/usr/bin/python3", ["-I", "-c", py, cmd, ...args], {
      cwd: "/",
      stdio: ["ignore", "pipe", "pipe"],
    });
  }
  return spawn("/usr/bin/sudo", [
    "-n", "-u", opts.serviceUser, "--",
    "/usr/bin/env", "-i",
    `HOME=${opts.serviceHome}`,
    `USER=${opts.serviceUser}`,
    `LOGNAME=${opts.serviceUser}`,
    "SHELL=/usr/bin/false",
    "PATH=/usr/bin:/bin:/usr/sbin:/sbin",
    "/usr/bin/python3", "-I", "-c", py, cmd, ...args,
  ], {
    cwd: "/",
    stdio: ["ignore", "pipe", "pipe"],
  });
}

async function main() {
  const opts = parseArgs(process.argv.slice(2));
  const devkitDist = await realpath(resolve(opts.devkit));
  const basecampBin = await realpath(resolve(opts.basecamp));
  const nodeBin = await realpath(process.execPath);
  const sessionHelperPath = await realpath(opts.helper
    ? resolve(opts.helper)
    : fileURLToPath(new URL("../../scripts/siwc-session.mjs", import.meta.url)));

  const { publicKey, privateKey } = generateKeyPairSync("rsa", { modulusLength: 2048 });
  const signJWT = (claims) => {
    const header = Buffer.from(JSON.stringify({ alg: "RS256", kid: "cross-account-fixture" })).toString("base64url");
    const payload = Buffer.from(JSON.stringify(claims)).toString("base64url");
    const body = `${header}.${payload}`;
    return `${body}.${sign("RSA-SHA256", Buffer.from(body), privateKey).toString("base64url")}`;
  };

  const hostId = "urn:uuid:21eeaf0c-46af-408c-9771-d43bd804fe2c";
  const clientId = "oaiapp_cross_account_fixture";
  const subject = "synthetic-cross-account-owner";
  const authCode = "synthetic-cross-account-code";

  let expectedChallenge = "";
  let expectedNonce = "";
  let expectedRedirect = "";
  let browserUserAgent = "";
  let refreshCount = 0;
  let modelsChecks = 0;
  const activeRefresh = new Set();
  const revokedTokens = [];
  const issuedAccessTokens = [];

  const makeAccessToken = (epoch, seq) => {
    const token = signJWT({
      iss: "https://auth.openai.com",
      aud: "https://api.openai.com/v1",
      client_id: clientId,
      scope: "chatgpt.tokens.use.direct resource.invoke",
      sub: subject,
      jti: `synthetic-at-${seq}`,
      iat: epoch,
      exp: epoch + 3600,
    });
    issuedAccessTokens.push(token);
    return token;
  };

  // Synthetic OAuth provider runs in the owner's personal process on loopback only.
  const provider = createServer(async (req, res) => {
    const url = new URL(req.url ?? "/", "http://127.0.0.1");
    const chunks = [];
    for await (const chunk of req) chunks.push(chunk);
    const bodyText = Buffer.concat(chunks).toString("utf8");
    const sendJSON = (status, obj) => {
      res.writeHead(status, { "Content-Type": "application/json" });
      res.end(JSON.stringify(obj));
    };
    const epoch = Math.floor(Date.now() / 1000);
    switch (url.pathname) {
    case "/api/accounts/authorize": {
      browserUserAgent = String(req.headers["user-agent"] ?? "").slice(0, 120);
      const cb = new URL(url.searchParams.get("redirect_uri") ?? "");
      assert.equal(cb.hostname, "127.0.0.1");
      assert.equal(cb.pathname, "/auth/callback");
      cb.searchParams.set("code", authCode);
      cb.searchParams.set("state", url.searchParams.get("state") ?? "");
      res.writeHead(302, { Location: cb.toString(), "Cache-Control": "no-store" });
      return res.end();
    }
    case "/.well-known/openid-configuration":
      return sendJSON(200, {
        issuer: "https://auth.openai.com",
        authorization_endpoint: "https://auth.openai.com/api/accounts/authorize",
        token_endpoint: "https://auth.openai.com/api/accounts/oauth/token",
        jwks_uri: "https://auth.openai.com/.well-known/jwks.json",
        revocation_endpoint: "https://auth.openai.com/api/accounts/oauth/revoke",
      });
    case "/.well-known/jwks.json":
      return sendJSON(200, {
        keys: [{ ...publicKey.export({ format: "jwk" }), alg: "RS256", kid: "cross-account-fixture" }],
      });
    case "/api/accounts/oauth/token": {
      const form = new URLSearchParams(bodyText);
      const grantType = form.get("grant_type");
      if (grantType === "authorization_code") {
        const challenge = createHash("sha256").update(form.get("code_verifier") ?? "").digest("base64url");
        if (form.get("client_id") !== clientId ||
            form.get("code") !== authCode ||
            form.get("redirect_uri") !== expectedRedirect ||
            challenge !== expectedChallenge) {
          return sendJSON(400, { error: "invalid_grant" });
        }
        const rt = "synthetic-rt-1";
        activeRefresh.add(rt);
        return sendJSON(200, {
          id_token: signJWT({
            iss: "https://auth.openai.com", aud: clientId, sub: subject,
            iat: epoch, exp: epoch + 3600, nonce: expectedNonce,
          }),
          access_token: makeAccessToken(epoch, 1),
          refresh_token: rt,
          token_type: "Bearer",
          expires_in: 3600,
          scope: "openid offline_access resource.invoke chatgpt.tokens.use.direct",
        });
      }
      if (grantType === "refresh_token") {
        const sent = form.get("refresh_token") ?? "";
        if (form.get("client_id") !== clientId || !activeRefresh.has(sent)) {
          return sendJSON(400, { error: "refresh_token_reused" });
        }
        activeRefresh.delete(sent);
        refreshCount++;
        const nextRT = `synthetic-rt-${refreshCount + 1}`;
        activeRefresh.add(nextRT);
        return sendJSON(200, {
          id_token: signJWT({
            iss: "https://auth.openai.com", aud: clientId, sub: subject,
            iat: epoch, exp: epoch + 3600,
          }),
          access_token: makeAccessToken(epoch, refreshCount + 1),
          refresh_token: nextRT,
          token_type: "Bearer",
          expires_in: 3600,
          scope: "openid offline_access resource.invoke chatgpt.tokens.use.direct",
        });
      }
      return sendJSON(400, { error: "unsupported_grant_type" });
    }
    case "/api/accounts/oauth/revoke": {
      const form = new URLSearchParams(bodyText);
      const token = form.get("token");
      activeRefresh.delete(token);
      revokedTokens.push(token);
      res.writeHead(200);
      return res.end();
    }
    case "/v1/models":
      modelsChecks++;
      return sendJSON(200, { models: [{ slug: "gpt-6.1-sol", display_name: "Sol", visibility: "list" }] });
    default:
      res.writeHead(404);
      return res.end("not found");
    }
  });
  provider.listen(0, "127.0.0.1");
  await once(provider, "listening");
  const providerPort = provider.address().port;
  const providerBase = `http://127.0.0.1:${providerPort}`;

  let workDir = "";
  let localScratch = "";
  try {
    if (opts.serviceUser) {
      workDir = join(opts.serviceHome, `siwc-cross-account-${randomBytes(6).toString("hex")}`);
      const mk = await runAs(opts, "/usr/bin/install", ["-d", "-m", "0700", workDir]);
      assert.equal(mk.status, 0, `create service workDir failed: ${mk.stderr}`);
    } else {
      localScratch = await realpath(await mkdtemp("/private/tmp/bc-siwc-cross-"));
      await chmod(localScratch, 0o700);
      const chgrp = spawnSync("/usr/bin/chgrp", [String(process.getegid()), localScratch], { encoding: "utf8" });
      assert.equal(chgrp.status, 0, chgrp.stderr);
      workDir = join(localScratch, "standing");
      await mkdir(workDir, { mode: 0o700 });
    }

    const helperPath = join(workDir, "siwc-synthetic-helper.mjs");
    const regPath = join(workDir, "siwc-registration.json");
    const policyPath = join(workDir, "policy.json");
    const storeDir = join(workDir, "siwc");
    const repoDir = join(workDir, "repo");
    const publisherPath = join(workDir, "synthetic-publisher.sh");

    // Disposable Git source with a committed main ref (for unattended standing preflight).
    const gitInit = await runAs(opts, "/bin/sh", ["-c", `
      set -eu
      umask 077
      /bin/mkdir -m 0700 "$1"
      /usr/bin/git -C "$1" init --quiet --template= --initial-branch=main
      /usr/bin/git -C "$1" -c user.name='Basecamp Synthetic' -c user.email='synthetic@example.invalid' \
        -c commit.gpgsign=false commit --quiet --allow-empty -m 'synthetic base'
    `, "sh", repoDir]);
    assert.equal(gitInit.status, 0, `git init failed: ${gitInit.stderr}`);

    const publisherScript = `#!/bin/sh
set -eu
[ "$1 $2" = "publish -verify-app" ]
for stage in app_signing app_scope repository_protection repository_base installation_token_cleanup publisher; do
  printf '{"stage":"%s","outcome":"passed"}\n' "$stage"
done
`;
    const publisherSHA256 = createHash("sha256").update(publisherScript).digest("hex");

    const harness = `
import { join } from "node:path";
import { createInterface } from "node:readline";
import { pathToFileURL } from "node:url";
import { useSession } from ${JSON.stringify("file://" + sessionHelperPath)};

const providerBase = ${JSON.stringify(providerBase)};
const realFetch = globalThis.fetch;
globalThis.fetch = (input, init) => {
  const s = String(input);
  if (s.startsWith("https://auth.openai.com/")) {
    return realFetch(providerBase + s.slice("https://auth.openai.com".length), init);
  }
  if (s.startsWith("https://api.openai.com/")) {
    return realFetch(providerBase + s.slice("https://api.openai.com".length), init);
  }
  return realFetch(input, init);
};

const [dist, action] = process.argv.slice(2);
const rl = createInterface({ input: process.stdin, crlfDelay: Infinity });
const lines = rl[Symbol.asyncIterator]();
const req = JSON.parse((await lines.next()).value);
const oauth = await import(pathToFileURL(join(dist, "oauth.js")));
const models = await import(pathToFileURL(join(dist, "models.js")));
try {
  await useSession(req, action, { ...oauth, ...models }, async (message) => {
    await new Promise((resolve, reject) => {
      process.stdout.write(JSON.stringify(message) + "\\n", (err) => err ? reject(err) : resolve());
    });
    if (message.authorizeUrl && (await lines.next()).value !== "opened") {
      throw new Error("host rejected browser authorization handoff");
    }
    if (message.record && (await lines.next()).value !== "stored") {
      throw new Error("credential store rejected the record");
    }
  }, AbortSignal.timeout(30_000));
} catch (error) {
  process.exitCode = typeof error?.code === "number" ? error.code : 1;
} finally {
  rl.close();
  process.stdin.pause();
}
`;
    const helperSHA256 = createHash("sha256").update(harness).digest("hex");
    const regJSON = JSON.stringify({ hostId, clientId, subject }) + "\n";
    const policyJSON = JSON.stringify({
      expires_at: new Date(Date.now() + 3600_000).toISOString(),
      max_attempts: 1,
      included_usage_only: true,
      tart: "/usr/bin/false",
      image: join(workDir, "absent-worker-image.raw"),
      image_sha256: "a".repeat(64),
      codex: "/usr/bin/false",
      source: repoDir,
      repository: "owner/repo",
      repository_id: 1,
      app_id: 2,
      installation_id: 3,
      app_keychain: join(workDir, "unused.keychain-db"),
      required_check: "fixture",
      ci_app_id: 4,
      github_home: workDir,
      publisher: publisherPath,
      publisher_sha256: publisherSHA256,
      allowed_paths: ["README.md"],
      subscription: {
        node: nodeBin,
        helper: helperPath,
        helper_sha256: helperSHA256,
        devkit: devkitDist,
        registration: regPath,
        store_dir: storeDir,
      },
    }, null, 2) + "\n";

    const writeServiceFile = async (dest, content, mode = 0o600) => {
      if (!opts.serviceUser) {
        await writeFile(dest, content, { mode });
        return;
      }
      const res = await runAs(opts, "/bin/sh", [
        "-c",
        `umask 077 && /bin/cat > "$1" && /bin/chmod "$2" "$1"`,
        "sh", dest, mode.toString(8),
      ], { input: content });
      assert.equal(res.status, 0, `write ${dest}: ${res.stderr}`);
    };

    await writeServiceFile(publisherPath, publisherScript, 0o700);
    await writeServiceFile(helperPath, harness, 0o600);
    await writeServiceFile(regPath, regJSON, 0o600);
    await writeServiceFile(policyPath, policyJSON, 0o600);

    // 1. Service account initiates browser authorization via the real basecamp CLI.
    const enroll = spawnInPTY(opts, basecampBin, ["subscription", "-policy", policyPath, "enroll"]);
    let transcript = "";
    let handoffStarted = false;
    let replayURL = "";
    const enrollDone = once(enroll, "close");

    enroll.stdout.setEncoding("utf8");
    enroll.stderr.setEncoding("utf8");
    let callbackErr;
    const onOutput = (chunk) => {
      transcript += chunk;
      if (handoffStarted) return;
      const match = transcript.match(/(https:\/\/auth\.openai\.com\/api\/accounts\/authorize\?[^\s\r\n]+)[\r\n]/);
      if (!match) return;
      handoffStarted = true;
      (async () => {
        const authURL = new URL(match[1]);
        assert.equal(authURL.searchParams.get("client_id"), clientId);
        assert.equal(authURL.searchParams.get("ext_agent_host_id"), hostId);
        assert.equal(authURL.searchParams.get("code_challenge_method"), "S256");
        expectedChallenge = authURL.searchParams.get("code_challenge") ?? "";
        expectedNonce = authURL.searchParams.get("nonce") ?? "";
        expectedRedirect = authURL.searchParams.get("redirect_uri") ?? "";

        const cb = new URL(expectedRedirect);
        assert.equal(cb.hostname, "127.0.0.1");
        assert.equal(cb.pathname, "/auth/callback");
        const cbPort = Number(cb.port);
        const state = authURL.searchParams.get("state") ?? "";

        // Owner personal-context negative callback checks against service-owned loopback listener:
        assert.equal(await rawHTTP(cbPort, { method: "POST", path: `/auth/callback?code=${authCode}&state=${encodeURIComponent(state)}` }), 404);
        assert.equal(await rawHTTP(cbPort, { method: "GET", path: "/not-callback" }), 404);
        assert.equal(await rawHTTP(cbPort, { method: "GET", path: `/auth/callback?code=${authCode}&state=${encodeURIComponent(state)}`, host: "evil.example" }), 404);
        const badState = new URL(cb);
        badState.searchParams.set("code", authCode);
        badState.searchParams.set("state", "invalid-state");
        assert.equal((await fetch(badState)).status, 400);

        const good = new URL(cb);
        good.searchParams.set("code", authCode);
        good.searchParams.set("state", state);
        replayURL = good.toString();
        if (opts.openBrowser) {
          const syntheticAuthorize = new URL(providerBase + "/api/accounts/authorize");
          syntheticAuthorize.search = authURL.search;
          const opener = spawn("/usr/bin/open", [syntheticAuthorize.toString()], { stdio: "ignore" });
          const [openCode] = await once(opener, "close");
          assert.equal(openCode, 0, "personal /usr/bin/open failed");
        } else {
          assert.equal((await fetch(good)).status, 200);
        }
      })().catch((err) => {
        callbackErr = err;
        enroll.kill("SIGTERM");
      });
    };
    enroll.stdout.on("data", onOutput);
    enroll.stderr.on("data", onOutput);

    const timer = setTimeout(() => {
      callbackErr = new Error(`enrollment timed out; transcript:\n${transcript}`);
      enroll.kill("SIGTERM");
    }, opts.openBrowser ? 45_000 : 10_000);
    const [enrollCode] = await enrollDone;
    clearTimeout(timer);
    if (callbackErr) throw callbackErr;
    assert.equal(enrollCode, 0, `enrollment failed (exit ${enrollCode}):\n${transcript}`);
    assert.ok(handoffStarted, "authorization URL was never emitted on owner terminal");
    if (opts.openBrowser) {
      assert.ok(browserUserAgent.length > 0, "personal browser never reached synthetic OAuth /api/accounts/authorize");
    }
    for (const secret of ["synthetic-rt-1", ...issuedAccessTokens]) {
      assert.ok(!transcript.includes(secret), "secret leaked into enrollment terminal output");
    }

    // 2. Callback replay after completion must fail.
    await assert.rejects(fetch(replayURL));

    // 3. Verify persisted directory/file ownership, permissions, and ordinary personal denial.
    const sessionPath = join(storeDir, "session.json");
    const lockPath = join(storeDir, "session.lock");
    const verifyStorePermissions = async (phase) => {
      if (opts.serviceUser) {
        const dirStat = await runAs(opts, "/usr/bin/stat", ["-f", "%Su:%Sg:%Lp", storeDir]);
        assert.equal(dirStat.status, 0, `${phase} dir stat: ${dirStat.stderr}`);
        assert.equal(dirStat.stdout.trim(), `${opts.serviceUser}:${opts.serviceUser}:700`);

        for (const p of [sessionPath, lockPath]) {
          const fStat = await runAs(opts, "/usr/bin/stat", ["-f", "%Su:%Sg:%Lp", p]);
          assert.equal(fStat.status, 0, `${phase} file stat ${p}: ${fStat.stderr}`);
          assert.equal(fStat.stdout.trim(), `${opts.serviceUser}:${opts.serviceUser}:600`);
        }

        // Verify zero leftover temp files in storeDir.
        const ls = await runAs(opts, "/bin/ls", ["-A", storeDir]);
        assert.equal(ls.status, 0, ls.stderr);
        const names = ls.stdout.trim().split("\n").filter(Boolean).sort();
        assert.deepEqual(names, ["session.json", "session.lock"], `${phase} unexpected storeDir entries: ${names}`);

        // Ordinary personal account (no sudo) must be denied both directory listing and file read.
        await assert.rejects(readdir(storeDir), /EACCES|EPERM/);
        await assert.rejects(readFile(sessionPath), /EACCES|EPERM/);
      } else {
        assert.equal((await stat(storeDir)).mode & 0o777, 0o700);
        assert.equal((await stat(sessionPath)).mode & 0o777, 0o600);
        assert.equal((await stat(lockPath)).mode & 0o777, 0o600);
        const names = (await readdir(storeDir)).sort();
        assert.deepEqual(names, ["session.json", "session.lock"]);
      }
    };
    await verifyStorePermissions("post-enroll");

    // 4. Exercise refresh-token rotation under the service identity via `basecamp unattended` preflight.
    // Expire credentials.expiresAt in session.json so `access` triggers real DevKit refresh rotation.
    const expire = await runAs(opts, nodeBin, [
      "-e",
      `const fs = require("node:fs");
       const p = process.argv[1];
       const rec = JSON.parse(fs.readFileSync(p, "utf8"));
       if (rec.credentials.refreshToken !== "synthetic-rt-1") process.exit(2);
       rec.credentials.expiresAt = 1;
       fs.writeFileSync(p, JSON.stringify(rec), { mode: 0o600 });`,
      sessionPath,
    ]);
    assert.equal(expire.status, 0, `expire session.json failed: ${expire.stderr}`);

    const rotate = await runAs(opts, basecampBin, [
      "unattended", "-policy", policyPath, "-task", "Synthetic SIWC rotation check",
    ]);
    // Worker provisioning intentionally fails (absent synthetic image, zero Tart/model calls),
    // AFTER subscription_preflight passes with the newly rotated token.
    assert.notEqual(rotate.status, 0, "expected unattended fixture to stop at absent worker image");
    assert.match(rotate.stderr, /subscription_preflight passed/, `rotation preflight did not pass:\n${rotate.stderr}`);
    assert.match(rotate.stderr, /worker_provision failed/, `unexpected stop stage:\n${rotate.stderr}`);
    assert.equal(refreshCount, 1, `expected 1 refresh rotation, got ${refreshCount}`);
    assert.equal(modelsChecks, 1, `expected 1 models eligibility check, got ${modelsChecks}`);
    for (const secret of ["synthetic-rt-1", "synthetic-rt-2", ...issuedAccessTokens]) {
      assert.ok(!rotate.stdout.includes(secret) && !rotate.stderr.includes(secret), "secret leaked in unattended output");
    }

    // Verify rotated record persisted atomically with cleared pendingRefresh, 0600 mode, and personal denial intact.
    await verifyStorePermissions("post-rotation");
    const checkRotated = await runAs(opts, nodeBin, [
      "-e",
      `const fs = require("node:fs");
       const rec = JSON.parse(fs.readFileSync(process.argv[1], "utf8"));
       if (rec.clientId !== process.argv[2] || rec.subject !== process.argv[3] ||
           rec.credentials.refreshToken !== "synthetic-rt-2" || rec.pendingRefresh !== undefined) {
         process.exit(3);
       }`,
      sessionPath, clientId, subject,
    ]);
    assert.equal(checkRotated.status, 0, `rotated session verification failed: ${checkRotated.stderr}`);

    // 5. Explicit revocation via the real basecamp CLI revokes the rotated refresh token and removes session.json.
    const revoke = await runAs(opts, basecampBin, ["subscription", "-policy", policyPath, "revoke"]);
    assert.equal(revoke.status, 0, `revoke failed: ${revoke.stderr}`);
    assert.deepEqual(revokedTokens, ["synthetic-rt-2"]);
    const checkGone = await runAs(opts, "/bin/test", ["-e", sessionPath]);
    assert.notEqual(checkGone.status, 0, "session.json remained after revoke");

    console.log(JSON.stringify({
      ok: true,
      mode: opts.serviceUser ? "dedicated-service-account" : "unprivileged-local",
      serviceUser: opts.serviceUser || undefined,
      browserOpened: opts.openBrowser,
      browserUserAgent: browserUserAgent || undefined,
      callbackChecks: ["POST=404", "wrong-path=404", "wrong-host=404", "wrong-state=400", "valid=200", "replay=rejected"],
      refreshes: refreshCount,
      modelsChecks,
      revokedTokensCount: revokedTokens.length,
      rotatedTokenRevoked: revokedTokens[0] === "synthetic-rt-2",
    }, null, 2));
  } finally {
    provider.close();
    if (opts.serviceUser && workDir) {
      await runAs(opts, "/bin/rm", ["-rf", "--", workDir]);
      const exists = await runAs(opts, "/bin/test", ["-e", workDir]);
      if (exists.status === 0) {
        console.error(`WARNING: temporary service fixture directory still exists: ${workDir}`);
        process.exitCode = 1;
      }
    } else if (localScratch) {
      await rm(localScratch, { recursive: true, force: true });
    }
  }
}

await main();
