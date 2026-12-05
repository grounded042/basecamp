import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { createHash, generateKeyPairSync, sign } from "node:crypto";
import { once } from "node:events";
import { mkdtemp, readFile, rm, writeFile } from "node:fs/promises";
import { request as httpRequest } from "node:http";
import { join, resolve } from "node:path";
import test from "node:test";
import { fileURLToPath, pathToFileURL } from "node:url";
import { useSession } from "../../scripts/siwc-session.mjs";

const registration = {
  hostId: "urn:uuid:21eeaf0c-46af-408c-9771-d43bd804fe2c",
  clientId: "oaiapp_session_fixture", subject: "synthetic-account",
};
const now = () => 1_800_000_000_000;
const signal = new AbortController().signal;
const connection = {
  clientId: registration.clientId, subject: registration.subject, status: "connected",
  scopes: ["chatgpt.tokens.use.direct", "resource.invoke"],
  credentials: { refreshToken: "synthetic-renewal", accessToken: "synthetic-access", expiresAt: now() + 600_000 },
};

test("one enrollment supports repeated headless access and explicit revocation", async () => {
  let approvals = 0;
  let revocations = 0;
  let record;
  let browserURL;
  const sdk = {
    async authorize(options, previous, hostId) {
      approvals++;
      assert.equal(previous.clientId, registration.clientId);
      assert.equal(hostId, registration.hostId);
      assert.equal(typeof options.openBrowser, "function");
      await options.openBrowser("https://auth.openai.com/api/accounts/authorize?state=fixture");
      return connection;
    },
    async listModels(token) {
      assert.equal(token, connection.credentials.accessToken);
      return [{ slug: "gpt-6.1-sol" }];
    },
    async revokeConnection(grant) {
      assert.equal(grant, connection);
      revocations++;
    },
  };
  await useSession({ registration }, "enroll", sdk, (msg) => {
    if (msg.authorizeUrl) browserURL = msg.authorizeUrl;
    if (msg.record) record = msg.record;
  }, signal, now);
  assert.equal(browserURL, "https://auth.openai.com/api/accounts/authorize?state=fixture");
  for (let i = 0; i < 2; i++) {
    await useSession({ registration, record }, "access", sdk, (msg) => {
      assert.deepEqual(msg, { access: "synthetic-access" });
    }, signal, now);
  }
  await useSession({ registration, record }, "revoke", sdk, () => assert.fail("unexpected output"), signal, now);
  assert.deepEqual([approvals, revocations], [1, 1]);
});

test("refresh checkpoints a rotation before handing off a successor", async () => {
  const record = { ...connection, credentials: { ...connection.credentials, expiresAt: now() } };
  const next = { ...connection, credentials: { ...connection.credentials, accessToken: "next-access", refreshToken: "next-refresh" } };
  const rotation = { credentials: next.credentials };
  const calls = [];
  const sdk = {
    async refreshConnection(old, _signal, save) {
      assert.equal(old, record);
      await save(rotation);
      return next;
    },
    async listModels(token) {
      assert.equal(token, "next-access");
      assert.deepEqual(calls, [{ record: { ...record, pendingRefresh: rotation } }, { record: next }]);
      return [{ slug: "gpt-6.1-sol" }];
    },
  };
  await useSession({ registration, record }, "access", sdk, (msg) => { calls.push(msg); }, signal, now);
  assert.deepEqual(calls.at(-1), { access: "next-access" });
});

test("a rejected rotation is revoked before access is handed back", async () => {
  const record = { ...connection, credentials: { ...connection.credentials, expiresAt: now() } };
  const pendingRefresh = { credentials: { refreshToken: "successor-fixture" } };
  let revoked = 0;
  const sdk = {
    async refreshConnection(_previous, _signal, checkpoint) {
      await checkpoint(pendingRefresh);
      assert.fail("verification continued after a rejected checkpoint");
    },
    async revokeConnection(rejected) {
      assert.equal(rejected.pendingRefresh, pendingRefresh);
      revoked++;
    },
    listModels() { assert.fail("a rejected grant reached the model catalog"); },
  };
  await assert.rejects(useSession({ registration, record }, "access", sdk, () => {
    throw new Error("synthetic store refusal");
  }, signal, now), /rejected grant revoked/);
  assert.equal(revoked, 1);
});

for (const ack of ["stored", "rejected"]) {
  test(`the host helper completes enrollment after a ${ack} acknowledgement`, { timeout: 5000 }, async (t) => {
    const dir = await mkdtemp("/private/tmp/bc-session-ack-");
    t.after(() => rm(dir, { recursive: true, force: true }));
    await writeFile(join(dir, "oauth.js"), `
      import { writeFile } from "node:fs/promises";
      export async function authorize(options) {
        await options.openBrowser("https://auth.openai.com/api/accounts/authorize?state=s");
        return ${JSON.stringify(connection)};
      }
      export async function revokeConnection(record) {
        if (record.credentials.refreshToken !== "synthetic-renewal") throw new Error("unexpected fixture");
        await writeFile(new URL("./revoked", import.meta.url), "confirmed");
      }
    `);
    await writeFile(join(dir, "models.js"), "export {};");
    const helper = fileURLToPath(new URL("../../scripts/siwc-session.mjs", import.meta.url));
    const child = spawn(process.execPath, [helper, dir, "enroll"], { stdio: ["pipe", "pipe", "ignore"] });
    t.after(() => child.kill());
    const exited = once(child, "close");
    child.stdin.write(JSON.stringify({ registration }) + "\n");
    const [authReply] = await once(child.stdout, "data");
    assert.deepEqual(JSON.parse(authReply), { authorizeUrl: "https://auth.openai.com/api/accounts/authorize?state=s" });
    child.stdin.write("opened\n");
    const [reply] = await once(child.stdout, "data");
    assert.deepEqual(JSON.parse(reply), { record: connection });
    await assert.rejects(readFile(join(dir, "revoked")), { code: "ENOENT" });
    child.stdin.write(ack + "\n");
    const [code] = await exited;
    assert.equal(code, ack === "stored" ? 0 : 2);
    if (ack === "rejected") assert.equal(await readFile(join(dir, "revoked"), "utf8"), "confirmed");
  });
}

test("access denies removed, expired, blocked, permanently revoked, 401 and mismatched grants without sign-in fallback", async () => {
  const store = { ...registration, subject: "different-account" };
  const expired = { ...connection, credentials: { ...connection.credentials, expiresAt: now() } };
  const future = { ...expired, credentials: { ...expired.credentials, earliestRefreshAt: (now() + 1000) / 1000 } };
  const sdk = {
    authorize() { assert.fail("unattended access fell back to sign-in"); },
    async refreshConnection() { throw new Error("transient-failure"); },
    async listModels() { return []; },
  };
  const emit = () => assert.fail("unexpected access handoff");
  await assert.rejects(useSession({ registration, record: expired }, "access", sdk, emit, signal, now), (error) => error.code === 5 && error.cause?.message === "transient-failure");
  await assert.rejects(useSession({ registration, record: expired }, "access", {
    ...sdk,
    async refreshConnection() { throw Object.assign(new Error("invalid_grant"), { code: "invalid_grant" }); },
  }, emit, signal, now), (error) => error.code === 8);
  await assert.rejects(useSession({ registration, record: connection }, "access", {
    ...sdk,
    async listModels() { throw Object.assign(new Error("unauthorized"), { status: 401, code: "invalid_token" }); },
  }, emit, signal, now), (error) => error.code === 3);
  await assert.rejects(useSession({ registration, record: future }, "access", sdk, emit, signal, now), /not ready/);
  await assert.rejects(useSession({ registration: store, record: connection }, "access", sdk, emit, signal, now), /enrolled/);
  await assert.rejects(useSession({ registration }, "access", sdk, emit, signal, now), /enrolled/);
  await assert.rejects(useSession({ registration, record: connection }, "access", sdk, emit, signal, now), /unavailable/);
});

const dist = process.env.BASECAMP_SIWC_DEVKIT_DIST;
const issuer = "https://auth.openai.com";
const resource = "https://api.openai.com/v1";
const { publicKey, privateKey } = generateKeyPairSync("rsa", { modulusLength: 2048 });

function signIDToken(claims, kid = "session-fixture") {
  const header = Buffer.from(JSON.stringify({ alg: "RS256", kid })).toString("base64url");
  const payload = Buffer.from(JSON.stringify(claims)).toString("base64url");
  const body = `${header}.${payload}`;
  return `${body}.${sign("RSA-SHA256", Buffer.from(body), privateKey).toString("base64url")}`;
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

test("pinned DevKit exercises cross-context browser handoff, callback restrictions, PKCE, refresh checkpoint recovery and revocation", { skip: !dist, timeout: 10_000 }, async (t) => {
  const oauth = await import(pathToFileURL(join(resolve(dist), "oauth.js")));
  const models = await import(pathToFileURL(join(resolve(dist), "models.js")));
  const sdk = { ...oauth, ...models };
  const realFetch = globalThis.fetch;

  let authorization;
  let refreshCount = 0;
  let jwksFail = false;
  let jwksRotated = false;
  let modelsUnauthorized = false;
  let refreshRevoked = false;
  let wrongSub = false;
  let wrongNonce = false;
  const revokedTokens = [];
  const activeRefreshTokens = new Set();

  t.mock.method(globalThis, "fetch", async (input, options = {}) => {
    const url = String(input);
    if (url.startsWith("http://127.0.0.1:")) return realFetch(input, options);
    assert.equal(options.redirect, "error");
    const epoch = Math.floor(Date.now() / 1000);
    switch (url) {
    case issuer + "/.well-known/openid-configuration":
      return Response.json({
        issuer,
        authorization_endpoint: issuer + "/api/accounts/authorize",
        token_endpoint: issuer + "/api/accounts/oauth/token",
        jwks_uri: issuer + "/.well-known/jwks.json",
        revocation_endpoint: issuer + "/api/accounts/oauth/revoke",
      });
    case issuer + "/.well-known/jwks.json":
      if (jwksFail) return new Response("unavailable", { status: 503 });
      return Response.json({
        keys: [
          { ...publicKey.export({ format: "jwk" }), alg: "RS256", kid: "session-fixture" },
          ...(jwksRotated ? [{ ...publicKey.export({ format: "jwk" }), alg: "RS256", kid: "session-fixture-rot" }] : []),
        ],
      });
    case issuer + "/api/accounts/oauth/token": {
      assert.equal(options.method, "POST");
      const grantType = options.body.get("grant_type");
      assert.equal(options.body.get("client_id"), registration.clientId);
      assert.equal(options.body.get("resource"), resource);
      if (grantType === "authorization_code") {
        assert.equal(options.body.get("code"), "synthetic-auth-code");
        assert.equal(options.body.get("redirect_uri"), authorization.searchParams.get("redirect_uri"));
        assert.equal(
          createHash("sha256").update(options.body.get("code_verifier")).digest("base64url"),
          authorization.searchParams.get("code_challenge"),
        );
        const idToken = signIDToken({
          iss: issuer,
          aud: registration.clientId,
          sub: wrongSub ? "wrong-account" : registration.subject,
          iat: epoch,
          exp: epoch + 3600,
          nonce: wrongNonce ? "wrong-nonce" : authorization.searchParams.get("nonce"),
        });
        activeRefreshTokens.add("rt-initial");
        return Response.json({
          id_token: idToken,
          access_token: "at-initial",
          refresh_token: "rt-initial",
          token_type: "Bearer",
          expires_in: 3600,
          scope: "openid offline_access resource.invoke chatgpt.tokens.use.direct",
        });
      }
      if (grantType === "refresh_token") {
        if (refreshRevoked) {
          return Response.json({ error: "invalid_grant" }, { status: 400 });
        }
        const sent = options.body.get("refresh_token");
        assert.ok(activeRefreshTokens.has(sent), `invalidated refresh token reused: ${sent}`);
        activeRefreshTokens.delete(sent);
        refreshCount++;
        const nextRefresh = `rt-rotated-${refreshCount}`;
        const nextAccess = `at-rotated-${refreshCount}`;
        activeRefreshTokens.add(nextRefresh);
        const idToken = signIDToken({
          iss: issuer,
          aud: registration.clientId,
          sub: registration.subject,
          iat: epoch,
          exp: epoch + 3600,
        }, "session-fixture-rot");
        return Response.json({
          id_token: idToken,
          access_token: nextAccess,
          refresh_token: nextRefresh,
          token_type: "Bearer",
          expires_in: 3600,
          scope: "openid offline_access resource.invoke chatgpt.tokens.use.direct",
        });
      }
      assert.fail(`unexpected grant_type: ${grantType}`);
    }
    case resource + "/models":
      if (modelsUnauthorized) {
        return Response.json({ error: { code: "invalid_token" } }, { status: 401 });
      }
      return Response.json({ models: [{ slug: "gpt-6.1-sol", display_name: "Sol", visibility: "list" }] });
    case issuer + "/api/accounts/oauth/revoke": {
      const token = options.body.get("token");
      assert.equal(options.body.get("client_id"), registration.clientId);
      activeRefreshTokens.delete(token);
      revokedTokens.push(token);
      return new Response(null, { status: 200 });
    }
    default:
      assert.fail(`unexpected fetch URL: ${url}`);
    }
  });

  // 1. Enrollment with cross-context browser callback checks (method, path, host, wrong state, valid state, replay).
  let enrolled;
  let replayURL;
  await useSession({ registration }, "enroll", sdk, async (msg) => {
    if (msg.authorizeUrl) {
      authorization = new URL(msg.authorizeUrl);
      assert.equal(authorization.origin + authorization.pathname, issuer + "/api/accounts/authorize");
      assert.equal(authorization.searchParams.get("client_id"), registration.clientId);
      assert.equal(authorization.searchParams.get("ext_agent_host_id"), registration.hostId);
      assert.equal(authorization.searchParams.get("code_challenge_method"), "S256");
      const cb = new URL(authorization.searchParams.get("redirect_uri"));
      assert.equal(cb.hostname, "127.0.0.1");
      assert.equal(cb.pathname, "/auth/callback");
      const port = Number(cb.port);
      // Callback restriction checks against the live DevKit listener:
      assert.equal(await rawHTTP(port, { method: "POST", path: `/auth/callback?code=synthetic-auth-code&state=${authorization.searchParams.get("state")}` }), 404);
      assert.equal(await rawHTTP(port, { method: "GET", path: "/wrong-path" }), 404);
      assert.equal(await rawHTTP(port, { method: "GET", path: `/auth/callback?code=synthetic-auth-code&state=${authorization.searchParams.get("state")}`, host: "evil.example" }), 404);
      cb.searchParams.set("code", "synthetic-auth-code");
      cb.searchParams.set("state", "wrong-state");
      assert.equal((await realFetch(cb)).status, 400);
      // Valid callback completes sign-in:
      cb.searchParams.set("state", authorization.searchParams.get("state"));
      replayURL = new URL(cb);
      assert.equal((await realFetch(cb)).status, 200);
      return;
    }
    if (msg.record) enrolled = msg.record;
  }, signal);
  assert.equal(enrolled.credentials.accessToken, "at-initial");
  assert.equal(enrolled.credentials.refreshToken, "rt-initial");
  // Replaying callback after completion must fail (listener closed/settled).
  await assert.rejects(realFetch(replayURL));

  // 2. Wrong returning account and wrong nonce are rejected by pinned DevKit.
  for (const kind of ["sub", "nonce"]) {
    wrongSub = kind === "sub";
    wrongNonce = kind === "nonce";
    await assert.rejects(useSession({ registration }, "enroll", sdk, async (msg) => {
      if (msg.authorizeUrl) {
        authorization = new URL(msg.authorizeUrl);
        const cb = new URL(authorization.searchParams.get("redirect_uri"));
        cb.searchParams.set("code", "synthetic-auth-code");
        cb.searchParams.set("state", authorization.searchParams.get("state"));
        assert.equal((await realFetch(cb)).status, 200);
      }
    }, signal));
    wrongSub = false;
    wrongNonce = false;
  }

  // 3. Refresh checkpoint survives JWKS outage and recovers on next access without re-sending old refresh token.
  let stored = { ...enrolled, credentials: { ...enrolled.credentials, expiresAt: Date.now() - 1000 } };
  jwksFail = true;
  await assert.rejects(useSession({ registration, record: stored }, "access", sdk, async (msg) => {
    if (msg.record) stored = msg.record;
  }, signal), (err) => err.code === 5);
  assert.ok(stored.pendingRefresh, "checkpoint was not persisted before JWKS failure");
  assert.equal(refreshCount, 1);

  jwksFail = false;
  jwksRotated = true;
  let recoveredAccess;
  await useSession({ registration, record: stored }, "access", sdk, async (msg) => {
    if (msg.record) stored = msg.record;
    if (msg.access) recoveredAccess = msg.access;
  }, signal);
  assert.equal(refreshCount, 1, "recovery re-consumed refresh token instead of verifying checkpoint");
  assert.equal(stored.pendingRefresh, undefined);
  assert.equal(recoveredAccess, "at-rotated-1");
  assert.equal(stored.credentials.refreshToken, "rt-rotated-1");

  // 4. Models HTTP 401 fails closed with code 3.
  modelsUnauthorized = true;
  await assert.rejects(useSession({ registration, record: stored }, "access", sdk, () => assert.fail("issued access on 401"), signal), (err) => err.code === 3);
  modelsUnauthorized = false;

  // 5. Rejected persistence during rotation revokes the newly issued refresh token with exit code 2.
  const expiredForReject = { ...stored, credentials: { ...stored.credentials, expiresAt: Date.now() - 1000 } };
  await assert.rejects(useSession({ registration, record: expiredForReject }, "access", sdk, () => {
    throw new Error("simulated persistence rejection");
  }, signal), (err) => err.code === 2);
  assert.deepEqual(revokedTokens, ["rt-rotated-2"]);

  // 6. Permanent provider revocation (invalid_grant) exits with code 8.
  refreshRevoked = true;
  await assert.rejects(useSession({ registration, record: expiredForReject }, "access", sdk, () => assert.fail("unexpected output"), signal), (err) => err.code === 8);
  refreshRevoked = false;

  // 7. Explicit revoke calls provider revocation endpoint with the current refresh token.
  activeRefreshTokens.add("rt-rotated-1");
  await useSession({ registration, record: stored }, "revoke", sdk, () => assert.fail("unexpected output"), signal);
  assert.deepEqual(revokedTokens, ["rt-rotated-2", "rt-rotated-1"]);
});
