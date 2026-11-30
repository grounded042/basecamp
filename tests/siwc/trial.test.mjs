import assert from "node:assert/strict";
import { spawn, spawnSync } from "node:child_process";
import { createHash, generateKeyPairSync, sign } from "node:crypto";
import { once } from "node:events";
import { mkdir, mkdtemp, readFile, rm, stat, symlink, writeFile } from "node:fs/promises";
import { join, resolve } from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";
import { runTrial } from "../../scripts/siwc-trial.mjs";

const issuer = "https://auth.openai.com";
const resource = "https://api.openai.com/v1";
const hostID = "urn:uuid:21eeaf0c-46af-408c-9771-d43bd804fe2c";
const client = "oaiapp_synthetic_trial";
const access = "synthetic-access-only";
const refresh = "synthetic-refresh-only";
const { publicKey, privateKey } = generateKeyPairSync("rsa", { modulusLength: 2048 });
const dist = process.env.BASECAMP_SIWC_DEVKIT_DIST;
const cli = process.env.BASECAMP_SIWC_TEST_CLI;

test("the CLI entry point runs through a symlink", async (t) => {
  const scratch = await mkdtemp("/private/tmp/bc-siwc-entry-");
  t.after(() => rm(scratch, { recursive: true, force: true }));
  const entry = join(scratch, "trial.mjs");
  await symlink(fileURLToPath(new URL("../../scripts/siwc-trial.mjs", import.meta.url)), entry);
  const child = spawnSync(process.execPath, [entry], {
    encoding: "utf8", stdio: ["ignore", "pipe", "pipe"],
  });
  assert.equal(child.status, 1);
  assert.match(child.stderr, /Use an interactive host terminal/);
});

test("the Go CLI reads buffered Unix stdin after the Node sender closes", { skip: !cli }, async (t) => {
  const dir = await mkdtemp("/private/tmp/bc-siwc-cli-");
  t.after(() => rm(dir, { recursive: true, force: true }));
  // Reject the dummy bytes at token preflight, before any worker or provider request.
  const child = spawn(cli, ["run", "-agent", "codex-subscription", "-codex-bin", "/usr/bin/true",
    "-confirm-included-usage", "-repo", dir, "-task", "Fixture", "-image", "/dev/null",
    "-image-sha256", "a".repeat(64), "-out", join(dir, "proof.patch"), "-timeout", "2m"],
  { stdio: ["pipe", "ignore", "pipe"] });
  let stderr = "";
  child.stderr.setEncoding("utf8").on("data", (chunk) => { stderr += chunk; });
  const done = once(child, "close");
  child.stdin.end("synthetic");
  const [code] = await done;
  assert.equal(code, 1);
  assert.match(stderr, /a fresh app-issued Sign in with ChatGPT access token is required/);
});

for (const mode of ["accepted", "operator canceled", "model absent", "wrong nonce", "missing scope", "revocation failed",
  "wrong returning account", "pending registration", "different host", "already running"]) {
  test(mode, { skip: !dist }, async (t) => {
    let authorization;
    let launches = 0;
    let catalogs = 0;
    let revocations = 0;
    let signIns = 0;
    const messages = [];
    const now = Math.floor(Date.now() / 1000);
    const callbackCode = "synthetic-code";
    const httpGet = globalThis.fetch;
    t.mock.method(globalThis, "fetch", async (input, options) => {
      const url = String(input);
      assert.equal(options.redirect, "error");
      switch (url) {
      case issuer + "/.well-known/openid-configuration":
        return Response.json({
          issuer, authorization_endpoint: issuer + "/api/accounts/authorize",
          token_endpoint: issuer + "/api/accounts/oauth/token",
          jwks_uri: issuer + "/.well-known/jwks.json", revocation_endpoint: issuer + "/api/accounts/oauth/revoke",
        });
      case issuer + "/.well-known/jwks.json":
        return Response.json({ keys: [{ ...publicKey.export({ format: "jwk" }), alg: "RS256", kid: "fixture" }] });
      case issuer + "/api/accounts/oauth/token": {
        assert.equal(options.method, "POST");
        assert.equal(options.body.get("client_id"), client);
        assert.equal(options.body.get("code"), callbackCode);
        assert.equal(options.body.get("redirect_uri"), authorization.searchParams.get("redirect_uri"));
        assert.equal(options.body.get("resource"), resource);
        assert.equal(createHash("sha256").update(options.body.get("code_verifier")).digest("base64url"),
          authorization.searchParams.get("code_challenge"));
        const payload = Buffer.from(JSON.stringify({
          iss: issuer, aud: client, sub: mode === "wrong returning account" ? "other-identity" : "synthetic-identity",
          iat: now, exp: now + 3600,
          nonce: mode === "wrong nonce" ? "wrong" : authorization.searchParams.get("nonce"),
        })).toString("base64url");
        const message = "eyJhbGciOiJSUzI1NiIsImtpZCI6ImZpeHR1cmUifQ." + payload;
        const idToken = message + "." + sign("RSA-SHA256", Buffer.from(message), privateKey).toString("base64url");
        const scope = "openid offline_access resource.invoke" +
          (mode === "missing scope" ? "" : " chatgpt.tokens.use.direct");
        return Response.json({ id_token: idToken, access_token: access, refresh_token: refresh,
          token_type: "Bearer", expires_in: 3600, scope });
      }
      case resource + "/models": {
        catalogs++;
        assert.equal(new Headers(options.headers).get("authorization"), "Bearer " + access);
        const models = mode === "model absent" ? [] :
          [{ slug: "gpt-6.1-sol", display_name: "Sol", visibility: "list" }];
        return Response.json({ models });
      }
      case issuer + "/api/accounts/oauth/revoke":
        revocations++;
        assert.equal(options.body.get("token"), refresh);
        assert.equal(options.body.get("client_id"), client);
        return new Response(null, { status: mode === "revocation failed" ? 400 : 200 });
      default:
        assert.fail("unexpected upstream request");
      }
    });
    const scratch = await mkdtemp("/private/tmp/bc-siwc-handoff-");
    t.after(() => rm(scratch, { recursive: true, force: true }));
    const registration = join(scratch, "registration.json");
    const saved = { hostId: hostID, clientId: client, subject: "synthetic-identity" };
    const pending = { hostId: hostID, clientId: client };
    const returning = mode === "wrong returning account" || mode === "pending registration";
    if (mode === "wrong returning account") await writeFile(registration, JSON.stringify(saved), { mode: 0o600 });
    if (mode === "pending registration") await writeFile(registration, JSON.stringify(pending), { mode: 0o600 });
    if (mode === "different host") await writeFile(registration, JSON.stringify({ ...saved, hostId: "other" }), { mode: 0o600 });
    if (mode === "already running") await mkdir(registration + ".lock", { mode: 0o700 });
    const child = join(scratch, "basecamp");
    const handoff = join(scratch, "received");
    await writeFile(child, `#!${process.execPath}
const assert = require("node:assert/strict");
const { fstatSync, readFileSync, writeFileSync } = require("node:fs");
assert.ok(fstatSync(0).isFIFO() || fstatSync(0).isSocket());
assert.ok(process.argv.includes("-confirm-included-usage"));
assert.ok(process.argv.includes("2m"));
assert.ok(!process.argv.includes(${JSON.stringify(access)}));
assert.ok(!Object.values(process.env).includes(${JSON.stringify(access)}));
assert.equal(readFileSync(0, "utf8"), ${JSON.stringify(access)});
writeFileSync(${JSON.stringify(handoff)}, "received");
`, { mode: 0o700 });
    const args = [resolve(dist), hostID, mode === "accepted" ? child : "/usr/bin/true", "/usr/bin/true",
      "/private/tmp", "/dev/null", "a".repeat(64), "/private/tmp/fixture.patch", registration];
    const options = {
      report: (message) => messages.push(message),
      confirm: async () => mode !== "operator canceled",
      launch: mode === "accepted" ? undefined : async (_args, token) => {
        launches++;
        assert.equal(token, access);
        return true;
      },
      openBrowser: async (url) => {
        const reused = returning || signIns > 0;
        signIns++;
        authorization = new URL(url);
        assert.equal(authorization.origin + authorization.pathname, issuer + "/api/accounts/authorize");
        assert.equal(authorization.searchParams.get("client_id"), reused ? client : "dynamic_agent_client");
        assert.equal(authorization.searchParams.get("agent_name_hint"), reused ? null : "basecamp");
        assert.equal(authorization.searchParams.get("id_token_hint"), null);
        assert.equal(authorization.searchParams.get("ext_agent_host_id"), hostID);
        assert.equal(authorization.searchParams.get("code_challenge_method"), "S256");
        assert.ok(authorization.searchParams.get("scope").split(" ").includes("chatgpt.tokens.use.direct"));
        const callback = new URL(authorization.searchParams.get("redirect_uri"));
        assert.equal(callback.hostname, "127.0.0.1");
        callback.searchParams.set("code", callbackCode);
        if (!reused) callback.searchParams.set("client_id", client);
        callback.searchParams.set("state", "unrelated");
        assert.equal((await httpGet(callback)).status, 400);
        callback.searchParams.set("state", authorization.searchParams.get("state"));
        assert.equal((await httpGet(callback)).status, 200);
      },
    };
    const result = await runTrial(args, options);
    if (mode === "different host" || mode === "already running") {
      assert.equal(result, false);
      assert.equal(signIns, 0);
      assert.match(messages.join(" "), /registration/);
      return;
    }
    if (mode === "accepted") {
      assert.equal(await readFile(handoff, "utf8"), "received");
      launches++;
      assert.equal(await runTrial(args, { ...options, confirm: async () => false }), false);
    }
    assert.equal(result, ["accepted", "pending registration"].includes(mode));
    assert.equal(signIns, mode === "accepted" ? 2 : 1);
    assert.equal(launches, ["accepted", "revocation failed", "pending registration"].includes(mode) ? 1 : 0);
    assert.equal(catalogs, ["accepted", "model absent", "revocation failed", "pending registration"].includes(mode) ? 1 : 0);
    assert.equal(revocations, mode === "accepted" ? 2 : ["wrong nonce", "wrong returning account"].includes(mode) ? 0 : 1);
    assert.deepEqual(JSON.parse(await readFile(registration, "utf8")), mode === "wrong nonce" ? pending : saved);
    assert.equal((await stat(registration)).mode & 0o777, 0o600);
    await assert.rejects(stat(registration + ".lock"), { code: "ENOENT" });
    assert.ok(!messages.join(" ").includes(access) && !messages.join(" ").includes(refresh));
    if (mode === "revocation failed") assert.match(messages.join(" "), /Disconnect basecamp/);
  });
}
