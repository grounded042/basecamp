import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { once } from "node:events";
import { mkdtemp, readFile, rm, writeFile } from "node:fs/promises";
import { join } from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";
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
  const sdk = {
    async authorize(_options, previous, hostId) {
      approvals++;
      assert.equal(previous.clientId, registration.clientId);
      assert.equal(hostId, registration.hostId);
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
  await useSession({ registration }, "enroll", sdk, (msg) => { record = msg.record; }, signal, now);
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
    throw new Error("synthetic keychain refusal");
  }, signal, now), /rejected grant revoked/);
  assert.equal(revoked, 1);
});

for (const ack of ["stored", "rejected"]) {
  test(`the host helper completes enrollment after a ${ack} acknowledgement`, { timeout: 5000 }, async (t) => {
    const dir = await mkdtemp("/private/tmp/bc-session-ack-");
    t.after(() => rm(dir, { recursive: true, force: true }));
    await writeFile(join(dir, "oauth.js"), `
      import { writeFile } from "node:fs/promises";
      export async function authorize() { return ${JSON.stringify(connection)}; }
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
    const [reply] = await once(child.stdout, "data");
    assert.deepEqual(JSON.parse(reply), { record: connection });
    await assert.rejects(readFile(join(dir, "revoked")), { code: "ENOENT" });
    child.stdin.write(ack + "\n");
    const [code] = await exited;
    assert.equal(code, ack === "stored" ? 0 : 2);
    if (ack === "rejected") assert.equal(await readFile(join(dir, "revoked"), "utf8"), "confirmed");
  });
}

test("access denies removed, expired, blocked and mismatched grants without sign-in fallback", async () => {
  const store = { ...registration, subject: "different-account" };
  const expired = { ...connection, credentials: { ...connection.credentials, expiresAt: now() } };
  const future = { ...expired, credentials: { ...expired.credentials, earliestRefreshAt: (now() + 1000) / 1000 } };
  const sdk = {
    authorize() { assert.fail("unattended access fell back to sign-in"); },
    async refreshConnection() { throw new Error("revoked"); },
    async listModels() { return []; },
  };
  const emit = () => assert.fail("unexpected access handoff");
  await assert.rejects(useSession({ registration, record: expired }, "access", sdk, emit, signal, now), (error) => error.code === 5 && error.cause?.message === "revoked");
  await assert.rejects(useSession({ registration, record: future }, "access", sdk, emit, signal, now), /not ready/);
  await assert.rejects(useSession({ registration: store, record: connection }, "access", sdk, emit, signal, now), /enrolled/);
  await assert.rejects(useSession({ registration }, "access", sdk, emit, signal, now), /enrolled/);
  await assert.rejects(useSession({ registration, record: connection }, "access", sdk, emit, signal, now), /unavailable/);
});
