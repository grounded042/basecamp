package siwc

import (
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func evalTempServiceDir(t *testing.T) string {
	t.Helper()
	raw := t.TempDir()
	real, err := filepath.EvalSymlinks(raw)
	if err != nil {
		t.Fatalf("resolve temp dir: %v", err)
	}
	service := filepath.Join(real, "service")
	if err := os.Mkdir(service, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Chown(service, -1, os.Getegid()); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(service, 0o700); err != nil {
		t.Fatal(err)
	}
	return service
}

func TestReadSessionOutputPersistsBeforeReturningAccess(t *testing.T) {
	input := `{"record":{"pendingRefresh":true}}
{"record":{"verified":true}}
{"access":"synthetic-access"}
`
	var saved []string
	access, err := readSessionOutput(strings.NewReader(input), "access", nil, func(record []byte) error {
		saved = append(saved, string(record))
		return nil
	})
	if err != nil || access != "synthetic-access" || !reflect.DeepEqual(saved, []string{`{"pendingRefresh":true}`, `{"verified":true}`}) {
		t.Fatalf("unexpected state sequence: %v", err)
	}
	token, err := readSessionOutput(strings.NewReader(input), "access", nil, func([]byte) error { return errors.New("store unavailable") })
	if err == nil || token != "" {
		t.Fatal("issued access after a persistence failure")
	}
	if _, err := readSessionOutput(strings.NewReader(`{"authorizeUrl":"https://auth.openai.com/api/accounts/authorize"}`+"\n"), "access", func(string) error { return nil }, func([]byte) error { return nil }); err == nil {
		t.Fatal("accepted browser authorization request during unattended access")
	}
}

func TestFileStorePermissionsOwnershipAndSymlinkRejection(t *testing.T) {
	service := evalTempServiceDir(t)
	storeDir := filepath.Join(service, "siwc")
	ctx := t.Context()

	// Create and write a valid record.
	s, err := openFileStore(ctx, storeDir, true, nil)
	if err != nil {
		t.Fatalf("openFileStore create: %v", err)
	}
	payload := []byte(`{"clientId":"oaiapp_fixture","subject":"acct-1","status":"connected"}`)
	if err := s.write(payload); err != nil {
		t.Fatalf("write: %v", err)
	}
	if err := s.close(); err != nil {
		t.Fatalf("close: %v", err)
	}

	// Verify exact modes on directory, lock file, and credential file.
	for path, wantMode := range map[string]os.FileMode{
		storeDir:                                0o700,
		filepath.Join(storeDir, "session.lock"): 0o600,
		filepath.Join(storeDir, "session.json"): 0o600,
	} {
		info, err := os.Lstat(path)
		if err != nil {
			t.Fatalf("lstat %s: %v", path, err)
		}
		if info.Mode()&permMask != wantMode {
			t.Fatalf("%s mode = %04o, want %04o", path, info.Mode()&permMask, wantMode)
		}
	}

	// Verify unsafe paths are rejected.
	for _, bad := range []string{
		"",
		"relative/siwc",
		"/nix/store/00000000000000000000000000000000-basecamp/siwc",
		"/",
		service + "/../service/siwc",
		"/private/tmp/direct-siwc-unsafe",
	} {
		if _, err := openFileStore(ctx, bad, false, nil); !errors.Is(err, ErrUnsafeStore) {
			t.Fatalf("accepted unsafe path %q: err=%v", bad, err)
		}
	}

	// Verify symlink in store path and symlink ancestor are rejected.
	linkDir := filepath.Join(service, "siwc-link")
	if err := os.Symlink(storeDir, linkDir); err != nil {
		t.Fatal(err)
	}
	if _, err := openFileStore(ctx, linkDir, false, nil); !errors.Is(err, ErrUnsafeStore) {
		t.Fatalf("followed store directory symlink: %v", err)
	}
	if _, err := openFileStore(ctx, filepath.Join(linkDir, "nested"), false, nil); !errors.Is(err, ErrUnsafeStore) {
		t.Fatalf("followed ancestor symlink: %v", err)
	}

	// Verify overly permissive or wrong directory modes are rejected.
	for _, perm := range []os.FileMode{0o755, 0o750, 0o770, 0o707, 0o500} {
		if err := os.Chmod(storeDir, perm); err != nil {
			t.Fatal(err)
		}
		if _, err := openFileStore(ctx, storeDir, false, nil); !errors.Is(err, ErrUnsafeStore) {
			t.Fatalf("accepted store dir mode %04o: err=%v", perm, err)
		}
	}
	if err := os.Chmod(storeDir, 0o700); err != nil {
		t.Fatal(err)
	}

	// Verify overly permissive parent directory is rejected.
	if err := os.Chmod(service, 0o755); err != nil {
		t.Fatal(err)
	}
	if _, err := openFileStore(ctx, storeDir, false, nil); !errors.Is(err, ErrUnsafeStore) {
		t.Fatalf("accepted parent dir mode 0755: err=%v", err)
	}
	if err := os.Chmod(service, 0o700); err != nil {
		t.Fatal(err)
	}

	// Verify overly permissive credential file modes are rejected.
	sessionFile := filepath.Join(storeDir, "session.json")
	for _, perm := range []os.FileMode{0o644, 0o640, 0o660, 0o604, 0o400, 0o700} {
		if err := os.Chmod(sessionFile, perm); err != nil {
			t.Fatal(err)
		}
		st, err := openFileStore(ctx, storeDir, false, nil)
		if err != nil {
			t.Fatalf("openStore for file perm check: %v", err)
		}
		_, readErr := st.read()
		writeErr := st.write(payload)
		_ = st.close()
		if !errors.Is(readErr, ErrUnsafeStore) || !errors.Is(writeErr, ErrUnsafeStore) {
			t.Fatalf("accepted credential file mode %04o: readErr=%v writeErr=%v", perm, readErr, writeErr)
		}
	}
	if err := os.Chmod(sessionFile, 0o600); err != nil {
		t.Fatal(err)
	}

	// Verify symlink credential file is rejected for read, write, and remove.
	other := filepath.Join(service, "outside.json")
	if err := os.WriteFile(other, payload, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(sessionFile); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(other, sessionFile); err != nil {
		t.Fatal(err)
	}
	st, err := openFileStore(ctx, storeDir, false, nil)
	if err != nil {
		t.Fatalf("openStore for symlink file check: %v", err)
	}
	if _, err := st.read(); !errors.Is(err, ErrUnsafeStore) {
		t.Fatalf("read followed credential symlink: %v", err)
	}
	if err := st.write(payload); !errors.Is(err, ErrUnsafeStore) {
		t.Fatalf("write replaced credential symlink: %v", err)
	}
	if err := st.remove(); !errors.Is(err, ErrUnsafeStore) {
		t.Fatalf("remove touched credential symlink: %v", err)
	}
	_ = st.close()
	if err := os.Remove(sessionFile); err != nil {
		t.Fatal(err)
	}

	// Verify lock file with wrong mode or symlink is rejected.
	lockFile := filepath.Join(storeDir, "session.lock")
	if err := os.Chmod(lockFile, 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := openFileStore(ctx, storeDir, false, nil); !errors.Is(err, ErrUnsafeStore) {
		t.Fatalf("accepted broad lock file mode 0644: %v", err)
	}
	if err := os.Remove(lockFile); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(other, lockFile); err != nil {
		t.Fatal(err)
	}
	if _, err := openFileStore(ctx, storeDir, false, nil); !errors.Is(err, ErrUnsafeStore) {
		t.Fatalf("followed lock file symlink: %v", err)
	}
	if err := os.Remove(lockFile); err != nil {
		t.Fatal(err)
	}

	// Verify wrong UID and wrong GID are rejected.
	wrongUID := ownerID{uid: uint32(os.Geteuid()) + 1, gid: uint32(os.Getegid())}
	if _, err := openFileStore(ctx, storeDir, false, &storeHooks{owner: &wrongUID}); !errors.Is(err, ErrUnsafeStore) {
		t.Fatalf("accepted mismatched UID: %v", err)
	}
	wrongGID := ownerID{uid: uint32(os.Geteuid()), gid: uint32(os.Getegid()) + 1}
	if _, err := openFileStore(ctx, storeDir, false, &storeHooks{owner: &wrongGID}); !errors.Is(err, ErrUnsafeStore) {
		t.Fatalf("accepted mismatched GID: %v", err)
	}
}

func TestFileStoreAtomicWriteAndInterruptedTempCleanup(t *testing.T) {
	service := evalTempServiceDir(t)
	storeDir := filepath.Join(service, "siwc")
	ctx := t.Context()

	initial := []byte(`{"clientId":"oaiapp_fixture","subject":"acct-1","status":"connected","seq":1}`)
	next := []byte(`{"clientId":"oaiapp_fixture","subject":"acct-1","status":"connected","seq":2}`)

	s, err := openFileStore(ctx, storeDir, true, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.write(initial); err != nil {
		t.Fatal(err)
	}
	_ = s.close()

	// Simulate an interrupted write before rename: original file must remain intact and temp file removed.
	var seenTmp string
	s, err = openFileStore(ctx, storeDir, false, &storeHooks{
		beforeRename: func(_ int, tmpPath string, _ []byte) error {
			seenTmp = tmpPath
			return errors.New("simulated crash before rename")
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := s.write(next); err == nil {
		t.Fatal("expected simulated interrupted write error")
	}
	if seenTmp == "" {
		t.Fatal("beforeRename hook was not called")
	}
	if _, err := os.Lstat(seenTmp); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("temporary file was not cleaned up after failed write: %v", err)
	}
	got, err := s.read()
	if err != nil || string(got) != string(initial) {
		t.Fatalf("original credential corrupted after interrupted write: got=%q err=%v", got, err)
	}
	_ = s.close()

	// Simulate a SIGKILL crash that left an orphaned partial .session-*.tmp file on disk.
	orphan := filepath.Join(storeDir, ".session-deadbeef.tmp")
	if err := os.WriteFile(orphan, []byte(`{"partial":`), 0o600); err != nil {
		t.Fatal(err)
	}
	// Also place a symlink matching the temp pattern: cleanup must not follow or delete targets outside.
	outside := filepath.Join(service, "keep-me")
	if err := os.WriteFile(outside, []byte("intact"), 0o600); err != nil {
		t.Fatal(err)
	}
	symlinkTmp := filepath.Join(storeDir, ".session-symlink.tmp")
	if err := os.Symlink(outside, symlinkTmp); err != nil {
		t.Fatal(err)
	}

	s, err = openFileStore(ctx, storeDir, false, nil)
	if err != nil {
		t.Fatal(err)
	}
	got, err = s.read()
	_ = s.close()
	if err != nil || string(got) != string(initial) {
		t.Fatalf("read after orphan cleanup failed: got=%q err=%v", got, err)
	}
	if _, err := os.Lstat(orphan); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("orphaned temp file was not cleaned up: %v", err)
	}
	if data, err := os.ReadFile(outside); err != nil || string(data) != "intact" {
		t.Fatalf("symlink target was disturbed: %v %q", err, data)
	}
	_ = os.Remove(symlinkTmp)

	// Corrupted/truncated session.json must fail closed.
	if err := os.WriteFile(filepath.Join(storeDir, "session.json"), []byte(`{"truncated`), 0o600); err != nil {
		t.Fatal(err)
	}
	s, err = openFileStore(ctx, storeDir, false, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.read(); err == nil {
		t.Fatal("accepted corrupted session.json")
	}
	_ = s.close()
}

func writeSyntheticFixture(t *testing.T, service string, helperJS string) (Config, string) {
	t.Helper()
	node, err := exec.LookPath("node")
	if err != nil {
		t.Skip("node is required for SIWC helper integration tests")
	}
	node, err = filepath.EvalSymlinks(node)
	if err != nil {
		t.Fatal(err)
	}
	helperPath := filepath.Join(service, "helper.mjs")
	if err := os.WriteFile(helperPath, []byte(helperJS), 0o600); err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256([]byte(helperJS))
	regPath := filepath.Join(service, "registration.json")
	regJSON := `{"hostId":"urn:uuid:21eeaf0c-46af-408c-9771-d43bd804fe2c","clientId":"oaiapp_fixture","subject":"acct-1"}`
	if err := os.WriteFile(regPath, []byte(regJSON), 0o600); err != nil {
		t.Fatal(err)
	}
	devkitDir := filepath.Join(service, "devkit")
	if err := os.Mkdir(devkitDir, 0o700); err != nil && !errors.Is(err, os.ErrExist) {
		t.Fatal(err)
	}
	storeDir := filepath.Join(service, "siwc")
	cfg := Config{
		Node:         node,
		Helper:       helperPath,
		HelperSHA256: hex.EncodeToString(sum[:]),
		DevKit:       devkitDir,
		Registration: regPath,
		StoreDir:     storeDir,
	}
	return cfg, storeDir
}

func TestActionLifecycleRotationRecoveryAndFailClosed(t *testing.T) {
	service := evalTempServiceDir(t)
	stateFile := filepath.Join(service, "provider-state.json")
	// Synthetic state-tracking Node helper exercising the exact Go<->Node pipe protocol.
	helperJS := fmt.Sprintf(`
import { readFileSync, writeFileSync } from "node:fs";
import { createInterface } from "node:readline";

const statePath = %q;
function loadState() {
  try { return JSON.parse(readFileSync(statePath, "utf8")); }
  catch { return { enrolls: 0, refreshes: 0, revocations: [], mode: "ok" }; }
}
function saveState(st) { writeFileSync(statePath, JSON.stringify(st)); }

const [,, _dist, action] = process.argv;
// Verify no credential material leaks into argv or env.
for (const v of [...process.argv, ...Object.values(process.env)]) {
  if (v.includes("secret-refresh") || v.includes("secret-access")) process.exit(99);
}

const rl = createInterface({ input: process.stdin, crlfDelay: Infinity });
const lines = rl[Symbol.asyncIterator]();
const req = JSON.parse((await lines.next()).value);
const send = (obj) => new Promise((res, rej) => process.stdout.write(JSON.stringify(obj) + "\n", (e) => e ? rej(e) : res()));
const state = loadState();

try {
  if (action === "enroll") {
    state.enrolls++;
    saveState(state);
    const authUrl = "https://auth.openai.com/api/accounts/authorize?response_type=code&client_id=" + req.registration.clientId +
      "&ext_agent_host_id=" + encodeURIComponent(req.registration.hostId) +
      "&code_challenge_method=S256&code_challenge=synthetic-challenge&state=synthetic-state&nonce=synthetic-nonce&redirect_uri=" +
      encodeURIComponent("http://127.0.0.1:43210/auth/callback");
    await send({ authorizeUrl: authUrl });
    if ((await lines.next()).value !== "opened") process.exit(1);
    const issued = {
      version: 1,
      clientId: req.registration.clientId,
      subject: req.registration.subject,
      status: "connected",
      scopes: ["chatgpt.tokens.use.direct", "resource.invoke"],
      credentials: { accessToken: "secret-access-1", refreshToken: "secret-refresh-1", expiresAt: Date.now() + 600_000 },
    };
    await send({ record: issued });
    if ((await lines.next()).value !== "stored") {
      state.revocations.push(issued.credentials.refreshToken);
      saveState(state);
      process.exit(state.mode === "revoke-fail" ? 1 : 2);
    }
  } else if (action === "access") {
    let rec = req.record;
    if (rec.pendingRefresh || rec.credentials.expiresAt <= Date.now() + 240_000) {
      if (state.mode === "provider-revoked") process.exit(8);
      let nextCreds;
      if (rec.pendingRefresh) {
        nextCreds = rec.pendingRefresh.credentials;
      } else {
        state.refreshes++;
        saveState(state);
        const n = state.refreshes + 1;
        nextCreds = { accessToken: "secret-access-" + n, refreshToken: "secret-refresh-" + n, expiresAt: Date.now() + 600_000 };
        const checkpoint = { ...rec, pendingRefresh: { credentials: nextCreds, scopes: rec.scopes, idToken: "id-tok", receivedAt: Date.now() } };
        await send({ record: checkpoint });
        if ((await lines.next()).value !== "stored") {
          state.revocations.push(nextCreds.refreshToken);
          saveState(state);
          process.exit(state.mode === "revoke-fail" ? 1 : 2);
        }
        if (state.mode === "crash-after-checkpoint") process.exit(5);
      }
      const verified = { ...rec, credentials: nextCreds };
      delete verified.pendingRefresh;
      await send({ record: verified });
      if ((await lines.next()).value !== "stored") {
        state.revocations.push(nextCreds.refreshToken);
        saveState(state);
        process.exit(state.mode === "revoke-fail" ? 1 : 2);
      }
      rec = verified;
    }
    if (state.mode === "models-401") process.exit(3);
    await send({ access: rec.credentials.accessToken });
  } else if (action === "revoke") {
    const tok = req.record.pendingRefresh?.credentials?.refreshToken ?? req.record.credentials?.refreshToken;
    if (state.mode === "revoke-fail") process.exit(1);
    state.revocations.push(tok);
    saveState(state);
  }
} finally {
  rl.close();
  process.stdin.pause();
}
`, stateFile)

	cfg, storeDir := writeSyntheticFixture(t, service, helperJS)
	setMode := func(mode string) {
		t.Helper()
		var st map[string]any
		if raw, err := os.ReadFile(stateFile); err == nil {
			_ = json.Unmarshal(raw, &st)
		} else {
			st = map[string]any{"enrolls": 0, "refreshes": 0, "revocations": []any{}}
		}
		st["mode"] = mode
		data, _ := json.Marshal(st)
		if err := os.WriteFile(stateFile, data, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	readProviderState := func() (enrolls, refreshes int, revocations []string) {
		t.Helper()
		var st struct {
			Enrolls     int      `json:"enrolls"`
			Refreshes   int      `json:"refreshes"`
			Revocations []string `json:"revocations"`
		}
		raw, err := os.ReadFile(stateFile)
		if err != nil {
			t.Fatal(err)
		}
		if err := json.Unmarshal(raw, &st); err != nil {
			t.Fatal(err)
		}
		return st.Enrolls, st.Refreshes, st.Revocations
	}
	expireSession := func() {
		t.Helper()
		p := filepath.Join(storeDir, "session.json")
		raw, err := os.ReadFile(p)
		if err != nil {
			t.Fatal(err)
		}
		var rec map[string]any
		if err := json.Unmarshal(raw, &rec); err != nil {
			t.Fatal(err)
		}
		rec["credentials"].(map[string]any)["expiresAt"] = float64(1)
		updated, _ := json.Marshal(rec)
		if err := os.WriteFile(p, updated, 0o600); err != nil {
			t.Fatal(err)
		}
	}

	ctx := t.Context()

	// 1. Access before enrollment fails closed with ErrSessionMissing.
	if _, err := cfg.Action(ctx, "access"); !errors.Is(err, ErrSessionMissing) {
		t.Fatalf("access before enroll: got %v, want ErrSessionMissing", err)
	}

	// 2. Enroll requires Authorize handler.
	if _, err := cfg.Action(ctx, "enroll"); err == nil {
		t.Fatal("enroll succeeded without Authorize handoff")
	}

	// 3. Successful enrollment persists session.json at 0600 and completes handoff.
	var handedURL string
	cfg.Authorize = func(_ context.Context, rawURL string) error {
		handedURL = rawURL
		return nil
	}
	if _, err := cfg.Action(ctx, "enroll"); err != nil {
		t.Fatalf("enroll failed: %v", err)
	}
	if !strings.HasPrefix(handedURL, "https://auth.openai.com/api/accounts/authorize?") {
		t.Fatalf("unexpected authorize URL handoff: %q", handedURL)
	}

	// 4. Duplicate enrollment is refused while active session exists.
	if _, err := cfg.Action(ctx, "enroll"); err == nil {
		t.Fatal("duplicate enroll succeeded while session was active")
	}

	// 5. Repeated access (including fresh Config simulating restart) reuses enrolled session without refresh.
	freshCfg := cfg
	freshCfg.Authorize = nil
	for i := 0; i < 2; i++ {
		tok, err := freshCfg.Action(ctx, "access")
		if err != nil || tok != "secret-access-1" {
			t.Fatalf("access %d: tok=%q err=%v", i, tok, err)
		}
	}
	_, refreshes, _ := readProviderState()
	if refreshes != 0 {
		t.Fatalf("expected 0 refreshes for fresh token, got %d", refreshes)
	}

	// 6. Crash / transient failure after pendingRefresh checkpoint recovers cleanly on restart
	//    without calling the token refresh endpoint a second time.
	expireSession()
	setMode("crash-after-checkpoint")
	if tok, err := freshCfg.Action(ctx, "access"); !errors.Is(err, ErrRenewalFailed) || tok != "" {
		t.Fatalf("expected ErrRenewalFailed after crash-after-checkpoint, got tok=%q err=%v", tok, err)
	}
	// Verify pendingRefresh was durably persisted on disk.
	raw, err := os.ReadFile(filepath.Join(storeDir, "session.json"))
	if err != nil || !strings.Contains(string(raw), `"pendingRefresh"`) {
		t.Fatalf("checkpoint not persisted on disk: %v %s", err, raw)
	}
	_, refreshesAfterCrash, _ := readProviderState()
	if refreshesAfterCrash != 1 {
		t.Fatalf("expected 1 refresh before crash, got %d", refreshesAfterCrash)
	}

	// Restart recovery: promote checkpoint without consuming another refresh.
	setMode("ok")
	tok, err := freshCfg.Action(ctx, "access")
	if err != nil || tok != "secret-access-2" {
		t.Fatalf("checkpoint recovery failed: tok=%q err=%v", tok, err)
	}
	_, refreshesAfterRecovery, _ := readProviderState()
	if refreshesAfterRecovery != 1 {
		t.Fatalf("recovery re-sent refresh token instead of using checkpoint: refreshes=%d", refreshesAfterRecovery)
	}
	raw, err = os.ReadFile(filepath.Join(storeDir, "session.json"))
	if err != nil || strings.Contains(string(raw), `"pendingRefresh"`) {
		t.Fatalf("pendingRefresh was not cleared after verified recovery: %s", raw)
	}

	// 7. Concurrent refresh attempts (5 goroutines) serialize cleanly: exactly 1 refresh!
	expireSession()
	var wg sync.WaitGroup
	tokens := make([]string, 5)
	errs := make([]error, 5)
	for i := range tokens {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			tokens[idx], errs[idx] = freshCfg.Action(ctx, "access")
		}(i)
	}
	wg.Wait()
	for i := range tokens {
		if errs[i] != nil || tokens[i] != "secret-access-3" {
			t.Fatalf("concurrent caller %d got tok=%q err=%v", i, tokens[i], errs[i])
		}
	}
	_, refreshesAfterConcurrent, _ := readProviderState()
	if refreshesAfterConcurrent != 2 {
		t.Fatalf("concurrent refresh was not serialized: refreshes=%d, want 2", refreshesAfterConcurrent)
	}

	// 8. Remote access-token rejection (401 on models) fails closed with ErrSessionInvalid.
	setMode("models-401")
	if tok, err := freshCfg.Action(ctx, "access"); !errors.Is(err, ErrSessionInvalid) || tok != "" {
		t.Fatalf("expected ErrSessionInvalid on models 401, got tok=%q err=%v", tok, err)
	}
	setMode("ok")

	// 9. Rotation persistence failure at CALL 2 (after checkpoint written!) revokes rotated grant,
	//    purges checkpointed session.json, and fails closed so revoked credentials are never reused.
	expireSession()
	failCall2 := freshCfg
	var writeAttempts atomic.Int32
	failCall2.hooks = &storeHooks{
		beforeWrite: func(call int, _ []byte) error {
			writeAttempts.Add(1)
			if call == 2 {
				return errors.New("simulated disk failure on successor write")
			}
			return nil
		},
	}
	tok, err = failCall2.Action(ctx, "access")
	if tok != "" || !errors.Is(err, ErrRotationStorage) || !errors.Is(err, ErrRevokedAfterStorageFailure) {
		t.Fatalf("expected rotation storage + revoked error, got tok=%q err=%v", tok, err)
	}
	if strings.Contains(err.Error(), "secret-refresh") || strings.Contains(err.Error(), "secret-access") {
		t.Fatalf("credential leaked in error message: %v", err)
	}
	// session.json must be removed so revoked pendingRefresh cannot be resurrected.
	if _, statErr := os.Lstat(filepath.Join(storeDir, "session.json")); !errors.Is(statErr, os.ErrNotExist) {
		t.Fatalf("revoked session file was left behind: %v", statErr)
	}
	if _, err := freshCfg.Action(ctx, "access"); !errors.Is(err, ErrSessionMissing) {
		t.Fatalf("next access did not fail closed with ErrSessionMissing: %v", err)
	}

	// 10. Re-enroll, then test rotation persistence failure when provider revocation ALSO fails:
	//     must fail closed and persist tokenless reauth_required marker without reusing invalidated tokens.
	if _, err := cfg.Action(ctx, "enroll"); err != nil {
		t.Fatalf("re-enroll failed: %v", err)
	}
	expireSession()
	setMode("revoke-fail")
	failCall1 := freshCfg
	failCall1.hooks = &storeHooks{
		beforeWrite: func(call int, _ []byte) error {
			if call == 1 {
				return errors.New("simulated disk failure on checkpoint")
			}
			return nil
		},
	}
	tok, err = failCall1.Action(ctx, "access")
	if tok != "" || !errors.Is(err, ErrRotationStorage) || errors.Is(err, ErrRevokedAfterStorageFailure) {
		t.Fatalf("expected ErrRotationStorage without confirmed revocation, got tok=%q err=%v", tok, err)
	}
	raw, err = os.ReadFile(filepath.Join(storeDir, "session.json"))
	if err != nil || !strings.Contains(string(raw), `"reauth_required"`) || strings.Contains(string(raw), "secret-") {
		t.Fatalf("expected tokenless reauth_required marker, got %v %s", err, raw)
	}
	// Next access must fail closed immediately without touching the provider.
	_, refreshesBeforeDenied, _ := readProviderState()
	if tok, err := freshCfg.Action(ctx, "access"); tok != "" || !errors.Is(err, ErrRenewalFailed) {
		t.Fatalf("invalidated session was reused: tok=%q err=%v", tok, err)
	}
	_, refreshesAfterDenied, _ := readProviderState()
	if refreshesAfterDenied != refreshesBeforeDenied {
		t.Fatal("invalidated session contacted provider instead of failing closed")
	}
	// Enroll refuses while unconfirmed revocation marker is present; revoke clears it with warning.
	if _, err := cfg.Action(ctx, "enroll"); err == nil {
		t.Fatal("enroll silently overwrote unconfirmed revocation marker")
	}
	if _, err := freshCfg.Action(ctx, "revoke"); err == nil {
		t.Fatal("revoke failed to warn about unconfirmed remote revocation")
	}
	if _, statErr := os.Lstat(filepath.Join(storeDir, "session.json")); !errors.Is(statErr, os.ErrNotExist) {
		t.Fatalf("revoke did not clear local unconfirmed marker: %v", statErr)
	}

	// 11. Re-enroll, then test permanent provider revocation (invalid_grant -> exit 8):
	//     invalidates local credentials so subsequent access fails closed without retrying.
	setMode("ok")
	if _, err := cfg.Action(ctx, "enroll"); err != nil {
		t.Fatalf("re-enroll 2 failed: %v", err)
	}
	expireSession()
	setMode("provider-revoked")
	if tok, err := freshCfg.Action(ctx, "access"); tok != "" || !errors.Is(err, ErrRenewalFailed) {
		t.Fatalf("expected ErrRenewalFailed on provider-revoked, got tok=%q err=%v", tok, err)
	}
	raw, err = os.ReadFile(filepath.Join(storeDir, "session.json"))
	if err != nil || !strings.Contains(string(raw), `"revocation_confirmed":true`) || strings.Contains(string(raw), "secret-") {
		t.Fatalf("expected tokenless confirmed-revoked marker, got %v %s", err, raw)
	}
	// Subsequent access fails closed immediately, and fresh enroll is allowed cleanly.
	if tok, err := freshCfg.Action(ctx, "access"); tok != "" || !errors.Is(err, ErrRenewalFailed) {
		t.Fatalf("subsequent access after provider revocation: tok=%q err=%v", tok, err)
	}

	// 12. Re-enroll and test explicit revocation succeeds and removes session.json.
	setMode("ok")
	if _, err := cfg.Action(ctx, "enroll"); err != nil {
		t.Fatalf("re-enroll 3 failed: %v", err)
	}
	if _, err := freshCfg.Action(ctx, "revoke"); err != nil {
		t.Fatalf("explicit revoke failed: %v", err)
	}
	if _, statErr := os.Lstat(filepath.Join(storeDir, "session.json")); !errors.Is(statErr, os.ErrNotExist) {
		t.Fatalf("explicit revoke left session.json behind: %v", statErr)
	}
	if _, err := freshCfg.Action(ctx, "access"); !errors.Is(err, ErrSessionMissing) {
		t.Fatalf("access after explicit revoke: %v", err)
	}
	_, _, revocations := readProviderState()
	if len(revocations) < 2 {
		t.Fatalf("expected provider revocations to be recorded, got %v", revocations)
	}
}

func TestActionCrossProcessSerializationAndLockTimeout(t *testing.T) {
	if os.Getenv("BASECAMP_TEST_LOCK_HELPER") == "1" {
		// Child process entrypoint: hold the fileStore lock until stdin closes.
		s, err := openFileStore(t.Context(), os.Getenv("BASECAMP_TEST_STORE_DIR"), false, nil)
		if err != nil {
			os.Exit(2)
		}
		_, _ = os.Stdout.WriteString("locked\n")
		buf := make([]byte, 1)
		_, _ = os.Stdin.Read(buf)
		_ = s.close()
		os.Exit(0)
	}

	service := evalTempServiceDir(t)
	storeDir := filepath.Join(service, "siwc")
	s, err := openFileStore(t.Context(), storeDir, true, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.write([]byte(`{"clientId":"oaiapp_fixture","subject":"acct-1","status":"connected"}`)); err != nil {
		t.Fatal(err)
	}
	_ = s.close()

	// Spawn a separate OS process that acquires the exclusive flock on storeDir/session.lock.
	cmd := exec.Command(os.Args[0], "-test.run=^TestActionCrossProcessSerializationAndLockTimeout$")
	cmd.Env = append(os.Environ(), "BASECAMP_TEST_LOCK_HELPER=1", "BASECAMP_TEST_STORE_DIR="+storeDir)
	stdin, err := cmd.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() {
		_ = stdin.Close()
		_ = cmd.Wait()
	}()
	ready := make([]byte, 7)
	if _, err := stdout.Read(ready); err != nil || string(ready) != "locked\n" {
		t.Fatalf("lock helper did not acquire lock: %q %v", ready, err)
	}

	// While child holds flock, openFileStore must respect context timeout and not proceed.
	shortCtx, cancel := context.WithTimeout(t.Context(), 120*time.Millisecond)
	defer cancel()
	if _, err := openFileStore(shortCtx, storeDir, false, nil); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("expected deadline exceeded while cross-process lock held, got %v", err)
	}

	// Release child lock and verify parent acquires cleanly right away.
	_ = stdin.Close()
	if err := cmd.Wait(); err != nil {
		t.Fatalf("lock helper exited with error: %v", err)
	}
	s, err = openFileStore(t.Context(), storeDir, false, nil)
	if err != nil {
		t.Fatalf("openFileStore after cross-process lock release: %v", err)
	}
	_ = s.close()
}

func TestActionRejectsBadRegistrationHelperAndAuthURL(t *testing.T) {
	service := evalTempServiceDir(t)
	helperJS := `
import { createInterface } from "node:readline";
const rl = createInterface({ input: process.stdin, crlfDelay: Infinity });
const lines = rl[Symbol.asyncIterator]();
await lines.next();
process.stdout.write(JSON.stringify({ authorizeUrl: "https://evil.example/authorize?state=a" }) + "\n");
await lines.next();
rl.close();
`
	cfg, _ := writeSyntheticFixture(t, service, helperJS)
	cfg.Authorize = func(context.Context, string) error {
		t.Fatal("invalid authorizeUrl reached owner handoff")
		return nil
	}
	// Bad authorize URL host must be rejected before Authorize is called.
	if _, err := cfg.Action(t.Context(), "enroll"); err == nil {
		t.Fatal("accepted non-OpenAI authorizeUrl")
	}

	// Tampered helper SHA-256 must be rejected.
	tampered := cfg
	tampered.HelperSHA256 = strings.Repeat("0", 64)
	if _, err := tampered.Action(t.Context(), "enroll"); err == nil {
		t.Fatal("accepted helper with mismatched SHA-256")
	}

	// Broad registration permissions (0644) must be rejected.
	if err := os.Chmod(cfg.Registration, 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := cfg.Action(t.Context(), "enroll"); err == nil {
		t.Fatal("accepted world-readable registration file")
	}
	if err := os.Chmod(cfg.Registration, 0o600); err != nil {
		t.Fatal(err)
	}

	// Identity mismatch in emitted record must be rejected by Go defense-in-depth.
	badIDHelper := `
import { createInterface } from "node:readline";
const rl = createInterface({ input: process.stdin, crlfDelay: Infinity });
const lines = rl[Symbol.asyncIterator]();
const req = JSON.parse((await lines.next()).value);
process.stdout.write(JSON.stringify({ record: { clientId: req.registration.clientId, subject: "wrong-account", status: "connected", credentials: { refreshToken: "r" } } }) + "\n");
const ack = (await lines.next()).value;
rl.close();
process.exit(ack === "rejected" ? 2 : 0);
`
	cfgBadID, storeDir := writeSyntheticFixture(t, service, badIDHelper)
	cfgBadID.Authorize = func(context.Context, string) error { return nil }
	if _, err := cfgBadID.Action(t.Context(), "enroll"); !errors.Is(err, ErrRotationStorage) || !errors.Is(err, ErrRevokedAfterStorageFailure) {
		t.Fatalf("expected identity mismatch rejection and revocation, got %v", err)
	}
	if _, err := os.Lstat(filepath.Join(storeDir, "session.json")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("mismatched identity record was persisted: %v", err)
	}
}

func TestActionEndToEndWithPinnedDevKit(t *testing.T) {
	devkitDist := os.Getenv("BASECAMP_SIWC_DEVKIT_DIST")
	if devkitDist == "" {
		t.Skip("set BASECAMP_SIWC_DEVKIT_DIST to run end-to-end pinned DevKit synthetic OAuth test")
	}
	devkitDist, err := filepath.Abs(devkitDist)
	if err != nil {
		t.Fatal(err)
	}
	node, err := exec.LookPath("node")
	if err != nil {
		t.Skip("node is required")
	}
	node, err = filepath.EvalSymlinks(node)
	if err != nil {
		t.Fatal(err)
	}
	repoSessionHelper, err := filepath.Abs(filepath.Join("..", "..", "scripts", "siwc-session.mjs"))
	if err != nil {
		t.Fatal(err)
	}

	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	signJWT := func(claims map[string]any) string {
		hdr := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"RS256","kid":"go-fixture"}`))
		raw, _ := json.Marshal(claims)
		body := hdr + "." + base64.RawURLEncoding.EncodeToString(raw)
		sum := sha256.Sum256([]byte(body))
		sig, signErr := rsa.SignPKCS1v15(rand.Reader, rsaKey, crypto.SHA256, sum[:])
		if signErr != nil {
			t.Fatal(signErr)
		}
		return body + "." + base64.RawURLEncoding.EncodeToString(sig)
	}

	var (
		mu             sync.Mutex
		lastChallenge  string
		lastNonce      string
		lastRedirect   string
		activeRefresh  = map[string]bool{}
		refreshCounter int
		revoked        []string
	)
	const (
		hostID   = "urn:uuid:21eeaf0c-46af-408c-9771-d43bd804fe2c"
		clientID = "oaiapp_go_devkit_fixture"
		subject  = "acct-go-devkit"
	)

	provider := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/.well-known/openid-configuration":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"issuer":                 "https://auth.openai.com",
				"authorization_endpoint": "https://auth.openai.com/api/accounts/authorize",
				"token_endpoint":         "https://auth.openai.com/api/accounts/oauth/token",
				"jwks_uri":               "https://auth.openai.com/.well-known/jwks.json",
				"revocation_endpoint":    "https://auth.openai.com/api/accounts/oauth/revoke",
			})
		case "/.well-known/jwks.json":
			eBytes := big.NewInt(int64(rsaKey.PublicKey.E)).Bytes()
			_ = json.NewEncoder(w).Encode(map[string]any{
				"keys": []map[string]any{{
					"kty": "RSA", "alg": "RS256", "kid": "go-fixture", "use": "sig",
					"n": base64.RawURLEncoding.EncodeToString(rsaKey.PublicKey.N.Bytes()),
					"e": base64.RawURLEncoding.EncodeToString(eBytes),
				}},
			})
		case "/api/accounts/oauth/token":
			if err := r.ParseForm(); err != nil {
				http.Error(w, "bad form", http.StatusBadRequest)
				return
			}
			mu.Lock()
			defer mu.Unlock()
			now := time.Now().Unix()
			switch r.Form.Get("grant_type") {
			case "authorization_code":
				sum := sha256.Sum256([]byte(r.Form.Get("code_verifier")))
				if r.Form.Get("client_id") != clientID ||
					r.Form.Get("code") != "go-synthetic-code" ||
					r.Form.Get("redirect_uri") != lastRedirect ||
					base64.RawURLEncoding.EncodeToString(sum[:]) != lastChallenge {
					http.Error(w, `{"error":"invalid_grant"}`, http.StatusBadRequest)
					return
				}
				rt := fmt.Sprintf("rt-init-%d", len(revoked)+1)
				activeRefresh[rt] = true
				idTok := signJWT(map[string]any{
					"iss": "https://auth.openai.com", "aud": clientID, "sub": subject,
					"iat": now, "exp": now + 3600, "nonce": lastNonce,
				})
				_ = json.NewEncoder(w).Encode(map[string]any{
					"id_token": idTok, "access_token": "at-init", "refresh_token": rt,
					"token_type": "Bearer", "expires_in": 3600,
					"scope": "openid offline_access resource.invoke chatgpt.tokens.use.direct",
				})
			case "refresh_token":
				sent := r.Form.Get("refresh_token")
				if !activeRefresh[sent] {
					http.Error(w, `{"error":"refresh_token_reused"}`, http.StatusBadRequest)
					return
				}
				delete(activeRefresh, sent)
				refreshCounter++
				rt := fmt.Sprintf("rt-rot-%d", refreshCounter)
				at := fmt.Sprintf("at-rot-%d", refreshCounter)
				activeRefresh[rt] = true
				idTok := signJWT(map[string]any{
					"iss": "https://auth.openai.com", "aud": clientID, "sub": subject,
					"iat": now, "exp": now + 3600,
				})
				_ = json.NewEncoder(w).Encode(map[string]any{
					"id_token": idTok, "access_token": at, "refresh_token": rt,
					"token_type": "Bearer", "expires_in": 3600,
					"scope": "openid offline_access resource.invoke chatgpt.tokens.use.direct",
				})
			default:
				http.Error(w, `{"error":"unsupported_grant_type"}`, http.StatusBadRequest)
			}
		case "/api/accounts/oauth/revoke":
			_ = r.ParseForm()
			mu.Lock()
			tok := r.Form.Get("token")
			delete(activeRefresh, tok)
			revoked = append(revoked, tok)
			mu.Unlock()
			w.WriteHeader(http.StatusOK)
		case "/v1/models":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"models": []map[string]any{{"slug": "gpt-6.1-sol", "display_name": "Sol", "visibility": "list"}},
			})
		default:
			http.NotFound(w, r)
		}
	}))
	defer provider.Close()

	service := evalTempServiceDir(t)
	// Test-only harness importing the real scripts/siwc-session.mjs and pinned DevKit,
	// routing OAuth/models fetch calls to our local synthetic Go provider.
	harness := fmt.Sprintf(`
import { join } from "node:path";
import { createInterface } from "node:readline";
import { pathToFileURL } from "node:url";
import { useSession } from %q;

const providerBase = %q;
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
      process.stdout.write(JSON.stringify(message) + "\n", (err) => err ? reject(err) : resolve());
    });
    if (message.authorizeUrl && (await lines.next()).value !== "opened") {
      throw new Error("host rejected browser authorization handoff");
    }
    if (message.record && (await lines.next()).value !== "stored") {
      throw new Error("credential store rejected the record");
    }
  }, AbortSignal.timeout(15_000));
} catch (error) {
  process.exitCode = typeof error?.code === "number" ? error.code : 1;
} finally {
  rl.close();
  process.stdin.pause();
}
`, "file://"+repoSessionHelper, provider.URL)

	helperPath := filepath.Join(service, "devkit-harness.mjs")
	if err := os.WriteFile(helperPath, []byte(harness), 0o600); err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256([]byte(harness))
	regPath := filepath.Join(service, "registration.json")
	if err := os.WriteFile(regPath, []byte(fmt.Sprintf(`{"hostId":%q,"clientId":%q,"subject":%q}`, hostID, clientID, subject)), 0o600); err != nil {
		t.Fatal(err)
	}
	storeDir := filepath.Join(service, "siwc")
	browserClient := &http.Client{Timeout: 5 * time.Second}

	completeBrowserAuth := func(_ context.Context, rawURL string) error {
		u, err := url.Parse(rawURL)
		if err != nil {
			return err
		}
		q := u.Query()
		mu.Lock()
		lastChallenge = q.Get("code_challenge")
		lastNonce = q.Get("nonce")
		lastRedirect = q.Get("redirect_uri")
		mu.Unlock()
		cbBase := q.Get("redirect_uri")
		state := q.Get("state")

		go func() {
			// Negative callback checks against live DevKit loopback listener:
			badStateResp, err := browserClient.Get(cbBase + "?code=go-synthetic-code&state=wrong-state")
			if err != nil || badStateResp.StatusCode != http.StatusBadRequest {
				t.Errorf("wrong state callback: resp=%v err=%v", badStateResp, err)
			}
			if badStateResp != nil {
				badStateResp.Body.Close()
			}
			// Valid callback completes sign-in:
			okResp, err := browserClient.Get(cbBase + "?code=go-synthetic-code&state=" + url.QueryEscape(state))
			if err != nil || okResp.StatusCode != http.StatusOK {
				t.Errorf("valid callback: resp=%v err=%v", okResp, err)
			}
			if okResp != nil {
				okResp.Body.Close()
			}
		}()
		return nil
	}

	cfg := Config{
		Node:         node,
		Helper:       helperPath,
		HelperSHA256: hex.EncodeToString(sum[:]),
		DevKit:       devkitDist,
		Registration: regPath,
		StoreDir:     storeDir,
		Authorize:    completeBrowserAuth,
	}

	ctx := t.Context()
	// 1. Enroll via real pinned DevKit + cross-context browser callback.
	if _, err := cfg.Action(ctx, "enroll"); err != nil {
		t.Fatalf("pinned DevKit enroll failed: %v", err)
	}

	// 2. Access reuses persisted file-backed session.
	cfgNoBrowser := cfg
	cfgNoBrowser.Authorize = nil
	tok, err := cfgNoBrowser.Action(ctx, "access")
	if err != nil || tok != "at-init" {
		t.Fatalf("pinned DevKit access: tok=%q err=%v", tok, err)
	}

	// 3. Expire token and run 3 concurrent access calls -> serialized single refresh rotation!
	sessionPath := filepath.Join(storeDir, "session.json")
	raw, err := os.ReadFile(sessionPath)
	if err != nil {
		t.Fatal(err)
	}
	var rec map[string]any
	if err := json.Unmarshal(raw, &rec); err != nil {
		t.Fatal(err)
	}
	rec["credentials"].(map[string]any)["expiresAt"] = float64(1)
	updated, _ := json.Marshal(rec)
	if err := os.WriteFile(sessionPath, updated, 0o600); err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	gotTokens := make([]string, 3)
	gotErrs := make([]error, 3)
	for i := range gotTokens {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			gotTokens[idx], gotErrs[idx] = cfgNoBrowser.Action(ctx, "access")
		}(i)
	}
	wg.Wait()
	for i := range gotTokens {
		if gotErrs[i] != nil || gotTokens[i] != "at-rot-1" {
			t.Fatalf("concurrent pinned DevKit caller %d: tok=%q err=%v", i, gotTokens[i], gotErrs[i])
		}
	}
	mu.Lock()
	if refreshCounter != 1 {
		mu.Unlock()
		t.Fatalf("expected exactly 1 refresh across concurrent callers, got %d", refreshCounter)
	}
	mu.Unlock()

	// 4. Persistence failure during rotation -> DevKit revokes rotated token, Go purges session.json!
	raw, _ = os.ReadFile(sessionPath)
	_ = json.Unmarshal(raw, &rec)
	rec["credentials"].(map[string]any)["expiresAt"] = float64(1)
	updated, _ = json.Marshal(rec)
	_ = os.WriteFile(sessionPath, updated, 0o600)
	failCfg := cfgNoBrowser
	failCfg.hooks = &storeHooks{
		beforeWrite: func(call int, _ []byte) error {
			if call == 2 {
				return errors.New("simulated storage failure on verified successor")
			}
			return nil
		},
	}
	if tok, err := failCfg.Action(ctx, "access"); tok != "" || !errors.Is(err, ErrRotationStorage) || !errors.Is(err, ErrRevokedAfterStorageFailure) {
		t.Fatalf("expected ErrRotationStorage+ErrRevokedAfterStorageFailure, got tok=%q err=%v", tok, err)
	}
	if _, statErr := os.Lstat(sessionPath); !errors.Is(statErr, os.ErrNotExist) {
		t.Fatalf("session.json remained after rejected rotation: %v", statErr)
	}
	if _, err := cfgNoBrowser.Action(ctx, "access"); !errors.Is(err, ErrSessionMissing) {
		t.Fatalf("access after rejected rotation did not fail closed: %v", err)
	}

	// 5. Re-enroll and explicitly revoke.
	if _, err := cfg.Action(ctx, "enroll"); err != nil {
		t.Fatalf("pinned DevKit re-enroll failed: %v", err)
	}
	if _, err := cfgNoBrowser.Action(ctx, "revoke"); err != nil {
		t.Fatalf("pinned DevKit revoke failed: %v", err)
	}
	mu.Lock()
	revCount := len(revoked)
	mu.Unlock()
	if revCount != 2 {
		t.Fatalf("expected 2 provider revocations (rejected rotation + explicit revoke), got %d", revCount)
	}
}
