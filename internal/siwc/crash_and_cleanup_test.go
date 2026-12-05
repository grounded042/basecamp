package siwc

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

// TestSubprocessCrashRecoveryMatrix establishes cross-process crash safety and
// fresh-process recovery using actual OS subprocesses and SIGKILL termination
// (not merely in-process simulations), with zero reliance on in-memory quarantine.
func TestSubprocessCrashRecoveryMatrix(t *testing.T) {
	if os.Getenv("BASECAMP_SIWC_CRASH_HELPER") == "1" {
		runCrashTestHelper()
		return
	}

	const (
		hostID   = "urn:uuid:21eeaf0c-46af-408c-9771-d43bd804fe2c"
		clientID = "oaiapp_crash_matrix_fixture"
		subject  = "acct-crash-matrix"
	)

	setupEnrolled := func(t *testing.T) (*syntheticProvider, string, string, string) {
		t.Helper()
		service := evalTempServiceDir(t)
		storeDir := filepath.Join(service, "siwc")
		regPath := filepath.Join(service, "registration.json")
		if err := os.WriteFile(regPath, []byte(fmt.Sprintf(`{"hostId":%q,"clientId":%q,"subject":%q}`, hostID, clientID, subject)), 0o600); err != nil {
			t.Fatal(err)
		}
		sp := newSyntheticProvider(t, clientID, subject)
		cfg := Config{
			Registration: regPath,
			StoreDir:     storeDir,
			Authorize:    sp.browserCallback(t, false),
			client:       sp.newClient(nil),
		}
		if _, err := cfg.Action(t.Context(), "enroll"); err != nil {
			t.Fatalf("initial enroll failed: %v", err)
		}
		sessionPath := filepath.Join(storeDir, "session.json")
		expireSessionFile(t, sessionPath)
		return sp, regPath, storeDir, sessionPath
	}

	runHelper := func(t *testing.T, providerURL, regPath, storeDir, action, pauseMode string) (*exec.Cmd, *bufio.Reader, *bytes.Buffer) {
		t.Helper()
		cmd := exec.Command(os.Args[0], "-test.run=^TestSubprocessCrashRecoveryMatrix$")
		cmd.Env = append(os.Environ(),
			"BASECAMP_SIWC_CRASH_HELPER=1",
			"BASECAMP_TEST_PROVIDER_URL="+providerURL,
			"BASECAMP_TEST_REG_PATH="+regPath,
			"BASECAMP_TEST_STORE_DIR="+storeDir,
			"BASECAMP_TEST_ACTION="+action,
			"BASECAMP_TEST_PAUSE_MODE="+pauseMode,
		)
		stdout, err := cmd.StdoutPipe()
		if err != nil {
			t.Fatal(err)
		}
		var stderr bytes.Buffer
		cmd.Stderr = &stderr
		if err := cmd.Start(); err != nil {
			t.Fatalf("start crash helper: %v", err)
		}
		return cmd, bufio.NewReader(stdout), &stderr
	}

	runFreshSubprocess := func(t *testing.T, providerURL, regPath, storeDir, action, pauseMode string) (int, string, string) {
		t.Helper()
		cmd := exec.Command(os.Args[0], "-test.run=^TestSubprocessCrashRecoveryMatrix$")
		cmd.Env = append(os.Environ(),
			"BASECAMP_SIWC_CRASH_HELPER=1",
			"BASECAMP_TEST_PROVIDER_URL="+providerURL,
			"BASECAMP_TEST_REG_PATH="+regPath,
			"BASECAMP_TEST_STORE_DIR="+storeDir,
			"BASECAMP_TEST_ACTION="+action,
			"BASECAMP_TEST_PAUSE_MODE="+pauseMode,
		)
		var outBuf, errBuf bytes.Buffer
		cmd.Stdout = &outBuf
		cmd.Stderr = &errBuf
		err := cmd.Run()
		code := 0
		if err != nil {
			var exitErr *exec.ExitError
			if errors.As(err, &exitErr) {
				code = exitErr.ExitCode()
			} else {
				t.Fatalf("run fresh subprocess: %v", err)
			}
		}
		return code, outBuf.String(), errBuf.String()
	}

	waitForMarker := func(t *testing.T, r *bufio.Reader, want string, stderr *bytes.Buffer) {
		t.Helper()
		ch := make(chan string, 1)
		go func() {
			for {
				line, err := r.ReadString('\n')
				if err != nil {
					ch <- ""
					return
				}
				trimmed := strings.TrimSpace(line)
				if trimmed == want {
					ch <- trimmed
					return
				}
			}
		}()
		select {
		case got := <-ch:
			if got != want {
				t.Fatalf("helper exited before %q; stderr=%s", want, stderr.String())
			}
		case <-time.After(10 * time.Second):
			t.Fatalf("timed out waiting for helper marker %q; stderr=%s", want, stderr.String())
		}
	}

	t.Run("kill_after_intent_before_dispatch", func(t *testing.T) {
		sp, regPath, storeDir, sessionPath := setupEnrolled(t)
		cmd, stdout, stderr := runHelper(t, sp.server.URL, regPath, storeDir, "access", "before-dispatch")
		waitForMarker(t, stdout, "MARKER:BEFORE_DISPATCH", stderr)

		// Verify refresh_in_progress is already durable and tokenless on disk,
		// and ZERO refresh requests reached the provider.
		raw, err := os.ReadFile(sessionPath)
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(string(raw), `"status":"refresh_in_progress"`) || strings.Contains(string(raw), "secret-") {
			t.Fatalf("expected tokenless refresh_in_progress before dispatch, got: %s", raw)
		}
		sp.mu.Lock()
		if sp.refreshCount != 0 {
			sp.mu.Unlock()
			t.Fatalf("refresh dispatched before intent pause: refreshes=%d", sp.refreshCount)
		}
		sp.mu.Unlock()

		// Terminate child with SIGKILL before HTTP dispatch.
		if err := cmd.Process.Kill(); err != nil {
			t.Fatalf("SIGKILL child: %v", err)
		}
		_ = cmd.Wait()

		// Fresh OS subprocess MUST refuse reuse, make zero provider calls, and
		// transition to reauth_required (reason=refresh_interrupted, revocation_confirmed=false).
		code, out, errOut := runFreshSubprocess(t, sp.server.URL, regPath, storeDir, "access", "")
		if code == 0 || !strings.Contains(out, "ERR:renewal_failed") {
			t.Fatalf("fresh process access after kill-before-dispatch: code=%d out=%q err=%q", code, out, errOut)
		}
		sp.mu.Lock()
		if sp.refreshCount != 0 || sp.modelsCount != 0 {
			sp.mu.Unlock()
			t.Fatalf("fresh process contacted provider after interrupted refresh: refreshes=%d models=%d", sp.refreshCount, sp.modelsCount)
		}
		sp.mu.Unlock()
		raw, err = os.ReadFile(sessionPath)
		if err != nil {
			t.Fatal(err)
		}
		inv, revConf, reason := inspectInvalidatedRecord(raw)
		if !inv || revConf || reason != reasonRefreshInterrupted || strings.Contains(string(raw), "secret-") {
			t.Fatalf("expected tokenless refresh_interrupted reauth_required, got inv=%v revConf=%v reason=%q raw=%s", inv, revConf, reason, raw)
		}
		// Fresh subprocess enroll MUST be refused until revoke clears unconfirmed state.
		code, _, _ = runFreshSubprocess(t, sp.server.URL, regPath, storeDir, "enroll-noop", "")
		if code == 0 {
			t.Fatal("fresh process enroll silently overwrote unconfirmed interrupted refresh")
		}
		// Fresh subprocess revoke clears local state with unconfirmed warning.
		code, out, _ = runFreshSubprocess(t, sp.server.URL, regPath, storeDir, "revoke", "")
		if code == 0 || !strings.Contains(out, "ERR:") {
			t.Fatalf("expected unconfirmed warning on revoke: code=%d out=%q", code, out)
		}
		if _, err := os.Lstat(sessionPath); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("session.json remained after revoke: %v", err)
		}
	})

	t.Run("kill_after_provider_consumption_before_replacement_persistence", func(t *testing.T) {
		sp, regPath, storeDir, sessionPath := setupEnrolled(t)
		cmd, stdout, stderr := runHelper(t, sp.server.URL, regPath, storeDir, "access", "before-replacement-write")
		waitForMarker(t, stdout, "MARKER:BEFORE_REPLACEMENT_WRITE", stderr)

		// Provider HAS consumed the refresh token, but replacement is not yet on disk.
		sp.mu.Lock()
		if sp.refreshCount != 1 {
			sp.mu.Unlock()
			t.Fatalf("expected 1 consumed refresh on provider, got %d", sp.refreshCount)
		}
		sp.mu.Unlock()
		raw, err := os.ReadFile(sessionPath)
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(string(raw), `"status":"refresh_in_progress"`) || strings.Contains(string(raw), "secret-") {
			t.Fatalf("expected tokenless refresh_in_progress on disk, got: %s", raw)
		}

		if err := cmd.Process.Kill(); err != nil {
			t.Fatalf("SIGKILL child: %v", err)
		}
		_ = cmd.Wait()

		// Fresh OS subprocess MUST require reauthorization and MUST NOT retry the consumed refresh token.
		code, out, errOut := runFreshSubprocess(t, sp.server.URL, regPath, storeDir, "access", "")
		if code == 0 || !strings.Contains(out, "ERR:renewal_failed") {
			t.Fatalf("fresh process access after kill-before-replacement: code=%d out=%q err=%q", code, out, errOut)
		}
		sp.mu.Lock()
		if sp.refreshCount != 1 || sp.modelsCount != 0 {
			sp.mu.Unlock()
			t.Fatalf("fresh process retried consumed refresh token: refreshes=%d models=%d", sp.refreshCount, sp.modelsCount)
		}
		sp.mu.Unlock()
		raw, err = os.ReadFile(sessionPath)
		if err != nil {
			t.Fatal(err)
		}
		inv, revConf, reason := inspectInvalidatedRecord(raw)
		if !inv || revConf || reason != reasonRefreshInterrupted || strings.Contains(string(raw), "secret-") {
			t.Fatalf("expected reauth_required(refresh_interrupted), got inv=%v revConf=%v reason=%q raw=%s", inv, revConf, reason, raw)
		}
	})

	t.Run("kill_after_no_id_token_checkpoint_then_fresh_process_recovers", func(t *testing.T) {
		sp, regPath, storeDir, sessionPath := setupEnrolled(t)
		sp.mu.Lock()
		sp.refreshMode = "no-id-token"
		jwksBefore := sp.jwksCalls
		sp.mu.Unlock()

		cmd, stdout, stderr := runHelper(t, sp.server.URL, regPath, storeDir, "access", "before-connected-write")
		waitForMarker(t, stdout, "MARKER:BEFORE_CONNECTED_WRITE", stderr)

		// Verify replacement_pending_verification was durably checkpointed even without an ID token.
		raw, err := os.ReadFile(sessionPath)
		if err != nil {
			t.Fatal(err)
		}
		var cpRec SessionRecord
		if err := json.Unmarshal(raw, &cpRec); err != nil {
			t.Fatalf("unmarshal checkpoint: %v %s", err, raw)
		}
		if cpRec.Status != StatusReplacementPendingVerification || cpRec.Credentials != nil ||
			cpRec.PendingRefresh == nil || cpRec.PendingRefresh.IDToken != "" ||
			cpRec.PendingRefresh.Credentials.RefreshToken != "secret-refresh-rot-1" {
			t.Fatalf("unexpected no-id-token checkpoint on disk: %+v", cpRec)
		}

		// SIGKILL the process before it can write StatusConnected.
		if err := cmd.Process.Kill(); err != nil {
			t.Fatalf("SIGKILL child: %v", err)
		}
		_ = cmd.Wait()

		// Fresh OS subprocess recovers cleanly from replacement_pending_verification
		// without re-sending any refresh token and without calling JWKS.
		code, out, errOut := runFreshSubprocess(t, sp.server.URL, regPath, storeDir, "access", "")
		if code != 0 || !strings.Contains(out, "TOKEN:secret-access-rot-1") {
			t.Fatalf("fresh process recovery from no-id-token checkpoint failed: code=%d out=%q err=%q", code, out, errOut)
		}
		sp.mu.Lock()
		if sp.refreshCount != 1 || sp.jwksCalls != jwksBefore || sp.modelsCount != 1 {
			sp.mu.Unlock()
			t.Fatalf("unexpected provider calls during no-id-token recovery: refreshes=%d jwks=%d(want %d) models=%d", sp.refreshCount, sp.jwksCalls, jwksBefore, sp.modelsCount)
		}
		sp.mu.Unlock()
		raw, err = os.ReadFile(sessionPath)
		if err != nil {
			t.Fatal(err)
		}
		var finalRec SessionRecord
		if err := json.Unmarshal(raw, &finalRec); err != nil ||
			finalRec.Status != StatusConnected || finalRec.PendingRefresh != nil ||
			finalRec.Credentials == nil || finalRec.Credentials.RefreshToken != "secret-refresh-rot-1" {
			t.Fatalf("expected promoted connected record on disk, got err=%v rec=%+v", err, finalRec)
		}
	})

	t.Run("fresh_process_recovers_id_token_checkpoint_after_jwks_outage", func(t *testing.T) {
		sp, regPath, storeDir, sessionPath := setupEnrolled(t)
		sp.mu.Lock()
		sp.jwksMode = "503"
		sp.mu.Unlock()

		// Child 1 persists refresh_in_progress -> replacement_pending_verification, then fails on JWKS 503.
		code, out, errOut := runFreshSubprocess(t, sp.server.URL, regPath, storeDir, "access", "")
		if code == 0 || !strings.Contains(out, "ERR:renewal_failed") {
			t.Fatalf("child 1 expected ErrRenewalFailed during JWKS 503: code=%d out=%q err=%q", code, out, errOut)
		}
		raw, err := os.ReadFile(sessionPath)
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(string(raw), `"status":"replacement_pending_verification"`) || !strings.Contains(string(raw), `"pendingRefresh"`) {
			t.Fatalf("expected replacement_pending_verification after JWKS 503, got: %s", raw)
		}

		// Restore JWKS and spawn a brand new OS subprocess.
		sp.mu.Lock()
		sp.jwksMode = "rotated"
		sp.mu.Unlock()
		code, out, errOut = runFreshSubprocess(t, sp.server.URL, regPath, storeDir, "access", "")
		if code != 0 || !strings.Contains(out, "TOKEN:secret-access-rot-1") {
			t.Fatalf("fresh process recovery from JWKS outage checkpoint failed: code=%d out=%q err=%q", code, out, errOut)
		}
		sp.mu.Lock()
		if sp.refreshCount != 1 {
			sp.mu.Unlock()
			t.Fatalf("fresh process re-sent refresh token during checkpoint recovery: refreshes=%d", sp.refreshCount)
		}
		sp.mu.Unlock()
	})

	t.Run("simultaneous_persistence_invalidation_removal_failure_fresh_process_no_quarantine", func(t *testing.T) {
		for _, revokeOK := range []bool{false, true} {
			t.Run(fmt.Sprintf("revokeOK=%v", revokeOK), func(t *testing.T) {
				sp, regPath, storeDir, sessionPath := setupEnrolled(t)
				sp.mu.Lock()
				if !revokeOK {
					sp.revokeMode = "500-always"
				}
				sp.mu.Unlock()

				// Child 1 persists refresh_in_progress, provider consumes RT1 and returns RT2,
				// then replacement write, reauth_required write, and remove() ALL fail simultaneously.
				code, out, errOut := runFreshSubprocess(t, sp.server.URL, regPath, storeDir, "access", "fail-all-after-intent")
				wantRevMarker := "ERR:revocation_unconfirmed"
				if revokeOK {
					wantRevMarker = "ERR:revocation_confirmed"
				}
				if code == 0 || !strings.Contains(out, "ERR:rotation_storage") || !strings.Contains(out, wantRevMarker) {
					t.Fatalf("child 1 expected rotation_storage+%s: code=%d out=%q err=%q", wantRevMarker, code, out, errOut)
				}

				// Verify session.json on disk is STILL tokenless refresh_in_progress.
				raw, err := os.ReadFile(sessionPath)
				if err != nil {
					t.Fatal(err)
				}
				if !strings.Contains(string(raw), `"status":"refresh_in_progress"`) || strings.Contains(string(raw), "secret-") {
					t.Fatalf("expected tokenless refresh_in_progress on disk after simultaneous failures, got: %s", raw)
				}

				// Child 2 is a completely fresh OS process with empty memory and a healthy filesystem.
				// Without any in-memory quarantine, it MUST fail closed and never contact the provider.
				sp.mu.Lock()
				refreshesBefore := sp.refreshCount
				modelsBefore := sp.modelsCount
				sp.mu.Unlock()
				code, out, errOut = runFreshSubprocess(t, sp.server.URL, regPath, storeDir, "access", "")
				if code == 0 || !strings.Contains(out, "ERR:renewal_failed") {
					t.Fatalf("fresh process access after simultaneous failure: code=%d out=%q err=%q", code, out, errOut)
				}
				sp.mu.Lock()
				if sp.refreshCount != refreshesBefore || sp.modelsCount != modelsBefore {
					sp.mu.Unlock()
					t.Fatalf("fresh process contacted provider after simultaneous failure: refreshes=%d(want %d) models=%d(want %d)",
						sp.refreshCount, refreshesBefore, sp.modelsCount, modelsBefore)
				}
				sp.mu.Unlock()

				// Child 3 fresh enroll must be refused until explicit revoke clears local state.
				code, _, _ = runFreshSubprocess(t, sp.server.URL, regPath, storeDir, "enroll-noop", "")
				if code == 0 {
					t.Fatal("fresh process enroll allowed overwriting unconfirmed interrupted refresh")
				}
				// Child 4 fresh revoke clears local state with unconfirmed warning.
				code, out, _ = runFreshSubprocess(t, sp.server.URL, regPath, storeDir, "revoke", "")
				if code == 0 || !strings.Contains(out, "ERR:") {
					t.Fatalf("fresh process revoke expected unconfirmed warning: code=%d out=%q", code, out)
				}
				if _, err := os.Lstat(sessionPath); !errors.Is(err, os.ErrNotExist) {
					t.Fatalf("session.json remained after fresh process revoke: %v", err)
				}
			})
		}
	})
}

func runCrashTestHelper() {
	providerURL, err := url.Parse(os.Getenv("BASECAMP_TEST_PROVIDER_URL"))
	if err != nil {
		fmt.Fprintf(os.Stderr, "bad provider url: %v\n", err)
		os.Exit(2)
	}
	regPath := os.Getenv("BASECAMP_TEST_REG_PATH")
	storeDir := os.Getenv("BASECAMP_TEST_STORE_DIR")
	action := os.Getenv("BASECAMP_TEST_ACTION")
	pauseMode := os.Getenv("BASECAMP_TEST_PAUSE_MODE")

	base := newProtocolHTTPClient(15 * time.Second)
	baseTransport := base.Transport
	base.Transport = roundTripperFunc(func(req *http.Request) (*http.Response, error) {
		if pauseMode == "before-dispatch" && req.Method == http.MethodPost && req.URL.Path == "/api/accounts/oauth/token" {
			fmt.Println("MARKER:BEFORE_DISPATCH")
			select {} // wait for SIGKILL from parent
		}
		cloned := req.Clone(req.Context())
		if cloned.URL.Scheme == "https" && (cloned.URL.Host == "auth.openai.com" || cloned.URL.Host == "api.openai.com") {
			cloned.URL.Scheme = "http"
			cloned.URL.Host = providerURL.Host
			cloned.Host = providerURL.Host
		}
		return baseTransport.RoundTrip(cloned)
	})

	client := &Client{
		issuer:        DefaultIssuer,
		resource:      DefaultResource,
		httpClient:    base,
		revokeBackoff: 5 * time.Millisecond,
	}

	var hooks *storeHooks
	switch pauseMode {
	case "before-replacement-write":
		hooks = &storeHooks{
			beforeWrite: func(call int, _ []byte) error {
				if call == 2 {
					fmt.Println("MARKER:BEFORE_REPLACEMENT_WRITE")
					select {} // wait for SIGKILL from parent
				}
				return nil
			},
		}
	case "before-connected-write":
		hooks = &storeHooks{
			beforeWrite: func(call int, _ []byte) error {
				if call == 3 {
					fmt.Println("MARKER:BEFORE_CONNECTED_WRITE")
					select {} // wait for SIGKILL from parent
				}
				return nil
			},
		}
	case "fail-all-after-intent":
		hooks = &storeHooks{
			beforeWrite: func(call int, _ []byte) error {
				if call >= 2 {
					return errors.New("simulated EROFS write")
				}
				return nil
			},
			beforeRemove: func() error {
				return errors.New("simulated EROFS remove")
			},
		}
	}

	cfg := Config{
		Registration: regPath,
		StoreDir:     storeDir,
		client:       client,
		hooks:        hooks,
	}
	if action == "enroll-noop" {
		action = "enroll"
		cfg.Authorize = func(context.Context, string) error {
			return errors.New("browser should not have been opened")
		}
	}

	tok, actErr := cfg.Action(context.Background(), action)
	if actErr != nil {
		if errors.Is(actErr, ErrRenewalFailed) {
			fmt.Println("ERR:renewal_failed")
		}
		if errors.Is(actErr, ErrRotationStorage) {
			fmt.Println("ERR:rotation_storage")
		}
		if errors.Is(actErr, ErrRevocationConfirmed) {
			fmt.Println("ERR:revocation_confirmed")
		}
		if errors.Is(actErr, ErrRevocationUnconfirmed) {
			fmt.Println("ERR:revocation_unconfirmed")
		}
		fmt.Printf("ERR:%v\n", actErr)
		os.Exit(1)
	}
	fmt.Printf("TOKEN:%s\n", tok)
	os.Exit(0)
}

// TestDurableRefreshTransactionsDeterministic verifies deterministic edge cases
// for durable refresh intent, lost responses, refresh without ID tokens, and
// promotion write failures.
func TestDurableRefreshTransactionsDeterministic(t *testing.T) {
	const (
		hostID   = "urn:uuid:21eeaf0c-46af-408c-9771-d43bd804fe2c"
		clientID = "oaiapp_durable_refresh_fixture"
		subject  = "acct-durable-refresh"
	)

	newFixture := func(t *testing.T) (*syntheticProvider, Config, string, string) {
		t.Helper()
		service := evalTempServiceDir(t)
		storeDir := filepath.Join(service, "siwc")
		regPath := filepath.Join(service, "registration.json")
		if err := os.WriteFile(regPath, []byte(fmt.Sprintf(`{"hostId":%q,"clientId":%q,"subject":%q}`, hostID, clientID, subject)), 0o600); err != nil {
			t.Fatal(err)
		}
		sp := newSyntheticProvider(t, clientID, subject)
		cfg := Config{
			Registration: regPath,
			StoreDir:     storeDir,
			Authorize:    sp.browserCallback(t, false),
			client:       sp.newClient(nil),
		}
		if _, err := cfg.Action(t.Context(), "enroll"); err != nil {
			t.Fatalf("enroll failed: %v", err)
		}
		cfg.Authorize = nil
		sessionPath := filepath.Join(storeDir, "session.json")
		expireSessionFile(t, sessionPath)
		return sp, cfg, storeDir, sessionPath
	}

	t.Run("failure_to_persist_refresh_intent_before_dispatch", func(t *testing.T) {
		sp, cfg, _, sessionPath := newFixture(t)
		failIntent := cfg
		failIntent.hooks = &storeHooks{
			beforeWrite: func(call int, data []byte) error {
				if call == 1 {
					if !strings.Contains(string(data), `"status":"refresh_in_progress"`) {
						t.Errorf("first write during refresh was not refresh_in_progress: %s", data)
					}
					return errors.New("simulated EIO before dispatch")
				}
				return nil
			},
		}
		tok, err := failIntent.Action(t.Context(), "access")
		if tok != "" || !errors.Is(err, ErrRotationStorage) || errors.Is(err, ErrRevokedAfterStorageFailure) || errors.Is(err, ErrRevocationFailed) {
			t.Fatalf("expected clean ErrRotationStorage without revocation, got tok=%q err=%v", tok, err)
		}
		sp.mu.Lock()
		if sp.refreshCount != 0 || len(sp.revokedTokens) != 0 {
			sp.mu.Unlock()
			t.Fatalf("provider contacted despite intent persistence failure: refreshes=%d revokes=%d", sp.refreshCount, len(sp.revokedTokens))
		}
		sp.mu.Unlock()

		// Original connected record is still intact and unconsumed; next call succeeds cleanly!
		raw, err := os.ReadFile(sessionPath)
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(string(raw), `"status":"connected"`) || !strings.Contains(string(raw), `"secret-refresh-init-1"`) {
			t.Fatalf("connected record corrupted after pre-dispatch write failure: %s", raw)
		}
		tok, err = cfg.Action(t.Context(), "access")
		if err != nil || tok != "secret-access-rot-1" {
			t.Fatalf("subsequent refresh after pre-dispatch failure did not succeed: tok=%q err=%v", tok, err)
		}
	})

	t.Run("lost_refresh_response_requires_reauthorization", func(t *testing.T) {
		sp, cfg, _, sessionPath := newFixture(t)
		sp.mu.Lock()
		sp.refreshMode = "lost-response"
		sp.mu.Unlock()

		tok, err := cfg.Action(t.Context(), "access")
		if tok != "" || !errors.Is(err, ErrRenewalFailed) {
			t.Fatalf("expected ErrRenewalFailed on lost refresh response, got tok=%q err=%v", tok, err)
		}
		sp.mu.Lock()
		if sp.refreshCount != 1 {
			sp.mu.Unlock()
			t.Fatalf("expected exactly 1 refresh dispatch, got %d", sp.refreshCount)
		}
		sp.refreshMode = ""
		sp.mu.Unlock()

		raw, err := os.ReadFile(sessionPath)
		if err != nil {
			t.Fatal(err)
		}
		inv, revConf, reason := inspectInvalidatedRecord(raw)
		if !inv || revConf || reason != reasonRefreshOutcomeUncertain || strings.Contains(string(raw), "secret-") {
			t.Fatalf("expected tokenless refresh_outcome_uncertain reauth_required, got inv=%v revConf=%v reason=%q raw=%s", inv, revConf, reason, raw)
		}

		// Subsequent access MUST NOT retry the consumed refresh token.
		tok, err = cfg.Action(t.Context(), "access")
		if tok != "" || !errors.Is(err, ErrRenewalFailed) {
			t.Fatalf("subsequent access after lost response: tok=%q err=%v", tok, err)
		}
		sp.mu.Lock()
		if sp.refreshCount != 1 {
			sp.mu.Unlock()
			t.Fatalf("blindly retried consumed refresh token after lost response: refreshes=%d", sp.refreshCount)
		}
		sp.mu.Unlock()
	})

	t.Run("refresh_without_id_token_checkpoints_all_states_and_preserves_identity_binding", func(t *testing.T) {
		sp, cfg, _, _ := newFixture(t)
		sp.mu.Lock()
		sp.refreshMode = "no-id-token"
		jwksBefore := sp.jwksCalls
		sp.mu.Unlock()

		var observedStates []string
		observeCfg := cfg
		observeCfg.hooks = &storeHooks{
			beforeWrite: func(_ int, data []byte) error {
				var r SessionRecord
				if err := json.Unmarshal(data, &r); err != nil {
					t.Errorf("invalid JSON written: %v", err)
				}
				observedStates = append(observedStates, r.Status)
				if r.Status == StatusRefreshInProgress && (r.Credentials != nil || r.PendingRefresh != nil) {
					t.Errorf("refresh_in_progress unexpectedly retained tokens: %s", data)
				}
				if r.Status == StatusReplacementPendingVerification {
					if r.Credentials != nil || r.PendingRefresh == nil || r.PendingRefresh.IDToken != "" || r.PendingRefresh.Credentials.RefreshToken == "" {
						t.Errorf("unexpected replacement_pending_verification payload without id_token: %s", data)
					}
				}
				return nil
			},
		}

		tok, err := observeCfg.Action(t.Context(), "access")
		if err != nil || tok != "secret-access-rot-1" {
			t.Fatalf("refresh without id_token failed: tok=%q err=%v", tok, err)
		}
		wantStates := []string{StatusRefreshInProgress, StatusReplacementPendingVerification, StatusConnected}
		if strings.Join(observedStates, ",") != strings.Join(wantStates, ",") {
			t.Fatalf("durable write sequence = %v, want %v", observedStates, wantStates)
		}
		sp.mu.Lock()
		if sp.jwksCalls != jwksBefore {
			sp.mu.Unlock()
			t.Fatalf("refresh without id_token unnecessarily called JWKS")
		}
		sp.mu.Unlock()
	})

	t.Run("refresh_with_empty_or_non_string_id_token_rejected_and_revoked", func(t *testing.T) {
		for _, mode := range []string{"empty-id-token", "numeric-id-token"} {
			for _, revokeOK := range []bool{true, false} {
				name := fmt.Sprintf("%s-revokeOK=%v", mode, revokeOK)
				t.Run(name, func(t *testing.T) {
					sp, cfg, _, sessionPath := newFixture(t)
					sp.mu.Lock()
					sp.refreshMode = mode
					if !revokeOK {
						sp.revokeMode = "500-always"
					}
					sp.mu.Unlock()

					tok, err := cfg.Action(t.Context(), "access")
					if tok != "" || !errors.Is(err, ErrRenewalFailed) {
						t.Fatalf("expected ErrRenewalFailed, got tok=%q err=%v", tok, err)
					}
					if revokeOK {
						if !errors.Is(err, ErrRevocationConfirmed) || errors.Is(err, ErrRevocationUnconfirmed) {
							t.Fatalf("expected ErrRevocationConfirmed, got %v", err)
						}
					} else {
						if !errors.Is(err, ErrRevocationUnconfirmed) || errors.Is(err, ErrRevocationConfirmed) {
							t.Fatalf("expected ErrRevocationUnconfirmed, got %v", err)
						}
					}
					raw, err := os.ReadFile(sessionPath)
					if err != nil {
						t.Fatal(err)
					}
					inv, revConf, reason := inspectInvalidatedRecord(raw)
					if !inv || revConf != revokeOK || strings.Contains(string(raw), "secret-") {
						t.Fatalf("unexpected marker: inv=%v revConf=%v(want %v) reason=%q raw=%s", inv, revConf, revokeOK, reason, raw)
					}
				})
			}
		}
	})

	t.Run("failure_to_persist_connected_promotion_preserves_unrevoked_checkpoint", func(t *testing.T) {
		sp, cfg, _, sessionPath := newFixture(t)
		failPromote := cfg
		failPromote.hooks = &storeHooks{
			beforeWrite: func(call int, _ []byte) error {
				if call == 3 {
					return errors.New("simulated transient ENOSPC on connected write")
				}
				return nil
			},
		}
		tok, err := failPromote.Action(t.Context(), "access")
		if tok != "" || !errors.Is(err, ErrRotationStorage) || errors.Is(err, ErrRevokedAfterStorageFailure) || errors.Is(err, ErrRevocationFailed) {
			t.Fatalf("expected ErrRotationStorage without revoking saved checkpoint, got tok=%q err=%v", tok, err)
		}
		sp.mu.Lock()
		if len(sp.revokedTokens) != 0 || sp.refreshCount != 1 {
			sp.mu.Unlock()
			t.Fatalf("checkpointed replacement should not have been revoked: revokes=%v refreshes=%d", sp.revokedTokens, sp.refreshCount)
		}
		sp.mu.Unlock()
		raw, err := os.ReadFile(sessionPath)
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(string(raw), `"status":"replacement_pending_verification"`) {
			t.Fatalf("checkpoint was not preserved on promotion write failure: %s", raw)
		}

		// Recovery succeeds without another refresh request.
		tok, err = cfg.Action(t.Context(), "access")
		if err != nil || tok != "secret-access-rot-1" {
			t.Fatalf("recovery from preserved checkpoint failed: tok=%q err=%v", tok, err)
		}
		sp.mu.Lock()
		if sp.refreshCount != 1 {
			sp.mu.Unlock()
			t.Fatalf("recovery re-sent refresh token: refreshes=%d", sp.refreshCount)
		}
		sp.mu.Unlock()
	})
}

// TestFailedEnrollmentCleanupConfirmedAndUnconfirmed verifies that whenever the
// token endpoint issues credentials during enrollment and any subsequent check,
// cancellation, or persistence step fails, bounded remote revocation is
// attempted and confirmed vs unconfirmed revocation is honestly distinguished.
func TestFailedEnrollmentCleanupConfirmedAndUnconfirmed(t *testing.T) {
	const (
		hostID   = "urn:uuid:21eeaf0c-46af-408c-9771-d43bd804fe2c"
		clientID = "oaiapp_enroll_cleanup_fixture"
		subject  = "acct-enroll-cleanup"
	)

	cases := []struct {
		name               string
		authMode           string
		jwksMode           string
		revokeMode         string
		cancelDuringJWKS   bool
		failPersistWrite   bool
		wantRevokeCalls    int
		wantConfirmed      bool
		wantUnconfirmed    bool
		wantReauthOnDisk   bool
		wantAllowReenroll  bool
		wantStorageFailure bool
	}{
		// Identity verification failures (confirmed & unconfirmed)
		{name: "bad_sig_confirmed", authMode: "bad-sig", wantRevokeCalls: 1, wantConfirmed: true, wantAllowReenroll: true},
		{name: "bad_sig_unconfirmed", authMode: "bad-sig", revokeMode: "500-always", wantRevokeCalls: 0, wantUnconfirmed: true, wantReauthOnDisk: true},
		{name: "wrong_nonce_confirmed", authMode: "wrong-nonce", wantRevokeCalls: 1, wantConfirmed: true, wantAllowReenroll: true},
		{name: "missing_id_token_confirmed", authMode: "missing-id-token", wantRevokeCalls: 1, wantConfirmed: true, wantAllowReenroll: true},
		{name: "jwks_outage_confirmed", jwksMode: "503", wantRevokeCalls: 1, wantConfirmed: true, wantAllowReenroll: true},
		{name: "jwks_outage_unconfirmed", jwksMode: "503", revokeMode: "400", wantRevokeCalls: 0, wantUnconfirmed: true, wantReauthOnDisk: true},

		// Account mismatch (confirmed & unconfirmed)
		{name: "account_mismatch_confirmed", authMode: "wrong-sub", wantRevokeCalls: 1, wantConfirmed: true, wantAllowReenroll: true},
		{name: "account_mismatch_unconfirmed", authMode: "wrong-sub", revokeMode: "500-always", wantRevokeCalls: 0, wantUnconfirmed: true, wantReauthOnDisk: true},

		// Malformed responses containing issued credentials
		{name: "malformed_missing_access_confirmed", authMode: "missing-access-token", wantRevokeCalls: 1, wantConfirmed: true, wantAllowReenroll: true},
		{name: "malformed_bad_token_type_confirmed", authMode: "bad-token-type", wantRevokeCalls: 1, wantConfirmed: true, wantAllowReenroll: true},
		{name: "malformed_bad_expires_in_unconfirmed", authMode: "bad-expires-in", revokeMode: "500-always", wantRevokeCalls: 0, wantUnconfirmed: true, wantReauthOnDisk: true},
		{name: "missing_required_scope_confirmed", authMode: "missing-scope", wantRevokeCalls: 1, wantConfirmed: true, wantAllowReenroll: true},
		{name: "missing_required_scope_unconfirmed", authMode: "missing-scope", revokeMode: "500-always", wantRevokeCalls: 0, wantUnconfirmed: true, wantReauthOnDisk: true},
		// Issued access token with no refresh token: cannot confirm remote revocation!
		{name: "missing_refresh_token_cannot_claim_revoked", authMode: "missing-refresh-token", wantRevokeCalls: 0, wantUnconfirmed: true, wantReauthOnDisk: true},
		// HTTP 200 non-JSON: cannot confirm remote revocation!
		{name: "invalid_json_200_cannot_claim_revoked", authMode: "invalid-json-200", wantRevokeCalls: 0, wantUnconfirmed: true, wantReauthOnDisk: true},

		// Cancellation after token exchange (must still run bounded remote revocation!)
		{name: "canceled_during_jwks_confirmed", cancelDuringJWKS: true, wantRevokeCalls: 1, wantConfirmed: true, wantAllowReenroll: true},
		{name: "canceled_during_jwks_unconfirmed", cancelDuringJWKS: true, revokeMode: "500-always", wantRevokeCalls: 0, wantUnconfirmed: true, wantReauthOnDisk: true},

		// Persistence failure after Authorize transfers ownership to actionEnroll
		{name: "persist_failure_confirmed", failPersistWrite: true, wantRevokeCalls: 1, wantConfirmed: true, wantStorageFailure: true, wantAllowReenroll: true},
		{name: "persist_failure_unconfirmed", failPersistWrite: true, revokeMode: "400", wantRevokeCalls: 0, wantUnconfirmed: true, wantReauthOnDisk: true, wantStorageFailure: true},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			service := evalTempServiceDir(t)
			storeDir := filepath.Join(service, "siwc")
			regPath := filepath.Join(service, "registration.json")
			if err := os.WriteFile(regPath, []byte(fmt.Sprintf(`{"hostId":%q,"clientId":%q,"subject":%q}`, hostID, clientID, subject)), 0o600); err != nil {
				t.Fatal(err)
			}

			sp := newSyntheticProvider(t, clientID, subject)
			sp.authMode = tc.authMode
			sp.jwksMode = tc.jwksMode
			sp.revokeMode = tc.revokeMode

			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			if tc.cancelDuringJWKS {
				sp.onJWKS = func() {
					cancel()
				}
			}

			var hooks *storeHooks
			if tc.failPersistWrite {
				hooks = &storeHooks{
					beforeWrite: func(call int, _ []byte) error {
						// Call 1 is the enrollmentProbe preflight; call 2 is the enrolled session.
						if call == 2 {
							return errors.New("simulated EIO on enroll persistence")
						}
						return nil
					},
				}
			}

			cfg := Config{
				Registration: regPath,
				StoreDir:     storeDir,
				Authorize:    sp.browserCallback(t, false),
				client:       sp.newClient(nil),
				hooks:        hooks,
			}
			_, err := cfg.Action(ctx, "enroll")
			if err == nil {
				t.Fatalf("case %q unexpectedly succeeded", tc.name)
			}

			if tc.wantConfirmed && (!errors.Is(err, ErrRevocationConfirmed) || errors.Is(err, ErrRevocationUnconfirmed)) {
				t.Fatalf("case %q expected ErrRevocationConfirmed only, got: %v", tc.name, err)
			}
			if tc.wantUnconfirmed && (!errors.Is(err, ErrRevocationUnconfirmed) || errors.Is(err, ErrRevocationConfirmed)) {
				t.Fatalf("case %q expected ErrRevocationUnconfirmed only, got: %v", tc.name, err)
			}
			if tc.wantStorageFailure && !errors.Is(err, ErrRotationStorage) {
				t.Fatalf("case %q expected ErrRotationStorage, got: %v", tc.name, err)
			}

			sp.mu.Lock()
			gotRevokes := len(sp.revokedTokens)
			sp.mu.Unlock()
			if gotRevokes != tc.wantRevokeCalls {
				t.Fatalf("case %q: confirmed remote revocations = %d, want %d", tc.name, gotRevokes, tc.wantRevokeCalls)
			}

			sessionPath := filepath.Join(storeDir, "session.json")
			raw, readErr := os.ReadFile(sessionPath)
			if tc.wantReauthOnDisk {
				if readErr != nil {
					t.Fatalf("case %q expected tokenless reauth_required on disk, got err=%v", tc.name, readErr)
				}
				inv, revConf, reason := inspectInvalidatedRecord(raw)
				if !inv || revConf || reason != reasonRevocationUnconfirmed || strings.Contains(string(raw), "secret-") {
					t.Fatalf("case %q unexpected disk marker: inv=%v revConf=%v reason=%q raw=%s", tc.name, inv, revConf, reason, raw)
				}
			} else if readErr == nil {
				t.Fatalf("case %q left unexpected session.json on disk: %s", tc.name, raw)
			}

			// Verify re-enrollment policy: allowed only when remote revocation was confirmed.
			sp.mu.Lock()
			sp.authMode = ""
			sp.jwksMode = ""
			sp.revokeMode = ""
			sp.onJWKS = nil
			sp.mu.Unlock()
			cleanCfg := Config{
				Registration: regPath,
				StoreDir:     storeDir,
				Authorize:    sp.browserCallback(t, false),
				client:       sp.newClient(nil),
			}
			_, reErr := cleanCfg.Action(t.Context(), "enroll")
			if tc.wantAllowReenroll && reErr != nil {
				t.Fatalf("case %q blocked re-enroll after confirmed revocation: %v", tc.name, reErr)
			}
			if !tc.wantAllowReenroll && reErr == nil {
				t.Fatalf("case %q allowed silent re-enroll despite unconfirmed revocation", tc.name)
			}
		})
	}
}

// TestJavaScriptFreeCallbackRedirectAndSecurity verifies that the loopback
// browser callback uses a native HTTP 303 See Other redirect to /auth/complete
// with zero JavaScript, preserves all callback validation and single-use
// semantics, and never leaks authorization codes or state.
func TestJavaScriptFreeCallbackRedirectAndSecurity(t *testing.T) {
	const (
		clientID = "oaiapp_nojs_callback_fixture"
		subject  = "acct-nojs"
	)
	sp := newSyntheticProvider(t, clientID, subject)
	client := sp.newClient(nil)

	noRedirectHTTP := &http.Client{
		Timeout: 5 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}

	var (
		mu       sync.Mutex
		cbURLStr string
		cbHost   string
		stateVal string
		doneCh   = make(chan error, 1)
	)

	rec, err := client.Authorize(t.Context(), AuthorizeOptions{
		HostID:        sp.hostID,
		SavedClientID: clientID,
		OpenBrowser: func(_ context.Context, rawURL string) error {
			u, err := url.Parse(rawURL)
			if err != nil {
				return err
			}
			q := u.Query()
			if q.Get("code_challenge_method") != "S256" || q.Get("code_challenge") == "" || q.Get("nonce") == "" {
				return fmt.Errorf("missing PKCE S256 or nonce in authorize URL: %s", rawURL)
			}
			sp.mu.Lock()
			sp.expectedChallenge = q.Get("code_challenge")
			sp.expectedNonce = q.Get("nonce")
			sp.expectedRedirect = q.Get("redirect_uri")
			code := sp.authCode
			sp.mu.Unlock()

			cb, err := url.Parse(q.Get("redirect_uri"))
			if err != nil {
				return err
			}
			state := q.Get("state")
			mu.Lock()
			cbURLStr = cb.String()
			cbHost = cb.Host
			stateVal = state
			mu.Unlock()

			go func() {
				checkHeaders := func(resp *http.Response, label string) error {
					if resp.Header.Get("Cache-Control") != "no-store" {
						return fmt.Errorf("%s: Cache-Control = %q, want no-store", label, resp.Header.Get("Cache-Control"))
					}
					if resp.Header.Get("Referrer-Policy") != "no-referrer" {
						return fmt.Errorf("%s: Referrer-Policy = %q, want no-referrer", label, resp.Header.Get("Referrer-Policy"))
					}
					csp := resp.Header.Get("Content-Security-Policy")
					if !strings.Contains(csp, "default-src 'none'") || strings.Contains(csp, "script-src") {
						return fmt.Errorf("%s: unexpected CSP (must block all scripts): %q", label, csp)
					}
					return nil
				}

				// 1. /auth/complete BEFORE callback settles must return 404.
				resp, err := noRedirectHTTP.Get("http://" + cb.Host + CompletePath)
				if err != nil || resp.StatusCode != http.StatusNotFound {
					doneCh <- fmt.Errorf("/auth/complete before settle: resp=%v err=%v", resp, err)
					return
				}
				if hErr := checkHeaders(resp, "complete-before-settle"); hErr != nil {
					resp.Body.Close()
					doneCh <- hErr
					return
				}
				resp.Body.Close()

				// 2. POST /auth/callback -> 404.
				postReq, _ := http.NewRequest(http.MethodPost, cb.String()+"?code="+code+"&state="+url.QueryEscape(state), nil)
				resp, err = noRedirectHTTP.Do(postReq)
				if err != nil || resp.StatusCode != http.StatusNotFound {
					doneCh <- fmt.Errorf("POST callback: resp=%v err=%v", resp, err)
					return
				}
				resp.Body.Close()

				// 3. Wrong Host -> 404.
				hostReq, _ := http.NewRequest(http.MethodGet, cb.String()+"?code="+code+"&state="+url.QueryEscape(state), nil)
				hostReq.Host = "evil.example"
				resp, err = noRedirectHTTP.Do(hostReq)
				if err != nil || resp.StatusCode != http.StatusNotFound {
					doneCh <- fmt.Errorf("wrong Host: resp=%v err=%v", resp, err)
					return
				}
				resp.Body.Close()

				// 4. Wrong state -> 400 without consuming transaction.
				resp, err = noRedirectHTTP.Get(cb.String() + "?code=" + code + "&state=wrong-state")
				if err != nil || resp.StatusCode != http.StatusBadRequest {
					doneCh <- fmt.Errorf("wrong state: resp=%v err=%v", resp, err)
					return
				}
				resp.Body.Close()

				// 5. Valid callback -> 303 See Other to clean /auth/complete (no code/state, no JS).
				validURL := cb.String() + "?code=" + code + "&state=" + url.QueryEscape(state)
				resp, err = noRedirectHTTP.Get(validURL)
				if err != nil || resp.StatusCode != http.StatusSeeOther {
					doneCh <- fmt.Errorf("valid callback expected 303 See Other, got resp=%v err=%v", resp, err)
					return
				}
				body303, _ := io.ReadAll(resp.Body)
				resp.Body.Close()
				if hErr := checkHeaders(resp, "callback-303"); hErr != nil {
					doneCh <- hErr
					return
				}
				loc := resp.Header.Get("Location")
				if loc != CompletePath {
					doneCh <- fmt.Errorf("Location = %q, want %q", loc, CompletePath)
					return
				}
				if strings.Contains(loc, code) || strings.Contains(loc, state) ||
					strings.Contains(string(body303), code) || strings.Contains(string(body303), state) ||
					strings.Contains(strings.ToLower(string(body303)), "<script") {
					doneCh <- fmt.Errorf("callback 303 leaked code/state or included script: loc=%q body=%q", loc, body303)
					return
				}

				// 6. Immediate replay of /auth/callback -> 404 Not Found.
				resp, err = noRedirectHTTP.Get(validURL)
				if err != nil || resp.StatusCode != http.StatusNotFound {
					doneCh <- fmt.Errorf("immediate callback replay expected 404, got resp=%v err=%v", resp, err)
					return
				}
				resp.Body.Close()

				// 7. /auth/complete with query string -> 404 Not Found.
				resp, err = noRedirectHTTP.Get("http://" + cb.Host + CompletePath + "?code=leak")
				if err != nil || resp.StatusCode != http.StatusNotFound {
					doneCh <- fmt.Errorf("/auth/complete with query expected 404, got resp=%v err=%v", resp, err)
					return
				}
				resp.Body.Close()

				// 8. Follow clean /auth/complete -> 200 OK HTML with zero JavaScript and zero code/state.
				resp, err = noRedirectHTTP.Get("http://" + cb.Host + CompletePath)
				if err != nil || resp.StatusCode != http.StatusOK {
					doneCh <- fmt.Errorf("/auth/complete expected 200 OK, got resp=%v err=%v", resp, err)
					return
				}
				body200, _ := io.ReadAll(resp.Body)
				resp.Body.Close()
				if hErr := checkHeaders(resp, "complete-200"); hErr != nil {
					doneCh <- hErr
					return
				}
				lowerBody := strings.ToLower(string(body200))
				if !strings.Contains(string(body200), "Return to your app") {
					doneCh <- fmt.Errorf("/auth/complete missing completion text: %q", body200)
					return
				}
				for _, forbidden := range []string{"<script", "javascript:", "replacestate", "onload=", strings.ToLower(code), strings.ToLower(state)} {
					if strings.Contains(lowerBody, forbidden) {
						doneCh <- fmt.Errorf("/auth/complete body contained forbidden token %q: %q", forbidden, body200)
						return
					}
				}

				// 9. Second request to /auth/complete must fail (single-use: 404 or closed).
				if resp, err := noRedirectHTTP.Get("http://" + cb.Host + CompletePath); err == nil {
					resp.Body.Close()
					if resp.StatusCode != http.StatusNotFound {
						doneCh <- fmt.Errorf("second /auth/complete expected 404 or closed, got %d", resp.StatusCode)
						return
					}
				}

				doneCh <- nil
			}()
			return nil
		},
	})
	if err != nil {
		t.Fatalf("Authorize failed: %v", err)
	}
	if cbErr := <-doneCh; cbErr != nil {
		t.Fatalf("callback security check failed: %v", cbErr)
	}
	if rec == nil || rec.Status != StatusConnected || rec.Subject != subject {
		t.Fatalf("unexpected authorized session: %+v", rec)
	}

	// 10. Listener port is closed after Authorize returns (both /auth/callback and /auth/complete fail).
	mu.Lock()
	replayCallback := cbURLStr + "?code=" + sp.authCode + "&state=" + url.QueryEscape(stateVal)
	replayComplete := "http://" + cbHost + CompletePath
	mu.Unlock()
	for _, u := range []string{replayCallback, replayComplete} {
		if resp, err := noRedirectHTTP.Get(u); err == nil {
			resp.Body.Close()
			t.Fatalf("listener remained open after Authorize returned for %s (status %d)", u, resp.StatusCode)
		}
	}
}
