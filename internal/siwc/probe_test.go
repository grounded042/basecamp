package siwc

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"
)

type probeCase struct {
	status   int
	ctype    string
	category string
	body     string
	shape    string
	id       string
	encoding string
	keepOpen bool
}

func TestSupervisedTrialAndProbeCases(t *testing.T) {
	const (
		hostID   = "urn:uuid:21eeaf0c-46af-408c-9771-d43bd804fe2c"
		clientID = "oaiapp_synthetic_trial"
		subject  = "synthetic-identity"
	)
	const eventFrame = "event: response.created\ndata: {\"private\":\"fixture\"}\n\n"

	probeCases := map[string]probeCase{
		"probe event stream": {
			status: 200, ctype: "text/event-stream; charset=utf-8", category: "text/event-stream",
			body: eventFrame, shape: "event-stream framing", id: "req_synthetic_fixture",
		},
		"probe event stream without a media type": {
			status: 200, category: "missing", body: eventFrame, shape: "event-stream framing",
		},
		"probe empty response": {
			status: 200, category: "missing", body: "", shape: "empty",
		},
		"probe JSON error": {
			status: 200, ctype: "application/json", category: "application/json",
			body: `{"error":{"message":"private fixture"}}`, shape: "JSON error",
		},
		"probe JSON response": {
			status: 200, category: "missing", body: `{"object":"response"}`, shape: "JSON response",
		},
		"probe HTML": {
			status: 200, ctype: "text/html", category: "text/html", body: "<!DOCTYPE html>", shape: "HTML",
		},
		"probe redirect": {
			status: 307, category: "missing", body: "private response body", shape: "other",
		},
		"probe unknown media": {
			status: 200, ctype: "application/x-private-fixture", category: "other",
			body: "private response body", shape: "other", id: "private fixture id",
		},
		"probe invalid media": {
			status: 200, ctype: "private fixture", category: "invalid",
			body: "private response body", shape: "other",
		},
		"probe incomplete body at the cap": {
			status: 200, category: "missing", body: strings.Repeat("p", 16<<10), shape: "prefix limit", keepOpen: true,
		},
		"probe unexpected compression": {
			status: 200, ctype: "text/event-stream", category: "text/event-stream", encoding: "gzip", shape: "encoded", keepOpen: true,
		},
		"probe canceled":                     {},
		"probe model absent":                 {},
		"probe without a saved registration": {},
	}

	modes := []string{
		"accepted", "operator canceled", "model absent", "wrong nonce", "missing scope",
		"revocation failed", "wrong returning account", "pending registration",
		"different host", "already running",
	}
	for k := range probeCases {
		modes = append(modes, k)
	}
	slices.Sort(modes)

	uuidPat := regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$`)

	for _, mode := range modes {
		t.Run(mode, func(t *testing.T) {
			sp := newSyntheticProvider(t, clientID, subject)
			switch mode {
			case "wrong returning account":
				sp.authMode = "wrong-sub"
			case "wrong nonce":
				sp.authMode = "wrong-nonce"
			case "missing scope":
				sp.authMode = "missing-scope"
			case "model absent", "probe model absent":
				sp.modelsMode = "empty"
			case "revocation failed":
				sp.revokeMode = "400"
			}

			scratch := evalTempServiceDir(t)
			regPath := filepath.Join(scratch, "registration.json")
			saved := RegistrationRecord{HostID: hostID, ClientID: clientID, Subject: subject}
			pending := RegistrationRecord{HostID: hostID, ClientID: clientID}

			probe, isProbe := probeCases[mode]
			returning := mode == "wrong returning account" || mode == "pending registration" || isProbe

			writeReg := func(rec RegistrationRecord) {
				data, _ := json.Marshal(rec)
				if err := os.WriteFile(regPath, data, 0o600); err != nil {
					t.Fatal(err)
				}
			}
			if mode == "wrong returning account" || (isProbe && mode != "probe without a saved registration") {
				writeReg(saved)
			}
			if mode == "pending registration" {
				writeReg(pending)
			}
			if mode == "different host" {
				writeReg(RegistrationRecord{HostID: "urn:uuid:00000000-0000-0000-0000-000000000000", ClientID: clientID, Subject: subject})
			}
			if mode == "already running" {
				if err := os.Mkdir(regPath+".lock", 0o700); err != nil {
					t.Fatal(err)
				}
			}

			var (
				mu              sync.Mutex
				providerPosts   int
				clientRequestID string
				keepOpenCh      = make(chan struct{})
			)
			var probeSrv *httptest.Server
			if isProbe {
				probeSrv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					mu.Lock()
					providerPosts++
					mu.Unlock()
					if probe.status == 0 {
						t.Error("provider request skipped the operator or registration gate")
					}
					if r.Method != http.MethodPost || r.URL.Path != "/responses" {
						t.Errorf("unexpected method/path: %s %s", r.Method, r.URL.Path)
					}
					if r.Header.Get("Authorization") != "Bearer secret-access-init" ||
						r.Header.Get("Originator") != DefaultAppName ||
						r.Header.Get("Accept") != "text/event-stream" ||
						r.Header.Get("Accept-Encoding") != "identity" {
						t.Errorf("unexpected probe headers: %v", r.Header)
					}
					reqID := r.Header.Get("X-Client-Request-Id")
					if !uuidPat.MatchString(reqID) {
						t.Errorf("invalid X-Client-Request-Id: %q", reqID)
					}
					mu.Lock()
					clientRequestID = reqID
					mu.Unlock()
					rawBody, _ := io.ReadAll(r.Body)
					var body map[string]any
					if err := json.Unmarshal(rawBody, &body); err != nil || body["model"] != DefaultModel || body["store"] != false || body["stream"] != true {
						t.Errorf("unexpected probe body: %s", rawBody)
					}
					if probe.ctype != "" {
						w.Header().Set("Content-Type", probe.ctype)
					} else {
						// Suppress Go net/http's automatic Content-Type sniffing.
						w.Header()["Content-Type"] = nil
					}
					if probe.id != "" {
						w.Header().Set("X-Request-Id", probe.id)
					}
					if probe.encoding != "" {
						w.Header().Set("Content-Encoding", probe.encoding)
					}
					if probe.status == http.StatusTemporaryRedirect {
						w.Header().Set("Location", probeSrv.URL+"/private-fixture")
					}
					w.WriteHeader(probe.status)
					if probe.body != "" {
						_, _ = io.WriteString(w, probe.body)
					}
					if flusher, ok := w.(http.Flusher); ok {
						flusher.Flush()
					}
					if probe.keepOpen {
						select {
						case <-r.Context().Done():
						case <-keepOpenCh:
						}
					}
				}))
				t.Cleanup(func() {
					close(keepOpenCh)
					probeSrv.Close()
				})
			}

			var (
				signIns  int
				launches int
				messages []string
			)
			httpGet := &http.Client{Timeout: 5 * time.Second}

			openBrowser := func(_ context.Context, rawURL string) error {
				reused := returning || signIns > 0
				signIns++
				u, err := url.Parse(rawURL)
				if err != nil {
					return err
				}
				q := u.Query()
				wantClient := DynamicClientID
				if reused {
					wantClient = clientID
				}
				if q.Get("client_id") != wantClient {
					t.Errorf("client_id = %q, want %q", q.Get("client_id"), wantClient)
				}
				if reused && q.Get("agent_name_hint") != "" {
					t.Errorf("returning sign-in unexpectedly sent agent_name_hint")
				}
				if !reused && q.Get("agent_name_hint") != DefaultAppName {
					t.Errorf("initial registration missing agent_name_hint")
				}
				if q.Get("id_token_hint") != "" {
					t.Errorf("browser URL must not embed id_token_hint")
				}
				if q.Get("ext_agent_host_id") != hostID || q.Get("code_challenge_method") != "S256" {
					t.Errorf("missing host_id or PKCE S256")
				}
				sp.mu.Lock()
				sp.expectedChallenge = q.Get("code_challenge")
				sp.expectedNonce = q.Get("nonce")
				sp.expectedRedirect = q.Get("redirect_uri")
				sp.mu.Unlock()

				cbURL, _ := url.Parse(q.Get("redirect_uri"))
				state := q.Get("state")
				go func() {
					// Wrong state returns 400.
					badQ := url.Values{"code": {sp.authCode}, "state": {"unrelated"}}
					if !reused {
						badQ.Set("client_id", clientID)
					}
					if resp, err := httpGet.Get(cbURL.String() + "?" + badQ.Encode()); err != nil || resp.StatusCode != http.StatusBadRequest {
						t.Errorf("wrong state: resp=%v err=%v", resp, err)
					} else {
						resp.Body.Close()
					}
					// Valid state returns 200.
					goodQ := url.Values{"code": {sp.authCode}, "state": {state}}
					if !reused {
						goodQ.Set("client_id", clientID)
					}
					if resp, err := httpGet.Get(cbURL.String() + "?" + goodQ.Encode()); err != nil || resp.StatusCode != http.StatusOK {
						t.Errorf("valid callback: resp=%v err=%v", resp, err)
					} else {
						resp.Body.Close()
					}
				}()
				return nil
			}

			opts := SupervisedOptions{
				Client:           sp.newClient(nil),
				HostID:           hostID,
				RegistrationPath: regPath,
				ProbeOnly:        isProbe,
				OpenBrowser:      openBrowser,
				Confirm: func(_ context.Context, word string) (bool, error) {
					if isProbe && word != "probe" {
						t.Errorf("probe confirm word = %q, want probe", word)
					}
					return mode != "operator canceled" && mode != "probe canceled", nil
				},
				Launch: func(_ context.Context, token string) (bool, error) {
					launches++
					if token != "secret-access-init" {
						t.Errorf("unexpected launch token: %q", token)
					}
					return true, nil
				},
				Report: func(msg string) { messages = append(messages, msg) },
			}
			if probeSrv != nil {
				opts.ResponseURL = probeSrv.URL + "/responses"
			}

			ok := RunSupervised(t.Context(), opts)

			if mode == "different host" || mode == "already running" || mode == "probe without a saved registration" {
				if ok || signIns != 0 || providerPosts != 0 {
					t.Fatalf("mode %q: ok=%v signIns=%d providerPosts=%d", mode, ok, signIns, providerPosts)
				}
				if !strings.Contains(strings.Join(messages, " "), "registration") {
					t.Fatalf("mode %q missing registration message: %v", mode, messages)
				}
				return
			}

			// For "accepted", also run a second trial reusing the saved registration and canceling confirmation.
			if mode == "accepted" {
				opts2 := opts
				opts2.Confirm = func(context.Context, string) (bool, error) { return false, nil }
				if RunSupervised(t.Context(), opts2) {
					t.Fatal("canceled repeat trial unexpectedly succeeded")
				}
			}

			wantOK := mode == "accepted" || mode == "pending registration" || mode == "probe event stream"
			if ok != wantOK {
				t.Fatalf("mode %q: ok=%v want=%v messages=%v", mode, ok, wantOK, messages)
			}
			wantSignIns := 1
			if mode == "accepted" {
				wantSignIns = 2
			}
			if signIns != wantSignIns {
				t.Fatalf("mode %q: signIns=%d want=%d", mode, signIns, wantSignIns)
			}
			wantLaunches := 0
			if mode == "accepted" || mode == "revocation failed" || mode == "pending registration" {
				wantLaunches = 1
			}
			if launches != wantLaunches {
				t.Fatalf("mode %q: launches=%d want=%d", mode, launches, wantLaunches)
			}
			sp.mu.Lock()
			gotCatalogs := sp.modelsCount
			gotRevocations := len(sp.revokedTokens)
			sp.mu.Unlock()
			expectsCatalog := (isProbe && probe.status != 0) || mode == "accepted" || mode == "model absent" ||
				mode == "revocation failed" || mode == "pending registration" || mode == "probe model absent"
			wantCatalogs := 0
			if expectsCatalog {
				wantCatalogs = 1
			}
			if gotCatalogs != wantCatalogs {
				t.Fatalf("mode %q: catalogs=%d want=%d", mode, gotCatalogs, wantCatalogs)
			}
			wantRevocations := 1
			switch mode {
			case "accepted":
				wantRevocations = 2
			case "wrong nonce", "wrong returning account", "revocation failed":
				wantRevocations = 0
			}
			if gotRevocations != wantRevocations {
				t.Fatalf("mode %q: revocations=%d want=%d", mode, gotRevocations, wantRevocations)
			}

			// Verify persisted registration record and 0600 mode, and removed lock directory.
			rawReg, err := os.ReadFile(regPath)
			if err != nil {
				t.Fatal(err)
			}
			var gotReg RegistrationRecord
			if err := json.Unmarshal(rawReg, &gotReg); err != nil {
				t.Fatal(err)
			}
			wantReg := saved
			if mode == "wrong nonce" {
				wantReg = pending
			}
			if gotReg != wantReg {
				t.Fatalf("mode %q: registration=%+v want=%+v", mode, gotReg, wantReg)
			}
			info, err := os.Stat(regPath)
			if err != nil || info.Mode().Perm() != 0o600 {
				t.Fatalf("registration mode = %v, err=%v", info.Mode().Perm(), err)
			}
			if _, err := os.Stat(regPath + ".lock"); !os.IsNotExist(err) {
				t.Fatalf("registration lock was not cleaned up: %v", err)
			}
			joined := strings.Join(messages, " ")
			if strings.Contains(joined, "secret-access") || strings.Contains(joined, "secret-refresh") {
				t.Fatalf("token leaked into report messages: %s", joined)
			}
			if isProbe {
				mu.Lock()
				posts := providerPosts
				reqID := clientRequestID
				mu.Unlock()
				wantPosts := 0
				if probe.status != 0 {
					wantPosts = 1
				}
				if posts != wantPosts {
					t.Fatalf("mode %q: providerPosts=%d want=%d", mode, posts, wantPosts)
				}
				if probe.status != 0 {
					wantID := "unavailable"
					if probe.id == "req_synthetic_fixture" {
						wantID = probe.id
					}
					wantMsgs := []string{
						fmt.Sprintf("SIWC response probe client request ID %s.", reqID),
						fmt.Sprintf("SIWC response probe: HTTP %d, media type %s, body %s, provider request ID %s.",
							probe.status, probe.category, probe.shape, wantID),
					}
					if !slices.Equal(messages, wantMsgs) {
						t.Fatalf("mode %q: messages=%v want=%v", mode, messages, wantMsgs)
					}
				}
			}
			if mode == "revocation failed" && !strings.Contains(joined, "Disconnect basecamp") {
				t.Fatalf("revocation failed missing manual disconnect guidance: %v", messages)
			}
		})
	}
}

func TestGoCLIReadsBufferedUnixSocketpairStdinAfterSenderCloses(t *testing.T) {
	dir := t.TempDir()
	bin := filepath.Join(dir, "basecamp")
	build := exec.Command("go", "build", "-o", bin, "../../cmd/basecamp")
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("go build basecamp: %v\n%s", err, out)
	}

	fds, err := syscall.Socketpair(syscall.AF_UNIX, syscall.SOCK_STREAM, 0)
	if err != nil {
		t.Fatalf("socketpair: %v", err)
	}
	parentEnd := os.NewFile(uintptr(fds[0]), "parent-sock")
	childEnd := os.NewFile(uintptr(fds[1]), "child-sock")
	defer childEnd.Close()

	// Write synthetic dummy bytes and immediately close sender end before launching CLI.
	if _, err := parentEnd.WriteString("synthetic"); err != nil {
		t.Fatal(err)
	}
	if err := parentEnd.Close(); err != nil {
		t.Fatal(err)
	}

	// Place a dummy tart executable in dir so PATH resolution reaches the token preflight.
	dummyTart := filepath.Join(dir, "tart")
	if err := os.WriteFile(dummyTart, []byte("#!/bin/sh\nexit 1\n"), 0o700); err != nil {
		t.Fatal(err)
	}

	cmd := exec.Command(bin,
		"run", "-agent", "codex-subscription", "-codex-bin", "/usr/bin/true",
		"-confirm-included-usage", "-repo", dir, "-task", "Fixture",
		"-image", "/dev/null", "-image-sha256", strings.Repeat("a", 64),
		"-out", filepath.Join(dir, "proof.patch"), "-timeout", "2m",
	)
	cmd.Env = []string{"PATH=" + dir + ":/usr/bin:/bin"}
	cmd.Stdin = childEnd
	out, err := cmd.CombinedOutput()
	if err == nil {
		t.Fatalf("expected token preflight refusal, got success: %s", out)
	}
	if !strings.Contains(string(out), "a fresh app-issued Sign in with ChatGPT access token is required") {
		t.Fatalf("unexpected CLI error output: %s", out)
	}
}
