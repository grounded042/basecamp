package codex

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/grounded042/basecamp/internal/gitinput"
	"github.com/grounded042/basecamp/internal/job"
	"github.com/grounded042/basecamp/internal/remotewire"
	"github.com/grounded042/basecamp/internal/tart"
)

func TestLiveSubscriptionTart(t *testing.T) {
	image, digest := os.Getenv("BASECAMP_CODEX_IMAGE"), os.Getenv("BASECAMP_CODEX_SHA256")
	if image == "" || digest == "" {
		t.Skip("set BASECAMP_CODEX_IMAGE and BASECAMP_CODEX_SHA256 to the reviewed image")
	}
	binary := nativeCodex(t)
	scratch := privateTemp(t)
	t.Setenv("TMPDIR", scratch)
	ctx, cancel := context.WithTimeout(context.Background(), 7*time.Minute)
	defer cancel()
	provisioner := tart.Provisioner{Tart: executable(t, "tart"), Image: image, SHA256: digest}

	accessToken := syntheticPlanToken(nil)
	var revoked atomic.Bool
	git := executable(t, "git")
	repo := privateTemp(t)
	gitRun := func(input []byte, args ...string) {
		t.Helper()
		cmd := gitinput.Command(ctx, git, repo, args...)
		cmd.Stdin = bytes.NewReader(input)
		if output, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("fixture Git %s: %v (%s)", args[0], err, output)
		}
	}
	gitRun(nil, "init", "--quiet", "--template=")
	tracked, hostCanary := filepath.Join(repo, "README.md"), filepath.Join(repo, "host-only")
	for path, contents := range map[string]string{tracked: "synthetic baseline\n", hostCanary: "host only\n"} {
		if err := os.WriteFile(path, []byte(contents), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	gitRun(nil, "add", "--", "README.md")
	gitRun(nil, "-c", "user.name=Test", "-c", "user.email=test@example.invalid", "commit", "--quiet", "-m", "baseline")
	if err := os.WriteFile(tracked, []byte("uncommitted host canary\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	source, err := gitinput.Read(ctx, git, repo)
	if err != nil {
		t.Fatal(err)
	}
	req := job.Request{Task: "Run a small synthetic subscription job.", Source: source}

	const testModel = "gpt-6.2-sol"
	fixture := &fixture{key: accessToken, model: testModel, workspace: remotewire.Workspace, canary: hostCanary}
	var hits, revokedHits atomic.Int32
	upstream := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.RequestURI() != inferencePath || r.Header.Get("Authorization") != "Bearer "+accessToken ||
			r.Header.Get("Chatgpt-Account-Id") != "" {
			t.Error("upstream received unexpected subscription request metadata")
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		if revoked.Load() {
			revokedHits.Add(1)
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		hit := hits.Add(1)
		body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 8<<20))
		if err != nil || bytes.Contains(body, []byte(accessToken)) {
			t.Error("provider credential in model request body")
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		switch hit {
		case 1:
			http.Error(w, "private transient fixture", http.StatusServiceUnavailable)
			return
		case 2:
			w.Header()["Content-Type"] = nil
			w.Header().Set("Content-Length", strconv.Itoa(2048))
			w.WriteHeader(http.StatusOK)
			_, _ = io.WriteString(w, "data: {\"type\":\"response.created\",\"response\":{\"id\":\"dropped\"}}\n\n")
			w.(http.Flusher).Flush()
			return
		}
		r.Body = io.NopCloser(bytes.NewReader(body))
		reply := httptest.NewRecorder()
		fixture.ServeHTTP(reply, r)
		// Suppress net/http's automatic Content-Type sniffing for this fixture.
		w.Header()["Content-Type"] = nil
		w.WriteHeader(reply.Code)
		if hit == 3 {
			for range 2048 {
				_, _ = io.WriteString(w, ": "+strings.Repeat("x", 1024)+"\n\n")
			}
		}
		_, _ = w.Write(reply.Body.Bytes())
	}))
	defer upstream.Close()

	var audit strings.Builder
	agent, err := NewSubscription(binary, testModel, strings.NewReader(accessToken), &audit)
	if err != nil {
		t.Fatal(err)
	}
	target, err := url.Parse(upstream.URL + inferencePath)
	if err != nil {
		t.Fatal(err)
	}
	agent.subscription.transport = inferenceTransport(func(r *http.Request) (*http.Response, error) {
		if r.URL.String() != subscriptionURL {
			return nil, fmt.Errorf("the subscription guard did not select the exact SIWC endpoint")
		}
		// Keep the production URL in the guard. Only this test transport
		// substitutes a local TLS endpoint, including for failed requests.
		synthetic := r.Clone(r.Context())
		synthetic.URL, synthetic.Host = target, target.Host
		response, err := upstream.Client().Transport.RoundTrip(synthetic)
		if err == nil && response.StatusCode == http.StatusOK && len(response.Header.Values("Content-Type")) != 0 {
			t.Error("synthetic upstream sent a Content-Type")
		}
		return response, err
	})
	var oldToken string
	var oldSession job.RemoteSession
	agent.onExecutor = func(token string, session job.RemoteSession) {
		oldToken, oldSession = token, session
		for _, bearer := range []string{"", randomHex()} {
			if err := probeRejection(ctx, session, bearer); err != nil {
				t.Fatalf("verify executor authentication: %v", err)
			}
		}
	}
	patch, err := job.Run(ctx, provisioner, agent, req)
	checkPrivateState(t, scratch)
	if err != nil {
		t.Fatalf("subscription turn: %v (%s) fixture: %v", err, audit.String(), fixture.failure())
	}
	if err := fixture.result(); err != nil || hits.Load() != 5 ||
		!strings.Contains(audit.String(), "5 attempts, 3 responses streamed") ||
		!strings.Contains(audit.String(), "Subscription inference interruptions: 2.") {
		t.Fatalf("unexpected inference result: %v, requests=%d (%s)", err, hits.Load(), audit.String())
	}
	for _, marker := range []string{"+BASECAMP_GUEST_SHELL_OK", "+BASECAMP_GUEST_PATCH_OK"} {
		if !strings.Contains(string(patch), marker) {
			t.Fatal("patch lacks a guest marker")
		}
	}
	gitRun(patch, "apply", "--cached", "--check", "-")
	if conn, err := oldSession.Dial(ctx); err == nil {
		conn.Close()
		t.Fatal("executor remained reachable after job cleanup")
	}

	// The synthetic origin simulates a revoked token. The supported OAuth
	// helper will own real revocation and does not participate in inference.
	revoked.Store(true)
	audit.Reset()
	agent.onExecutor = func(token string, session job.RemoteSession) {
		if token == oldToken {
			t.Fatal("executor capability was reused")
		}
		if err := probeRejection(ctx, session, oldToken); err != nil {
			t.Fatalf("check rejection of previous job capability: %v", err)
		}
	}
	patch, err = job.Run(ctx, provisioner, agent, req)
	checkPrivateState(t, scratch)
	if err == nil || !strings.Contains(err.Error(), "HTTP 401") || patch != nil || revokedHits.Load() != 1 ||
		!strings.Contains(audit.String(), "1 attempts, 0 responses streamed") {
		t.Fatalf("revoked credential returned patch=%t, requests=%d, err=%v (%s)", patch != nil, revokedHits.Load(), err, audit.String())
	}
	for path, want := range map[string]string{tracked: "uncommitted host canary\n", hostCanary: "host only\n"} {
		if contents, err := os.ReadFile(path); err != nil || string(contents) != want {
			t.Fatal("host repository canary changed")
		}
	}
	fmt.Println("Pinned Codex recovered from HTTP 503 and a dropped headerless stream, relayed a stream over 2 MiB, and completed the isolated patch. Revoked-bearer rejection verified.")
}
