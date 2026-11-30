package codex

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func syntheticPlanToken(changes map[string]any) string {
	claims := map[string]any{
		"iss": "https://auth.openai.com", "aud": subscriptionAudience,
		"client_id": "oaiapp_fixture", "scope": "chatgpt.tokens.use.direct resource.invoke",
		"exp": time.Now().Add(time.Hour).Unix(),
	}
	for key, value := range changes {
		claims[key] = value
	}
	body, _ := json.Marshal(claims)
	return "eyJhbGciOiJSUzI1NiJ9." + base64.RawURLEncoding.EncodeToString(body) + ".Zml4dHVyZQ"
}

func TestPlanTokenPreflight(t *testing.T) {
	for _, tc := range []struct {
		name, token string
		allow       bool
	}{
		{"synthetic", syntheticPlanToken(nil), true},
		{"no token", "", false}, {"API key", "sk-synthetic", false},
		{"legacy audience", syntheticPlanToken(map[string]any{"aud": "codex"}), false},
		{"issuer", syntheticPlanToken(map[string]any{"iss": "https://other.invalid"}), false},
		{"scope", syntheticPlanToken(map[string]any{"scope": "resource.invoke"}), false},
		{"client", syntheticPlanToken(map[string]any{"client_id": "dynamic_agent_client"}), false},
		{"expired", syntheticPlanToken(map[string]any{"exp": time.Now().Unix()}), false},
		{"short-lived", syntheticPlanToken(map[string]any{"exp": time.Now().Add(time.Minute).Unix()}), false},
		{"oversized", strings.Repeat("A", 9000), false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			agent, err := NewSubscription("/reviewed/bin/codex", strings.NewReader(tc.token), nil)
			if (err == nil) != tc.allow || (agent.subscription != nil) != tc.allow {
				t.Fatal("unexpected SIWC credential classification")
			}
		})
	}
}

func nativeCodex(t *testing.T) string {
	t.Helper()
	binary := os.Getenv("BASECAMP_CODEX_NATIVE")
	if binary == "" {
		t.Skip("set BASECAMP_CODEX_NATIVE to the reviewed native Codex 0.169.0 executable")
	}
	binary, err := filepath.EvalSymlinks(binary)
	if err != nil || !filepath.IsAbs(binary) {
		t.Fatalf("resolve native Codex: %v", err)
	}
	return binary
}

func privateTemp(t *testing.T) string {
	t.Helper()
	root, err := os.MkdirTemp("/private/tmp", "bc-subscription-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(root) })
	return root
}

func TestLiveSubscriptionHost(t *testing.T) {
	binary := nativeCodex(t)
	home := privateTemp(t)
	outside := privateTemp(t)
	for _, dir := range []string{home, outside} {
		if err := os.WriteFile(filepath.Join(dir, "read-canary"), []byte("readable canary"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	cat := func(path string, isolated bool) ([]byte, error) {
		if isolated {
			return exec.CommandContext(ctx, "/usr/bin/sandbox-exec", "-p", sandbox(home, "/bin/cat"), "/bin/cat", path).Output()
		}
		return exec.CommandContext(ctx, "/bin/cat", path).Output()
	}
	if data, err := cat(filepath.Join(home, "read-canary"), true); err != nil || string(data) != "readable canary" {
		t.Fatalf("private directory read control failed: %v", err)
	}
	outsideCanary := filepath.Join(outside, "read-canary")
	if data, err := cat(outsideCanary, false); err != nil || string(data) != "readable canary" {
		t.Fatalf("unrestricted read control failed: %v", err)
	}
	if data, err := cat(outsideCanary, true); err == nil || len(data) != 0 {
		t.Fatal("sandbox allowed a read outside the private directory")
	}
	if err := checkVersion(ctx, binary, home, true); err != nil {
		t.Fatal(err)
	}
	if err := (&subscription{}).writeProfile(home, "http://127.0.0.1:9", "127.0.0.1:9", "synthetic-capability"); err != nil {
		t.Fatal(err)
	}
	app, err := startRPC(hostCommand(exec.Command("/usr/bin/sandbox-exec", "-p", sandbox(home, binary),
		binary, "app-server", "--listen", "stdio://"), home, ""))
	if err != nil {
		t.Fatal(err)
	}
	defer app.close()
	if err := initialize(ctx, app); err != nil {
		t.Fatal(err)
	}
	if err := app.call(ctx, "fs/readFile", map[string]string{"path": outsideCanary}, nil); err == nil {
		t.Fatal("app-server exposed a host filesystem RPC")
	}
}

func TestLiveSubscriptionRedirect(t *testing.T) {
	nativeCodex(t) // same opt-in as the other local network checks
	var unapprovedHits atomic.Int32
	unapproved := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		unapprovedHits.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	defer unapproved.Close()
	if resp, err := unapproved.Client().Get(unapproved.URL); err != nil {
		t.Fatalf("unapproved origin positive control failed: %v", err)
	} else {
		resp.Body.Close()
	}
	var approvedHits atomic.Int32
	approved := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		approvedHits.Add(1)
		if r.Method != http.MethodPost || r.URL.RequestURI() != inferencePath ||
			r.Header.Get("Authorization") != "Bearer synthetic" {
			t.Error("fixed origin did not receive the allowed request")
		}
		w.Header().Set("Location", unapproved.URL+"/different")
		w.WriteHeader(http.StatusTemporaryRedirect)
	}))
	defer approved.Close()
	s := subscription{target: approved.URL + inferencePath, accessToken: "synthetic", transport: approved.Client().Transport}
	ctx, done := context.WithTimeout(context.Background(), 10*time.Second)
	defer done()
	gate, baseURL, closeGate, err := s.startInference(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer closeGate()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, baseURL+inferencePath, strings.NewReader(strings.Replace(requestBody, "reviewed", subscriptionModel, 1)))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer synthetic")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusBadGateway || resp.Header.Get("Location") != "" ||
		approvedHits.Load() != 1 || unapprovedHits.Load() != 1 || gate.result(nil) == nil {
		t.Fatal("credential or body could reach the unapproved origin")
	}
	// Calibrate the process boundary independently of the HTTP guard.
	probe := func(target string) ([]byte, error) {
		home := privateTemp(t)
		binary := "/usr/bin/nc"
		host, port, err := net.SplitHostPort(target)
		if err != nil {
			t.Fatal(err)
		}
		return hostCommand(exec.CommandContext(ctx, "/usr/bin/sandbox-exec", "-p", sandbox(home, binary, gate.host),
			binary, "-z", "-G", "2", host, port), home, "").CombinedOutput()
	}
	if out, err := probe(gate.host); err != nil {
		t.Fatalf("sandboxed loopback positive control failed: %v (%s)", err, out)
	}
	if _, err := probe(strings.TrimPrefix(unapproved.URL, "https://")); err == nil || unapprovedHits.Load() != 1 {
		t.Fatal("sandbox allowed a direct connection around the guard")
	}
}
