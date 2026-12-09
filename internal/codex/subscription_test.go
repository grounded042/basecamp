package codex

import (
	"compress/gzip"
	"context"
	"encoding/base64"
	"encoding/json"
	"io"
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
		name, model, token string
		allow              bool
	}{
		{"synthetic", "gpt-6.2-sol", syntheticPlanToken(nil), true},
		{"custom approved model", "custom-sol-2026.1", syntheticPlanToken(nil), true},
		{"empty model", "", syntheticPlanToken(nil), false},
		{"model with whitespace", "gpt-6.2 sol", syntheticPlanToken(nil), false},
		{"model with quotes", `gpt-6.2"sol`, syntheticPlanToken(nil), false},
		{"model with control char", "gpt-6.2\nsol", syntheticPlanToken(nil), false},
		{"no token", "gpt-6.2-sol", "", false},
		{"API key", "gpt-6.2-sol", "sk-synthetic", false},
		{"legacy audience", "gpt-6.2-sol", syntheticPlanToken(map[string]any{"aud": "codex"}), false},
		{"issuer", "gpt-6.2-sol", syntheticPlanToken(map[string]any{"iss": "https://other.invalid"}), false},
		{"scope", "gpt-6.2-sol", syntheticPlanToken(map[string]any{"scope": "resource.invoke"}), false},
		{"client", "gpt-6.2-sol", syntheticPlanToken(map[string]any{"client_id": "dynamic_agent_client"}), false},
		{"expired", "gpt-6.2-sol", syntheticPlanToken(map[string]any{"exp": time.Now().Unix()}), false},
		{"short-lived", "gpt-6.2-sol", syntheticPlanToken(map[string]any{"exp": time.Now().Add(time.Minute).Unix()}), false},
		{"oversized", "gpt-6.2-sol", strings.Repeat("A", 9000), false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			agent, err := NewSubscription("/reviewed/bin/codex", tc.model, strings.NewReader(tc.token), nil)
			if (err == nil) != tc.allow || (agent.subscription != nil) != tc.allow {
				t.Fatal("unexpected SIWC credential classification")
			}
			if tc.allow && agent.subscription.model != tc.model {
				t.Fatalf("subscription model=%q want=%q", agent.subscription.model, tc.model)
			}
		})
	}
}

const nativeModelFixture = `{"models":[{"slug":"gpt-6.2-sol","context_window":272000,
"truncation_policy":{"mode":"tokens","limit":10000}}]}`

func TestSubscriptionModelConsistency(t *testing.T) {
	for _, model := range []string{"gpt-6.2-sol", "custom-approved-model"} {
		t.Run(model, func(t *testing.T) {
			agent, err := NewSubscription("/reviewed/bin/codex", model, strings.NewReader(syntheticPlanToken(nil)), nil)
			if err != nil {
				t.Fatal(err)
			}
			home := t.TempDir()
			if err := agent.subscription.writeProfile(home, "http://127.0.0.1:9999/private", "127.0.0.1:8888", "synthetic-capability", []byte(nativeModelFixture), false); err != nil {
				t.Fatal(err)
			}

			configBytes, err := os.ReadFile(filepath.Join(home, "config.toml"))
			if err != nil {
				t.Fatal(err)
			}
			configText := string(configBytes)
			if !strings.Contains(configText, `model = "`+model+`"`) {
				t.Fatalf("config.toml did not bind configured model %q:\n%s", model, configText)
			}
			if strings.Contains(configText, "gpt-6.1-sol") {
				t.Fatalf("config.toml still contains hardcoded legacy model:\n%s", configText)
			}

			catalogBytes, err := os.ReadFile(filepath.Join(home, "models.json"))
			if err != nil {
				t.Fatal(err)
			}
			if strings.Contains(string(catalogBytes), "gpt-6.1-sol") {
				t.Fatalf("models.json still contains hardcoded legacy model:\n%s", catalogBytes)
			}
			var parsed struct {
				Models []struct {
					Slug                  string `json:"slug"`
					DisplayName           string `json:"display_name"`
					ToolMode              string `json:"tool_mode"`
					UseResponsesLite      bool   `json:"use_responses_lite"`
					ApplyPatchToolType    string `json:"apply_patch_tool_type"`
					ShellType             string `json:"shell_type"`
					DefaultReasoningLevel string `json:"default_reasoning_level"`
					ContextWindow         int    `json:"context_window"`
					Truncation            struct {
						Limit int `json:"limit"`
					} `json:"truncation_policy"`
				} `json:"models"`
			}
			if err := json.Unmarshal(catalogBytes, &parsed); err != nil || len(parsed.Models) != 1 {
				t.Fatalf("invalid models.json: err=%v raw=%s", err, catalogBytes)
			}
			entry := parsed.Models[0]
			if (model == "gpt-6.2-sol") != (entry.ContextWindow == 272000) || entry.Truncation.Limit != 10000 {
				t.Fatalf("unexpected native context metadata: %+v", entry)
			}
			if entry.Slug != model || entry.DisplayName != model || entry.ToolMode != "direct" ||
				!entry.UseResponsesLite || entry.ApplyPatchToolType != "freeform" ||
				entry.ShellType != "shell_command" || entry.DefaultReasoningLevel != "low" {
				t.Fatalf("unexpected models.json entry: %+v", entry)
			}

			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			defer cancel()
			gate, _, closeGate, err := agent.subscription.startInference(ctx)
			if err != nil {
				t.Fatal(err)
			}
			defer closeGate()
			if gate.model != model {
				t.Fatalf("inference guard model=%q want=%q", gate.model, model)
			}
			allowedBody := strings.Replace(requestBody, "reviewed", model, 1)
			if err := gate.normalizeRequest(io.Discard, strings.NewReader(allowedBody)); err != nil {
				t.Fatalf("inference guard rejected configured model %q: %v", model, err)
			}
			for _, wrong := range []string{"gpt-6.1-sol", "other-model"} {
				rejectedBody := strings.Replace(requestBody, "reviewed", wrong, 1)
				if err := gate.normalizeRequest(io.Discard, strings.NewReader(rejectedBody)); err == nil {
					t.Fatalf("inference guard accepted mismatched model %q when configured for %q", wrong, model)
				}
			}
		})
	}
}

func TestSubscriptionTransportDecodesGzip(t *testing.T) {
	const stream = "data: {\"type\":\"response.completed\"}\n\n"
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Accept-Encoding") != "gzip" || r.Header.Get("Authorization") != "Bearer synthetic-upstream" {
			t.Error("upstream did not receive the expected negotiation and authentication")
		}
		w.Header().Set("Content-Type", "text/event-stream; charset=utf-8")
		w.Header().Set("Content-Encoding", "gzip")
		w.Header().Set("X-Private-Header", "synthetic private data")
		zw := gzip.NewWriter(w)
		if _, err := io.WriteString(zw, stream); err != nil {
			t.Error(err)
		}
		if err := zw.Close(); err != nil {
			t.Error(err)
		}
	}))
	defer upstream.Close()

	s := subscription{target: upstream.URL + inferencePath, model: "reviewed", accessToken: "synthetic-upstream"}
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	gate, baseURL, closeGate, err := s.startInference(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer closeGate()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, baseURL+inferencePath, strings.NewReader(requestBody))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", gate.localBearer)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	body, err := io.ReadAll(resp.Body)
	resp.Body.Close()
	closeGate()
	if err != nil || resp.StatusCode != http.StatusOK || string(body) != stream || gate.result(nil) != nil ||
		resp.Header.Get("Content-Encoding") != "" || resp.Header.Get("X-Private-Header") != "" {
		t.Fatalf("gzip streaming relayed an unexpected response: HTTP %d, %d bytes, error %v", resp.StatusCode, len(body), err)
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
	for _, wantModel := range []string{"gpt-6.2-sol", "basecamp-custom-sol"} {
		modelHome := privateTemp(t)
		bundle, err := bundledCatalog(ctx, binary, modelHome)
		if err != nil {
			t.Fatal(err)
		}
		if err := (&subscription{model: wantModel}).writeProfile(modelHome, "http://127.0.0.1:9", "127.0.0.1:9", "synthetic-capability", bundle, false); err != nil {
			t.Fatal(err)
		}
		app, err := startRPC(ctx, hostCommand(exec.Command("/usr/bin/sandbox-exec", "-p", sandbox(modelHome, binary),
			binary, "app-server", "--listen", "stdio://"), modelHome, ""))
		if err != nil {
			t.Fatal(err)
		}
		if err := initialize(ctx, app); err != nil {
			app.close()
			t.Fatal(err)
		}
		var listed struct {
			Data []struct {
				ID                     string `json:"id"`
				Model                  string `json:"model"`
				DefaultReasoningEffort string `json:"defaultReasoningEffort"`
			} `json:"data"`
		}
		if err := app.call(ctx, "model/list", map[string]any{}, &listed); err != nil {
			app.close()
			t.Fatalf("model/list failed for %q: %v", wantModel, err)
		}
		found := false
		for _, entry := range listed.Data {
			if (entry.ID == wantModel || entry.Model == wantModel) && entry.DefaultReasoningEffort == "low" {
				found = true
				break
			}
		}
		if !found {
			app.close()
			t.Fatalf("pinned Codex 0.169.0 did not load catalog model %q: %+v", wantModel, listed.Data)
		}
		if err := app.call(ctx, "fs/readFile", map[string]string{"path": outsideCanary}, nil); err == nil {
			app.close()
			t.Fatal("app-server exposed a host filesystem RPC")
		}
		app.close()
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
	const testModel = "gpt-6.2-sol"
	s := subscription{target: approved.URL + inferencePath, model: testModel, accessToken: "synthetic", transport: approved.Client().Transport}
	ctx, done := context.WithTimeout(context.Background(), 10*time.Second)
	defer done()
	gate, baseURL, closeGate, err := s.startInference(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer closeGate()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, baseURL+inferencePath, strings.NewReader(strings.Replace(requestBody, "reviewed", testModel, 1)))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer "+gate.localToken)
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
