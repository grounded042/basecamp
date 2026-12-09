package codex

import (
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/grounded042/basecamp/internal/execution"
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

const nativeModelFixture = `{"models":[
  {
    "slug":"gpt-6.1-sol",
    "display_name":"GPT-6.1-Sol",
    "priority":1,
    "default_reasoning_level":"medium",
    "supported_reasoning_levels":[{"effort":"low","description":"Fast"},{"effort":"medium","description":"Balanced"},{"effort":"high","description":"Deep"}],
    "shell_type":"unified_exec",
    "support_verbosity":true,
    "default_verbosity":"low",
    "tool_mode":"code_mode_only",
    "use_responses_lite":true,
    "apply_patch_tool_type":"freeform",
    "supports_search_tool":true,
    "default_service_tier":"priority",
    "experimental_supported_tools":["send_user_message_async","clock"],
    "model_messages":{"instructions_template":"Native GPT-6.1 instructions"},
    "context_window":272000,
    "truncation_policy":{"mode":"tokens","limit":10000}
  }
]}`

func TestSubscriptionModelConsistency(t *testing.T) {
	for _, model := range []string{"gpt-6.1-sol", "gpt-6.2-sol", "custom-approved-model"} {
		t.Run(model, func(t *testing.T) {
			agent, err := NewSubscription("/reviewed/bin/codex", model, strings.NewReader(syntheticPlanToken(nil)), nil)
			if err != nil {
				t.Fatal(err)
			}
			home := t.TempDir()
			ctxWindow, err := agent.subscription.writeProfile(home, "http://127.0.0.1:9999/private", "127.0.0.1:8888", "synthetic-capability", []byte(nativeModelFixture))
			if err != nil {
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
			if strings.Contains(configText, `model_reasoning_effort = "low"`) {
				t.Fatalf("config.toml still forces low reasoning effort:\n%s", configText)
			}

			catalogBytes, err := os.ReadFile(filepath.Join(home, "models.json"))
			if err != nil {
				t.Fatal(err)
			}
			var parsed struct {
				Models []struct {
					Slug                     string   `json:"slug"`
					DisplayName              string   `json:"display_name"`
					ToolMode                 string   `json:"tool_mode"`
					UseResponsesLite         bool     `json:"use_responses_lite"`
					ApplyPatchToolType       string   `json:"apply_patch_tool_type"`
					ShellType                string   `json:"shell_type"`
					DefaultReasoningLevel    string   `json:"default_reasoning_level"`
					SupportedReasoningLevels []any    `json:"supported_reasoning_levels"`
					SupportVerbosity         bool     `json:"support_verbosity"`
					SupportsSearchTool       bool     `json:"supports_search_tool"`
					DefaultServiceTier       string   `json:"default_service_tier"`
					ExperimentalTools        []string `json:"experimental_supported_tools"`
					ContextWindow            int64    `json:"context_window"`
					ModelMessages            struct {
						InstructionsTemplate string `json:"instructions_template"`
					} `json:"model_messages"`
					Truncation struct {
						Limit int `json:"limit"`
					} `json:"truncation_policy"`
				} `json:"models"`
			}
			if err := json.Unmarshal(catalogBytes, &parsed); err != nil || len(parsed.Models) != 1 {
				t.Fatalf("invalid models.json: err=%v raw=%s", err, catalogBytes)
			}
			entry := parsed.Models[0]
			wantCtx := int64(0)
			if model == "gpt-6.1-sol" {
				wantCtx = 272000
			}
			if entry.ContextWindow != wantCtx || ctxWindow != wantCtx || entry.Truncation.Limit != 10000 {
				t.Fatalf("unexpected native context metadata: entry=%+v ctxWindow=%d", entry, ctxWindow)
			}
			if entry.Slug != model || entry.ToolMode != "direct" ||
				!entry.UseResponsesLite || entry.ApplyPatchToolType != "freeform" ||
				entry.ShellType != "unified_exec" || entry.DefaultReasoningLevel != "medium" ||
				len(entry.SupportedReasoningLevels) != 3 || !entry.SupportVerbosity ||
				entry.SupportsSearchTool || entry.DefaultServiceTier != "" ||
				entry.ModelMessages.InstructionsTemplate != "Native GPT-6.1 instructions" {
				t.Fatalf("unexpected models.json entry: %+v", entry)
			}
			for _, expTool := range entry.ExperimentalTools {
				if expTool == "send_user_message_async" {
					t.Fatalf("interactive experimental tool was not stripped: %+v", entry.ExperimentalTools)
				}
			}

			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			defer cancel()
			gate, _, closeGate, err := agent.subscription.startInference(ctx, nil)
			if err != nil {
				t.Fatal(err)
			}
			defer closeGate()
			if gate.model != model {
				t.Fatalf("inference guard model=%q want=%q", gate.model, model)
			}
			allowedBody := strings.Replace(requestBody, "reviewed", model, 1)
			if _, err := gate.validateRequest(strings.NewReader(allowedBody)); err != nil {
				t.Fatalf("inference guard rejected configured model %q: %v", model, err)
			}
			for _, wrong := range []string{"other-model", "gpt-5.5"} {
				rejectedBody := strings.Replace(requestBody, "reviewed", wrong, 1)
				if _, err := gate.validateRequest(strings.NewReader(rejectedBody)); err == nil {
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
	gate, baseURL, closeGate, err := s.startInference(ctx, nil)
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
		if _, err := (&subscription{model: wantModel}).writeProfile(modelHome, "http://127.0.0.1:9", "127.0.0.1:9", "synthetic-capability", bundle); err != nil {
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
			if (entry.ID == wantModel || entry.Model == wantModel) && entry.DefaultReasoningEffort != "" {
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
	gate, baseURL, closeGate, err := s.startInference(ctx, nil)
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

func TestLiveSubscriptionCodexRoundTrip(t *testing.T) {
	binary := nativeCodex(t)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	// Start a sandboxed local codex exec-server so the real pinned app-server
	// exercises the exact worker-environment + inference guard path locally
	// with zero live network or subscription usage.
	execHome := privateTemp(t)
	workspace := privateTemp(t)
	capToken := randomHex()
	capSum := sha256.Sum256([]byte(capToken))
	capHex := hex.EncodeToString(capSum[:])

	// Find a free loopback port for exec-server.
	probeLn, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	execAddr := probeLn.Addr().String()
	probeLn.Close()

	execCmd := hostCommand(exec.CommandContext(ctx, binary, "exec-server",
		"--listen", "ws://"+execAddr,
		"--ws-auth", "capability-token",
		"--ws-token-sha256", capHex,
	), execHome, "")
	if err := execCmd.Start(); err != nil {
		t.Fatalf("start local exec-server: %v", err)
	}
	defer func() {
		_ = execCmd.Process.Kill()
		_ = execCmd.Wait()
	}()
	// Wait briefly for exec-server TCP listener.
	ready := false
	for range 50 {
		conn, dialErr := net.DialTimeout("tcp4", execAddr, 100*time.Millisecond)
		if dialErr == nil {
			conn.Close()
			ready = true
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	if !ready {
		t.Fatal("local exec-server did not become ready")
	}

	runCase := func(t *testing.T, model string, quotaExhaust bool) {
		t.Helper()
		var mu sync.Mutex
		var seenBodies []map[string]any
		var seenTurnStates []string
		var seenCacheKeys []string
		var hits atomic.Int32

		upstream := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			hit := hits.Add(1)
			rawBody, err := io.ReadAll(r.Body)
			if err != nil {
				t.Errorf("read upstream body: %v", err)
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			var decoded map[string]any
			if err := json.Unmarshal(rawBody, &decoded); err != nil {
				t.Errorf("unmarshal upstream body: %v", err)
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			mu.Lock()
			seenBodies = append(seenBodies, decoded)
			seenTurnStates = append(seenTurnStates, r.Header.Get("X-Codex-Turn-State"))
			if k, _ := decoded["prompt_cache_key"].(string); k != "" {
				seenCacheKeys = append(seenCacheKeys, k)
			}
			mu.Unlock()

			w.Header().Set("Content-Type", "text/event-stream")
			w.Header().Set("X-Codex-Turn-State", "turn-state-sticky-99")
			w.Header().Set("X-Codex-Primary-Used-Percent", "38")
			w.Header().Set("X-Codex-Primary-Window-Minutes", "300")
			w.Header().Set("X-Request-Id", fmt.Sprintf("req_live_%d", hit))

			if quotaExhaust {
				w.WriteHeader(http.StatusOK)
				_, _ = io.WriteString(w, "data: {\"type\":\"response.created\",\"response\":{\"id\":\"resp_q\"}}\n\n")
				_, _ = io.WriteString(w, "data: {\"type\":\"response.failed\",\"response\":{\"id\":\"resp_q\",\"error\":{\"code\":\"subscription_sharing_usage_limit_exceeded\",\"message\":\"Subscription usage limit reached\"}}}\n\n")
				return
			}

			w.WriteHeader(http.StatusOK)
			if hit == 1 {
				// Trigger one real tool call (`update_plan` or `exec_command`) so
				// Codex makes a second request in the same turn and echoes X-Codex-Turn-State!
				args, _ := json.Marshal(map[string]any{"cmd": "echo OK", "workdir": workspace, "yield_time_ms": 1000})
				item, _ := json.Marshal(map[string]any{
					"type": "function_call", "call_id": "call_1", "name": "exec_command", "arguments": string(args),
				})
				_, _ = fmt.Fprintf(w, "data: {\"type\":\"response.created\",\"response\":{\"id\":\"resp_1\"}}\n\n")
				_, _ = fmt.Fprintf(w, "data: {\"type\":\"response.output_item.done\",\"item\":%s}\n\n", item)
				_, _ = fmt.Fprintf(w, "data: {\"type\":\"response.completed\",\"response\":{\"id\":\"resp_1\",\"usage\":{\"input_tokens\":1200,\"input_tokens_details\":{\"cached_tokens\":200},\"output_tokens\":100,\"output_tokens_details\":{\"reasoning_tokens\":20},\"total_tokens\":1300}}}\n\n")
				return
			}
			doneItem, _ := json.Marshal(fixtureDone())
			_, _ = fmt.Fprintf(w, "data: {\"type\":\"response.created\",\"response\":{\"id\":\"resp_2\"}}\n\n")
			_, _ = fmt.Fprintf(w, "data: {\"type\":\"response.output_item.done\",\"item\":%s}\n\n", doneItem)
			_, _ = fmt.Fprintf(w, "data: {\"type\":\"response.completed\",\"response\":{\"id\":\"resp_2\",\"usage\":{\"input_tokens\":1800,\"input_tokens_details\":{\"cached_tokens\":1100},\"output_tokens\":150,\"output_tokens_details\":{\"reasoning_tokens\":30},\"total_tokens\":1950}}}\n\n")
		}))
		defer upstream.Close()

		home := privateTemp(t)
		bundle, err := bundledCatalog(ctx, binary, home)
		if err != nil {
			t.Fatal(err)
		}
		var events []execution.Event
		var lastUsage execution.InferenceUsage
		var gotUsage bool
		var evMu sync.Mutex
		obsCtx := execution.WithObserver(ctx, func(e execution.Event) error {
			evMu.Lock()
			events = append(events, e)
			evMu.Unlock()
			return nil
		})
		obsCtx = execution.WithUsageObserver(obsCtx, func(u execution.InferenceUsage) error {
			evMu.Lock()
			lastUsage = u
			gotUsage = true
			evMu.Unlock()
			return nil
		})

		tracker := newUsageTracker(model)
		s := subscription{
			model:       model,
			target:      upstream.URL + inferencePath,
			accessToken: syntheticPlanToken(nil),
			transport:   upstream.Client().Transport,
		}
		gate, baseURL, closeGate, err := s.startInference(obsCtx, tracker)
		if err != nil {
			t.Fatal(err)
		}
		defer closeGate()
		ctxWindow, err := s.writeProfile(home, baseURL, execAddr, capToken, bundle)
		if err != nil {
			t.Fatal(err)
		}
		if ctxWindow > 0 {
			tracker.setContextWindow(obsCtx, ctxWindow)
		}

		cmd := hostCommand(exec.Command("/usr/bin/sandbox-exec", "-p", sandbox(home, binary, gate.host, execAddr),
			binary, "app-server", "--listen", "stdio://"), home, "")
		cmd.Env = append(cmd.Env, subscriptionTokenEnv+"="+gate.localToken)
		app, err := startRPC(obsCtx, cmd, capToken, gate.localToken)
		if err != nil {
			t.Fatal(err)
		}
		app.usage = tracker
		defer app.close()

		if err := initialize(ctx, app); err != nil {
			t.Fatal(err)
		}
		var selected struct {
			CWD             string `json:"cwd"`
			Model           string `json:"model"`
			ReasoningEffort string `json:"reasoningEffort"`
			Thread          struct {
				ID string `json:"id"`
			} `json:"thread"`
		}
		if err := app.call(ctx, "thread/start", map[string]any{
			"cwd": workspace, "runtimeWorkspaceRoots": []string{workspace},
			"environments": []any{map[string]any{"environmentId": "worker", "cwd": workspace, "runtimeWorkspaceRoots": []string{workspace}}},
		}, &selected); err != nil {
			t.Fatalf("thread/start: %v", err)
		}
		tracker.setModelAndEffort(obsCtx, selected.Model, selected.ReasoningEffort)

		var started struct {
			Turn turn `json:"turn"`
		}
		if err := app.call(ctx, "turn/start", map[string]any{
			"threadId": selected.Thread.ID,
			"input":    []any{map[string]any{"type": "text", "text": "Run echo OK and finish.", "textElements": []any{}}},
		}, &started); err != nil {
			t.Fatalf("turn/start: %v", err)
		}
		turnErr := app.waitTurn(ctx, selected.Thread.ID, started.Turn.ID)
		closeGate()
		gateErr := gate.result(nil)

		evMu.Lock()
		defer evMu.Unlock()
		if quotaExhaust {
			if hits.Load() != 1 {
				t.Fatalf("quota exhaustion inside HTTP 200 stream allowed retries: upstream hits=%d, want 1", hits.Load())
			}
			if gateErr == nil || !strings.Contains(gateErr.Error(), "subscription_sharing_usage_limit_exceeded") {
				t.Fatalf("expected quota exhaustion error, got turnErr=%v gateErr=%v", turnErr, gateErr)
			}
			wantFail := execution.Event{Stage: execution.Provider, Outcome: execution.Failed, Reason: execution.ProviderUsageExhausted, HTTPStatus: http.StatusOK}
			if !slices.Contains(events, wantFail) {
				t.Fatalf("missing provider_usage_limit_reached event: %+v", events)
			}
			if !gotUsage || lastUsage.QuotaErrorCode != "subscription_sharing_usage_limit_exceeded" || lastUsage.ResponsesFailed != 1 {
				t.Fatalf("unexpected exhaustion analytics: got=%t usage=%+v", gotUsage, lastUsage)
			}
			return
		}

		if turnErr != nil || gateErr != nil {
			t.Fatalf("live Codex round trip failed: turnErr=%v gateErr=%v events=%+v", turnErr, gateErr, events)
		}
		if hits.Load() != 2 {
			t.Fatalf("expected 2 upstream inference requests, got %d", hits.Load())
		}
		mu.Lock()
		defer mu.Unlock()
		if len(seenCacheKeys) != 2 || seenCacheKeys[0] == "" || seenCacheKeys[0] != seenCacheKeys[1] {
			t.Fatalf("prompt_cache_key was not preserved across requests: %+v", seenCacheKeys)
		}
		if len(seenTurnStates) != 2 || seenTurnStates[1] != "turn-state-sticky-99" {
			t.Fatalf("X-Codex-Turn-State sticky routing header was not echoed on 2nd request: %+v", seenTurnStates)
		}
		// Verify exact non-double-counted provider usage totals!
		if !gotUsage || lastUsage.UsageStatus != execution.UsageComplete ||
			lastUsage.InputTokens == nil || *lastUsage.InputTokens != 3000 ||
			lastUsage.CachedInputTokens == nil || *lastUsage.CachedInputTokens != 1300 ||
			lastUsage.UncachedInputTokens == nil || *lastUsage.UncachedInputTokens != 1700 ||
			lastUsage.OutputTokens == nil || *lastUsage.OutputTokens != 250 ||
			lastUsage.ReasoningTokens == nil || *lastUsage.ReasoningTokens != 50 ||
			lastUsage.TotalTokens == nil || *lastUsage.TotalTokens != 3250 ||
			lastUsage.RateLimits == nil || lastUsage.RateLimits.Primary == nil || *lastUsage.RateLimits.Primary.UsedPercent != 38 {
			t.Fatalf("unexpected live Codex analytics: got=%t usage=%+v", gotUsage, lastUsage)
		}
	}

	t.Run("bundled model gpt-6.1-sol caching and analytics", func(t *testing.T) {
		runCase(t, "gpt-6.1-sol", false)
	})
	t.Run("unlisted SIWC model gpt-6.2-sol caching and analytics", func(t *testing.T) {
		runCase(t, "gpt-6.2-sol", false)
	})
	t.Run("HTTP 200 SSE quota exhaustion blocks retries", func(t *testing.T) {
		runCase(t, "gpt-6.2-sol", true)
	})
}
