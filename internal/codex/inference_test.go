package codex

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/http/httptrace"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/grounded042/basecamp/internal/execution"
	"github.com/grounded042/basecamp/internal/siwc"
)

const requestBody = `{"model":"reviewed","stream":true,"store":false,"tool_choice":"auto","parallel_tool_calls":false,
"reasoning":{"effort":"low"},"input":[{"type":"additional_tools","role":"developer","tools":[{"type":"namespace","name":"functions","tools":[
{"type":"function","name":"exec_command"},{"type":"custom","name":"apply_patch"}]}]},{"type":"message","role":"user","content":"fixture"}]}`

type inferenceTransport func(*http.Request) (*http.Response, error)

func (f inferenceTransport) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestInferencePolicy(t *testing.T) {
	for _, tc := range []struct {
		name, host, method, path, bearer, body string
		code                                   int
	}{
		{"allowed", "127.0.0.1:1234", "POST", "/private" + inferencePath, "Bearer synthetic-local", requestBody, 200},
		{"other host", "different.test", "POST", "/private" + inferencePath, "Bearer synthetic-local", requestBody, 404},
		{"other method", "127.0.0.1:1234", "CONNECT", "/private" + inferencePath, "Bearer synthetic-local", requestBody, 404},
		{"wrong path", "127.0.0.1:1234", "POST", "/wrong" + inferencePath, "Bearer synthetic-local", requestBody, 404},
		{"query", "127.0.0.1:1234", "POST", "/private" + inferencePath + "?other=1", "Bearer synthetic-local", requestBody, 404},
		{"upstream bearer", "127.0.0.1:1234", "POST", "/private" + inferencePath, "Bearer synthetic", requestBody, 401},
		{"no bearer", "127.0.0.1:1234", "POST", "/private" + inferencePath, "", requestBody, 401},
		{"other bearer", "127.0.0.1:1234", "POST", "/private" + inferencePath, "Bearer sk-fallback", requestBody, 401},
	} {
		t.Run(tc.name, func(t *testing.T) {
			gate := testInference(func(r *http.Request) (*http.Response, error) {
				if tc.code != 200 {
					t.Error("denied request reached upstream")
				}
				if r.URL.String() != "https://fixed.test"+inferencePath || r.Method != "POST" ||
					r.Header.Get("Authorization") != "Bearer synthetic" || r.Header.Get("Cookie") != "" ||
					r.Header.Get("Proxy-Authorization") != "" || r.Header.Get("X-Forwarded-Host") != "" || r.GetBody != nil {
					t.Error("upstream request escaped its envelope")
				}
				return inferenceResponse(http.StatusOK, "data: test\n\n"), nil
			})
			r := httptest.NewRequest(tc.method, tc.path, strings.NewReader(tc.body))
			r.Host = tc.host
			r.Header.Set("Authorization", tc.bearer)
			r.Header.Set("Cookie", "synthetic-cookie")
			r.Header.Set("Proxy-Authorization", "synthetic-proxy")
			r.Header.Set("X-Forwarded-Host", "unrelated.test")
			w := httptest.NewRecorder()
			gate.ServeHTTP(w, r)
			if w.Code != tc.code {
				t.Fatalf("HTTP %d, want %d", w.Code, tc.code)
			}
		})
	}
}

func TestInferenceRejectsUnsupportedBody(t *testing.T) {
	for _, tc := range []struct{ name, body string }{
		{"wrong model", strings.Replace(requestBody, "reviewed", "other", 1)},
		{"duplicate model key", `{"model":"reviewed","model":"other","stream":true,"store":false,"input":[]}`},
		{"hosted tools in additional_tools", strings.Replace(requestBody, "exec_command", "web_search", 1)},
		{"hosted tools top level", `{"model":"reviewed","stream":true,"store":false,"tools":[{"type":"web_search"}],"input":[]}`},
		{"hosted code_interpreter top level", `{"model":"reviewed","stream":true,"store":false,"tools":[{"type":"code_interpreter"}],"input":[]}`},
		{"hosted mcp top level", `{"model":"reviewed","stream":true,"store":false,"tools":[{"type":"mcp","server_label":"x"}],"input":[]}`},
		{"tool_search top level", `{"model":"reviewed","stream":true,"store":false,"tools":[{"type":"tool_search"}],"input":[]}`},
		{"host code mode", strings.Replace(requestBody, "functions", "code_mode", 1)},
		{"host code mode exec tool", `{"model":"reviewed","stream":true,"store":false,"tools":[{"type":"function","name":"exec"}],"input":[]}`},
		{"duplicate key in tool object", `{"model":"reviewed","stream":true,"store":false,"tools":[{"type":"function","type":"web_search","name":"exec_command"}],"input":[]}`},
		{"duplicate key in input item", `{"model":"reviewed","stream":true,"store":false,"input":[{"type":"message","type":"additional_tools","role":"developer","tools":[{"type":"web_search"}]}]}`},
		{"tools field on non-additional_tools input", `{"model":"reviewed","stream":true,"store":false,"input":[{"type":"message","role":"developer","tools":[{"type":"web_search"}]}]}`},
		{"storage", strings.Replace(requestBody, `"store":false`, `"store":true`, 1)},
		{"non-streaming", strings.Replace(requestBody, `"stream":true`, `"stream":false`, 1)},
		{"fast tier", strings.Replace(requestBody, `"stream":true`, `"stream":true,"service_tier":"priority"`, 1)},
		{"flex tier", strings.Replace(requestBody, `"stream":true`, `"stream":true,"service_tier":"flex"`, 1)},
		{"background", strings.Replace(requestBody, `"stream":true`, `"stream":true,"background":true`, 1)},
		{"continuation", strings.Replace(requestBody, `"stream":true`, `"stream":true,"previous_response_id":"other"`, 1)},
		{"conversation", strings.Replace(requestBody, `"stream":true`, `"stream":true,"conversation":"conv_123"`, 1)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := testInference(nil).validateRequest(strings.NewReader(tc.body)); err == nil {
				t.Fatal("unexpected request was permitted")
			}
		})
	}
}

func TestInferenceAllowsToolFreeCompaction(t *testing.T) {
	const compactRequest = `{"model":"reviewed","stream":true,"store":false,"tool_choice":"auto","parallel_tool_calls":false,
	"reasoning":{"effort":"low"},"input":[{"type":"message","role":"user","content":"Summarize the conversation."}]}`
	gate := testInference(nil)
	if _, err := gate.validateRequest(strings.NewReader(compactRequest)); err != nil {
		t.Fatalf("tool-free Responses Lite request denied: %v", err)
	}
	hosted := strings.Replace(compactRequest, `"stream":true`, `"stream":true,"tools":[{"type":"web_search"}]`, 1)
	if _, err := gate.validateRequest(strings.NewReader(hosted)); err == nil {
		t.Fatal("tool-free compaction permitted a hosted tool")
	}
}

func TestInferencePreservesNativeRequestSemanticsAndCachingHeaders(t *testing.T) {
	// Native Codex request with high reasoning, parallel tool calls, explicit
	// prompt_cache_key, client_metadata, instructions, top-level worker tools,
	// custom tool_choice, and specific field ordering.
	nativeBody := `{"model":"reviewed","stream":true,"store":false,"instructions":"native instructions","tool_choice":"required","parallel_tool_calls":true,"reasoning":{"effort":"high","summary":"auto"},"prompt_cache_key":"thr_abc123","client_metadata":{"codex_turn_state":"ts-1"},"tools":[{"type":"function","name":"exec_command"},{"type":"function","name":"update_plan"},{"type":"custom","name":"apply_patch"}],"input":[{"type":"message","role":"user","content":"implement feature"}]}`

	var gotBody string
	var gotReqHeaders http.Header
	gate := testInference(func(r *http.Request) (*http.Response, error) {
		b, err := io.ReadAll(r.Body)
		if err != nil {
			return nil, err
		}
		gotBody = string(b)
		gotReqHeaders = r.Header.Clone()
		resp := inferenceResponse(http.StatusOK,
			"data: {\"type\":\"response.created\",\"response\":{\"id\":\"resp_native_1\"}}\n\n"+
				"data: {\"type\":\"response.completed\",\"response\":{\"id\":\"resp_native_1\",\"usage\":{\"input_tokens\":1000,\"input_tokens_details\":{\"cached_tokens\":800},\"output_tokens\":200,\"output_tokens_details\":{\"reasoning_tokens\":50},\"total_tokens\":1200}}}\n\n",
		)
		resp.Header.Set("X-Codex-Turn-State", "sticky-state-token-42")
		resp.Header.Set("X-Reasoning-Included", "true")
		resp.Header.Set("Openai-Model", "reviewed-2026-12")
		resp.Header.Set("X-Request-Id", "req_abc123")
		resp.Header.Set("X-Codex-Primary-Used-Percent", "42.5")
		resp.Header.Set("X-Codex-Primary-Window-Minutes", "300")
		resp.Header.Set("X-Codex-Primary-Reset-At", "1796850000")
		resp.Header.Set("Set-Cookie", "secret-cookie")
		resp.Header.Set("X-Private-Upstream", "must-not-leak")
		return resp, nil
	})

	req := httptest.NewRequest(http.MethodPost, gate.path+inferencePath, strings.NewReader(nativeBody))
	req.Host = gate.host
	req.Header.Set("Authorization", gate.localBearer)
	req.Header.Set("Session-Id", "sess_001")
	req.Header.Set("Thread-Id", "thr_abc123")
	req.Header.Set("X-Client-Request-Id", "thr_abc123")
	req.Header.Set("X-Codex-Turn-State", "prior-sticky-state")
	req.Header.Set("X-Openai-Internal-Codex-Responses-Lite", "true")
	req.Header.Set("User-Agent", "basecamp/0.1.0 (codex 0.169.0)")
	req.Header.Set("Originator", "basecamp")
	req.Header.Set("Cookie", "must-strip")
	req.Header.Set("Chatgpt-Account-Id", "must-strip")
	req.Header.Set("Openai-Organization", "must-strip")

	w := httptest.NewRecorder()
	gate.ServeHTTP(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("native request denied: HTTP %d (%s)", w.Code, w.Body.String())
	}
	if gotBody != nativeBody {
		t.Fatalf("request body was mutated:\ngot:  %s\nwant: %s", gotBody, nativeBody)
	}
	for k, want := range map[string]string{
		"Session-Id":                             "sess_001",
		"Thread-Id":                              "thr_abc123",
		"X-Client-Request-Id":                    "thr_abc123",
		"X-Codex-Turn-State":                     "prior-sticky-state",
		"X-Openai-Internal-Codex-Responses-Lite": "true",
		"User-Agent":                             "basecamp/0.1.0 (codex 0.169.0)",
		"Originator":                             "basecamp",
		"Authorization":                          "Bearer synthetic",
	} {
		if got := gotReqHeaders.Get(k); got != want {
			t.Errorf("outbound header %s = %q, want %q", k, got, want)
		}
	}
	for _, stripped := range []string{"Cookie", "Chatgpt-Account-Id", "Openai-Organization"} {
		if got := gotReqHeaders.Get(stripped); got != "" {
			t.Errorf("sensitive outbound header %s leaked: %q", stripped, got)
		}
	}
	for k, want := range map[string]string{
		"X-Codex-Turn-State":             "sticky-state-token-42",
		"X-Reasoning-Included":           "true",
		"Openai-Model":                   "reviewed-2026-12",
		"X-Request-Id":                   "req_abc123",
		"X-Codex-Primary-Used-Percent":   "42.5",
		"X-Codex-Primary-Window-Minutes": "300",
	} {
		if got := w.Header().Get(k); got != want {
			t.Errorf("inbound response header %s = %q, want %q", k, got, want)
		}
	}
	for _, stripped := range []string{"Set-Cookie", "X-Private-Upstream"} {
		if got := w.Header().Get(stripped); got != "" {
			t.Errorf("unsafe response header %s leaked: %q", stripped, got)
		}
	}

	snap := gate.tracker().snapshot()
	if snap.Model != "reviewed" || snap.ServerModel != "reviewed-2026-12" || snap.ReasoningEffort != "high" {
		t.Fatalf("unexpected model/effort analytics: %+v", snap)
	}
	if snap.UsageStatus != execution.UsageComplete || snap.RequestsDispatched != 1 || snap.ResponsesCompleted != 1 ||
		snap.InputTokens == nil || *snap.InputTokens != 1000 ||
		snap.CachedInputTokens == nil || *snap.CachedInputTokens != 800 ||
		snap.UncachedInputTokens == nil || *snap.UncachedInputTokens != 200 ||
		snap.OutputTokens == nil || *snap.OutputTokens != 200 ||
		snap.ReasoningTokens == nil || *snap.ReasoningTokens != 50 ||
		snap.TotalTokens == nil || *snap.TotalTokens != 1200 ||
		snap.InputCacheHitRate == nil || *snap.InputCacheHitRate != 0.8 {
		t.Fatalf("unexpected token analytics: %+v", snap)
	}
	if snap.RateLimits == nil || snap.RateLimits.Primary == nil || snap.RateLimits.Primary.UsedPercent == nil || *snap.RateLimits.Primary.UsedPercent != 42.5 {
		t.Fatalf("expected provider rate limits captured from headers, got %+v", snap.RateLimits)
	}
}

func TestInferenceQuotaExhaustionInsideHTTP200Stream(t *testing.T) {
	for _, tc := range []struct {
		name      string
		sseBody   string
		wantCode  string
		wantUsage bool
	}{
		{
			name: "response.failed subscription_sharing_usage_limit_exceeded",
			sseBody: "event: response.failed\n" +
				"data: {\"type\":\"response.failed\",\"response\":{\"id\":\"resp_q1\",\"error\":{\"code\":\"subscription_sharing_usage_limit_exceeded\",\"message\":\"Usage limit reached\"}}}\n\n",
			wantCode: "subscription_sharing_usage_limit_exceeded",
		},
		{
			name:      "response.failed insufficient_quota with partial usage",
			sseBody:   "data: {\"type\":\"response.failed\",\"response\":{\"id\":\"resp_q2\",\"error\":{\"code\":\"insufficient_quota\",\"message\":\"Quota exceeded\"},\"usage\":{\"input_tokens\":500,\"input_tokens_details\":{\"cached_tokens\":400},\"output_tokens\":0,\"total_tokens\":500}}}\n\n",
			wantCode:  "insufficient_quota",
			wantUsage: true,
		},
		{
			name:     "top-level error event subscription_sharing_usage_limit_exceeded",
			sseBody:  "data: {\"type\":\"error\",\"error\":{\"code\":\"subscription_sharing_usage_limit_exceeded\",\"message\":\"Limit exceeded\"}}\n\n",
			wantCode: "subscription_sharing_usage_limit_exceeded",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var events []execution.Event
			var usages []execution.InferenceUsage
			var hits int
			gate := testInference(func(*http.Request) (*http.Response, error) {
				hits++
				return inferenceResponse(http.StatusOK, tc.sseBody), nil
			})
			ctx := execution.WithObserver(t.Context(), func(e execution.Event) error {
				events = append(events, e)
				return nil
			})
			ctx = execution.WithUsageObserver(ctx, func(u execution.InferenceUsage) error {
				usages = append(usages, u)
				return nil
			})
			gate.observe = ctx

			w1 := inferenceCall(gate)
			if w1.Code != http.StatusOK || hits != 1 {
				t.Fatalf("first call: code=%d hits=%d", w1.Code, hits)
			}
			// Subsequent native Codex retry MUST be blocked immediately with zero upstream dispatch!
			w2 := inferenceCall(gate)
			if w2.Code != http.StatusForbidden || hits != 1 {
				t.Fatalf("retry after in-stream quota exhaustion reached upstream: code=%d hits=%d", w2.Code, hits)
			}
			if err := gate.result(nil); err == nil || !strings.Contains(err.Error(), tc.wantCode) {
				t.Fatalf("expected quota exhaustion error with %q, got %v", tc.wantCode, err)
			}
			wantFail := execution.Event{
				Stage: execution.Provider, Outcome: execution.Failed,
				Reason: execution.ProviderUsageExhausted, HTTPStatus: http.StatusOK,
			}
			if !slices.Contains(events, wantFail) {
				t.Fatalf("missing provider_usage_limit_reached event: %+v", events)
			}
			snap := gate.tracker().snapshot()
			if snap.RequestsDispatched != 1 || snap.ResponsesFailed != 1 || snap.ResponsesCompleted != 0 ||
				snap.Retries != 0 || snap.QuotaErrorCode != tc.wantCode {
				t.Fatalf("unexpected exhaustion analytics: %+v", snap)
			}
			if tc.wantUsage {
				if snap.InputTokens == nil || *snap.InputTokens != 500 || snap.UsageStatus != execution.UsageComplete {
					t.Fatalf("expected partial/reported usage preserved on quota error, got %+v", snap)
				}
			} else {
				if snap.InputTokens != nil || snap.UsageStatus != execution.UsageUnavailable {
					t.Fatalf("expected unavailable usage when omitted on quota failure, got %+v", snap)
				}
			}
			if len(usages) == 0 || usages[len(usages)-1].QuotaErrorCode != tc.wantCode {
				t.Fatalf("usage observer did not persist final exhaustion snapshot: %+v", usages)
			}
		})
	}
}

func TestInferenceTransientStreamErrorPreservesNativeRetries(t *testing.T) {
	var events []execution.Event
	var hits int
	gate := testInference(func(*http.Request) (*http.Response, error) {
		hits++
		switch hits {
		case 1:
			return inferenceResponse(http.StatusOK,
				"data: {\"type\":\"response.failed\",\"response\":{\"id\":\"resp_t1\",\"error\":{\"code\":\"subscription_sharing_usage_unavailable\",\"message\":\"try again\"}}}\n\n",
			), nil
		case 2:
			return inferenceResponse(http.StatusOK,
				"data: {\"type\":\"response.failed\",\"response\":{\"id\":\"resp_t2\",\"error\":{\"code\":\"server_is_overloaded\",\"message\":\"busy\"}}}\n\n",
			), nil
		default:
			return inferenceResponse(http.StatusOK,
				"data: {\"type\":\"response.completed\",\"response\":{\"id\":\"resp_ok\",\"usage\":{\"input_tokens\":600,\"input_tokens_details\":{\"cached_tokens\":300},\"output_tokens\":100,\"total_tokens\":700}}}\n\n",
			), nil
		}
	})
	gate.observe = execution.WithObserver(t.Context(), func(e execution.Event) error {
		events = append(events, e)
		return nil
	})
	for i := range 3 {
		if w := inferenceCall(gate); w.Code != http.StatusOK {
			t.Fatalf("call %d returned HTTP %d", i+1, w.Code)
		}
	}
	if err := gate.result(nil); err != nil {
		t.Fatalf("expected recovery after transient stream errors, got %v", err)
	}
	snap := gate.tracker().snapshot()
	if hits != 3 || snap.RequestsDispatched != 3 || snap.ResponsesInterrupted != 2 || snap.ResponsesCompleted != 1 || snap.Retries != 2 {
		t.Fatalf("unexpected retry analytics: hits=%d snap=%+v", hits, snap)
	}
	// Two transient streams lacked usage -> status must honestly be partial!
	if snap.UsageStatus != execution.UsagePartial || snap.ResponsesWithUsage != 1 || snap.ResponsesWithoutUsage != 2 {
		t.Fatalf("expected partial usage status after missing-usage retries, got %+v", snap)
	}
	if snap.InputTokens == nil || *snap.InputTokens != 600 || snap.ReasoningTokens != nil {
		t.Fatalf("unexpected token breakdown (reasoning should stay nil when omitted): %+v", snap)
	}
	wantRec := execution.Event{
		Stage: execution.Provider, Outcome: execution.Recoverable,
		Reason: execution.ProviderStreamTransient, HTTPStatus: http.StatusOK,
	}
	if !slices.Contains(events, wantRec) {
		t.Fatalf("expected recoverable provider_stream_transient_error event, got %+v", events)
	}
}

func TestUsageTrackerDeduplicationCompactionAndMissingData(t *testing.T) {
	tr := newUsageTracker("gpt-6.2-sol")
	ctx := t.Context()

	// Before any response reports usage: explicitly unavailable, nil token pointers.
	if s := tr.snapshot(); s.UsageStatus != execution.UsageUnavailable || s.InputTokens != nil || s.OutputTokens != nil || s.TotalTokens != nil {
		t.Fatalf("initial usage must be unavailable with nil pointers: %+v", s)
	}

	req1 := tr.recordDispatch(ctx, "medium")
	i64 := func(v int64) *int64 { return &v }
	u1 := &providerTokenUsage{
		InputTokens:       i64(10000),
		CachedInputTokens: i64(8000),
		OutputTokens:      i64(500),
		ReasoningTokens:   i64(150),
		TotalTokens:       i64(10500),
	}
	tr.recordResponseOutcome(ctx, req1, "completed", "resp_1", u1, false, "", false)
	// Duplicate response_id must not double-count tokens!
	tr.recordResponseOutcome(ctx, req1, "completed", "resp_1", u1, false, "", false)

	// Codex emits thread/tokenUsage/updated with cumulative total AND modelContextWindow.
	// Provider SSE totals must NOT be double-counted or overwritten by Codex's cumulative total!
	win := int64(272000)
	codexTotal := codexTokenBreakdown{TotalTokens: 10500, InputTokens: 10000, CachedInputTokens: 8000, OutputTokens: 500, ReasoningOutputTokens: 150}
	codexLast1 := codexTokenBreakdown{TotalTokens: 10500, InputTokens: 10000, CachedInputTokens: 8000, OutputTokens: 500}
	tr.recordCodexTokenUsage(ctx, codexTotal, codexLast1, &win)
	// Duplicate identical Codex notification is a no-op.
	tr.recordCodexTokenUsage(ctx, codexTotal, codexLast1, &win)

	// Second request grows context to 90,000, then compaction drops current context to 25,000.
	req2 := tr.recordDispatch(ctx, "medium")
	u2 := &providerTokenUsage{
		InputTokens:       i64(88000),
		CachedInputTokens: i64(70000),
		OutputTokens:      i64(2000),
		ReasoningTokens:   i64(600),
		TotalTokens:       i64(90000),
	}
	tr.recordResponseOutcome(ctx, req2, "completed", "resp_2", u2, false, "", false)
	tr.recordCompaction(ctx)
	codexLastAfterCompact := codexTokenBreakdown{TotalTokens: 25000, InputTokens: 24000, CachedInputTokens: 0, OutputTokens: 1000}
	tr.recordCodexTokenUsage(ctx, codexTokenBreakdown{TotalTokens: 100500, InputTokens: 98000, OutputTokens: 2500}, codexLastAfterCompact, &win)

	s := tr.snapshot()
	if s.UsageStatus != execution.UsageComplete {
		t.Fatalf("expected complete status, got %s", s.UsageStatus)
	}
	if *s.InputTokens != 98000 || *s.CachedInputTokens != 78000 || *s.UncachedInputTokens != 20000 ||
		*s.OutputTokens != 2500 || *s.ReasoningTokens != 750 || *s.TotalTokens != 100500 {
		t.Fatalf("unexpected summed tokens (possible double-counting): %+v", s)
	}
	if s.CurrentContextTokens == nil || *s.CurrentContextTokens != 25000 ||
		s.PeakContextTokens == nil || *s.PeakContextTokens != 90000 ||
		s.ContextWindowTokens == nil || *s.ContextWindowTokens != 272000 ||
		s.ContextCompactions != 1 {
		t.Fatalf("unexpected context/compaction tracking: %+v", s)
	}
	if s.PeakContextUtilization == nil || s.CurrentContextUtilization == nil ||
		*s.PeakContextUtilization <= *s.CurrentContextUtilization {
		t.Fatalf("expected peak utilization > current utilization after compaction: cur=%v peak=%v",
			s.CurrentContextUtilization, s.PeakContextUtilization)
	}

	// Explicit zero reporting must stay 0 (non-nil), distinct from unavailable.
	trZero := newUsageTracker("gpt-6.2-sol")
	r0 := trZero.recordDispatch(ctx, "")
	trZero.recordResponseOutcome(ctx, r0, "completed", "resp_zero", &providerTokenUsage{
		InputTokens: i64(0), OutputTokens: i64(0), TotalTokens: i64(0),
	}, false, "", false)
	sz := trZero.snapshot()
	if sz.UsageStatus != execution.UsageComplete || sz.InputTokens == nil || *sz.InputTokens != 0 ||
		sz.CachedInputTokens != nil || sz.ReasoningTokens != nil || sz.InputCacheHitRate != nil {
		t.Fatalf("explicit zero vs omitted detail mismatch: %+v", sz)
	}
}

func TestInferenceBudget(t *testing.T) {
	t.Run("unset limit permits more than three sequential requests", func(t *testing.T) {
		var upstreamHits int
		gate := testInference(func(r *http.Request) (*http.Response, error) {
			upstreamHits++
			return inferenceResponse(http.StatusOK, "data: test\n\n"), nil
		})
		const wantRequests = 7
		for i := range wantRequests {
			if w := inferenceCall(gate); w.Code != http.StatusOK {
				t.Fatalf("request %d returned %d", i+1, w.Code)
			}
		}
		var audit strings.Builder
		if err := gate.result(&audit); err != nil || upstreamHits != wantRequests ||
			!strings.Contains(audit.String(), fmt.Sprintf("%d attempts, %d responses streamed (no request cap).", wantRequests, wantRequests)) {
			t.Fatalf("unexpected unbounded usage report: err=%v hits=%d audit=%q", err, upstreamHits, audit.String())
		}
	})

	t.Run("explicit owner limit is enforced and reported", func(t *testing.T) {
		var events []execution.Event
		gate := testInference(func(r *http.Request) (*http.Response, error) {
			return inferenceResponse(http.StatusOK, "data: test\n\n"), nil
		})
		gate.maxRequests = 4
		gate.observe = execution.WithObserver(t.Context(), func(e execution.Event) error {
			events = append(events, e)
			return nil
		})
		for i := range 4 {
			if w := inferenceCall(gate); w.Code != http.StatusOK {
				t.Fatalf("request %d returned %d", i+1, w.Code)
			}
		}
		var audit strings.Builder
		if err := gate.result(&audit); err != nil || !strings.Contains(audit.String(), "4 attempts, 4 responses streamed (limit 4).") {
			t.Fatalf("missing bounded, secret-free usage report: %v %q", err, audit.String())
		}
		if w := inferenceCall(gate); w.Code != http.StatusTooManyRequests || gate.started != 4 || gate.result(nil) == nil {
			t.Fatal("explicit request limit did not fail closed")
		}
		last := events[len(events)-1]
		if last.Stage != execution.Provider || last.Outcome != execution.Failed || last.Reason != execution.InferenceLimitReached {
			t.Fatalf("expected owner_inference_limit_reached event, got %+v", last)
		}
	})
}

func TestInferenceFailureSticks(t *testing.T) {
	for _, tc := range []struct {
		name      string
		transport inferenceTransport
	}{
		{"redirect", func(*http.Request) (*http.Response, error) {
			response := inferenceResponse(http.StatusTemporaryRedirect, "synthetic secret")
			response.Header.Set("Location", "https://unrelated.test/secret")
			return response, nil
		}},
		{"revoked", func(*http.Request) (*http.Response, error) {
			return inferenceResponse(http.StatusUnauthorized, "synthetic secret"), nil
		}},
		{"forbidden", func(*http.Request) (*http.Response, error) {
			return inferenceResponse(http.StatusForbidden, "synthetic secret"), nil
		}},
		{"usage exhausted", func(*http.Request) (*http.Response, error) {
			return inferenceResponse(http.StatusTooManyRequests, "synthetic purchase or reset offer"), nil
		}},
		{"no response after connecting", func(r *http.Request) (*http.Response, error) {
			if trace := httptrace.ContextClientTrace(r.Context()); trace != nil {
				trace.GotConn(httptrace.GotConnInfo{})
			}
			return nil, errors.New("synthetic secret")
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			gate := testInference(tc.transport)
			w := inferenceCall(gate)
			if w.Header().Get("Location") != "" || strings.Contains(w.Body.String(), "synthetic secret") ||
				strings.Contains(w.Body.String(), "purchase") || gate.result(nil) == nil ||
				inferenceCall(gate).Code != http.StatusForbidden || gate.started != 1 {
				t.Fatal("provider failure allowed redirect, leakage, retry or a successful result")
			}
		})
	}
}

func TestInferenceForwardsResponseForNativeCodexParsing(t *testing.T) {
	const stream = "data: synthetic fixture\n\n"
	for _, media := range []string{"text/event-stream; charset=utf-8", "", "application/json"} {
		gate := testInference(func(*http.Request) (*http.Response, error) {
			resp := inferenceResponse(http.StatusOK, stream)
			resp.Header.Set("Content-Type", media)
			return resp, nil
		})
		w := inferenceCall(gate)
		want := media
		if want == "" {
			want = "text/event-stream"
		}
		if w.Code != http.StatusOK || w.Header().Get("Content-Type") != want ||
			w.Body.String() != stream || gate.result(nil) != nil {
			t.Fatalf("provider response altered: HTTP %d, media %q", w.Code, media)
		}
	}
}

func TestLargeInferenceRequest(t *testing.T) {
	message := `{"type":"message","role":"user","content":"` + strings.Repeat("x", 512<<10) + `"}`
	large := strings.Replace(requestBody, `{"type":"message","role":"user","content":"fixture"}`,
		strings.Repeat(message+",", 2)+strings.Replace(message, strings.Repeat("x", 512<<10), strings.Repeat("y", 3<<20), 1), 1)
	gate := testInference(func(r *http.Request) (*http.Response, error) {
		if r.ContentLength <= 2<<20 || r.GetBody != nil {
			t.Errorf("incorrect upstream framing: length=%d rewindable=%t", r.ContentLength, r.GetBody != nil)
		}
		n, err := io.Copy(io.Discard, r.Body)
		if err != nil || n != r.ContentLength {
			t.Errorf("upstream request read %d bytes: %v", n, err)
		}
		return inferenceResponse(http.StatusOK, "data: test\n\n"), nil
	})
	r := inferenceRequest(gate)
	r.Body = io.NopCloser(strings.NewReader(large))
	w := httptest.NewRecorder()
	gate.ServeHTTP(w, r)
	if w.Code != http.StatusOK || gate.result(nil) != nil {
		t.Fatalf("large multi-item inference failed: HTTP %d, %v", w.Code, gate.result(nil))
	}
}

func TestLargeInferenceResponse(t *testing.T) {
	for _, headerless := range []bool{false, true} {
		t.Run(fmt.Sprintf("headerless=%t", headerless), func(t *testing.T) {
			// Include a large individual frame as well as a large cumulative
			// response. The first share must flush before the provider sends more.
			first := ": keepalive\n\n"
			rest := "data: " + strings.Repeat("x", 5<<20) + "\n\n"
			gate := testInference(nil)
			gate.target = subscriptionURL
			w := httptest.NewRecorder()
			gate.transport = inferenceTransport(func(*http.Request) (*http.Response, error) {
				resp := inferenceResponse(http.StatusOK, "")
				if headerless {
					resp.Header.Del("Content-Type")
				}
				resp.ContentLength = int64(len(first) + len(rest))
				resp.Body = io.NopCloser(io.MultiReader(strings.NewReader(first), readerFunc(func([]byte) (int, error) {
					if !w.Flushed || w.Body.String() != first {
						t.Error("first chunk was buffered until the rest arrived")
					}
					return 0, io.EOF
				}), strings.NewReader(rest)))
				return resp, nil
			})
			gate.ServeHTTP(w, inferenceRequest(gate))
			if w.Code != http.StatusOK || w.Body.Len() != len(first)+len(rest) || gate.result(nil) != nil {
				t.Fatalf("large stream truncated or rejected: HTTP %d, %d bytes", w.Code, w.Body.Len())
			}
		})
	}
}

type readerFunc func([]byte) (int, error)

func (f readerFunc) Read(p []byte) (int, error) { return f(p) }

func TestInferenceRecoversWithinAttempt(t *testing.T) {
	const sustained = 300
	var events []execution.Event
	hits := 0
	gate := testInference(func(*http.Request) (*http.Response, error) {
		hits++
		switch hits {
		case 1:
			return nil, errors.New("private connection details")
		case 2:
			return inferenceResponse(http.StatusServiceUnavailable, "private provider body"), nil
		case 3:
			resp := inferenceResponse(http.StatusOK, ": keepalive\n\n")
			resp.Body = io.NopCloser(io.MultiReader(resp.Body, errorReader{}))
			return resp, nil
		default:
			return inferenceResponse(http.StatusOK, "data: {\"type\":\"response.completed\"}\n\n"), nil
		}
	})
	gate.observe = execution.WithObserver(t.Context(), func(e execution.Event) error {
		events = append(events, e)
		return nil
	})
	for i := range sustained {
		w := inferenceCall(gate)
		want := http.StatusOK
		if i < 2 {
			want = http.StatusServiceUnavailable
		}
		if w.Code != want || strings.Contains(w.Body.String(), "private") || hits != i+1 {
			t.Fatalf("request %d got HTTP %d after %d upstream hits", i+1, w.Code, hits)
		}
	}
	var audit strings.Builder
	if err := gate.result(&audit); err != nil || !strings.Contains(audit.String(), "300 attempts, 297 responses streamed") {
		t.Fatalf("job failed after recovery: %v (%s)", err, &audit)
	}
	if !strings.Contains(audit.String(), "Subscription inference interruptions: 3.") {
		t.Fatalf("audit omitted the interruption count: %s", &audit)
	}
	if len(events) != 2*sustained {
		t.Fatalf("unexpected number of accounting events: %d", len(events))
	}
	want := []execution.Event{
		{Stage: execution.Provider, Outcome: execution.Recoverable, Reason: execution.ProviderConnectFailed},
		{Stage: execution.Provider, Outcome: execution.Recoverable, Reason: execution.ProviderTransient, HTTPStatus: 503},
		{Stage: execution.Provider, Outcome: execution.Recoverable, Reason: execution.StreamInterrupted},
	}
	for i, ev := range want {
		if events[2*i].Outcome != execution.Dispatched || events[2*i+1] != ev {
			t.Fatalf("unexpected recovery evidence: %+v", events[:6])
		}
	}
}

func testInference(transport inferenceTransport) *inference {
	return &inference{
		host: "127.0.0.1:1234", path: "/private", target: "https://fixed.test" + inferencePath,
		model: "reviewed", transport: transport, localBearer: "Bearer synthetic-local", accessToken: "synthetic",
	}
}

func inferenceRequest(gate *inference) *http.Request {
	r := httptest.NewRequest(http.MethodPost, gate.path+inferencePath, strings.NewReader(requestBody))
	r.Host = gate.host
	r.Header.Set("Authorization", gate.localBearer)
	return r
}

func inferenceCall(gate *inference) *httptest.ResponseRecorder {
	w := httptest.NewRecorder()
	gate.ServeHTTP(w, inferenceRequest(gate))
	return w
}

func inferenceResponse(code int, body string) *http.Response {
	return &http.Response{
		StatusCode: code, Header: http.Header{"Content-Type": {"text/event-stream"}},
		Body: io.NopCloser(strings.NewReader(body)), ContentLength: -1,
	}
}

func TestInferenceEvidencePrecedesDispatchAndDistinguishesOutcomes(t *testing.T) {
	for _, tc := range []struct {
		name                      string
		status                    int
		truncated, refuseEvidence bool
		want                      execution.Outcome
		reason                    execution.Reason
	}{
		{name: "forwarded", status: 200, want: execution.Forwarded},
		{name: "credential refused", status: 401, want: execution.Failed, reason: execution.ProviderCredential},
		{name: "stream interrupted", status: 200, truncated: true, want: execution.Recoverable, reason: execution.StreamInterrupted},
		{name: "evidence unavailable", status: 200, refuseEvidence: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var events []execution.Event
			var hits int
			gate := testInference(func(r *http.Request) (*http.Response, error) {
				hits++
				if len(events) != 1 || events[0].Outcome != execution.Dispatched {
					t.Error("upstream called before durable dispatch evidence")
				}
				reply := inferenceResponse(tc.status, "data: synthetic-stream\n\n")
				if tc.truncated {
					reply.Body = io.NopCloser(io.MultiReader(reply.Body, errorReader{}))
				}
				return reply, nil
			})
			gate.observe = execution.WithObserver(t.Context(), func(e execution.Event) error {
				if tc.refuseEvidence {
					return errors.New("synthetic storage failure")
				}
				events = append(events, e)
				return nil
			})
			inferenceCall(gate)
			if tc.refuseEvidence {
				if hits != 0 || gate.result(nil) == nil {
					t.Fatalf("lack of durable evidence allowed upstream: %d", hits)
				}
				return
			}
			want := []execution.Event{
				{Stage: execution.Provider, Outcome: execution.Dispatched},
				{Stage: execution.Provider, Outcome: tc.want, Reason: tc.reason},
			}
			if tc.status != 200 {
				want[1].HTTPStatus = tc.status
			}
			if hits != 1 || !slices.Equal(events, want) {
				t.Fatalf("unexpected inference evidence: %v (%d upstream hits)", events, hits)
			}
		})
	}
}

func TestInferenceRecoveryRequiresDurableEvidence(t *testing.T) {
	hits := 0
	gate := testInference(func(*http.Request) (*http.Response, error) {
		hits++
		return inferenceResponse(http.StatusServiceUnavailable, ""), nil
	})
	recordErr := errors.New("synthetic evidence storage failure")
	gate.observe = execution.WithObserver(t.Context(), func(e execution.Event) error {
		if e.Outcome == execution.Recoverable {
			return recordErr
		}
		return nil
	})
	if w := inferenceCall(gate); w.Code != http.StatusServiceUnavailable {
		t.Fatalf("initial transient response: HTTP %d", w.Code)
	}
	if w := inferenceCall(gate); w.Code != http.StatusForbidden || hits != 1 || !errors.Is(gate.result(nil), recordErr) {
		t.Fatalf("inference continued after accounting failure: HTTP %d, %d upstream hits", w.Code, hits)
	}
}

type errorReader struct{}

func (errorReader) Read([]byte) (int, error) { return 0, io.ErrUnexpectedEOF }

func TestInferenceMidTaskCredentialRenewal(t *testing.T) {
	current := time.Date(2026, 12, 6, 10, 0, 0, 0, time.UTC)
	nowFn := func() time.Time { return current }

	tok1 := syntheticPlanToken(map[string]any{"exp": current.Add(10 * time.Minute).Unix(), "jti": "tok-1"})
	tok2 := syntheticPlanToken(map[string]any{"exp": current.Add(70 * time.Minute).Unix(), "jti": "tok-2"})
	tok3 := syntheticPlanToken(map[string]any{"exp": current.Add(130 * time.Minute).Unix(), "jti": "tok-3"})
	earliestRefresh := current.Add(8 * time.Minute)

	var refreshCalls int
	var seenUpstreamBearers []string
	var events []execution.Event

	agent, err := NewSubscriptionWithOptions("/reviewed/bin/codex", "reviewed", strings.NewReader(tok1), SubscriptionOptions{
		Now: nowFn,
		Refresher: func(context.Context) (string, error) {
			refreshCalls++
			if current.Before(earliestRefresh) {
				return "", siwc.ErrRenewalNotReady
			}
			if refreshCalls == 2 {
				return tok2, nil
			}
			return tok3, nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if agent.subscription.localToken == "" || agent.subscription.localToken == tok1 {
		t.Fatal("local proxy bearer must be distinct from the SIWC OAuth access token")
	}

	gate := &inference{
		host:        "127.0.0.1:1234",
		path:        "/private",
		target:      "https://fixed.test" + inferencePath,
		model:       "reviewed",
		localToken:  agent.subscription.localToken,
		localBearer: "Bearer " + agent.subscription.localToken,
		accessToken: agent.subscription.accessToken,
		tokenExp:    agent.subscription.tokenExp,
		refresher:   agent.subscription.refresher,
		now:         nowFn,
		observe: execution.WithObserver(t.Context(), func(e execution.Event) error {
			events = append(events, e)
			return nil
		}),
		transport: inferenceTransport(func(r *http.Request) (*http.Response, error) {
			seenUpstreamBearers = append(seenUpstreamBearers, r.Header.Get("Authorization"))
			return inferenceResponse(http.StatusOK, "data: ok\n\n"), nil
		}),
	}

	callLocal := func() *httptest.ResponseRecorder {
		r := httptest.NewRequest(http.MethodPost, gate.path+inferencePath, strings.NewReader(requestBody))
		r.Host = gate.host
		r.Header.Set("Authorization", gate.localBearer)
		w := httptest.NewRecorder()
		gate.ServeHTTP(w, r)
		return w
	}

	// 1. Fresh initial token at T+1m: dispatches directly without hitting refresher.
	current = current.Add(1 * time.Minute)
	if w := callLocal(); w.Code != http.StatusOK || refreshCalls != 0 {
		t.Fatalf("req 1: code=%d refreshCalls=%d", w.Code, refreshCalls)
	}

	// 2. At T+7m30s (within proactiveRefreshWindow, before earliest_refresh_at):
	// refresher returns ErrRenewalNotReady, current token still has 2m30s (>30s),
	// so guard respects earliest_refresh_at and continues with tok1.
	current = current.Add(6*time.Minute + 30*time.Second)
	if w := callLocal(); w.Code != http.StatusOK || refreshCalls != 1 {
		t.Fatalf("req 2 (deferred by earliest_refresh_at): code=%d refreshCalls=%d", w.Code, refreshCalls)
	}

	// 3. At T+8m30s (past earliest_refresh_at): durable renewal rotates to tok2.
	current = current.Add(1 * time.Minute)
	if w := callLocal(); w.Code != http.StatusOK || refreshCalls != 2 {
		t.Fatalf("req 3 (first rotation): code=%d refreshCalls=%d", w.Code, refreshCalls)
	}

	// 4. At T+68m (over an hour into the task, approaching tok2 expiry): rotates to tok3.
	current = current.Add(59*time.Minute + 30*time.Second)
	if w := callLocal(); w.Code != http.StatusOK || refreshCalls != 3 {
		t.Fatalf("req 4 (second rotation): code=%d refreshCalls=%d", w.Code, refreshCalls)
	}

	if err := gate.result(nil); err != nil {
		t.Fatalf("expected successful multi-hour renewal result, got %v", err)
	}
	wantBearers := []string{"Bearer " + tok1, "Bearer " + tok1, "Bearer " + tok2, "Bearer " + tok3}
	if !slices.Equal(seenUpstreamBearers, wantBearers) {
		t.Fatalf("unexpected upstream bearer sequence: got %d entries, want %d", len(seenUpstreamBearers), len(wantBearers))
	}
	renewals := 0
	for _, ev := range events {
		if ev.Stage == execution.SubscriptionRenewal && ev.Outcome == execution.Passed {
			renewals++
		}
	}
	if renewals != 2 {
		t.Fatalf("expected 2 subscription_renewal passed events, got %d (%v)", renewals, events)
	}
}

func TestInferenceProviderUsageExhaustionAndAuthExpiry(t *testing.T) {
	t.Run("provider HTTP 429 reports usage exhaustion without retry", func(t *testing.T) {
		var events []execution.Event
		var hits int
		gate := testInference(func(*http.Request) (*http.Response, error) {
			hits++
			return inferenceResponse(http.StatusTooManyRequests, "credit purchase prompt canary"), nil
		})
		gate.observe = execution.WithObserver(t.Context(), func(e execution.Event) error {
			events = append(events, e)
			return nil
		})
		w := inferenceCall(gate)
		if w.Code != http.StatusBadGateway || hits != 1 || strings.Contains(w.Body.String(), "canary") {
			t.Fatalf("unexpected 429 handling: code=%d hits=%d body=%q", w.Code, hits, w.Body.String())
		}
		if inferenceCall(gate).Code != http.StatusForbidden || hits != 1 {
			t.Fatalf("subsequent call after 429 reached upstream: hits=%d", hits)
		}
		want := execution.Event{Stage: execution.Provider, Outcome: execution.Failed, Reason: execution.ProviderUsageExhausted, HTTPStatus: 429}
		if len(events) != 2 || events[1] != want {
			t.Fatalf("got events %+v, want %+v", events, want)
		}
	})

	t.Run("mid-task renewal requiring human reauth stops before dispatch", func(t *testing.T) {
		now := time.Date(2026, 12, 6, 10, 0, 0, 0, time.UTC)
		exp := now.Add(1 * time.Minute)
		var events []execution.Event
		var hits int
		gate := testInference(func(*http.Request) (*http.Response, error) {
			hits++
			return inferenceResponse(http.StatusOK, "data: ok\n\n"), nil
		})
		gate.tokenExp = exp
		gate.now = func() time.Time { return now }
		gate.refresher = func(context.Context) (string, error) { return "", siwc.ErrRenewalFailed }
		gate.observe = execution.WithObserver(t.Context(), func(e execution.Event) error {
			events = append(events, e)
			return nil
		})
		if w := inferenceCall(gate); w.Code != http.StatusBadGateway || hits != 0 || gate.started != 0 {
			t.Fatalf("dispatched despite renewal failure: code=%d hits=%d started=%d", w.Code, hits, gate.started)
		}
		want := execution.Event{Stage: execution.SubscriptionRenewal, Outcome: execution.Failed, Reason: execution.RenewalFailed}
		if len(events) != 1 || events[0] != want {
			t.Fatalf("got events %+v, want [%+v]", events, want)
		}
	})

	t.Run("expired token with earliest_refresh_at still in future stops safely", func(t *testing.T) {
		now := time.Date(2026, 12, 6, 10, 0, 0, 0, time.UTC)
		exp := now.Add(10 * time.Second) // below minUsableAccessLifetime (30s)
		var events []execution.Event
		var hits int
		gate := testInference(func(*http.Request) (*http.Response, error) {
			hits++
			return inferenceResponse(http.StatusOK, "data: ok\n\n"), nil
		})
		gate.tokenExp = exp
		gate.now = func() time.Time { return now }
		gate.refresher = func(context.Context) (string, error) { return "", siwc.ErrRenewalNotReady }
		gate.observe = execution.WithObserver(t.Context(), func(e execution.Event) error {
			events = append(events, e)
			return nil
		})
		if w := inferenceCall(gate); w.Code != http.StatusBadGateway || hits != 0 {
			t.Fatalf("dispatched unusable token: code=%d hits=%d", w.Code, hits)
		}
		want := execution.Event{Stage: execution.SubscriptionRenewal, Outcome: execution.Failed, Reason: execution.RenewalNotReady}
		if len(events) != 1 || events[0] != want {
			t.Fatalf("got events %+v, want [%+v]", events, want)
		}
	})

	t.Run("static token expiry without refresher fails before dispatch", func(t *testing.T) {
		now := time.Date(2026, 12, 6, 10, 0, 0, 0, time.UTC)
		exp := now.Add(10 * time.Second)
		var events []execution.Event
		var hits int
		gate := testInference(func(*http.Request) (*http.Response, error) {
			hits++
			return inferenceResponse(http.StatusOK, "data: ok\n\n"), nil
		})
		gate.tokenExp = exp
		gate.now = func() time.Time { return now }
		gate.observe = execution.WithObserver(t.Context(), func(e execution.Event) error {
			events = append(events, e)
			return nil
		})
		if w := inferenceCall(gate); w.Code != http.StatusBadGateway || hits != 0 {
			t.Fatalf("dispatched expired static token: code=%d hits=%d", w.Code, hits)
		}
		want := execution.Event{Stage: execution.Provider, Outcome: execution.Failed, Reason: execution.ProviderCredential}
		if len(events) != 1 || events[0] != want {
			t.Fatalf("got events %+v, want [%+v]", events, want)
		}
	})
}

func TestInferenceOwnerCancellationDuringStream(t *testing.T) {
	ctx, stop := context.WithCancelCause(t.Context())
	var events []execution.Event
	gate := testInference(func(r *http.Request) (*http.Response, error) {
		resp := inferenceResponse(http.StatusOK, ": keepalive\n\n")
		resp.Body = io.NopCloser(io.MultiReader(resp.Body, readerFunc(func([]byte) (int, error) {
			stop(execution.ErrPolicyExpired)
			return 0, r.Context().Err()
		})))
		return resp, nil
	})
	gate.observe = execution.WithObserver(ctx, func(e execution.Event) error {
		events = append(events, e)
		return nil
	})
	w := httptest.NewRecorder()
	gate.ServeHTTP(w, inferenceRequest(gate).WithContext(gate.observe))
	want := execution.Event{Stage: execution.Provider, Outcome: execution.Failed, Reason: execution.PolicyExpired}
	if len(events) != 2 || events[1] != want || !errors.Is(gate.result(nil), execution.ErrPolicyExpired) ||
		inferenceCall(gate).Code != http.StatusForbidden {
		t.Fatalf("expected terminal policy expiry after streaming began, got %+v", events)
	}
}

func TestInferenceOwnerCancellationDuringFlight(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	var events []execution.Event
	inFlight := make(chan struct{})
	gate := testInference(func(r *http.Request) (*http.Response, error) {
		close(inFlight)
		<-r.Context().Done()
		return nil, r.Context().Err()
	})
	gate.observe = execution.WithObserver(ctx, func(e execution.Event) error {
		events = append(events, e)
		return nil
	})
	done := make(chan int, 1)
	go func() {
		r := httptest.NewRequest(http.MethodPost, gate.path+inferencePath, strings.NewReader(requestBody)).WithContext(ctx)
		r.Host = gate.host
		r.Header.Set("Authorization", gate.localBearer)
		w := httptest.NewRecorder()
		gate.ServeHTTP(w, r)
		done <- w.Code
	}()
	<-inFlight
	cancel()
	if code := <-done; code != http.StatusBadGateway {
		t.Fatalf("unexpected status on cancel: %d", code)
	}
	if len(events) != 2 || events[1].Stage != execution.Provider || events[1].Outcome != execution.Failed || events[1].Reason != execution.Canceled {
		t.Fatalf("expected accurate canceled provider event, got %+v", events)
	}
}
