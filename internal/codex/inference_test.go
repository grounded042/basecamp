package codex

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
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
		{"allowed", "127.0.0.1:1234", "POST", "/private" + inferencePath, "Bearer synthetic", requestBody, 200},
		{"other host", "different.test", "POST", "/private" + inferencePath, "Bearer synthetic", requestBody, 404},
		{"other method", "127.0.0.1:1234", "CONNECT", "/private" + inferencePath, "Bearer synthetic", requestBody, 404},
		{"wrong path", "127.0.0.1:1234", "POST", "/wrong" + inferencePath, "Bearer synthetic", requestBody, 404},
		{"query", "127.0.0.1:1234", "POST", "/private" + inferencePath + "?other=1", "Bearer synthetic", requestBody, 404},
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
					r.Header.Get("Accept-Encoding") != "identity" ||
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
		{"hosted tools", strings.Replace(requestBody, "exec_command", "web_search", 1)},
		{"host code mode", strings.Replace(requestBody, "functions", "code_mode", 1)},
		{"system role", strings.Replace(requestBody, `"role":"user"`, `"role":"system"`, 1)},
		{"storage", strings.Replace(requestBody, `"store":false`, `"store":true`, 1)},
		{"fast tier", strings.Replace(requestBody, `"stream":true`, `"stream":true,"service_tier":"priority"`, 1)},
		{"background", strings.Replace(requestBody, `"stream":true`, `"stream":true,"background":true`, 1)},
		{"continuation", strings.Replace(requestBody, `"stream":true`, `"stream":true,"previous_response_id":"other"`, 1)},
		{"parallel", strings.Replace(requestBody, `"parallel_tool_calls":false`, `"parallel_tool_calls":true`, 1)},
		{"reasoning", strings.Replace(requestBody, "low", "high", 1)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := testInference(nil).prepareRequest([]byte(tc.body)); err == nil {
				t.Fatal("unexpected request was permitted")
			}
		})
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
		{"usage exhausted", func(*http.Request) (*http.Response, error) {
			return inferenceResponse(http.StatusTooManyRequests, "synthetic purchase or reset offer"), nil
		}},
		{"unavailable", func(*http.Request) (*http.Response, error) {
			return nil, errors.New("synthetic secret")
		}},
		{"oversized reply", func(*http.Request) (*http.Response, error) {
			return inferenceResponse(http.StatusOK, strings.Repeat(" ", maxInferenceOutput+1)), nil
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			gate := testInference(tc.transport)
			w := inferenceCall(gate)
			if w.Header().Get("Location") != "" || strings.Contains(w.Body.String(), "synthetic secret") ||
				strings.Contains(w.Body.String(), "purchase") || gate.result(nil) == nil ||
				inferenceCall(gate).Code != http.StatusTooManyRequests || gate.started != 1 {
				t.Fatal("provider failure allowed redirect, leakage, retry or a successful result")
			}
		})
	}
}

func TestInferenceResponsePolicy(t *testing.T) {
	for _, tc := range []struct {
		name, media, encoding, problem string
		length                         int64
	}{
		{"event stream", "text/event-stream; charset=utf-8", "", "", -1},
		{"other media", "application/json", "", "provider response is not an event stream", -1},
		{"encoded", "text/event-stream", "synthetic private header", "provider response uses an unsupported content encoding", -1},
		{"declared oversized", "text/event-stream", "", "provider response declared a length above the limit", maxInferenceOutput + 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			const stream = "data: synthetic fixture\n\n"
			gate := testInference(func(*http.Request) (*http.Response, error) {
				resp := inferenceResponse(http.StatusOK, stream)
				resp.Header.Set("Content-Type", tc.media)
				resp.Header.Set("Content-Encoding", tc.encoding)
				resp.ContentLength = tc.length
				return resp, nil
			})
			w := inferenceCall(gate)
			err := gate.result(nil)
			if tc.problem == "" {
				if w.Code != http.StatusOK || w.Body.String() != stream || err != nil {
					t.Fatalf("event stream did not pass: HTTP %d, %v", w.Code, err)
				}
				return
			}
			if w.Code != http.StatusBadGateway || w.Body.Len() != 0 || err == nil ||
				err.Error() != tc.problem || gate.finished != 0 || inferenceCall(gate).Code != http.StatusTooManyRequests ||
				gate.started != 1 {
				t.Fatalf("response rejection violated policy: HTTP %d, %v", w.Code, err)
			}
		})
	}
}

func TestInferenceWithoutContentType(t *testing.T) {
	const (
		created   = "data: {\"type\":\"response.created\",\"response\":{\"id\":\"resp_fixture\"}}\n\n"
		completed = "data: {\"type\":\"response.completed\",\"response\":{\"id\":\"resp_fixture\",\"status\":\"completed\"}}\n\n"
		valid     = created + completed
	)
	prefixAtLimit := ":" + strings.Repeat("p", maxSIWCPrefix-len(created)-2) + "\n" + valid
	streamAtLimit := valid + ":" + strings.Repeat("p", maxInferenceOutput-len(valid)-3) + "\n\n"
	for _, tc := range []struct {
		name, target, body, encoding, forwarded string
		media                                   []string
		length                                  int64
		accepted                                bool
	}{
		{name: "valid", body: valid, forwarded: valid, accepted: true},
		{
			name: "comments and CRLF", body: ": keepalive\r\n\r\n" + strings.ReplaceAll(valid, "\n", "\r\n"),
			forwarded: ": keepalive\r\n\r\n" + strings.ReplaceAll(valid, "\n", "\r\n"), accepted: true,
		},
		{name: "exact prefix limit", body: prefixAtLimit, forwarded: prefixAtLimit, accepted: true},
		{name: "exact response limit", body: streamAtLimit, forwarded: streamAtLimit, accepted: true},
		{name: "other origin", target: "https://fixed.test/v1/responses", body: valid},
		{name: "other route", target: subscriptionURL + "?other=1", body: valid},
		{name: "empty header", media: []string{""}, body: valid},
		{name: "explicit wrong media", media: []string{"application/json"}, body: valid},
		{name: "conflicting media", media: []string{"text/event-stream", "application/json"}, body: valid},
		{name: "encoded body", encoding: "gzip", body: valid},
		{name: "declared size limit", length: maxInferenceOutput + 1, body: valid},
		{name: "empty response"},
		{name: "JSON error", body: "{\"error\":{\"message\":\"private fixture\"}}"},
		{name: "HTML", body: "<html>private fixture</html>\n"},
		{name: "missing response ID", body: "data: {\"type\":\"response.created\"}\n\n" + completed},
		{name: "wrong opener", body: completed},
		{name: "malformed opener", body: "data: {bad JSON}\n\n" + valid},
		{name: "event type mismatch", body: "event: response.completed\n" + valid},
		{name: "unterminated opener", body: strings.TrimSuffix(created, "\n")},
		{name: "opener beyond prefix limit", body: ":" + strings.Repeat("p", 16<<10) + "\n" + valid},
		{name: "premature EOF", body: created, forwarded: created},
		{name: "malformed later frame", body: created + "data: {bad JSON}\n\n" + completed, forwarded: created},
		{name: "trailing garbage", body: valid + "unexpected data\n", forwarded: created},
		{name: "wrong completion ID", body: created + strings.ReplaceAll(completed, "resp_fixture", "resp_other"), forwarded: created},
		{name: "incomplete event", body: created + strings.ReplaceAll(completed, "response.completed", "response.incomplete"), forwarded: created},
		{name: "failed event", body: created + strings.ReplaceAll(completed, "response.completed", "response.failed"), forwarded: created},
		{name: "response exceeds limit by one", body: streamAtLimit + "\n", forwarded: created},
		{name: "size limit after opener", body: created + "data: " + strings.Repeat(" ", maxInferenceOutput) + "\n\n" + completed, forwarded: created},
	} {
		t.Run(tc.name, func(t *testing.T) {
			gate := testInference(func(*http.Request) (*http.Response, error) {
				response := inferenceResponse(http.StatusOK, tc.body)
				response.Header.Del("Content-Type")
				for _, media := range tc.media {
					response.Header.Add("Content-Type", media)
				}
				response.Header.Set("Content-Encoding", tc.encoding)
				if tc.length != 0 {
					response.ContentLength = tc.length
				}
				return response, nil
			})
			gate.target = subscriptionURL
			if tc.target != "" {
				gate.target = tc.target
			}
			w := inferenceCall(gate)
			err := gate.result(nil)
			if w.Body.String() != tc.forwarded {
				t.Fatalf("unexpected forwarded bytes: got %d, want %d", w.Body.Len(), len(tc.forwarded))
			}
			if tc.accepted {
				if w.Code != http.StatusOK || w.Header().Get("Content-Type") != "text/event-stream" || err != nil {
					t.Fatalf("valid stream returned HTTP %d, %v", w.Code, err)
				}
				return
			}
			if err == nil || gate.finished != 0 || inferenceCall(gate).Code != http.StatusTooManyRequests || gate.started != 1 {
				t.Fatalf("denied stream did not fail closed: HTTP %d, %v", w.Code, err)
			}
			if tc.forwarded == "" && (w.Code != http.StatusBadGateway || w.Header().Get("Content-Type") != "") {
				t.Fatal("inference advertised a stream before the prefix passed")
			}
		})
	}
}

func testInference(transport inferenceTransport) *inference {
	return &inference{
		host: "127.0.0.1:1234", path: "/private", target: "https://fixed.test" + inferencePath,
		model: "reviewed", transport: transport, localBearer: "Bearer synthetic", accessToken: "synthetic",
	}
}

func inferenceCall(gate *inference) *httptest.ResponseRecorder {
	r := httptest.NewRequest(http.MethodPost, gate.path+inferencePath, strings.NewReader(requestBody))
	r.Host = gate.host
	r.Header.Set("Authorization", "Bearer synthetic")
	w := httptest.NewRecorder()
	gate.ServeHTTP(w, r)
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
		{name: "stream interrupted", status: 200, truncated: true, want: execution.Failed, reason: execution.StreamInvalid},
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
		if inferenceCall(gate).Code != http.StatusTooManyRequests || hits != 1 {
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

func TestInferenceOwnerCancellationDuringFlight(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	var events []execution.Event
	inFlight := make(chan struct{})
	gate := testInference(func(r *http.Request) (*http.Response, error) {
		close(inFlight)
		<-r.Context().Done()
		return nil, r.Context().Err()
	})
	gate.observe = execution.WithObserver(t.Context(), func(e execution.Event) error {
		events = append(events, e)
		return nil
	})
	done := make(chan int, 1)
	go func() {
		r := httptest.NewRequest(http.MethodPost, gate.path+inferencePath, strings.NewReader(requestBody)).WithContext(ctx)
		r.Host = gate.host
		r.Header.Set("Authorization", "Bearer synthetic")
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
