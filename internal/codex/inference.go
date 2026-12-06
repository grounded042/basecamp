package codex

import (
	"bytes"
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"net/http"
	"sync"
	"time"

	"github.com/grounded042/basecamp/internal/execution"
	"github.com/grounded042/basecamp/internal/siwc"
)

const (
	// maxInferenceInput bounds host memory for one stateless Responses API
	// request while accommodating multi-turn coding context.
	maxInferenceInput  = 2 << 20
	maxInferenceOutput = 1 << 20
	inferencePath      = "/v1/responses"
)

type inference struct {
	host, path        string
	target, model     string
	localToken        string
	localBearer       string
	accessToken       string
	tokenExp          time.Time
	refresher         func(context.Context) (string, error)
	maxRequests       int // 0 = unset (no arbitrary cap)
	now               func() time.Time
	transport         http.RoundTripper
	mu                sync.Mutex
	started, finished int
	active            bool
	failure           error
	observe           context.Context
}

func (g *inference) currentTime() time.Time {
	if g.now != nil {
		return g.now()
	}
	return time.Now()
}

func (g *inference) expectedLocalBearer() string {
	if g.localBearer != "" {
		return g.localBearer
	}
	return "Bearer " + g.accessToken
}

func (g *inference) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Host != g.host || r.Method != http.MethodPost || r.RequestURI != g.path+inferencePath ||
		r.Header.Get("Upgrade") != "" {
		http.Error(w, "unavailable", http.StatusNotFound)
		return
	}
	if len(r.Header.Values("Authorization")) != 1 ||
		subtle.ConstantTimeCompare([]byte(r.Header.Get("Authorization")), []byte(g.expectedLocalBearer())) != 1 {
		http.Error(w, "ChatGPT plan authorization required", http.StatusUnauthorized)
		return
	}
	payload, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxInferenceInput))
	if err != nil || r.Header.Get("Content-Encoding") != "" {
		g.failWith(execution.RequestDenied, 0, errors.New("subscription request exceeded size or encoding policy"))
		http.Error(w, "request denied", http.StatusBadRequest)
		return
	}
	body, err := g.prepareRequest(payload)
	if err != nil {
		g.failWith(execution.RequestDenied, 0, err)
		http.Error(w, "request denied", http.StatusBadRequest)
		return
	}
	g.mu.Lock()
	if g.failure != nil || g.active {
		g.mu.Unlock()
		g.failWith(execution.RequestDenied, 0, errors.New("subscription inference unavailable"))
		http.Error(w, "inference unavailable", http.StatusTooManyRequests)
		return
	}
	if g.maxRequests > 0 && g.started >= g.maxRequests {
		limit := g.maxRequests
		g.mu.Unlock()
		g.failWith(execution.InferenceLimitReached, 0, fmt.Errorf("owner-configured inference request limit reached (%d)", limit))
		http.Error(w, "inference limit reached", http.StatusTooManyRequests)
		return
	}
	g.active = true
	token, exp := g.accessToken, g.tokenExp
	g.mu.Unlock()
	defer func() {
		g.mu.Lock()
		g.active = false
		g.mu.Unlock()
	}()

	token, err = g.ensureAccessToken(r.Context(), token, exp)
	if err != nil {
		w.WriteHeader(http.StatusBadGateway)
		return
	}

	g.mu.Lock()
	if err := g.record(execution.Event{Stage: execution.Provider, Outcome: execution.Dispatched}); err != nil {
		g.failure = err
		g.mu.Unlock()
		http.Error(w, "inference unavailable", http.StatusServiceUnavailable)
		return
	}
	g.started++
	g.mu.Unlock()

	req, err := http.NewRequestWithContext(r.Context(), http.MethodPost, g.target, bytes.NewReader(body))
	if err != nil {
		g.failWith(execution.ProviderUnavailable, 0, errors.New("invalid subscription destination"))
		w.WriteHeader(http.StatusBadGateway)
		return
	}
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Originator", "basecamp")
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "text/event-stream")
	req.Header.Set("Accept-Encoding", "identity")
	req.GetBody = nil
	// RoundTrip issues a single HTTP request. A redirect is a provider error.
	resp, err := g.transport.RoundTrip(req)
	if err != nil {
		if r.Context().Err() != nil {
			g.failWith(execution.ProviderUnavailable, 0, fmt.Errorf("subscription request stopped: %w", context.Cause(r.Context())))
		} else {
			g.failWith(execution.ProviderUnavailable, 0, errors.New("subscription provider unavailable"))
		}
		w.WriteHeader(http.StatusBadGateway)
		return
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		reason := execution.ProviderRejected
		switch resp.StatusCode {
		case http.StatusUnauthorized, http.StatusForbidden:
			reason = execution.ProviderCredential
		case http.StatusTooManyRequests:
			reason = execution.ProviderUsageExhausted
		}
		g.failWith(reason, resp.StatusCode, fmt.Errorf("subscription provider rejected inference (HTTP %d)", resp.StatusCode))
		w.WriteHeader(http.StatusBadGateway)
		return
	}
	media, _, err := mime.ParseMediaType(resp.Header.Get("Content-Type"))
	mediaHeaders := resp.Header.Values("Content-Type")
	var headerless *headerlessSIWCStream
	var responseErr error
	switch {
	case resp.Header.Get("Content-Encoding") != "":
		responseErr = errors.New("provider response uses an unsupported content encoding")
	case resp.ContentLength > maxInferenceOutput:
		responseErr = errors.New("provider response declared a length above the limit")
	case len(mediaHeaders) == 0 && req.URL.String() == subscriptionURL:
		headerless, responseErr = readSIWCPrefix(resp.Body)
	case len(mediaHeaders) != 1 || err != nil || media != "text/event-stream":
		responseErr = errors.New("provider response is not an event stream")
	}
	if responseErr != nil {
		if r.Context().Err() != nil {
			responseErr = fmt.Errorf("subscription response stopped: %w", context.Cause(r.Context()))
		}
		g.failWith(execution.StreamInvalid, 0, responseErr)
		w.WriteHeader(http.StatusBadGateway)
		return
	}
	w.Header().Set("Content-Type", "text/event-stream")
	if headerless != nil {
		responseErr = headerless.stream(flushingWriter{w})
	} else {
		responseErr = streamInferenceResponse(flushingWriter{w}, resp.Body)
	}
	if responseErr != nil {
		if r.Context().Err() != nil {
			responseErr = fmt.Errorf("subscription response stopped: %w", context.Cause(r.Context()))
		}
		g.failWith(execution.StreamInvalid, 0, responseErr)
		return
	}
	g.mu.Lock()
	g.finished++
	if err := g.record(execution.Event{Stage: execution.Provider, Outcome: execution.Forwarded}); err != nil && g.failure == nil {
		g.failure = err
	}
	g.mu.Unlock()
}

// ensureAccessToken verifies that the current upstream SIWC access token is
// usable before dispatching an inference request, renewing through the durable
// SIWC credential lifecycle when the token approaches expiry.
func (g *inference) ensureAccessToken(ctx context.Context, token string, exp time.Time) (string, error) {
	if exp.IsZero() {
		return token, nil
	}
	now := g.currentTime()
	if exp.After(now.Add(proactiveRefreshWindow)) {
		return token, nil
	}
	if g.refresher == nil {
		if exp.After(now.Add(minUsableAccessLifetime)) {
			return token, nil
		}
		err := errors.New("subscription access token expired; reauthorization or renewal is required")
		g.failWith(execution.ProviderCredential, 0, err)
		return "", err
	}

	refreshed, err := g.refresher(ctx)
	if err != nil {
		// Respect OpenAI's earliest_refresh_at restriction while the existing
		// access token remains validly usable.
		if errors.Is(err, siwc.ErrRenewalNotReady) && exp.After(g.currentTime().Add(minUsableAccessLifetime)) {
			return token, nil
		}
		reason, httpStatus := ClassifySubscriptionError(err)
		g.failSubscriptionRenewal(reason, httpStatus, err)
		return "", err
	}
	newExp, ok := parsePlanAccessToken(refreshed)
	if !ok || !newExp.After(g.currentTime().Add(minUsableAccessLifetime)) {
		err := errors.Join(siwc.ErrSessionInvalid, errors.New("renewed subscription access token is invalid or expiring"))
		g.failSubscriptionRenewal(execution.SessionInvalid, 0, err)
		return "", err
	}
	g.mu.Lock()
	g.accessToken = refreshed
	g.tokenExp = newExp
	if err := g.record(execution.Event{Stage: execution.SubscriptionRenewal, Outcome: execution.Passed}); err != nil {
		if g.failure == nil {
			g.failure = err
		}
		g.mu.Unlock()
		return "", err
	}
	g.mu.Unlock()
	return refreshed, nil
}

func (g *inference) failSubscriptionRenewal(reason execution.Reason, httpStatus int, err error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.failure == nil {
		if g.observe != nil {
			g.failure = RecordSubscriptionFailure(g.observe, execution.SubscriptionRenewal, reason, httpStatus, err)
		} else {
			g.failure = err
		}
	}
}

func streamInferenceResponse(w io.Writer, body io.Reader) error {
	limited := &io.LimitedReader{R: body, N: maxInferenceOutput}
	if _, err := io.Copy(w, limited); err != nil {
		return errors.New("subscription response interrupted")
	}
	// Distinguish an exact-size response from one truncated at our limit.
	if limited.N == 0 {
		var extra [1]byte
		if _, err := io.ReadFull(body, extra[:]); err != io.EOF {
			return errors.New("subscription response exceeded limit")
		}
	}
	return nil
}

func (g *inference) prepareRequest(body []byte) ([]byte, error) {
	// Validate and send the same JSON object. This removes ambiguity from
	// repeated keys and preserves positional values and numeric precision.
	var request map[string]any
	decoder := json.NewDecoder(bytes.NewReader(body))
	decoder.UseNumber()
	if decoder.Decode(&request) != nil || decoder.Decode(new(any)) != io.EOF ||
		request["model"] != g.model || request["stream"] != true {
		return nil, errors.New("subscription request must use the configured model and stream")
	}
	// Use an allowlist for the SIWC preview. In particular there are no
	// background, continuation, paid tier, or hosted-tool operations.
	for field := range request {
		switch field {
		case "model", "stream", "store", "input", "tool_choice", "parallel_tool_calls", "reasoning", "include", "text":
		case "client_metadata", "prompt_cache_key":
			delete(request, field) // optional client telemetry and cache metadata
		default:
			return nil, errors.New("subscription request contains an unsupported field")
		}
	}
	if request["store"] != false || request["tool_choice"] != "auto" || request["parallel_tool_calls"] != false {
		return nil, errors.New("subscription requires stateless sequential tools")
	}
	if reasoning, ok := request["reasoning"].(map[string]any); !ok || reasoning["effort"] != "low" {
		return nil, errors.New("subscription requires low reasoning effort")
	}
	if err := validateWorkerToolInput(request["input"]); err != nil {
		return nil, err
	}
	normalized, err := json.Marshal(request)
	if err != nil || len(normalized) > maxInferenceInput {
		return nil, errors.New("subscription request exceeded JSON size policy")
	}
	return normalized, nil
}

func validateWorkerToolInput(value any) error {
	input, ok := value.([]any)
	if !ok {
		return errors.New("subscription requires an input array")
	}
	var command, patch bool
	declarations := 0
	for _, value := range input {
		item, ok := value.(map[string]any)
		if !ok || item["role"] == "system" {
			return errors.New("subscription request contains unsupported input")
		}
		if item["type"] != "additional_tools" {
			continue
		}
		declarations++
		namespaces, ok := item["tools"].([]any)
		if !ok || len(namespaces) != 1 || item["role"] != "developer" || declarations != 1 {
			return errors.New("subscription requires a single developer tool namespace")
		}
		namespace, ok := namespaces[0].(map[string]any)
		if !ok || namespace["type"] != "namespace" || namespace["name"] != "functions" {
			return errors.New("subscription request contains an unapproved tool namespace")
		}
		tools, _ := namespace["tools"].([]any)
		for _, value := range tools {
			tool, ok := value.(map[string]any)
			if !ok {
				return errors.New("subscription request contains malformed tools")
			}
			switch {
			case tool["type"] == "function" && tool["name"] == "exec_command":
				command = true
			case tool["type"] == "custom" && tool["name"] == "apply_patch":
				patch = true
			case tool["type"] == "function" && tool["name"] == "write_stdin":
			default:
				return errors.New("subscription request contains an unapproved tool")
			}
		}
	}
	if !command || !patch {
		return errors.New("subscription requires the direct worker shell and patch tools")
	}
	return nil
}

func (g *inference) failWith(reason execution.Reason, status int, err error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.failure == nil {
		e := execution.Failure(execution.Provider, reason, err)
		e.HTTPStatus = status
		g.failure = errors.Join(err, g.record(e))
	}
}

func (g *inference) record(e execution.Event) error {
	if g.observe == nil {
		return nil
	}
	return execution.Record(g.observe, e)
}

func (g *inference) result(audit io.Writer) error {
	g.mu.Lock()
	defer g.mu.Unlock()
	if audit != nil {
		var err error
		if g.maxRequests > 0 {
			_, err = fmt.Fprintf(audit, "Subscription inference: %d attempts, %d responses streamed (limit %d).\n",
				g.started, g.finished, g.maxRequests)
		} else {
			_, err = fmt.Fprintf(audit, "Subscription inference: %d attempts, %d responses streamed (no request cap).\n",
				g.started, g.finished)
		}
		if err != nil {
			return errors.New("cannot record subscription inference usage")
		}
	}
	if g.failure != nil {
		return g.failure
	}
	if g.started == 0 || g.started != g.finished {
		err := errors.New("subscription inference did not complete")
		return errors.Join(err, g.record(execution.Failure(execution.Provider, execution.UsageIncomplete, err)))
	}
	return nil
}

type flushingWriter struct{ http.ResponseWriter }

func (w flushingWriter) Write(p []byte) (int, error) {
	n, err := w.ResponseWriter.Write(p)
	if err == nil {
		err = http.NewResponseController(w.ResponseWriter).Flush()
	}
	return n, err
}
