package codex

import (
	"bytes"
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptrace"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/grounded042/basecamp/internal/execution"
	"github.com/grounded042/basecamp/internal/siwc"
)

const inferencePath = "/v1/responses"

// safeOutboundHeaders preserves Codex session, cache-routing, and protocol
// headers (along with any X-Codex-* header) while stripping credentials,
// cookies, and tenant overrides.
var safeOutboundHeaders = []string{
	"Session-Id", "Thread-Id", "X-Client-Request-Id",
	"X-Openai-Internal-Codex-Responses-Lite", "X-Openai-Subagent",
	"X-Responsesapi-Include-Timing-Metrics", "Openai-Beta", "Originator",
	"User-Agent", "Traceparent", "Tracestate",
}

// safeInboundHeaders forwards reasoning-accounting, correlation, and retry
// headers (along with X-Codex-* and X-Ratelimit-* headers) back to Codex.
var safeInboundHeaders = []string{
	"X-Reasoning-Included", "Openai-Model", "X-Openai-Model",
	"X-Request-Id", "X-Models-Etag", "Retry-After",
}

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
	usage             *usageTracker
	mu                sync.Mutex
	started, finished int
	interrupted       int
	streamed          bool
	lastInterruption  error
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

func (g *inference) tracker() *usageTracker {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.usage == nil {
		g.usage = newUsageTracker(g.model)
	}
	return g.usage
}

func (g *inference) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Host != g.host || r.Method != http.MethodPost || r.RequestURI != g.path+inferencePath ||
		r.Header.Get("Upgrade") != "" {
		http.Error(w, "unavailable", http.StatusNotFound)
		return
	}
	if len(r.Header.Values("Authorization")) != 1 ||
		subtle.ConstantTimeCompare([]byte(r.Header.Get("Authorization")), []byte(g.localBearer)) != 1 {
		http.Error(w, "ChatGPT plan authorization required", http.StatusUnauthorized)
		return
	}

	g.mu.Lock()
	switch {
	case g.failure != nil || r.Context().Err() != nil:
		g.mu.Unlock()
		w.WriteHeader(http.StatusForbidden)
		return
	case g.active:
		g.mu.Unlock()
		w.WriteHeader(http.StatusServiceUnavailable)
		return
	case g.maxRequests > 0 && g.started >= g.maxRequests:
		limit := g.maxRequests
		g.mu.Unlock()
		g.failWith(execution.InferenceLimitReached, 0, fmt.Errorf("owner-configured inference request limit reached (%d)", limit))
		w.WriteHeader(http.StatusTooManyRequests)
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

	if r.Header.Get("Content-Encoding") != "" {
		g.failWith(execution.RequestDenied, 0, errors.New("subscription request must use uncompressed JSON"))
		http.Error(w, "request denied", http.StatusBadRequest)
		return
	}
	body, size, effort, err := g.stageRequest(r.Body)
	if err != nil {
		if r.Context().Err() != nil {
			return
		}
		g.failWith(execution.RequestDenied, 0, err)
		http.Error(w, "request denied", http.StatusBadRequest)
		return
	}
	defer body.Close()
	token, err = g.ensureAccessToken(r.Context(), token, exp)
	if err != nil {
		w.WriteHeader(http.StatusBadGateway)
		return
	}

	var connected atomic.Bool
	trace := &httptrace.ClientTrace{GotConn: func(httptrace.GotConnInfo) { connected.Store(true) }}
	req, err := http.NewRequestWithContext(httptrace.WithClientTrace(r.Context(), trace), http.MethodPost, g.target, body)
	if err != nil {
		g.failWith(execution.ProviderUnavailable, 0, errors.New("invalid subscription destination"))
		w.WriteHeader(http.StatusBadGateway)
		return
	}
	copySafeHeaders(req.Header, r.Header, safeOutboundHeaders, "x-codex-")
	if req.Header.Get("Originator") == "" {
		req.Header.Set("Originator", "basecamp")
	}
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "text/event-stream")
	req.ContentLength = size

	g.mu.Lock()
	if req.Context().Err() != nil {
		g.mu.Unlock()
		w.WriteHeader(http.StatusForbidden)
		return
	}
	if err := g.record(execution.Event{Stage: execution.Provider, Outcome: execution.Dispatched}); err != nil {
		g.failure = err
		g.mu.Unlock()
		w.WriteHeader(http.StatusServiceUnavailable)
		return
	}
	g.started++
	g.mu.Unlock()
	tracker := g.tracker()
	tracker.recordDispatch(g.observe, effort)

	// One POST per accounting event. RoundTrip cannot follow redirects.
	resp, err := g.transport.RoundTrip(req)
	if err != nil {
		execution.Detail(g.observe, "Inference transport", err.Error(), token, g.localToken)
		switch {
		case g.observe != nil && g.observe.Err() != nil:
			tracker.recordOutcome(g.observe, "interrupted", false, "")
			g.failWith(execution.ProviderUnavailable, 0, context.Cause(g.observe))
		case !connected.Load():
			tracker.recordOutcome(g.observe, "interrupted", true, "")
			g.interrupt(execution.ProviderConnectFailed, 0, errors.New("subscription provider connection failed before sending the request"), false)
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		default:
			tracker.recordOutcome(g.observe, "failed", false, "")
			g.failWith(execution.ProviderUnavailable, 0, errors.New("subscription provider connection ended without a response; upstream request outcome unknown"))
		}
		w.WriteHeader(http.StatusBadGateway)
		return
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		g.rejectResponse(w, resp)
		return
	}

	media := resp.Header.Get("Content-Type")
	if media == "" {
		media = "text/event-stream"
	}
	w.Header().Set("Content-Type", media)
	if encoding := resp.Header.Get("Content-Encoding"); encoding != "" {
		w.Header().Set("Content-Encoding", encoding)
	}
	copySafeHeaders(w.Header(), resp.Header, safeInboundHeaders, "x-codex-", "x-ratelimit-")
	w.WriteHeader(http.StatusOK)

	// Stream bytes directly to Codex while watching only for terminal provider
	// refusal codes (such as subscription_sharing_usage_limit_exceeded) in SSE.
	var streamErrKind providerErrorKind
	var streamErrCode string
	scanner := &streamErrorScanner{onError: func(kind providerErrorKind, code string) {
		streamErrKind, streamErrCode = kind, code
		switch kind {
		case errQuotaExhausted:
			g.failWith(execution.ProviderUsageExhausted, http.StatusOK,
				fmt.Errorf("subscription provider usage limit reached (%s); check ChatGPT Settings -> Usage", code))
		case errCredential:
			g.failWith(execution.ProviderCredential, http.StatusOK,
				fmt.Errorf("subscription provider rejected credentials (%s)", code))
		case errRejected:
			g.failWith(execution.ProviderRejected, http.StatusOK,
				fmt.Errorf("subscription provider rejected inference (%s)", code))
		}
	}}
	n, err := streamResponse(w, resp.Body, scanner)
	scanner.flush()
	if err != nil && r.Context().Err() == nil {
		execution.Detail(g.observe, "Inference stream", err.Error(), token, g.localToken)
	}

	switch {
	case g.observe != nil && g.observe.Err() != nil:
		tracker.recordOutcome(g.observe, "interrupted", false, "")
		g.failWith(execution.StreamInvalid, 0, context.Cause(g.observe))
	case streamErrKind == errQuotaExhausted:
		tracker.recordOutcome(g.observe, "failed", false, streamErrCode)
		execution.Progress(g.observe, fmt.Sprintf("Subscription usage limit reached (%s). Further inference blocked; check ChatGPT Settings -> Usage.", streamErrCode))
	case streamErrKind == errCredential || streamErrKind == errRejected:
		tracker.recordOutcome(g.observe, "failed", false, "")
	case streamErrKind == errTransient:
		tracker.recordOutcome(g.observe, "interrupted", true, "")
		msg := "subscription provider returned a transient stream error"
		if streamErrCode != "" {
			msg = fmt.Sprintf("subscription provider returned transient stream error (%s)", streamErrCode)
		}
		g.interrupt(execution.ProviderStreamTransient, http.StatusOK, errors.New(msg), n > 0)
	case err == nil || (r.Context().Err() != nil && n > 0):
		tracker.recordOutcome(g.observe, "completed", false, "")
		g.mu.Lock()
		g.finished++
		g.streamed = g.streamed || n > 0
		if err := g.record(execution.Event{Stage: execution.Provider, Outcome: execution.Forwarded}); err != nil {
			g.failure = err
		}
		g.mu.Unlock()
	default:
		tracker.recordOutcome(g.observe, "interrupted", true, "")
		g.interrupt(execution.StreamInterrupted, 0, errors.New("subscription event stream interrupted after HTTP 200"), n > 0)
	}
}

func copySafeHeaders(dst, src http.Header, names []string, prefixes ...string) {
	for _, name := range names {
		for _, v := range src.Values(name) {
			if v != "" {
				dst.Add(name, v)
			}
		}
	}
	for name, vals := range src {
		lower := strings.ToLower(name)
		for _, p := range prefixes {
			if strings.HasPrefix(lower, p) {
				for _, v := range vals {
					if v != "" {
						dst.Add(name, v)
					}
				}
				break
			}
		}
	}
}

func (g *inference) rejectResponse(w http.ResponseWriter, resp *http.Response) {
	status := resp.StatusCode
	errKind, errCode := parseBoundedErrorCode(resp.Body)
	tracker := g.tracker()

	reason := execution.ProviderRejected
	switch status {
	case http.StatusUnauthorized, http.StatusForbidden:
		reason = execution.ProviderCredential
		if errKind == errRejected {
			reason = execution.ProviderRejected
		}
	case http.StatusTooManyRequests:
		code := errCode
		if code == "" {
			code = "http_429"
		}
		tracker.recordOutcome(g.observe, "failed", false, code)
		execution.Progress(g.observe, fmt.Sprintf("Subscription usage limit reached (%s). Further inference blocked; check ChatGPT Settings -> Usage.", code))
		g.failWith(execution.ProviderUsageExhausted, status, fmt.Errorf("subscription provider usage limit reached (HTTP %d, %s); check ChatGPT Settings -> Usage", status, code))
		w.WriteHeader(http.StatusBadGateway)
		return
	case http.StatusRequestTimeout, http.StatusInternalServerError, http.StatusBadGateway,
		http.StatusServiceUnavailable, http.StatusGatewayTimeout:
		tracker.recordOutcome(g.observe, "interrupted", true, "")
		if retryAfter := resp.Header.Get("Retry-After"); retryAfter != "" {
			w.Header().Set("Retry-After", retryAfter)
		}
		g.interrupt(execution.ProviderTransient, status, fmt.Errorf("subscription provider temporarily unavailable (HTTP %d)", status), false)
		w.WriteHeader(http.StatusServiceUnavailable)
		return
	}
	tracker.recordOutcome(g.observe, "failed", false, "")
	g.failWith(reason, status, fmt.Errorf("subscription provider rejected inference (HTTP %d)", status))
	w.WriteHeader(http.StatusBadGateway)
}

func (g *inference) interrupt(reason execution.Reason, status int, cause error, streamed bool) {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.interrupted++
	g.streamed = g.streamed || streamed
	g.lastInterruption = cause
	execution.Detail(g.observe, "Inference", cause.Error())
	if err := g.record(execution.Event{Stage: execution.Provider, Outcome: execution.Recoverable, Reason: reason, HTTPStatus: status}); err != nil {
		g.failure = err
	}
}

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
	g.accessToken, g.tokenExp = refreshed, newExp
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

// stageRequest spools the request body verbatim into an unlinked private file
// while streaming JSON validation across authority and SIWC invariants.
func (g *inference) stageRequest(body io.Reader) (_ *os.File, size int64, effort string, err error) {
	file, err := os.CreateTemp("", "basecamp-inference-")
	if err != nil {
		return nil, 0, "", fmt.Errorf("create private inference spool: %w", err)
	}
	defer func() {
		if err != nil {
			file.Close()
		}
	}()
	if err := os.Remove(file.Name()); err != nil {
		return nil, 0, "", err
	}
	effort, err = g.validateRequest(io.TeeReader(body, execution.WorkFile{File: file}))
	if err != nil {
		return nil, 0, "", err
	}
	size, err = file.Seek(0, io.SeekCurrent)
	if err == nil {
		_, err = file.Seek(0, io.SeekStart)
	}
	return file, size, effort, err
}

func (g *inference) validateRequest(body io.Reader) (string, error) {
	window, err := requestDecodeWindow()
	if err != nil {
		return "", err
	}
	input := &io.LimitedReader{R: body, N: window}
	dec := json.NewDecoder(input)
	dec.UseNumber()
	endOffset := window
	reset := func() {
		nextEnd := dec.InputOffset() + window
		input.N += nextEnd - endOffset
		endOffset = nextEnd
	}
	tok := func() (json.Token, error) {
		reset()
		return dec.Token()
	}

	if open, err := tok(); err != nil || open != json.Delim('{') {
		return "", errors.New("subscription request must be a JSON object")
	}
	seen := make(map[string]bool)
	var effort string
	for reset(); dec.More(); reset() {
		key, err := tok()
		field, ok := key.(string)
		if err != nil || !ok || seen[field] {
			return "", errors.New("subscription request contains an invalid or repeated field")
		}
		seen[field] = true
		switch field {
		case "model":
			if v, err := tok(); err != nil || v != g.model {
				return "", errors.New("subscription request selected a different model")
			}
		case "stream", "store":
			if v, err := tok(); err != nil || v != (field == "stream") {
				return "", errors.New("subscription requires a stateless stream")
			}
		case "service_tier":
			if v, err := tok(); err != nil || (v != nil && v != "default" && v != "auto") {
				return "", errors.New("subscription does not permit priority or alternate service tiers")
			}
		case "background":
			if v, err := tok(); err != nil || (v != nil && v != false) {
				return "", errors.New("subscription does not permit background execution")
			}
		case "previous_response_id", "conversation":
			if v, err := tok(); err != nil || (v != nil && v != "") {
				return "", errors.New("subscription does not permit server-side conversation continuation")
			}
		case "tools":
			v, err := decodeStrictJSON(dec, reset, 16)
			if err != nil || (v != nil && !allowedTools(v)) {
				return "", errors.New("subscription request declares an unapproved tool")
			}
		case "input":
			if err := validateInputArray(dec, reset); err != nil {
				return "", err
			}
		case "reasoning":
			v, err := decodeStrictJSON(dec, reset, 8)
			if err != nil {
				return "", errors.New("subscription request has invalid reasoning field")
			}
			if m, ok := v.(map[string]any); ok {
				if e, ok := m["effort"].(string); ok {
					effort = sanitizeSafeID(e, 64)
				}
			}
		default:
			if err := skipJSON(dec, reset); err != nil {
				return "", errors.New("subscription request has invalid JSON or exceeded the available request decoding memory")
			}
		}
	}
	end, err := tok()
	_, trailing := tok()
	if err != nil || end != json.Delim('}') || trailing != io.EOF || input.N == 0 ||
		!seen["model"] || !seen["stream"] || !seen["store"] || !seen["input"] {
		return "", errors.New("subscription request is incomplete or has trailing data")
	}
	return effort, nil
}

func validateInputArray(dec *json.Decoder, reset func()) error {
	reset()
	if open, err := dec.Token(); err != nil || open != json.Delim('[') {
		return errors.New("subscription requires an input array")
	}
	for reset(); dec.More(); reset() {
		reset()
		if open, err := dec.Token(); err != nil || open != json.Delim('{') {
			return errors.New("subscription input item must be a JSON object")
		}
		seen := make(map[string]bool)
		for reset(); dec.More(); reset() {
			reset()
			k, err := dec.Token()
			field, ok := k.(string)
			if err != nil || !ok || seen[field] {
				return errors.New("subscription input item contains an invalid or repeated field")
			}
			seen[field] = true
			if field == "tools" {
				v, err := decodeStrictJSON(dec, reset, 16)
				if err != nil || !allowedTools(v) {
					return errors.New("subscription request declares an unapproved tool")
				}
			} else if err := skipJSON(dec, reset); err != nil {
				return errors.New("subscription input is unsupported or exceeded the available request decoding memory")
			}
		}
		reset()
		if end, err := dec.Token(); err != nil || end != json.Delim('}') {
			return errors.New("subscription request has an incomplete input item")
		}
	}
	reset()
	if end, err := dec.Token(); err != nil || end != json.Delim(']') {
		return errors.New("subscription request has an incomplete input array")
	}
	return nil
}

// allowedTools enforces external service and host isolation boundaries without
// policing ordinary worker tool selection: only client-defined tools ("function",
// "custom", and non-code_mode "namespace" groups) are permitted, rejecting all
// OpenAI provider-hosted tools (web_search, code_interpreter, mcp, tool_search,
// file_search, image_generation, etc.) and host-side Code Mode.
func allowedTools(raw any) bool {
	entries, ok := raw.([]any)
	if !ok {
		return false
	}
	for _, entry := range entries {
		tool, ok := entry.(map[string]any)
		if !ok {
			return false
		}
		switch tool["type"] {
		case "function", "custom":
			if name, _ := tool["name"].(string); name == "" || name == "exec" {
				return false
			}
		case "namespace":
			if tool["name"] == "code_mode" || !allowedTools(tool["tools"]) {
				return false
			}
		default:
			return false
		}
	}
	return true
}

func decodeStrictJSON(dec *json.Decoder, reset func(), maxDepth int) (any, error) {
	if maxDepth <= 0 {
		return nil, errors.New("JSON nesting depth exceeded")
	}
	reset()
	t, err := dec.Token()
	if err != nil {
		return nil, err
	}
	delim, ok := t.(json.Delim)
	if !ok {
		return t, nil
	}
	switch delim {
	case '{':
		obj := make(map[string]any)
		for reset(); dec.More(); reset() {
			reset()
			k, err := dec.Token()
			key, ok := k.(string)
			if err != nil || !ok {
				return nil, errors.New("invalid JSON object key")
			}
			if _, dup := obj[key]; dup {
				return nil, errors.New("duplicate JSON key")
			}
			if obj[key], err = decodeStrictJSON(dec, reset, maxDepth-1); err != nil {
				return nil, err
			}
		}
		reset()
		if end, err := dec.Token(); err != nil || end != json.Delim('}') {
			return nil, errors.New("unterminated JSON object")
		}
		return obj, nil
	case '[':
		arr := make([]any, 0)
		for reset(); dec.More(); reset() {
			v, err := decodeStrictJSON(dec, reset, maxDepth-1)
			if err != nil {
				return nil, err
			}
			arr = append(arr, v)
		}
		reset()
		if end, err := dec.Token(); err != nil || end != json.Delim(']') {
			return nil, errors.New("unterminated JSON array")
		}
		return arr, nil
	default:
		return nil, errors.New("unexpected JSON delimiter")
	}
}

func skipJSON(dec *json.Decoder, reset func()) error {
	reset()
	t, err := dec.Token()
	if err != nil {
		return err
	}
	delim, ok := t.(json.Delim)
	if !ok {
		return nil
	}
	if delim != '{' && delim != '[' {
		return errors.New("unexpected JSON delimiter")
	}
	stack := []json.Delim{delim}
	for len(stack) > 0 {
		if len(stack) > 256 {
			return errors.New("JSON nesting depth exceeded")
		}
		top := stack[len(stack)-1]
		reset()
		if !dec.More() {
			reset()
			end, err := dec.Token()
			if err != nil || (top == '{' && end != json.Delim('}')) || (top == '[' && end != json.Delim(']')) {
				return errors.New("mismatched JSON delimiter")
			}
			stack = stack[:len(stack)-1]
			continue
		}
		if top == '{' {
			reset()
			if k, err := dec.Token(); err != nil {
				return err
			} else if _, ok := k.(string); !ok {
				return errors.New("invalid JSON object key")
			}
		}
		reset()
		v, err := dec.Token()
		if err != nil {
			return err
		}
		if d, ok := v.(json.Delim); ok {
			if d != '{' && d != '[' {
				return errors.New("unexpected JSON delimiter")
			}
			stack = append(stack, d)
		}
	}
	return nil
}

type providerErrorKind int

const (
	errNone providerErrorKind = iota
	errTransient
	errQuotaExhausted
	errCredential
	errRejected
)

func classifyProviderError(code string) (providerErrorKind, string) {
	switch c := strings.ToLower(strings.TrimSpace(code)); c {
	case "subscription_sharing_usage_limit_exceeded", "insufficient_quota", "usage_not_included",
		"credit_balance_exhausted", "organization_spend_limit_exceeded", "project_spend_limit_exceeded",
		"usage_limit_reached":
		return errQuotaExhausted, c
	case "subscription_sharing_invalid_user", "chatpass_v2_scope_not_authorized",
		"chatpass_v2_invalid_authorization_context", "invalid_api_key", "invalid_token":
		return errCredential, c
	case "subscription_sharing_user_not_eligible", "subscription_sharing_unsupported_capability",
		"subscription_sharing_route_not_supported", "model_not_found", "invalid_prompt",
		"content_policy_violation":
		return errRejected, c
	case "subscription_sharing_usage_unavailable", "subscription_sharing_user_unavailable",
		"server_is_overloaded", "policy_capacity_unavailable", "rate_limit_exceeded", "slow_down":
		return errTransient, c
	default:
		return errTransient, ""
	}
}

func parseBoundedErrorCode(r io.Reader) (providerErrorKind, string) {
	if r == nil {
		return errNone, ""
	}
	data, err := io.ReadAll(io.LimitReader(r, 16<<10))
	if err != nil || len(data) == 0 {
		return errNone, ""
	}
	return parseErrorEnvelope(data)
}

func parseErrorEnvelope(data []byte) (providerErrorKind, string) {
	var env struct {
		Type     string                       `json:"type"`
		Code     string                       `json:"code"`
		Error    *struct{ Code, Type string } `json:"error"`
		Response *struct {
			Error *struct{ Code, Type string } `json:"error"`
		} `json:"response"`
	}
	if json.Unmarshal(data, &env) != nil {
		return errNone, ""
	}
	code := env.Code
	if env.Response != nil && env.Response.Error != nil {
		if code = env.Response.Error.Code; code == "" {
			code = env.Response.Error.Type
		}
	} else if env.Error != nil {
		if code = env.Error.Code; code == "" {
			code = env.Error.Type
		}
	}
	if env.Type != "" && env.Type != "response.failed" && env.Type != "error" {
		return errNone, ""
	}
	if code == "" && env.Type == "" {
		return errNone, ""
	}
	return classifyProviderError(code)
}

// streamErrorScanner watches HTTP 200 SSE data lines solely for response.failed
// and error events so terminal quota refusals stop retries immediately while
// discarding non-error lines in O(1) memory.
type streamErrorScanner struct {
	buf     []byte
	drop    bool
	onError func(providerErrorKind, string)
}

func (s *streamErrorScanner) Write(p []byte) (int, error) {
	n := len(p)
	for len(p) > 0 {
		i := bytes.IndexByte(p, '\n')
		if i < 0 {
			s.append(p)
			break
		}
		s.append(p[:i])
		s.finishLine()
		p = p[i+1:]
	}
	return n, nil
}

func (s *streamErrorScanner) append(chunk []byte) {
	const maxErrorLine = 64 << 10
	if s.drop {
		return
	}
	if len(s.buf)+len(chunk) > maxErrorLine {
		s.buf, s.drop = s.buf[:0], true
		return
	}
	s.buf = append(s.buf, chunk...)
	if len(s.buf) >= 256 && (!bytes.HasPrefix(s.buf, []byte("data:")) ||
		(!bytes.Contains(s.buf, []byte("response.failed")) && !bytes.Contains(s.buf, []byte(`"type":"error"`)) && !bytes.Contains(s.buf, []byte(`"type": "error"`)))) {
		s.buf, s.drop = s.buf[:0], true
	}
}

func (s *streamErrorScanner) finishLine() {
	line, dropped := bytes.TrimSuffix(s.buf, []byte{'\r'}), s.drop
	s.buf, s.drop = s.buf[:0], false
	if dropped || !bytes.HasPrefix(line, []byte("data:")) {
		return
	}
	payload := bytes.TrimSpace(line[len("data:"):])
	if !bytes.Contains(payload, []byte("response.failed")) && !bytes.Contains(payload, []byte(`"type":"error"`)) && !bytes.Contains(payload, []byte(`"type": "error"`)) {
		return
	}
	if kind, code := parseErrorEnvelope(payload); kind != errNone && s.onError != nil {
		s.onError(kind, code)
	}
}

func (s *streamErrorScanner) flush() {
	if len(s.buf) > 0 || s.drop {
		s.finishLine()
	}
}

func (g *inference) failWith(reason execution.Reason, status int, err error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.failure == nil {
		execution.Detail(g.observe, "Inference", err.Error(), g.accessToken, g.localToken)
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
	if g.usage != nil {
		_ = execution.RecordUsage(g.observe, g.usage.snapshot())
	}
	if audit != nil {
		var err error
		if g.maxRequests > 0 {
			_, err = fmt.Fprintf(audit, "Subscription inference: %d attempts, %d responses streamed (limit %d).\n",
				g.started, g.finished, g.maxRequests)
		} else {
			_, err = fmt.Fprintf(audit, "Subscription inference: %d attempts, %d responses streamed (no request cap).\n",
				g.started, g.finished)
		}
		if err == nil && g.interrupted != 0 {
			_, err = fmt.Fprintf(audit, "Subscription inference interruptions: %d.\n", g.interrupted)
		}
		if err != nil {
			return errors.New("cannot record subscription inference usage")
		}
	}
	if g.failure != nil {
		return g.failure
	}
	if g.active || !g.streamed || g.started != g.finished+g.interrupted {
		err := errors.Join(errors.New("subscription inference did not complete"), g.lastInterruption)
		return errors.Join(err, g.record(execution.Failure(execution.Provider, execution.UsageIncomplete, err)))
	}
	return nil
}

func streamResponse(w http.ResponseWriter, body io.Reader, observer io.Writer) (int64, error) {
	if err := http.NewResponseController(w).Flush(); err != nil {
		return 0, err
	}
	dst := io.Writer(flushingWriter{w})
	if observer != nil {
		dst = io.MultiWriter(dst, observer)
	}
	return io.CopyBuffer(dst, struct{ io.Reader }{body}, make([]byte, 32<<10))
}

type flushingWriter struct{ http.ResponseWriter }

func (w flushingWriter) Write(p []byte) (int, error) {
	n, err := w.ResponseWriter.Write(p)
	if err == nil {
		err = http.NewResponseController(w.ResponseWriter).Flush()
	}
	return n, err
}
