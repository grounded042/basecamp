package codex

import (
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

const (
	inferencePath = "/v1/responses"
)

// safeOutboundHeaders lists native Codex and Responses protocol headers
// preserved from the local Codex app-server to OpenAI, including cache routing
// and session affinity headers. Credentials, cookies, proxy headers, and
// arbitrary unknown headers are never forwarded.
var safeOutboundHeaders = []string{
	"Session-Id",
	"Thread-Id",
	"X-Client-Request-Id",
	"X-Codex-Turn-State",
	"X-Codex-Beta-Features",
	"X-Codex-Turn-Metadata",
	"X-Codex-Window-Id",
	"X-Codex-Routing-Hint",
	"X-Codex-Installation-Id",
	"X-Codex-Parent-Thread-Id",
	"X-Openai-Internal-Codex-Responses-Lite",
	"X-Openai-Subagent",
	"X-Responsesapi-Include-Timing-Metrics",
	"Openai-Beta",
	"Originator",
	"User-Agent",
	"Traceparent",
	"Tracestate",
}

// safeInboundHeaders lists response headers forwarded from OpenAI back to the
// local Codex app-server for sticky cache routing, server-side reasoning
// accounting, request correlation, and retry/rate-limit handling.
var safeInboundHeaders = []string{
	"X-Codex-Turn-State",
	"X-Reasoning-Included",
	"Openai-Model",
	"X-Openai-Model",
	"X-Request-Id",
	"X-Models-Etag",
	"Retry-After",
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
		// A reconnect can arrive while the preceding handler is unwinding.
		// Keep one body and one upstream request in flight per job.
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
	body, size, meta, err := g.stageRequest(r.Body)
	if err != nil {
		if r.Context().Err() != nil {
			return // The local connection broke before provider dispatch.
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
	copySafeRequestHeaders(req.Header, r.Header)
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
	reqNum := tracker.recordDispatch(g.observe, meta.reasoningEffort)

	// One POST per accounting event. RoundTrip cannot follow redirects.
	resp, err := g.transport.RoundTrip(req)
	if err != nil {
		if g.observe != nil {
			execution.Detail(g.observe, "Inference transport", err.Error(), token, g.localToken)
		}
		switch {
		case g.observe != nil && g.observe.Err() != nil:
			tracker.recordResponseOutcome(g.observe, reqNum, "interrupted", "", nil, false, "", connected.Load())
			g.failWith(execution.ProviderUnavailable, 0, context.Cause(g.observe))
		case !connected.Load():
			tracker.recordResponseOutcome(g.observe, reqNum, "interrupted", "", nil, true, "", false)
			g.interrupt(execution.ProviderConnectFailed, 0, errors.New("subscription provider connection failed before sending the request"), false)
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		default:
			tracker.recordResponseOutcome(g.observe, reqNum, "failed", "", nil, false, "", true)
			g.failWith(execution.ProviderUnavailable, 0, errors.New("subscription provider connection ended without a response; upstream request outcome unknown"))
		}
		w.WriteHeader(http.StatusBadGateway)
		return
	}
	defer resp.Body.Close()

	if rl := parseRateLimitHeaders(resp.Header, g.currentTime()); rl != nil {
		tracker.recordRateLimits(g.observe, rl)
	}
	if serverModel := resp.Header.Get("Openai-Model"); serverModel != "" {
		tracker.setServerModel(g.observe, serverModel)
	} else if serverModel := resp.Header.Get("X-Openai-Model"); serverModel != "" {
		tracker.setServerModel(g.observe, serverModel)
	}

	if resp.StatusCode != http.StatusOK {
		g.rejectResponse(w, resp, reqNum)
		return
	}

	// Codex owns SSE parsing and retry behavior. The provider sometimes
	// omits Content-Type, so supply the requested protocol as the default.
	media := resp.Header.Get("Content-Type")
	if media == "" {
		media = "text/event-stream"
	}
	w.Header().Set("Content-Type", media)
	if encoding := resp.Header.Get("Content-Encoding"); encoding != "" {
		w.Header().Set("Content-Encoding", encoding)
	}
	copySafeResponseHeaders(w.Header(), resp.Header)
	w.WriteHeader(http.StatusOK)

	var (
		completedEvent  *sseEventOutcome
		failedEvent     *sseEventOutcome
		incompleteEvent *sseEventOutcome
	)
	observer := &sseObserver{
		onEvent: func(ev sseEventOutcome) {
			if ev.RateLimits != nil {
				tracker.recordRateLimits(g.observe, ev.RateLimits)
			}
			switch {
			case ev.Completed:
				cp := ev
				completedEvent = &cp
			case ev.Incomplete:
				cp := ev
				incompleteEvent = &cp
			case ev.Failed:
				cp := ev
				failedEvent = &cp
				// Latch terminal provider failures immediately before the stream
				// finishes so any subsequent Codex retry is blocked immediately
				// with zero additional upstream dispatches.
				switch ev.ErrorClass {
				case providerErrorQuotaExhausted:
					code := ev.ErrorCode
					if code == "" {
						code = "usage_limit_exceeded"
					}
					g.failWith(execution.ProviderUsageExhausted, http.StatusOK,
						fmt.Errorf("subscription provider usage limit reached (%s); check ChatGPT Settings -> Usage", code))
				case providerErrorCredential:
					g.failWith(execution.ProviderCredential, http.StatusOK,
						fmt.Errorf("subscription provider rejected credentials (%s)", ev.ErrorCode))
				case providerErrorRejected:
					g.failWith(execution.ProviderRejected, http.StatusOK,
						fmt.Errorf("subscription provider rejected inference (%s)", ev.ErrorCode))
				}
			}
		},
	}

	n, err := streamResponseWithObserver(w, resp.Body, observer)
	observer.Flush()
	if err != nil && r.Context().Err() == nil && g.observe != nil {
		execution.Detail(g.observe, "Inference stream", err.Error(), token, g.localToken)
	}

	switch {
	case g.observe != nil && g.observe.Err() != nil:
		var usage *providerTokenUsage
		var respID string
		if completedEvent != nil {
			usage, respID = completedEvent.Usage, completedEvent.ResponseID
		} else if incompleteEvent != nil {
			usage, respID = incompleteEvent.Usage, incompleteEvent.ResponseID
		}
		tracker.recordResponseOutcome(g.observe, reqNum, "interrupted", respID, usage, false, "", usage == nil)
		g.failWith(execution.StreamInvalid, 0, context.Cause(g.observe))
	case failedEvent != nil:
		switch failedEvent.ErrorClass {
		case providerErrorQuotaExhausted:
			code := failedEvent.ErrorCode
			if code == "" {
				code = "usage_limit_exceeded"
			}
			tracker.recordResponseOutcome(g.observe, reqNum, "failed", failedEvent.ResponseID, failedEvent.Usage, false, code, failedEvent.Usage == nil)
			if g.observe != nil {
				execution.Progress(g.observe, fmt.Sprintf("Subscription usage limit reached (%s). Further inference blocked; check ChatGPT Settings -> Usage.", code))
			}
		case providerErrorCredential, providerErrorRejected:
			tracker.recordResponseOutcome(g.observe, reqNum, "failed", failedEvent.ResponseID, failedEvent.Usage, false, "", failedEvent.Usage == nil)
		default:
			// Preserve native Codex retries for genuinely transient stream errors
			// (e.g., subscription_sharing_usage_unavailable, server_is_overloaded).
			tracker.recordResponseOutcome(g.observe, reqNum, "interrupted", failedEvent.ResponseID, failedEvent.Usage, true, "", failedEvent.Usage == nil)
			msg := "subscription provider returned a transient stream error"
			if failedEvent.ErrorCode != "" {
				msg = fmt.Sprintf("subscription provider returned transient stream error (%s)", failedEvent.ErrorCode)
			}
			g.interrupt(execution.ProviderStreamTransient, http.StatusOK, errors.New(msg), n > 0)
		}
	case incompleteEvent != nil:
		if incompleteEvent.IncompleteReason == "content_filter" {
			tracker.recordResponseOutcome(g.observe, reqNum, "failed", incompleteEvent.ResponseID, incompleteEvent.Usage, false, "", incompleteEvent.Usage == nil)
			g.failWith(execution.ProviderRejected, http.StatusOK, errors.New("subscription provider returned incomplete response (content_filter)"))
		} else {
			tracker.recordResponseOutcome(g.observe, reqNum, "interrupted", incompleteEvent.ResponseID, incompleteEvent.Usage, true, "", incompleteEvent.Usage == nil)
			g.interrupt(execution.StreamInterrupted, 0, errors.New("subscription event stream ended incomplete"), n > 0)
		}
	case completedEvent != nil:
		tracker.recordResponseOutcome(g.observe, reqNum, "completed", completedEvent.ResponseID, completedEvent.Usage, false, "", completedEvent.Usage == nil)
		g.mu.Lock()
		g.finished++
		g.streamed = g.streamed || n > 0
		if err := g.record(execution.Event{Stage: execution.Provider, Outcome: execution.Forwarded}); err != nil {
			g.failure = err
		}
		g.mu.Unlock()
	case err == nil || (r.Context().Err() != nil && n > 0):
		// Stream ended cleanly without a recognized response.completed event
		// (for example, a synthetic fixture or a provider omission). Preserve
		// transport completion while explicitly recording that token usage was
		// unavailable for this response.
		tracker.recordResponseOutcome(g.observe, reqNum, "completed", "", nil, false, "", true)
		g.mu.Lock()
		g.finished++
		g.streamed = g.streamed || n > 0
		if err := g.record(execution.Event{Stage: execution.Provider, Outcome: execution.Forwarded}); err != nil {
			g.failure = err
		}
		g.mu.Unlock()
	default:
		tracker.recordResponseOutcome(g.observe, reqNum, "interrupted", "", nil, true, "", true)
		g.interrupt(execution.StreamInterrupted, 0, errors.New("subscription event stream interrupted after HTTP 200"), n > 0)
	}
}

func copySafeRequestHeaders(dst, src http.Header) {
	for _, name := range safeOutboundHeaders {
		if vals := src.Values(name); len(vals) > 0 {
			for _, v := range vals {
				if v != "" {
					dst.Add(name, v)
				}
			}
		}
	}
}

func copySafeResponseHeaders(dst, src http.Header) {
	for _, name := range safeInboundHeaders {
		for _, v := range src.Values(name) {
			if v != "" {
				dst.Add(name, v)
			}
		}
	}
	for name, vals := range src {
		if isSafeRateLimitResponseHeader(name) {
			for _, v := range vals {
				if v != "" {
					dst.Add(name, v)
				}
			}
		}
	}
}

func isSafeRateLimitResponseHeader(name string) bool {
	lower := strings.ToLower(name)
	if strings.HasPrefix(lower, "x-ratelimit-") {
		return true
	}
	if !strings.HasPrefix(lower, "x-codex-") {
		return false
	}
	for _, suffix := range []string{
		"-used-percent",
		"-window-minutes",
		"-reset-at",
		"-limit-name",
		"-has-credits",
		"-unlimited",
		"-balance",
		"-rate-limit-reached-type",
	} {
		if strings.HasSuffix(lower, suffix) {
			return true
		}
	}
	return false
}

func (g *inference) rejectResponse(w http.ResponseWriter, resp *http.Response, reqNum int) {
	status := resp.StatusCode
	errClass, errCode := extractBoundedErrorCode(resp.Body)
	tracker := g.tracker()

	reason := execution.ProviderRejected
	switch status {
	case http.StatusUnauthorized, http.StatusForbidden:
		reason = execution.ProviderCredential
		if errClass == providerErrorRejected {
			reason = execution.ProviderRejected
		}
	case http.StatusTooManyRequests:
		reason = execution.ProviderUsageExhausted
		code := errCode
		if code == "" {
			code = "http_429"
		}
		tracker.recordResponseOutcome(g.observe, reqNum, "failed", "", nil, false, code, false)
		if g.observe != nil {
			execution.Progress(g.observe, fmt.Sprintf("Subscription usage limit reached (%s). Further inference blocked; check ChatGPT Settings -> Usage.", code))
		}
		g.failWith(reason, status, fmt.Errorf("subscription provider usage limit reached (HTTP %d, %s); check ChatGPT Settings -> Usage", status, code))
		w.WriteHeader(http.StatusBadGateway)
		return
	case http.StatusRequestTimeout, http.StatusInternalServerError, http.StatusBadGateway,
		http.StatusServiceUnavailable, http.StatusGatewayTimeout:
		tracker.recordResponseOutcome(g.observe, reqNum, "interrupted", "", nil, true, "", false)
		if retryAfter := resp.Header.Get("Retry-After"); retryAfter != "" {
			w.Header().Set("Retry-After", retryAfter)
		}
		g.interrupt(execution.ProviderTransient, status, fmt.Errorf("subscription provider temporarily unavailable (HTTP %d)", status), false)
		w.WriteHeader(http.StatusServiceUnavailable)
		return
	}
	tracker.recordResponseOutcome(g.observe, reqNum, "failed", "", nil, false, "", false)
	g.failWith(reason, status, fmt.Errorf("subscription provider rejected inference (HTTP %d)", status))
	w.WriteHeader(http.StatusBadGateway)
}

func (g *inference) interrupt(reason execution.Reason, status int, cause error, streamed bool) {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.interrupted++
	g.streamed = g.streamed || streamed
	g.lastInterruption = cause
	if g.observe != nil {
		execution.Detail(g.observe, "Inference", cause.Error())
	}
	if err := g.record(execution.Event{Stage: execution.Provider, Outcome: execution.Recoverable, Reason: reason, HTTPStatus: status}); err != nil {
		g.failure = err
	}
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

type validatedRequestMeta struct {
	reasoningEffort string
}

// stageRequest streams the request body verbatim into an unlinked private spool
// file while simultaneously validating authority and SIWC protocol invariants
// without mutating, reordering, or stripping native Codex fields.
func (g *inference) stageRequest(body io.Reader) (_ *os.File, size int64, meta validatedRequestMeta, err error) {
	file, err := os.CreateTemp("", "basecamp-inference-")
	if err != nil {
		return nil, 0, meta, fmt.Errorf("create private inference spool: %w", err)
	}
	defer func() {
		if err != nil {
			file.Close()
		}
	}()
	// Keep the file accessible only through this fd, including after a crash.
	if err := os.Remove(file.Name()); err != nil {
		return nil, 0, meta, err
	}
	tee := io.TeeReader(body, execution.WorkFile{File: file})
	meta, err = g.validateRequest(tee)
	if err != nil {
		return nil, 0, meta, err
	}
	size, err = file.Seek(0, io.SeekCurrent)
	if err == nil {
		_, err = file.Seek(0, io.SeekStart)
	}
	return file, size, meta, err
}

// validateRequest checks only the concrete authority, security, spending, and
// SIWC stateless-streaming invariants on the raw JSON stream while rejecting
// duplicate keys at validated object scopes. Native Codex fields such as
// prompt_cache_key, client_metadata, reasoning, parallel_tool_calls,
// tool_choice, text, include, and instructions pass through unmodified.
func (g *inference) validateRequest(body io.Reader) (validatedRequestMeta, error) {
	var meta validatedRequestMeta
	window, err := requestDecodeWindow()
	if err != nil {
		return meta, err
	}
	input := &io.LimitedReader{R: body, N: window}
	decoder := json.NewDecoder(input)
	decoder.UseNumber()
	endOffset := window
	reset := func() {
		nextEnd := decoder.InputOffset() + window
		input.N += nextEnd - endOffset
		endOffset = nextEnd
	}
	nextToken := func() (json.Token, error) {
		reset()
		return decoder.Token()
	}

	open, err := nextToken()
	if err != nil || open != json.Delim('{') {
		return meta, errors.New("subscription request must be a JSON object")
	}

	seen := make(map[string]bool)
	for reset(); decoder.More(); reset() {
		key, err := nextToken()
		field, ok := key.(string)
		if err != nil || !ok || seen[field] {
			return meta, errors.New("subscription request contains an invalid or repeated field")
		}
		seen[field] = true

		switch field {
		case "model":
			tok, err := nextToken()
			model, ok := tok.(string)
			if err != nil || !ok || model != g.model {
				return meta, errors.New("subscription request selected a different model")
			}
		case "stream":
			tok, err := nextToken()
			if err != nil || tok != true {
				return meta, errors.New("subscription requires a stateless stream")
			}
		case "store":
			tok, err := nextToken()
			if err != nil || tok != false {
				return meta, errors.New("subscription requires a stateless stream")
			}
		case "service_tier":
			tok, err := nextToken()
			if err != nil {
				return meta, errors.New("subscription request has invalid service_tier")
			}
			if tok != nil {
				tier, ok := tok.(string)
				if !ok || (tier != "default" && tier != "auto") {
					return meta, errors.New("subscription does not permit priority or alternate service tiers")
				}
			}
		case "background":
			tok, err := nextToken()
			if err != nil || (tok != nil && tok != false) {
				return meta, errors.New("subscription does not permit background execution")
			}
		case "previous_response_id", "conversation":
			tok, err := nextToken()
			if err != nil {
				return meta, errors.New("subscription does not permit server-side conversation continuation")
			}
			if tok != nil {
				s, ok := tok.(string)
				if !ok || s != "" {
					return meta, errors.New("subscription does not permit server-side conversation continuation")
				}
			}
		case "tools":
			if err := validateTopLevelTools(decoder, reset); err != nil {
				return meta, err
			}
		case "input":
			if err := validateInputArray(decoder, reset); err != nil {
				return meta, err
			}
		case "reasoning":
			val, err := decodeStrictJSONValue(decoder, reset, 8)
			if err != nil {
				return meta, errors.New("subscription request has invalid reasoning field")
			}
			if obj, ok := val.(map[string]any); ok {
				if effort, ok := obj["effort"].(string); ok {
					meta.reasoningEffort = sanitizeSafeID(effort, 64)
				}
			}
		default:
			// Preserve all other native Codex / Responses fields (prompt_cache_key,
			// client_metadata, tool_choice, parallel_tool_calls, include, text,
			// instructions, stream_options, prompt_cache_options, etc.) verbatim.
			if err := skipJSONValue(decoder, reset); err != nil {
				return meta, errors.New("subscription request has invalid JSON or exceeded the available request decoding memory")
			}
		}
	}

	end, err := nextToken()
	_, trailing := nextToken()
	if err != nil || end != json.Delim('}') || trailing != io.EOF || input.N == 0 ||
		!seen["model"] || !seen["stream"] || !seen["store"] || !seen["input"] {
		return meta, errors.New("subscription request is incomplete or has trailing data")
	}
	return meta, nil
}

func validateInputArray(decoder *json.Decoder, reset func()) error {
	reset()
	open, err := decoder.Token()
	if err != nil || open != json.Delim('[') {
		return errors.New("subscription requires an input array")
	}
	for reset(); decoder.More(); reset() {
		if err := validateInputItem(decoder, reset); err != nil {
			return err
		}
	}
	reset()
	end, err := decoder.Token()
	if err != nil || end != json.Delim(']') {
		return errors.New("subscription request has an incomplete input array")
	}
	return nil
}

func validateInputItem(decoder *json.Decoder, reset func()) error {
	reset()
	open, err := decoder.Token()
	if err != nil || open != json.Delim('{') {
		return errors.New("subscription input item must be a JSON object")
	}
	seen := make(map[string]bool)
	var itemType, itemRole string
	var hasTools bool
	var toolsVal any

	for reset(); decoder.More(); reset() {
		reset()
		keyTok, err := decoder.Token()
		field, ok := keyTok.(string)
		if err != nil || !ok || seen[field] {
			return errors.New("subscription input item contains an invalid or repeated field")
		}
		seen[field] = true

		switch field {
		case "type":
			reset()
			val, err := decoder.Token()
			if err != nil {
				return errors.New("subscription input item has invalid type")
			}
			if s, ok := val.(string); ok {
				itemType = s
			} else if val != nil {
				if err := skipJSONValueAfterToken(val, decoder, reset); err != nil {
					return err
				}
			}
		case "role":
			reset()
			val, err := decoder.Token()
			if err != nil {
				return errors.New("subscription input item has invalid role")
			}
			if s, ok := val.(string); ok {
				itemRole = s
			} else if val != nil {
				if err := skipJSONValueAfterToken(val, decoder, reset); err != nil {
					return err
				}
			}
		case "tools":
			hasTools = true
			val, err := decodeStrictJSONValue(decoder, reset, 16)
			if err != nil {
				return errors.New("subscription request declares invalid tools")
			}
			toolsVal = val
		default:
			if err := skipJSONValue(decoder, reset); err != nil {
				return errors.New("subscription input is unsupported or exceeded the available request decoding memory")
			}
		}
	}
	reset()
	end, err := decoder.Token()
	if err != nil || end != json.Delim('}') {
		return errors.New("subscription request has an incomplete input item")
	}

	if itemType == "additional_tools" || hasTools {
		if itemType != "additional_tools" || !hasTools || itemRole != "developer" {
			return errors.New("subscription request declares an unapproved tool")
		}
		if !allowedToolList(toolsVal, true) {
			return errors.New("subscription request declares an unapproved tool")
		}
	}
	return nil
}

func validateTopLevelTools(decoder *json.Decoder, reset func()) error {
	val, err := decodeStrictJSONValue(decoder, reset, 16)
	if err != nil {
		return errors.New("subscription request declares invalid tools")
	}
	if val == nil {
		return nil
	}
	if !allowedToolList(val, false) {
		return errors.New("subscription request declares an unapproved tool")
	}
	return nil
}

// allowedToolList enforces Basecamp's security boundary that prevents hosted
// OpenAI tools (web_search, code_interpreter, image_generation, file_search,
// computer_use, mcp, tool_search, programmatic_tool_calling) and host-side
// Code Mode from being exposed to the model.
func allowedToolList(raw any, requireNamespace bool) bool {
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
		case "namespace":
			if tool["name"] != "functions" {
				return false
			}
			nested, ok := tool["tools"].([]any)
			if !ok {
				return false
			}
			for _, sub := range nested {
				subTool, ok := sub.(map[string]any)
				if !ok || !allowedLeafWorkerTool(subTool) {
					return false
				}
			}
		default:
			if requireNamespace || !allowedLeafWorkerTool(tool) {
				return false
			}
		}
	}
	return true
}

func allowedLeafWorkerTool(tool map[string]any) bool {
	name, _ := tool["name"].(string)
	switch tool["type"] {
	case "function":
		switch name {
		case "exec_command", "write_stdin", "apply_patch", "update_plan", "current_time":
			return true
		}
	case "custom":
		if name == "apply_patch" {
			return true
		}
	}
	return false
}

// decodeStrictJSONValue decodes a small bounded JSON subtree while rejecting
// duplicate object keys at every nested level.
func decodeStrictJSONValue(decoder *json.Decoder, reset func(), maxDepth int) (any, error) {
	if maxDepth <= 0 {
		return nil, errors.New("JSON nesting depth exceeded")
	}
	reset()
	tok, err := decoder.Token()
	if err != nil {
		return nil, err
	}
	switch v := tok.(type) {
	case json.Delim:
		switch v {
		case '{':
			obj := make(map[string]any)
			for reset(); decoder.More(); reset() {
				reset()
				keyTok, err := decoder.Token()
				key, ok := keyTok.(string)
				if err != nil || !ok {
					return nil, errors.New("invalid JSON object key")
				}
				if _, dup := obj[key]; dup {
					return nil, errors.New("duplicate JSON key")
				}
				child, err := decodeStrictJSONValue(decoder, reset, maxDepth-1)
				if err != nil {
					return nil, err
				}
				obj[key] = child
			}
			reset()
			end, err := decoder.Token()
			if err != nil || end != json.Delim('}') {
				return nil, errors.New("unterminated JSON object")
			}
			return obj, nil
		case '[':
			arr := make([]any, 0)
			for reset(); decoder.More(); reset() {
				elem, err := decodeStrictJSONValue(decoder, reset, maxDepth-1)
				if err != nil {
					return nil, err
				}
				arr = append(arr, elem)
			}
			reset()
			end, err := decoder.Token()
			if err != nil || end != json.Delim(']') {
				return nil, errors.New("unterminated JSON array")
			}
			return arr, nil
		default:
			return nil, errors.New("unexpected JSON delimiter")
		}
	default:
		return v, nil
	}
}

// skipJSONValue streams past one complete JSON value in O(depth) memory
// without allocating map/slice trees for large message payloads.
func skipJSONValue(decoder *json.Decoder, reset func()) error {
	reset()
	tok, err := decoder.Token()
	if err != nil {
		return err
	}
	return skipJSONValueAfterToken(tok, decoder, reset)
}

func skipJSONValueAfterToken(tok json.Token, decoder *json.Decoder, reset func()) error {
	delim, ok := tok.(json.Delim)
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
		if !decoder.More() {
			reset()
			end, err := decoder.Token()
			if err != nil {
				return err
			}
			want := json.Delim(']')
			if top == '{' {
				want = json.Delim('}')
			}
			if end != want {
				return errors.New("mismatched JSON delimiter")
			}
			stack = stack[:len(stack)-1]
			continue
		}
		if top == '{' {
			reset()
			key, err := decoder.Token()
			if err != nil {
				return err
			}
			if _, ok := key.(string); !ok {
				return errors.New("invalid JSON object key")
			}
		}
		reset()
		val, err := decoder.Token()
		if err != nil {
			return err
		}
		if d, ok := val.(json.Delim); ok {
			if d != '{' && d != '[' {
				return errors.New("unexpected JSON delimiter")
			}
			stack = append(stack, d)
		}
	}
	return nil
}

func (g *inference) failWith(reason execution.Reason, status int, err error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.failure == nil {
		if g.observe != nil {
			execution.Detail(g.observe, "Inference", err.Error(), g.accessToken, g.localToken)
		}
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

func streamResponseWithObserver(w http.ResponseWriter, body io.Reader, observer io.Writer) (int64, error) {
	if err := http.NewResponseController(w).Flush(); err != nil {
		return 0, err
	}
	dst := io.Writer(flushingWriter{w})
	if observer != nil {
		dst = io.MultiWriter(dst, observer)
	}
	// Suppress any source WriterTo method so the copy uses our fixed buffer.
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
