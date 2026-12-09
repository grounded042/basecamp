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
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/grounded042/basecamp/internal/execution"
	"github.com/grounded042/basecamp/internal/siwc"
)

const (
	// Bound memory for one JSON value from the sandboxed process. A request
	// can contain any number of input items within available spool space.
	maxInferenceValue = 2 << 20
	inferencePath     = "/v1/responses"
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
	body, size, err := g.stageRequest(r.Body)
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
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Originator", "basecamp")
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

	// One POST per accounting event. RoundTrip cannot follow redirects.
	resp, err := g.transport.RoundTrip(req)
	if err != nil {
		if g.observe != nil {
			execution.Detail(g.observe, "Inference transport", err.Error(), token, g.localToken)
		}
		switch {
		case g.observe != nil && g.observe.Err() != nil:
			g.failWith(execution.ProviderUnavailable, 0, context.Cause(g.observe))
		case !connected.Load():
			g.interrupt(execution.ProviderConnectFailed, 0, errors.New("subscription provider connection failed before sending the request"), false)
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		default:
			g.failWith(execution.ProviderUnavailable, 0, errors.New("subscription provider connection ended without a response; upstream request outcome unknown"))
		}
		w.WriteHeader(http.StatusBadGateway)
		return
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		g.rejectResponse(w, resp.StatusCode)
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
	w.WriteHeader(http.StatusOK)
	n, err := streamResponse(w, resp.Body)
	if err != nil && r.Context().Err() == nil && g.observe != nil {
		execution.Detail(g.observe, "Inference stream", err.Error(), token, g.localToken)
	}
	switch {
	case g.observe != nil && g.observe.Err() != nil:
		g.failWith(execution.StreamInvalid, 0, context.Cause(g.observe))
	case err == nil || (r.Context().Err() != nil && n > 0):
		// Codex closes the body after the terminal event, even if the
		// provider keeps the connection open. Forwarded is transport
		// evidence; the app-server separately confirms turn completion.
		g.mu.Lock()
		g.finished++
		g.streamed = g.streamed || n > 0
		if err := g.record(execution.Event{Stage: execution.Provider, Outcome: execution.Forwarded}); err != nil {
			g.failure = err
		}
		g.mu.Unlock()
	default:
		g.interrupt(execution.StreamInterrupted, 0, errors.New("subscription event stream interrupted after HTTP 200"), n > 0)
	}
}

func (g *inference) rejectResponse(w http.ResponseWriter, status int) {
	reason := execution.ProviderRejected
	switch status {
	case http.StatusUnauthorized, http.StatusForbidden:
		reason = execution.ProviderCredential
	case http.StatusTooManyRequests:
		reason = execution.ProviderUsageExhausted
	case http.StatusRequestTimeout, http.StatusInternalServerError, http.StatusBadGateway,
		http.StatusServiceUnavailable, http.StatusGatewayTimeout:
		g.interrupt(execution.ProviderTransient, status, fmt.Errorf("subscription provider temporarily unavailable (HTTP %d)", status), false)
		w.WriteHeader(http.StatusServiceUnavailable)
		return
	}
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

func (g *inference) stageRequest(body io.Reader) (_ *os.File, size int64, err error) {
	file, err := os.CreateTemp("", "basecamp-inference-")
	if err != nil {
		return nil, 0, fmt.Errorf("create private inference spool: %w", err)
	}
	defer func() {
		if err != nil {
			file.Close()
		}
	}()
	// Keep the file accessible only through this fd, including after a crash.
	if err := os.Remove(file.Name()); err != nil {
		return nil, 0, err
	}
	var fs syscall.Statfs_t
	if err := syscall.Fstatfs(int(file.Fd()), &fs); err != nil {
		return nil, 0, err
	}
	// This is the only active spool for the job. Leave at least half of
	// the available space at admission for the OS and concurrent writers.
	spool := inferenceSpool{file: file, remaining: int64(fs.Bavail) * int64(fs.Bsize) / 2}
	if err := g.normalizeRequest(&spool, body); err != nil {
		return nil, 0, err
	}
	size, err = file.Seek(0, io.SeekCurrent)
	if err == nil {
		_, err = file.Seek(0, io.SeekStart)
	}
	return file, size, err
}

type inferenceSpool struct {
	file      *os.File
	remaining int64
}

func (s *inferenceSpool) Write(p []byte) (int, error) {
	if int64(len(p)) > s.remaining {
		return 0, errors.New("insufficient free space for the inference request")
	}
	n, err := s.file.Write(p)
	s.remaining -= int64(n)
	return n, err
}

func (g *inference) normalizeRequest(out io.Writer, body io.Reader) error {
	// Stage the validated request before sending the credential upstream.
	// Decode and canonicalize one item at a time so duplicate keys cannot
	// make the provider interpret a different request from the guard.
	input := &io.LimitedReader{R: body, N: maxInferenceValue}
	decoder := json.NewDecoder(input)
	decoder.UseNumber()
	endOffset := int64(maxInferenceValue)
	reset := func() {
		// The decoder can read ahead into the next value. Account for
		// those bytes in the new read window as well.
		nextEnd := decoder.InputOffset() + maxInferenceValue
		input.N += nextEnd - endOffset
		endOffset = nextEnd
	}
	token := func() (json.Token, error) {
		reset()
		return decoder.Token()
	}
	encode := json.NewEncoder(out)
	open, err := token()
	if err != nil || open != json.Delim('{') {
		return errors.New("subscription request must be a JSON object")
	}
	if _, err := io.WriteString(out, "{"); err != nil {
		return err
	}
	fields := make(map[string]bool)
	wroteField := false
	for reset(); decoder.More(); reset() {
		key, err := token()
		field, ok := key.(string)
		if err != nil || !ok || fields[field] {
			return errors.New("subscription request contains an invalid or repeated field")
		}
		fields[field] = true
		switch field {
		case "model", "stream", "store", "input", "tool_choice", "parallel_tool_calls", "reasoning", "include", "text", "client_metadata", "prompt_cache_key":
		default:
			return errors.New("subscription request contains an unsupported field")
		}
		skip := field == "client_metadata" || field == "prompt_cache_key"
		if !skip {
			prefix := ""
			if wroteField {
				prefix = ","
			}
			if _, err := fmt.Fprintf(out, "%s%q:", prefix, field); err != nil {
				return err
			}
			wroteField = true
		}
		if field == "input" {
			if err := normalizeInput(out, decoder, reset); err != nil {
				return err
			}
			continue
		}
		var value any
		reset()
		if err := decoder.Decode(&value); err != nil {
			return errors.New("subscription request has invalid JSON or exceeded the per-value memory limit")
		}
		switch field {
		case "model":
			if value != g.model {
				return errors.New("subscription request selected a different model")
			}
		case "stream", "store":
			if value != (field == "stream") {
				return errors.New("subscription requires a stateless stream")
			}
		case "tool_choice":
			if value != "auto" {
				return errors.New("subscription requires automatic tool choice")
			}
		case "parallel_tool_calls":
			if value != false {
				return errors.New("subscription requires sequential tool calls")
			}
		case "reasoning":
			if reasoning, ok := value.(map[string]any); !ok || reasoning["effort"] != "low" {
				return errors.New("subscription requires low reasoning effort")
			}
		}
		if !skip {
			if err := encode.Encode(value); err != nil {
				return err
			}
		}
	}
	end, err := token()
	_, trailing := token()
	if err != nil || end != json.Delim('}') || trailing != io.EOF || input.N == 0 ||
		!fields["model"] || !fields["stream"] || !fields["store"] || !fields["input"] || !fields["reasoning"] {
		return errors.New("subscription request is incomplete or has trailing data")
	}
	_, err = io.WriteString(out, "}")
	return err
}

func normalizeInput(out io.Writer, decoder *json.Decoder, reset func()) error {
	reset()
	open, err := decoder.Token()
	if err != nil || open != json.Delim('[') {
		return errors.New("subscription requires an input array")
	}
	if _, err := io.WriteString(out, "["); err != nil {
		return err
	}
	encoder := json.NewEncoder(out)
	first, declared := true, false
	for reset(); decoder.More(); reset() {
		var item map[string]any
		if err := decoder.Decode(&item); err != nil || item == nil || item["role"] == "system" {
			return errors.New("subscription input is unsupported or exceeded the per-item memory limit")
		}
		if item["type"] == "additional_tools" {
			if declared || !workerTools(item) {
				return errors.New("subscription request declares an unapproved tool")
			}
			declared = true
		}
		if !first {
			if _, err := io.WriteString(out, ","); err != nil {
				return err
			}
		}
		first = false
		if err := encoder.Encode(item); err != nil {
			return err
		}
	}
	reset()
	end, err := decoder.Token()
	if err != nil || end != json.Delim(']') {
		return errors.New("subscription request has an incomplete input array")
	}
	_, err = io.WriteString(out, "]")
	return err
}

func workerTools(item map[string]any) bool {
	namespaces, ok := item["tools"].([]any)
	if !ok || len(namespaces) != 1 || item["role"] != "developer" {
		return false
	}
	namespace, ok := namespaces[0].(map[string]any)
	if !ok || namespace["type"] != "namespace" || namespace["name"] != "functions" {
		return false
	}
	tools, ok := namespace["tools"].([]any)
	if !ok {
		return false
	}
	for _, value := range tools {
		tool, ok := value.(map[string]any)
		if !ok {
			return false
		}
		switch {
		case tool["type"] == "function" && (tool["name"] == "exec_command" || tool["name"] == "write_stdin"):
		case tool["type"] == "custom" && tool["name"] == "apply_patch":
		default:
			return false
		}
	}
	return true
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

func streamResponse(w http.ResponseWriter, body io.Reader) (int64, error) {
	if err := http.NewResponseController(w).Flush(); err != nil {
		return 0, err
	}
	// Suppress any source WriterTo method so the copy uses our fixed buffer.
	return io.CopyBuffer(flushingWriter{w}, struct{ io.Reader }{body}, make([]byte, 32<<10))
}

type flushingWriter struct{ http.ResponseWriter }

func (w flushingWriter) Write(p []byte) (int, error) {
	n, err := w.ResponseWriter.Write(p)
	if err == nil {
		err = http.NewResponseController(w.ResponseWriter).Flush()
	}
	return n, err
}
