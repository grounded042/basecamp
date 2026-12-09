package codex

import (
	"bytes"
	"encoding/json"
	"io"
	"math"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/grounded042/basecamp/internal/execution"
)

type providerErrorClass int

const (
	providerErrorNone providerErrorClass = iota
	providerErrorTransient
	providerErrorQuotaExhausted
	providerErrorCredential
	providerErrorRejected
)

// classifyProviderErrorCode classifies documented OpenAI Responses / SIWC
// error codes so terminal quota and authorization refusals stop further
// upstream dispatch while transient errors preserve native Codex retries.
func classifyProviderErrorCode(code string) (providerErrorClass, string) {
	c := strings.TrimSpace(strings.ToLower(code))
	switch c {
	case "subscription_sharing_usage_limit_exceeded",
		"insufficient_quota",
		"usage_not_included",
		"credit_balance_exhausted",
		"organization_spend_limit_exceeded",
		"project_spend_limit_exceeded",
		"usage_limit_reached":
		return providerErrorQuotaExhausted, c
	case "subscription_sharing_invalid_user",
		"chatpass_v2_scope_not_authorized",
		"chatpass_v2_invalid_authorization_context",
		"invalid_api_key",
		"invalid_token":
		return providerErrorCredential, c
	case "subscription_sharing_user_not_eligible",
		"subscription_sharing_unsupported_capability",
		"subscription_sharing_route_not_supported",
		"model_not_found",
		"invalid_prompt",
		"content_policy_violation":
		return providerErrorRejected, c
	case "subscription_sharing_usage_unavailable",
		"subscription_sharing_user_unavailable",
		"server_is_overloaded",
		"policy_capacity_unavailable",
		"rate_limit_exceeded",
		"slow_down":
		return providerErrorTransient, c
	default:
		if c == "" {
			return providerErrorTransient, ""
		}
		return providerErrorTransient, ""
	}
}

type providerTokenUsage struct {
	InputTokens       *int64
	CachedInputTokens *int64
	OutputTokens      *int64
	ReasoningTokens   *int64
	TotalTokens       *int64
}

type sseEventOutcome struct {
	Completed        bool
	Failed           bool
	Incomplete       bool
	IncompleteReason string
	ResponseID       string
	Usage            *providerTokenUsage
	ErrorClass       providerErrorClass
	ErrorCode        string
	RateLimits       *execution.ProviderRateLimits
}

// sseObserver inspects an HTTP 200 SSE stream incrementally without delaying
// byte forwarding or buffering arbitrarily large non-terminal delta lines.
type sseObserver struct {
	lineBuf   []byte
	lineDrop  bool
	eventName string
	dataBuf   bytes.Buffer
	dataDrop  bool
	onEvent   func(sseEventOutcome)
	sawAny    bool
}

const (
	sseProbeLimit      = 512
	sseMaxEventCapture = 2 << 20
)

func (o *sseObserver) Write(p []byte) (int, error) {
	total := len(p)
	for len(p) > 0 {
		idx := bytes.IndexByte(p, '\n')
		if idx < 0 {
			o.appendLineChunk(p)
			break
		}
		o.appendLineChunk(p[:idx])
		o.finishLine()
		p = p[idx+1:]
	}
	return total, nil
}

func (o *sseObserver) Flush() {
	if len(o.lineBuf) > 0 || o.lineDrop {
		o.finishLine()
	}
	o.dispatchEvent()
}

func (o *sseObserver) appendLineChunk(chunk []byte) {
	if o.lineDrop {
		return
	}
	if len(o.lineBuf)+len(chunk) > sseMaxEventCapture {
		// If this is a large response.completed / failed / incomplete JSON
		// payload, keep scanning for its trailing usage/error object via
		// partial capture only if it started as an interesting event.
		if !o.isInterestingLinePrefix(o.lineBuf) {
			o.lineBuf = o.lineBuf[:0]
			o.lineDrop = true
			return
		}
		// Even for huge terminal events, cap raw line memory at 2 MiB and
		// fall back to tail-preserving scan if exceeded.
		o.lineBuf = append(o.lineBuf, chunk[:max(0, sseMaxEventCapture-len(o.lineBuf))]...)
		o.lineDrop = true
		return
	}
	o.lineBuf = append(o.lineBuf, chunk...)
	// Drop uninteresting lines early (after sseProbeLimit bytes) so multi-MiB
	// deltas or keepalive comments allocate O(1) memory.
	if len(o.lineBuf) >= sseProbeLimit && !o.isInterestingLinePrefix(o.lineBuf) {
		o.lineBuf = o.lineBuf[:0]
		o.lineDrop = true
	}
}

func (o *sseObserver) isInterestingLinePrefix(line []byte) bool {
	if bytes.HasPrefix(line, []byte("event:")) {
		return true
	}
	if !bytes.HasPrefix(line, []byte("data:")) {
		return false
	}
	switch o.eventName {
	case "response.completed", "response.failed", "response.incomplete", "error", "codex.rate_limits":
		return true
	case "":
		// No explicit event: header; inspect the JSON prefix.
		payload := bytes.TrimSpace(line[len("data:"):])
		for _, marker := range [][]byte{
			[]byte("response.completed"),
			[]byte("response.failed"),
			[]byte("response.incomplete"),
			[]byte("codex.rate_limits"),
			[]byte(`"type":"error"`),
			[]byte(`"type": "error"`),
		} {
			if bytes.Contains(payload, marker) {
				return true
			}
		}
		return false
	default:
		return false
	}
}

func (o *sseObserver) finishLine() {
	line := o.lineBuf
	dropped := o.lineDrop
	o.lineBuf = o.lineBuf[:0]
	o.lineDrop = false

	line = bytes.TrimSuffix(line, []byte{'\r'})
	if !dropped && len(line) == 0 {
		o.dispatchEvent()
		return
	}
	if dropped {
		if len(line) > 0 && bytes.HasPrefix(line, []byte("data:")) {
			o.dataDrop = true
		}
		return
	}
	if bytes.HasPrefix(line, []byte(":")) {
		return
	}
	if bytes.HasPrefix(line, []byte("event:")) {
		o.eventName = strings.TrimSpace(string(line[len("event:"):]))
		return
	}
	if bytes.HasPrefix(line, []byte("data:")) {
		if !o.isInterestingLinePrefix(line) {
			o.dataDrop = true
			return
		}
		payload := bytes.TrimPrefix(line[len("data:"):], []byte(" "))
		if o.dataBuf.Len() > 0 {
			o.dataBuf.WriteByte('\n')
		}
		if o.dataBuf.Len()+len(payload) <= sseMaxEventCapture {
			o.dataBuf.Write(payload)
		} else {
			o.dataDrop = true
		}
	}
}

func (o *sseObserver) dispatchEvent() {
	defer func() {
		o.eventName = ""
		o.dataBuf.Reset()
		o.dataDrop = false
	}()
	if o.dataDrop || o.dataBuf.Len() == 0 {
		return
	}
	raw := bytes.TrimSpace(o.dataBuf.Bytes())
	if len(raw) == 0 || bytes.Equal(raw, []byte("[DONE]")) {
		return
	}
	if outcome, ok := parseSSEPayload(o.eventName, raw); ok {
		o.sawAny = true
		if o.onEvent != nil {
			o.onEvent(outcome)
		}
	}
}

type rawSSEEnvelope struct {
	Type     string `json:"type"`
	Response *struct {
		ID                string `json:"id"`
		IncompleteDetails *struct {
			Reason string `json:"reason"`
		} `json:"incomplete_details"`
		Error *struct {
			Code string `json:"code"`
			Type string `json:"type"`
		} `json:"error"`
		Usage *rawResponseUsage `json:"usage"`
	} `json:"response"`
	Error *struct {
		Code string `json:"code"`
		Type string `json:"type"`
	} `json:"error"`
	Code string `json:"code"`

	// codex.rate_limits fields
	PlanType         string `json:"plan_type"`
	MeteredLimitName string `json:"metered_limit_name"`
	LimitName        string `json:"limit_name"`
	RateLimits       *struct {
		Primary   *rawRateLimitWindow `json:"primary"`
		Secondary *rawRateLimitWindow `json:"secondary"`
	} `json:"rate_limits"`
	Credits *struct {
		HasCredits *bool  `json:"has_credits"`
		Unlimited  *bool  `json:"unlimited"`
		Balance    string `json:"balance"`
	} `json:"credits"`
}

type rawResponseUsage struct {
	InputTokens        *int64 `json:"input_tokens"`
	InputTokensDetails *struct {
		CachedTokens *int64 `json:"cached_tokens"`
	} `json:"input_tokens_details"`
	OutputTokens        *int64 `json:"output_tokens"`
	OutputTokensDetails *struct {
		ReasoningTokens *int64 `json:"reasoning_tokens"`
	} `json:"output_tokens_details"`
	TotalTokens *int64 `json:"total_tokens"`
}

type rawRateLimitWindow struct {
	UsedPercent   *float64 `json:"used_percent"`
	WindowMinutes *int64   `json:"window_minutes"`
	ResetAt       *int64   `json:"reset_at"`
}

func parseSSEPayload(eventName string, raw []byte) (sseEventOutcome, bool) {
	var env rawSSEEnvelope
	if err := json.Unmarshal(raw, &env); err != nil {
		return sseEventOutcome{}, false
	}
	kind := env.Type
	if kind == "" {
		kind = eventName
	}
	switch kind {
	case "response.completed":
		out := sseEventOutcome{Completed: true}
		if env.Response != nil {
			out.ResponseID = sanitizeSafeID(env.Response.ID, 160)
			out.Usage = convertRawUsage(env.Response.Usage)
		}
		return out, true
	case "response.incomplete":
		out := sseEventOutcome{Incomplete: true}
		if env.Response != nil {
			out.ResponseID = sanitizeSafeID(env.Response.ID, 160)
			if env.Response.IncompleteDetails != nil {
				out.IncompleteReason = sanitizeSafeID(env.Response.IncompleteDetails.Reason, 64)
			}
			out.Usage = convertRawUsage(env.Response.Usage)
		}
		return out, true
	case "response.failed":
		out := sseEventOutcome{Failed: true}
		var code string
		if env.Response != nil {
			out.ResponseID = sanitizeSafeID(env.Response.ID, 160)
			out.Usage = convertRawUsage(env.Response.Usage)
			if env.Response.Error != nil {
				code = env.Response.Error.Code
				if code == "" {
					code = env.Response.Error.Type
				}
			}
		}
		if code == "" && env.Error != nil {
			code = env.Error.Code
			if code == "" {
				code = env.Error.Type
			}
		}
		out.ErrorClass, out.ErrorCode = classifyProviderErrorCode(code)
		return out, true
	case "error":
		out := sseEventOutcome{Failed: true}
		code := env.Code
		if env.Error != nil {
			if env.Error.Code != "" {
				code = env.Error.Code
			} else if env.Error.Type != "" {
				code = env.Error.Type
			}
		}
		out.ErrorClass, out.ErrorCode = classifyProviderErrorCode(code)
		return out, true
	case "codex.rate_limits":
		rl := &execution.ProviderRateLimits{
			PlanType:  sanitizeSafeID(env.PlanType, 64),
			UpdatedAt: time.Now().UTC(),
		}
		if env.MeteredLimitName != "" {
			rl.LimitID = sanitizeSafeID(strings.ToLower(strings.ReplaceAll(env.MeteredLimitName, "-", "_")), 128)
		} else if env.LimitName != "" {
			rl.LimitID = sanitizeSafeID(strings.ToLower(strings.ReplaceAll(env.LimitName, "-", "_")), 128)
		}
		if env.RateLimits != nil {
			rl.Primary = convertRateLimitWindow(env.RateLimits.Primary)
			rl.Secondary = convertRateLimitWindow(env.RateLimits.Secondary)
		}
		if env.Credits != nil {
			rl.Credits = &execution.CreditsSnapshot{
				HasCredits: env.Credits.HasCredits,
				Unlimited:  env.Credits.Unlimited,
				Balance:    sanitizeSafeID(env.Credits.Balance, 64),
			}
		}
		if hasRateLimitInfo(rl) {
			return sseEventOutcome{RateLimits: rl}, true
		}
		return sseEventOutcome{}, false
	default:
		return sseEventOutcome{}, false
	}
}

func convertRawUsage(raw *rawResponseUsage) *providerTokenUsage {
	if raw == nil {
		return nil
	}
	u := &providerTokenUsage{}
	hasAny := false
	if raw.InputTokens != nil && *raw.InputTokens >= 0 {
		v := *raw.InputTokens
		u.InputTokens = &v
		hasAny = true
	}
	if raw.InputTokensDetails != nil && raw.InputTokensDetails.CachedTokens != nil && *raw.InputTokensDetails.CachedTokens >= 0 {
		v := *raw.InputTokensDetails.CachedTokens
		u.CachedInputTokens = &v
		hasAny = true
	}
	if raw.OutputTokens != nil && *raw.OutputTokens >= 0 {
		v := *raw.OutputTokens
		u.OutputTokens = &v
		hasAny = true
	}
	if raw.OutputTokensDetails != nil && raw.OutputTokensDetails.ReasoningTokens != nil && *raw.OutputTokensDetails.ReasoningTokens >= 0 {
		v := *raw.OutputTokensDetails.ReasoningTokens
		u.ReasoningTokens = &v
		hasAny = true
	}
	if raw.TotalTokens != nil && *raw.TotalTokens >= 0 {
		v := *raw.TotalTokens
		u.TotalTokens = &v
		hasAny = true
	}
	if !hasAny {
		return nil
	}
	return u
}

func convertRateLimitWindow(raw *rawRateLimitWindow) *execution.RateLimitWindow {
	if raw == nil {
		return nil
	}
	w := &execution.RateLimitWindow{}
	hasAny := false
	if raw.UsedPercent != nil && !math.IsNaN(*raw.UsedPercent) && !math.IsInf(*raw.UsedPercent, 0) && *raw.UsedPercent >= 0 {
		v := *raw.UsedPercent
		w.UsedPercent = &v
		hasAny = true
	}
	if raw.WindowMinutes != nil && *raw.WindowMinutes >= 0 {
		v := *raw.WindowMinutes
		w.WindowMinutes = &v
		hasAny = true
	}
	if raw.ResetAt != nil && *raw.ResetAt >= 0 {
		v := *raw.ResetAt
		w.ResetsAt = &v
		hasAny = true
	}
	if !hasAny {
		return nil
	}
	return w
}

// parseRateLimitHeaders extracts documented provider rate-limit headers
// (both Codex x-codex-* quota headers and standard x-ratelimit-* headers).
func parseRateLimitHeaders(h http.Header, now time.Time) *execution.ProviderRateLimits {
	if len(h) == 0 {
		return nil
	}
	rl := &execution.ProviderRateLimits{UpdatedAt: now.UTC()}
	rl.LimitName = sanitizeSafeID(h.Get("X-Codex-Limit-Name"), 128)
	rl.RateLimitReachedType = sanitizeSafeID(h.Get("X-Codex-Rate-Limit-Reached-Type"), 128)

	rl.Primary = parseRateLimitWindowHeaders(h,
		"X-Codex-Primary-Used-Percent",
		"X-Codex-Primary-Window-Minutes",
		"X-Codex-Primary-Reset-At",
	)
	rl.Secondary = parseRateLimitWindowHeaders(h,
		"X-Codex-Secondary-Used-Percent",
		"X-Codex-Secondary-Window-Minutes",
		"X-Codex-Secondary-Reset-At",
	)
	if rl.Primary != nil || rl.Secondary != nil || rl.LimitName != "" || rl.RateLimitReachedType != "" {
		rl.LimitID = "codex"
	}

	if hasCred, ok := parseHeaderBool(h.Get("X-Codex-Credits-Has-Credits")); ok {
		c := &execution.CreditsSnapshot{
			HasCredits: &hasCred,
			Balance:    sanitizeSafeID(h.Get("X-Codex-Credits-Balance"), 64),
		}
		if unlim, ok := parseHeaderBool(h.Get("X-Codex-Credits-Unlimited")); ok {
			c.Unlimited = &unlim
		}
		rl.Credits = c
	}

	rl.LimitRequests = parseHeaderInt64(h.Get("X-Ratelimit-Limit-Requests"))
	rl.RemainingRequests = parseHeaderInt64(h.Get("X-Ratelimit-Remaining-Requests"))
	rl.ResetRequests = sanitizeSafeID(h.Get("X-Ratelimit-Reset-Requests"), 64)
	rl.LimitTokens = parseHeaderInt64(h.Get("X-Ratelimit-Limit-Tokens"))
	rl.RemainingTokens = parseHeaderInt64(h.Get("X-Ratelimit-Remaining-Tokens"))
	rl.ResetTokens = sanitizeSafeID(h.Get("X-Ratelimit-Reset-Tokens"), 64)

	if !hasRateLimitInfo(rl) {
		return nil
	}
	return rl
}

func parseRateLimitWindowHeaders(h http.Header, usedKey, minsKey, resetKey string) *execution.RateLimitWindow {
	used := parseHeaderFloat64(h.Get(usedKey))
	mins := parseHeaderInt64(h.Get(minsKey))
	reset := parseHeaderInt64(h.Get(resetKey))
	if used == nil && mins == nil && reset == nil {
		return nil
	}
	return &execution.RateLimitWindow{
		UsedPercent:   used,
		WindowMinutes: mins,
		ResetsAt:      reset,
	}
}

func hasRateLimitInfo(rl *execution.ProviderRateLimits) bool {
	if rl == nil {
		return false
	}
	return rl.Primary != nil || rl.Secondary != nil || rl.Credits != nil ||
		rl.RateLimitReachedType != "" || rl.PlanType != "" ||
		rl.LimitRequests != nil || rl.RemainingRequests != nil || rl.ResetRequests != "" ||
		rl.LimitTokens != nil || rl.RemainingTokens != nil || rl.ResetTokens != ""
}

func parseHeaderInt64(raw string) *int64 {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return nil
	}
	v, err := strconv.ParseInt(raw, 10, 64)
	if err != nil || v < 0 {
		return nil
	}
	return &v
}

func parseHeaderFloat64(raw string) *float64 {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return nil
	}
	v, err := strconv.ParseFloat(raw, 64)
	if err != nil || math.IsNaN(v) || math.IsInf(v, 0) || v < 0 {
		return nil
	}
	return &v
}

func parseHeaderBool(raw string) (bool, bool) {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "true", "1":
		return true, true
	case "false", "0":
		return false, true
	default:
		return false, false
	}
}

// extractBoundedErrorCode inspects at most 16 KiB of a non-200 JSON error body
// to extract an allowlisted provider error code without retaining raw text.
func extractBoundedErrorCode(body io.Reader) (providerErrorClass, string) {
	if body == nil {
		return providerErrorNone, ""
	}
	data, err := io.ReadAll(io.LimitReader(body, 16<<10))
	if err != nil || len(data) == 0 {
		return providerErrorNone, ""
	}
	var env struct {
		Error *struct {
			Code string `json:"code"`
			Type string `json:"type"`
		} `json:"error"`
		Code string `json:"code"`
	}
	if json.Unmarshal(data, &env) != nil {
		return providerErrorNone, ""
	}
	code := env.Code
	if env.Error != nil {
		if env.Error.Code != "" {
			code = env.Error.Code
		} else if env.Error.Type != "" {
			code = env.Error.Type
		}
	}
	if code == "" {
		return providerErrorNone, ""
	}
	return classifyProviderErrorCode(code)
}

func sanitizeSafeID(s string, maxLen int) string {
	s = strings.TrimSpace(s)
	if len(s) == 0 || len(s) > maxLen {
		return ""
	}
	for _, r := range s {
		if r < 0x20 || r == 0x7f {
			return ""
		}
	}
	return s
}
