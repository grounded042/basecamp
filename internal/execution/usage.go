package execution

import (
	"context"
	"math"
	"strings"
	"time"
)

// UsageStatus explicitly distinguishes complete, partial, and unavailable
// token usage accounting so missing data is never presented as zero.
type UsageStatus string

const (
	UsageUnavailable UsageStatus = "unavailable"
	UsagePartial     UsageStatus = "partial"
	UsageComplete    UsageStatus = "complete"
)

// RateLimitWindow represents one provider-reported quota/rate-limit window
// (for example, Codex primary 5-hour or secondary weekly rolling windows).
type RateLimitWindow struct {
	UsedPercent   *float64 `json:"used_percent,omitempty"`
	WindowMinutes *int64   `json:"window_minutes,omitempty"`
	ResetsAt      *int64   `json:"resets_at,omitempty"`
}

// CreditsSnapshot holds provider-reported credit metadata when supplied by the
// provider, without inferring billing or currency values.
type CreditsSnapshot struct {
	HasCredits *bool  `json:"has_credits,omitempty"`
	Unlimited  *bool  `json:"unlimited,omitempty"`
	Balance    string `json:"balance,omitempty"`
}

// ProviderRateLimits holds provider-reported quota or rate-limit metadata
// observed from response headers, SSE events, or Codex app-server updates.
type ProviderRateLimits struct {
	LimitID              string           `json:"limit_id,omitempty"`
	LimitName            string           `json:"limit_name,omitempty"`
	PlanType             string           `json:"plan_type,omitempty"`
	Primary              *RateLimitWindow `json:"primary,omitempty"`
	Secondary            *RateLimitWindow `json:"secondary,omitempty"`
	Credits              *CreditsSnapshot `json:"credits,omitempty"`
	RateLimitReachedType string           `json:"rate_limit_reached_type,omitempty"`
	LimitRequests        *int64           `json:"limit_requests,omitempty"`
	RemainingRequests    *int64           `json:"remaining_requests,omitempty"`
	ResetRequests        string           `json:"reset_requests,omitempty"`
	LimitTokens          *int64           `json:"limit_tokens,omitempty"`
	RemainingTokens      *int64           `json:"remaining_tokens,omitempty"`
	ResetTokens          string           `json:"reset_tokens,omitempty"`
	UpdatedAt            time.Time        `json:"updated_at,omitzero"`
}

// InferenceUsage captures durable, secret-free per-job inference analytics.
// Pointer fields distinguish omitted/unavailable metrics (nil) from explicit
// provider-reported zero values.
type InferenceUsage struct {
	Model           string `json:"model,omitempty"`
	ServerModel     string `json:"server_model,omitempty"`
	ReasoningEffort string `json:"reasoning_effort,omitempty"`

	RequestsDispatched   int `json:"requests_dispatched"`
	ResponsesCompleted   int `json:"responses_completed"`
	ResponsesFailed      int `json:"responses_failed"`
	ResponsesInterrupted int `json:"responses_interrupted"`
	Retries              int `json:"retries"`

	UsageStatus           UsageStatus `json:"usage_status"`
	ResponsesWithUsage    int         `json:"responses_with_usage"`
	ResponsesWithoutUsage int         `json:"responses_without_usage,omitempty"`

	InputTokens         *int64   `json:"input_tokens,omitempty"`
	CachedInputTokens   *int64   `json:"cached_input_tokens,omitempty"`
	UncachedInputTokens *int64   `json:"uncached_input_tokens,omitempty"`
	OutputTokens        *int64   `json:"output_tokens,omitempty"`
	ReasoningTokens     *int64   `json:"reasoning_tokens,omitempty"`
	TotalTokens         *int64   `json:"total_tokens,omitempty"`
	InputCacheHitRate   *float64 `json:"input_cache_hit_rate,omitempty"`

	ContextWindowTokens       *int64   `json:"context_window_tokens,omitempty"`
	CurrentContextTokens      *int64   `json:"current_context_tokens,omitempty"`
	PeakContextTokens         *int64   `json:"peak_context_tokens,omitempty"`
	CurrentContextUtilization *float64 `json:"current_context_utilization,omitempty"`
	PeakContextUtilization    *float64 `json:"peak_context_utilization,omitempty"`
	ContextCompactions        int      `json:"context_compactions,omitempty"`

	QuotaErrorCode string              `json:"quota_error_code,omitempty"`
	RateLimits     *ProviderRateLimits `json:"rate_limits,omitempty"`
}

// Clone returns a deep copy of u safe for concurrent retention or persistence.
func (u *InferenceUsage) Clone() *InferenceUsage {
	if u == nil {
		return nil
	}
	cp := *u
	cp.InputTokens = cloneInt64Ptr(u.InputTokens)
	cp.CachedInputTokens = cloneInt64Ptr(u.CachedInputTokens)
	cp.UncachedInputTokens = cloneInt64Ptr(u.UncachedInputTokens)
	cp.OutputTokens = cloneInt64Ptr(u.OutputTokens)
	cp.ReasoningTokens = cloneInt64Ptr(u.ReasoningTokens)
	cp.TotalTokens = cloneInt64Ptr(u.TotalTokens)
	cp.InputCacheHitRate = cloneFloat64Ptr(u.InputCacheHitRate)
	cp.ContextWindowTokens = cloneInt64Ptr(u.ContextWindowTokens)
	cp.CurrentContextTokens = cloneInt64Ptr(u.CurrentContextTokens)
	cp.PeakContextTokens = cloneInt64Ptr(u.PeakContextTokens)
	cp.CurrentContextUtilization = cloneFloat64Ptr(u.CurrentContextUtilization)
	cp.PeakContextUtilization = cloneFloat64Ptr(u.PeakContextUtilization)
	cp.RateLimits = u.RateLimits.Clone()
	return &cp
}

// Clone returns a deep copy of r.
func (r *ProviderRateLimits) Clone() *ProviderRateLimits {
	if r == nil {
		return nil
	}
	cp := *r
	if r.Primary != nil {
		w := *r.Primary
		w.UsedPercent = cloneFloat64Ptr(r.Primary.UsedPercent)
		w.WindowMinutes = cloneInt64Ptr(r.Primary.WindowMinutes)
		w.ResetsAt = cloneInt64Ptr(r.Primary.ResetsAt)
		cp.Primary = &w
	}
	if r.Secondary != nil {
		w := *r.Secondary
		w.UsedPercent = cloneFloat64Ptr(r.Secondary.UsedPercent)
		w.WindowMinutes = cloneInt64Ptr(r.Secondary.WindowMinutes)
		w.ResetsAt = cloneInt64Ptr(r.Secondary.ResetsAt)
		cp.Secondary = &w
	}
	if r.Credits != nil {
		c := *r.Credits
		c.HasCredits = cloneBoolPtr(r.Credits.HasCredits)
		c.Unlimited = cloneBoolPtr(r.Credits.Unlimited)
		cp.Credits = &c
	}
	cp.LimitRequests = cloneInt64Ptr(r.LimitRequests)
	cp.RemainingRequests = cloneInt64Ptr(r.RemainingRequests)
	cp.LimitTokens = cloneInt64Ptr(r.LimitTokens)
	cp.RemainingTokens = cloneInt64Ptr(r.RemainingTokens)
	return &cp
}

// Valid checks that persisted usage analytics stay bounded, non-negative, and
// free of control characters or invalid floating-point values.
func (u *InferenceUsage) Valid() bool {
	if u == nil {
		return true
	}
	if !safeShortText(u.Model, 200) || !safeShortText(u.ServerModel, 200) ||
		!safeShortText(u.ReasoningEffort, 64) || !safeShortText(u.QuotaErrorCode, 128) {
		return false
	}
	if u.RequestsDispatched < 0 || u.ResponsesCompleted < 0 || u.ResponsesFailed < 0 ||
		u.ResponsesInterrupted < 0 || u.Retries < 0 || u.ResponsesWithUsage < 0 ||
		u.ResponsesWithoutUsage < 0 || u.ContextCompactions < 0 {
		return false
	}
	switch u.UsageStatus {
	case "", UsageUnavailable, UsagePartial, UsageComplete:
	default:
		return false
	}
	for _, p := range []*int64{
		u.InputTokens, u.CachedInputTokens, u.UncachedInputTokens,
		u.OutputTokens, u.ReasoningTokens, u.TotalTokens,
		u.ContextWindowTokens, u.CurrentContextTokens, u.PeakContextTokens,
	} {
		if p != nil && *p < 0 {
			return false
		}
	}
	for _, p := range []*float64{u.InputCacheHitRate, u.CurrentContextUtilization, u.PeakContextUtilization} {
		if p != nil && (math.IsNaN(*p) || math.IsInf(*p, 0) || *p < 0) {
			return false
		}
	}
	if u.InputCacheHitRate != nil && *u.InputCacheHitRate > 1.0001 {
		return false
	}
	return u.RateLimits.Valid()
}

// Valid checks that provider rate-limit metadata is bounded and well-formed.
func (r *ProviderRateLimits) Valid() bool {
	if r == nil {
		return true
	}
	if !safeShortText(r.LimitID, 128) || !safeShortText(r.LimitName, 128) ||
		!safeShortText(r.PlanType, 64) || !safeShortText(r.RateLimitReachedType, 128) ||
		!safeShortText(r.ResetRequests, 64) || !safeShortText(r.ResetTokens, 64) {
		return false
	}
	for _, w := range []*RateLimitWindow{r.Primary, r.Secondary} {
		if w == nil {
			continue
		}
		if w.UsedPercent != nil && (math.IsNaN(*w.UsedPercent) || math.IsInf(*w.UsedPercent, 0) || *w.UsedPercent < 0) {
			return false
		}
		if w.WindowMinutes != nil && *w.WindowMinutes < 0 {
			return false
		}
		if w.ResetsAt != nil && *w.ResetsAt < 0 {
			return false
		}
	}
	if r.Credits != nil && !safeShortText(r.Credits.Balance, 64) {
		return false
	}
	for _, p := range []*int64{r.LimitRequests, r.RemainingRequests, r.LimitTokens, r.RemainingTokens} {
		if p != nil && *p < 0 {
			return false
		}
	}
	return true
}

func safeShortText(s string, maxLen int) bool {
	if len(s) > maxLen {
		return false
	}
	return !strings.ContainsAny(s, "\r\n\x00")
}

func cloneInt64Ptr(p *int64) *int64 {
	if p == nil {
		return nil
	}
	v := *p
	return &v
}

func cloneFloat64Ptr(p *float64) *float64 {
	if p == nil {
		return nil
	}
	v := *p
	return &v
}

func cloneBoolPtr(p *bool) *bool {
	if p == nil {
		return nil
	}
	v := *p
	return &v
}

type usageObserverKey struct{}

// WithUsageObserver attaches a durable per-job inference usage sink to ctx.
func WithUsageObserver(ctx context.Context, report func(InferenceUsage) error) context.Context {
	return context.WithValue(ctx, usageObserverKey{}, report)
}

// RecordUsage reports the current cumulative InferenceUsage snapshot for a job.
func RecordUsage(ctx context.Context, u InferenceUsage) error {
	if ctx == nil || !u.Valid() {
		return nil
	}
	if report, _ := ctx.Value(usageObserverKey{}).(func(InferenceUsage) error); report != nil {
		return report(*u.Clone())
	}
	return nil
}
