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

// RateLimitWindow represents one provider-reported quota window forwarded by Codex.
type RateLimitWindow struct {
	UsedPercent   *float64 `json:"used_percent,omitempty"`
	WindowMinutes *int64   `json:"window_minutes,omitempty"`
	ResetsAt      *int64   `json:"resets_at,omitempty"`
}

// CreditsSnapshot holds provider-reported credit metadata when reported by Codex.
type CreditsSnapshot struct {
	HasCredits bool   `json:"has_credits"`
	Unlimited  bool   `json:"unlimited"`
	Balance    string `json:"balance,omitempty"`
}

// ProviderRateLimits mirrors Codex's native account/rateLimits/updated snapshot.
type ProviderRateLimits struct {
	LimitID              string           `json:"limit_id,omitempty"`
	LimitName            string           `json:"limit_name,omitempty"`
	PlanType             string           `json:"plan_type,omitempty"`
	Primary              *RateLimitWindow `json:"primary,omitempty"`
	Secondary            *RateLimitWindow `json:"secondary,omitempty"`
	Credits              *CreditsSnapshot `json:"credits,omitempty"`
	RateLimitReachedType string           `json:"rate_limit_reached_type,omitempty"`
	UpdatedAt            time.Time        `json:"updated_at,omitzero"`
}

// InferenceUsage captures durable, secret-free per-job inference analytics.
// Pointer fields distinguish omitted/unavailable metrics (nil) from explicit zeros.
type InferenceUsage struct {
	Model           string `json:"model,omitempty"`
	ReasoningEffort string `json:"reasoning_effort,omitempty"`

	RequestsDispatched   int `json:"requests_dispatched"`
	ResponsesCompleted   int `json:"responses_completed"`
	ResponsesFailed      int `json:"responses_failed"`
	ResponsesInterrupted int `json:"responses_interrupted"`
	Retries              int `json:"retries"`

	UsageStatus UsageStatus `json:"usage_status"`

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

func (u *InferenceUsage) Clone() *InferenceUsage {
	if u == nil {
		return nil
	}
	cp := *u
	cp.InputTokens = copyPtr(u.InputTokens)
	cp.CachedInputTokens = copyPtr(u.CachedInputTokens)
	cp.UncachedInputTokens = copyPtr(u.UncachedInputTokens)
	cp.OutputTokens = copyPtr(u.OutputTokens)
	cp.ReasoningTokens = copyPtr(u.ReasoningTokens)
	cp.TotalTokens = copyPtr(u.TotalTokens)
	cp.InputCacheHitRate = copyPtr(u.InputCacheHitRate)
	cp.ContextWindowTokens = copyPtr(u.ContextWindowTokens)
	cp.CurrentContextTokens = copyPtr(u.CurrentContextTokens)
	cp.PeakContextTokens = copyPtr(u.PeakContextTokens)
	cp.CurrentContextUtilization = copyPtr(u.CurrentContextUtilization)
	cp.PeakContextUtilization = copyPtr(u.PeakContextUtilization)
	cp.RateLimits = u.RateLimits.Clone()
	return &cp
}

func (r *ProviderRateLimits) Clone() *ProviderRateLimits {
	if r == nil {
		return nil
	}
	cp := *r
	cp.Primary = cloneWindow(r.Primary)
	cp.Secondary = cloneWindow(r.Secondary)
	cp.Credits = copyPtr(r.Credits)
	return &cp
}

func cloneWindow(w *RateLimitWindow) *RateLimitWindow {
	if w == nil {
		return nil
	}
	cp := *w
	cp.UsedPercent, cp.WindowMinutes, cp.ResetsAt = copyPtr(w.UsedPercent), copyPtr(w.WindowMinutes), copyPtr(w.ResetsAt)
	return &cp
}

func (u *InferenceUsage) Valid() bool {
	if u == nil {
		return true
	}
	if !safeShortText(u.Model, 200) || !safeShortText(u.ReasoningEffort, 64) || !safeShortText(u.QuotaErrorCode, 128) {
		return false
	}
	if u.RequestsDispatched < 0 || u.ResponsesCompleted < 0 || u.ResponsesFailed < 0 ||
		u.ResponsesInterrupted < 0 || u.Retries < 0 || u.ContextCompactions < 0 {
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

func (r *ProviderRateLimits) Valid() bool {
	if r == nil {
		return true
	}
	if !safeShortText(r.LimitID, 128) || !safeShortText(r.LimitName, 128) ||
		!safeShortText(r.PlanType, 64) || !safeShortText(r.RateLimitReachedType, 128) {
		return false
	}
	for _, w := range []*RateLimitWindow{r.Primary, r.Secondary} {
		if w == nil {
			continue
		}
		if w.UsedPercent != nil && (math.IsNaN(*w.UsedPercent) || math.IsInf(*w.UsedPercent, 0) || *w.UsedPercent < 0) {
			return false
		}
		if (w.WindowMinutes != nil && *w.WindowMinutes < 0) || (w.ResetsAt != nil && *w.ResetsAt < 0) {
			return false
		}
	}
	return r.Credits == nil || safeShortText(r.Credits.Balance, 64)
}

func safeShortText(s string, maxLen int) bool {
	return len(s) <= maxLen && !strings.ContainsAny(s, "\r\n\x00")
}

func copyPtr[T any](p *T) *T {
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
