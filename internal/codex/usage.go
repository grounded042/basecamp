package codex

import (
	"context"
	"fmt"
	"strings"
	"sync"

	"github.com/grounded042/basecamp/internal/execution"
)

type codexTokenBreakdown struct {
	TotalTokens           int64 `json:"totalTokens"`
	InputTokens           int64 `json:"inputTokens"`
	CachedInputTokens     int64 `json:"cachedInputTokens"`
	OutputTokens          int64 `json:"outputTokens"`
	ReasoningOutputTokens int64 `json:"reasoningOutputTokens"`
}

type codexTokenSig struct {
	Total         codexTokenBreakdown
	Last          codexTokenBreakdown
	ContextWindow int64
	HasWindow     bool
}

// usageTracker combines host transport counts from the inference guard with
// native Codex app-server notifications (thread/tokenUsage/updated and
// account/rateLimits/updated) without duplicating SSE parsing or accounting.
type usageTracker struct {
	mu sync.Mutex

	model           string
	reasoningEffort string

	dispatched         int
	completed          int
	failed             int
	interrupted        int
	retries            int
	lastWasRecoverable bool

	tokenUpdates   int
	total          codexTokenBreakdown
	lastSig        *codexTokenSig
	contextWindow  *int64
	currentContext *int64
	peakContext    *int64
	compactions    int
	quotaErrorCode string
	rateLimits     *execution.ProviderRateLimits
}

func newUsageTracker(model string) *usageTracker {
	return &usageTracker{model: sanitizeSafeID(model, 200)}
}

func (t *usageTracker) setModelAndEffort(ctx context.Context, model, effort string) {
	t.mu.Lock()
	changed := false
	if m := sanitizeSafeID(model, 200); m != "" && t.model == "" {
		t.model = m
		changed = true
	}
	if e := sanitizeSafeID(effort, 64); e != "" && e != t.reasoningEffort {
		t.reasoningEffort = e
		changed = true
	}
	snap := t.snapshotLocked()
	t.mu.Unlock()
	if changed {
		_ = execution.RecordUsage(ctx, snap)
	}
}

func (t *usageTracker) setContextWindow(ctx context.Context, tokens int64) {
	if tokens <= 0 {
		return
	}
	t.mu.Lock()
	changed := t.contextWindow == nil || *t.contextWindow != tokens
	v := tokens
	t.contextWindow = &v
	snap := t.snapshotLocked()
	t.mu.Unlock()
	if changed {
		_ = execution.RecordUsage(ctx, snap)
	}
}

func (t *usageTracker) recordDispatch(ctx context.Context, effort string) {
	t.mu.Lock()
	t.dispatched++
	if t.lastWasRecoverable {
		t.retries++
		t.lastWasRecoverable = false
	}
	if e := sanitizeSafeID(effort, 64); e != "" {
		t.reasoningEffort = e
	}
	snap := t.snapshotLocked()
	t.mu.Unlock()
	_ = execution.RecordUsage(ctx, snap)
}

func (t *usageTracker) recordOutcome(ctx context.Context, outcome string, recoverable bool, quotaCode string) {
	t.mu.Lock()
	switch outcome {
	case "completed":
		t.completed++
		t.lastWasRecoverable = false
	case "failed":
		t.failed++
		t.lastWasRecoverable = false
	case "interrupted":
		t.interrupted++
		t.lastWasRecoverable = recoverable
	}
	if quotaCode != "" {
		t.quotaErrorCode = sanitizeSafeID(quotaCode, 128)
	}
	snap := t.snapshotLocked()
	t.mu.Unlock()
	if quotaCode != "" {
		execution.Detail(ctx, "Inference usage", "status=failed code="+quotaCode)
	}
	_ = execution.RecordUsage(ctx, snap)
}

func (t *usageTracker) recordCodexTokenUsage(ctx context.Context, total, last codexTokenBreakdown, window *int64) {
	sig := codexTokenSig{Total: total, Last: last}
	if window != nil && *window > 0 {
		sig.ContextWindow = *window
		sig.HasWindow = true
	}
	t.mu.Lock()
	if t.lastSig != nil && *t.lastSig == sig {
		t.mu.Unlock()
		return
	}
	t.lastSig = &sig
	if sig.HasWindow {
		w := sig.ContextWindow
		t.contextWindow = &w
	}
	if lastCtx := last.TotalTokens; lastCtx > 0 || last.InputTokens > 0 || last.OutputTokens > 0 {
		if lastCtx <= 0 {
			lastCtx = last.InputTokens + last.OutputTokens
		}
		c := lastCtx
		t.currentContext = &c
		if t.peakContext == nil || c > *t.peakContext {
			p := c
			t.peakContext = &p
		}
	}
	if total.InputTokens >= 0 && total.OutputTokens >= 0 && total.TotalTokens >= 0 {
		// Guard against synthetic context-overflow resets (e.g. fill_to_context_window),
		// and only advance tokenUpdates when cumulative totals actually change (not on compaction-only updates).
		if t.tokenUpdates == 0 {
			t.total = total
			t.tokenUpdates = 1
		} else if total != t.total &&
			total.InputTokens >= t.total.InputTokens &&
			total.OutputTokens >= t.total.OutputTokens &&
			total.TotalTokens >= t.total.TotalTokens {
			t.total = total
			t.tokenUpdates++
		}
	}
	updates := t.tokenUpdates
	snap := t.snapshotLocked()
	t.mu.Unlock()

	detail := fmt.Sprintf("update=#%d last_in=%d (cached=%d) last_out=%d total=%d",
		updates, last.InputTokens, last.CachedInputTokens, last.OutputTokens, total.TotalTokens)
	if last.ReasoningOutputTokens > 0 {
		detail += fmt.Sprintf(" last_reasoning=%d", last.ReasoningOutputTokens)
	}
	if snap.CurrentContextTokens != nil {
		if snap.ContextWindowTokens != nil && *snap.ContextWindowTokens > 0 && snap.CurrentContextUtilization != nil {
			detail += fmt.Sprintf(" ctx=%d/%d (%.1f%%)", *snap.CurrentContextTokens, *snap.ContextWindowTokens, *snap.CurrentContextUtilization*100)
		} else {
			detail += fmt.Sprintf(" ctx=%d", *snap.CurrentContextTokens)
		}
	}
	execution.Detail(ctx, "Inference usage", detail)
	_ = execution.RecordUsage(ctx, snap)
}

func (t *usageTracker) recordRateLimits(ctx context.Context, rl *execution.ProviderRateLimits) {
	if rl == nil {
		return
	}
	t.mu.Lock()
	t.rateLimits = rl.Clone()
	snap := t.snapshotLocked()
	t.mu.Unlock()

	var parts []string
	if rl.Primary != nil && rl.Primary.UsedPercent != nil {
		parts = append(parts, fmt.Sprintf("primary=%.1f%%", *rl.Primary.UsedPercent))
	}
	if rl.Secondary != nil && rl.Secondary.UsedPercent != nil {
		parts = append(parts, fmt.Sprintf("secondary=%.1f%%", *rl.Secondary.UsedPercent))
	}
	if rl.RateLimitReachedType != "" {
		parts = append(parts, "reached="+rl.RateLimitReachedType)
	}
	if len(parts) > 0 {
		execution.Detail(ctx, "Provider rate limits", strings.Join(parts, " "))
	}
	_ = execution.RecordUsage(ctx, snap)
}

func (t *usageTracker) recordCompaction(ctx context.Context) {
	t.mu.Lock()
	t.compactions++
	n := t.compactions
	snap := t.snapshotLocked()
	t.mu.Unlock()
	execution.Detail(ctx, "Inference usage", fmt.Sprintf("context compaction #%d completed", n))
	_ = execution.RecordUsage(ctx, snap)
}

func (t *usageTracker) snapshot() execution.InferenceUsage {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.snapshotLocked()
}

func (t *usageTracker) snapshotLocked() execution.InferenceUsage {
	u := execution.InferenceUsage{
		Model:                t.model,
		ReasoningEffort:      t.reasoningEffort,
		RequestsDispatched:   t.dispatched,
		ResponsesCompleted:   t.completed,
		ResponsesFailed:      t.failed,
		ResponsesInterrupted: t.interrupted,
		Retries:              t.retries,
		UsageStatus:          execution.UsageUnavailable,
		ContextCompactions:   t.compactions,
		QuotaErrorCode:       t.quotaErrorCode,
		RateLimits:           t.rateLimits.Clone(),
	}
	if t.tokenUpdates > 0 {
		in := t.total.InputTokens
		cached := min(in, max(int64(0), t.total.CachedInputTokens))
		uncached := max(int64(0), in-cached)
		tot := t.total.TotalTokens
		if tot == 0 && (in > 0 || t.total.OutputTokens > 0) {
			tot = in + t.total.OutputTokens
		}
		u.InputTokens = ptr(in)
		u.CachedInputTokens = ptr(cached)
		u.UncachedInputTokens = ptr(uncached)
		u.OutputTokens = ptr(t.total.OutputTokens)
		u.TotalTokens = ptr(tot)
		if t.total.ReasoningOutputTokens > 0 {
			u.ReasoningTokens = ptr(t.total.ReasoningOutputTokens)
		}
		if in > 0 {
			u.InputCacheHitRate = ptr(float64(cached) / float64(in))
		}
		if t.failed > 0 || t.interrupted > 0 || t.completed > t.tokenUpdates {
			u.UsageStatus = execution.UsagePartial
		} else {
			u.UsageStatus = execution.UsageComplete
		}
	}
	if t.contextWindow != nil && *t.contextWindow > 0 {
		u.ContextWindowTokens = ptr(*t.contextWindow)
	}
	if t.currentContext != nil {
		u.CurrentContextTokens = ptr(*t.currentContext)
		if u.ContextWindowTokens != nil {
			u.CurrentContextUtilization = ptr(float64(*t.currentContext) / float64(*u.ContextWindowTokens))
		}
	}
	if t.peakContext != nil {
		u.PeakContextTokens = ptr(*t.peakContext)
		if u.ContextWindowTokens != nil {
			u.PeakContextUtilization = ptr(float64(*t.peakContext) / float64(*u.ContextWindowTokens))
		}
	}
	return u
}

func ptr[T any](v T) *T { return &v }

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
