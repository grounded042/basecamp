package codex

import (
	"context"
	"fmt"
	"strings"
	"sync"

	"github.com/grounded042/basecamp/internal/execution"
)

// usageTracker maintains trustworthy, deduplicated per-job inference analytics
// across the host inference guard (authoritative per-response provider usage)
// and the Codex app-server (context window, current/peak context, and fallback
// cumulative usage when no provider guard is active).
type usageTracker struct {
	mu sync.Mutex

	model           string
	serverModel     string
	reasoningEffort string

	requestsDispatched   int
	responsesCompleted   int
	responsesFailed      int
	responsesInterrupted int
	retries              int
	lastWasRecoverable   bool

	// Provider-authoritative per-response token accounting.
	providerUsageSeen          bool
	seenResponseIDs            map[string]bool
	responsesWithUsage         int
	responsesWithoutUsage      int
	responsesWithCacheDetail   int
	responsesWithReasonDetail  int
	providerInputTokens        int64
	providerCachedInputTokens  int64
	providerOutputTokens       int64
	providerReasoningTokens    int64
	providerTotalTokens        int64
	providerTotalTokensSeen    int
	providerIncompleteDetected bool

	// Fallback Codex cumulative totals (used strictly when !providerUsageSeen,
	// replaced rather than summed to avoid double counting).
	codexTotalSeen  bool
	codexTotal      codexTokenBreakdown
	lastCodexNotice *codexTokenUpdateSignature

	// Context tracking (current gauge + monotonic peak).
	contextWindowTokens  *int64
	currentContextTokens *int64
	peakContextTokens    *int64
	contextCompactions   int

	quotaErrorCode string
	rateLimits     *execution.ProviderRateLimits
}

type codexTokenBreakdown struct {
	TotalTokens           int64 `json:"totalTokens"`
	InputTokens           int64 `json:"inputTokens"`
	CachedInputTokens     int64 `json:"cachedInputTokens"`
	OutputTokens          int64 `json:"outputTokens"`
	ReasoningOutputTokens int64 `json:"reasoningOutputTokens"`
}

type codexTokenUpdateSignature struct {
	Total         codexTokenBreakdown
	Last          codexTokenBreakdown
	ContextWindow int64
	HasWindow     bool
}

func newUsageTracker(model string) *usageTracker {
	return &usageTracker{
		model:           sanitizeSafeID(model, 200),
		seenResponseIDs: make(map[string]bool),
	}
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

func (t *usageTracker) setServerModel(ctx context.Context, model string) {
	m := sanitizeSafeID(model, 200)
	if m == "" {
		return
	}
	t.mu.Lock()
	changed := m != t.serverModel
	t.serverModel = m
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
	changed := t.contextWindowTokens == nil || *t.contextWindowTokens != tokens
	v := tokens
	t.contextWindowTokens = &v
	snap := t.snapshotLocked()
	t.mu.Unlock()
	if changed {
		_ = execution.RecordUsage(ctx, snap)
	}
}

func (t *usageTracker) recordDispatch(ctx context.Context, effort string) int {
	t.mu.Lock()
	t.requestsDispatched++
	reqNum := t.requestsDispatched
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
	return reqNum
}

func (t *usageTracker) recordRateLimits(ctx context.Context, rl *execution.ProviderRateLimits) {
	if !hasRateLimitInfo(rl) {
		return
	}
	t.mu.Lock()
	t.rateLimits = mergeRateLimits(t.rateLimits, rl)
	snap := t.snapshotLocked()
	summary := formatRateLimitsDiagnostic(t.rateLimits)
	t.mu.Unlock()
	if summary != "" {
		execution.Detail(ctx, "Provider rate limits", summary)
	}
	_ = execution.RecordUsage(ctx, snap)
}

func mergeRateLimits(existing, incoming *execution.ProviderRateLimits) *execution.ProviderRateLimits {
	if incoming == nil {
		return existing.Clone()
	}
	merged := existing.Clone()
	if merged == nil {
		merged = &execution.ProviderRateLimits{}
	}
	if incoming.LimitID != "" {
		merged.LimitID = incoming.LimitID
	}
	if incoming.LimitName != "" {
		merged.LimitName = incoming.LimitName
	}
	if incoming.PlanType != "" {
		merged.PlanType = incoming.PlanType
	}
	if incoming.Primary != nil {
		w := *incoming.Primary
		merged.Primary = &w
	}
	if incoming.Secondary != nil {
		w := *incoming.Secondary
		merged.Secondary = &w
	}
	if incoming.Credits != nil {
		c := *incoming.Credits
		merged.Credits = &c
	}
	if incoming.RateLimitReachedType != "" {
		merged.RateLimitReachedType = incoming.RateLimitReachedType
	}
	if incoming.LimitRequests != nil {
		v := *incoming.LimitRequests
		merged.LimitRequests = &v
	}
	if incoming.RemainingRequests != nil {
		v := *incoming.RemainingRequests
		merged.RemainingRequests = &v
	}
	if incoming.ResetRequests != "" {
		merged.ResetRequests = incoming.ResetRequests
	}
	if incoming.LimitTokens != nil {
		v := *incoming.LimitTokens
		merged.LimitTokens = &v
	}
	if incoming.RemainingTokens != nil {
		v := *incoming.RemainingTokens
		merged.RemainingTokens = &v
	}
	if incoming.ResetTokens != "" {
		merged.ResetTokens = incoming.ResetTokens
	}
	if !incoming.UpdatedAt.IsZero() {
		merged.UpdatedAt = incoming.UpdatedAt
	}
	return merged
}

// recordResponseOutcome records the terminal or interrupted outcome of one
// upstream inference HTTP dispatch.
func (t *usageTracker) recordResponseOutcome(ctx context.Context, reqNum int, status string, responseID string, usage *providerTokenUsage, recoverable bool, quotaCode string, markUsageMissing bool) {
	t.mu.Lock()
	switch status {
	case "completed":
		t.responsesCompleted++
		t.lastWasRecoverable = false
	case "failed":
		t.responsesFailed++
		t.lastWasRecoverable = false
	case "interrupted":
		t.responsesInterrupted++
		t.lastWasRecoverable = recoverable
	}
	if quotaCode != "" {
		t.quotaErrorCode = sanitizeSafeID(quotaCode, 128)
	}

	duplicate := false
	if responseID != "" {
		if t.seenResponseIDs[responseID] {
			duplicate = true
		} else if len(t.seenResponseIDs) < 4096 {
			t.seenResponseIDs[responseID] = true
		}
	}

	var detailLine string
	if !duplicate && usage != nil && (usage.InputTokens != nil || usage.OutputTokens != nil || usage.TotalTokens != nil) {
		t.providerUsageSeen = true
		t.responsesWithUsage++
		var inTok, outTok, totTok int64
		if usage.InputTokens != nil {
			inTok = *usage.InputTokens
			t.providerInputTokens += inTok
		}
		if usage.CachedInputTokens != nil {
			cached := *usage.CachedInputTokens
			if usage.InputTokens != nil && cached > inTok {
				cached = inTok
			}
			t.responsesWithCacheDetail++
			t.providerCachedInputTokens += cached
		}
		if usage.OutputTokens != nil {
			outTok = *usage.OutputTokens
			t.providerOutputTokens += outTok
		}
		if usage.ReasoningTokens != nil {
			t.responsesWithReasonDetail++
			t.providerReasoningTokens += *usage.ReasoningTokens
		}
		if usage.TotalTokens != nil {
			totTok = *usage.TotalTokens
			t.providerTotalTokens += totTok
			t.providerTotalTokensSeen++
		} else {
			totTok = inTok + outTok
			t.providerTotalTokens += totTok
			t.providerTotalTokensSeen++
		}
		// Update context gauge from per-response total tokens when positive.
		if totTok > 0 {
			t.updateContextLocked(totTok)
		}
		detailLine = formatPerResponseUsageDiagnostic(reqNum, responseID, status, usage, t.currentContextTokens, t.contextWindowTokens)
	} else if !duplicate && markUsageMissing {
		t.responsesWithoutUsage++
		t.providerIncompleteDetected = true
		detailLine = formatMissingUsageDiagnostic(reqNum, responseID, status, quotaCode)
	} else if quotaCode != "" || status != "completed" {
		detailLine = formatMissingUsageDiagnostic(reqNum, responseID, status, quotaCode)
	}

	snap := t.snapshotLocked()
	t.mu.Unlock()

	if detailLine != "" {
		execution.Detail(ctx, "Inference usage", detailLine)
	}
	_ = execution.RecordUsage(ctx, snap)
}

func (t *usageTracker) updateContextLocked(tokens int64) {
	if tokens < 0 {
		return
	}
	v := tokens
	t.currentContextTokens = &v
	if t.peakContextTokens == nil || tokens > *t.peakContextTokens {
		p := tokens
		t.peakContextTokens = &p
	}
}

// recordCodexTokenUsage ingests Codex app-server's thread/tokenUsage/updated
// notification. It uses `last` and `modelContextWindow` for context utilization
// and deduplicates identical consecutive notifications. It NEVER adds to or
// overrides provider-observed cumulative token counts.
func (t *usageTracker) recordCodexTokenUsage(ctx context.Context, total, last codexTokenBreakdown, modelContextWindow *int64) {
	sig := codexTokenUpdateSignature{
		Total: total,
		Last:  last,
	}
	if modelContextWindow != nil && *modelContextWindow > 0 {
		sig.ContextWindow = *modelContextWindow
		sig.HasWindow = true
	}

	t.mu.Lock()
	if t.lastCodexNotice != nil && *t.lastCodexNotice == sig {
		t.mu.Unlock()
		return
	}
	t.lastCodexNotice = &sig

	if sig.HasWindow {
		w := sig.ContextWindow
		t.contextWindowTokens = &w
	}
	lastCtx := last.TotalTokens
	if lastCtx <= 0 && (last.InputTokens > 0 || last.OutputTokens > 0) {
		lastCtx = last.InputTokens + last.OutputTokens
	}
	if lastCtx > 0 {
		t.updateContextLocked(lastCtx)
	}
	if !t.providerUsageSeen && (total.TotalTokens > 0 || total.InputTokens > 0 || total.OutputTokens > 0) {
		t.codexTotalSeen = true
		t.codexTotal = total
	}
	snap := t.snapshotLocked()
	t.mu.Unlock()
	_ = execution.RecordUsage(ctx, snap)
}

func (t *usageTracker) recordCompaction(ctx context.Context) {
	t.mu.Lock()
	t.contextCompactions++
	count := t.contextCompactions
	snap := t.snapshotLocked()
	t.mu.Unlock()
	execution.Detail(ctx, "Inference usage", fmt.Sprintf("context compaction #%d completed", count))
	_ = execution.RecordUsage(ctx, snap)
}

func (t *usageTracker) snapshot() execution.InferenceUsage {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.snapshotLocked()
}

func (t *usageTracker) snapshotLocked() execution.InferenceUsage {
	u := execution.InferenceUsage{
		Model:                 t.model,
		ServerModel:           t.serverModel,
		ReasoningEffort:       t.reasoningEffort,
		RequestsDispatched:    t.requestsDispatched,
		ResponsesCompleted:    t.responsesCompleted,
		ResponsesFailed:       t.responsesFailed,
		ResponsesInterrupted:  t.responsesInterrupted,
		Retries:               t.retries,
		UsageStatus:           execution.UsageUnavailable,
		ResponsesWithUsage:    t.responsesWithUsage,
		ResponsesWithoutUsage: t.responsesWithoutUsage,
		ContextCompactions:    t.contextCompactions,
		QuotaErrorCode:        t.quotaErrorCode,
		RateLimits:            t.rateLimits.Clone(),
	}

	if t.providerUsageSeen && t.responsesWithUsage > 0 {
		in := t.providerInputTokens
		out := t.providerOutputTokens
		tot := t.providerTotalTokens
		u.InputTokens = &in
		u.OutputTokens = &out
		u.TotalTokens = &tot

		if t.responsesWithCacheDetail > 0 {
			cached := t.providerCachedInputTokens
			u.CachedInputTokens = &cached
			if t.responsesWithCacheDetail == t.responsesWithUsage {
				uncached := max(int64(0), in-cached)
				u.UncachedInputTokens = &uncached
				if in > 0 {
					rate := float64(cached) / float64(in)
					u.InputCacheHitRate = &rate
				}
			}
		}
		if t.responsesWithReasonDetail > 0 {
			reasoning := t.providerReasoningTokens
			u.ReasoningTokens = &reasoning
		}
		if t.responsesWithoutUsage > 0 || t.providerIncompleteDetected ||
			(t.responsesWithCacheDetail > 0 && t.responsesWithCacheDetail < t.responsesWithUsage) {
			u.UsageStatus = execution.UsagePartial
		} else {
			u.UsageStatus = execution.UsageComplete
		}
	} else if t.codexTotalSeen {
		in := t.codexTotal.InputTokens
		cached := t.codexTotal.CachedInputTokens
		if cached > in {
			cached = in
		}
		uncached := max(int64(0), in-cached)
		out := t.codexTotal.OutputTokens
		tot := t.codexTotal.TotalTokens
		if tot == 0 && (in > 0 || out > 0) {
			tot = in + out
		}
		u.InputTokens = &in
		u.CachedInputTokens = &cached
		u.UncachedInputTokens = &uncached
		u.OutputTokens = &out
		u.TotalTokens = &tot
		if t.codexTotal.ReasoningOutputTokens > 0 {
			r := t.codexTotal.ReasoningOutputTokens
			u.ReasoningTokens = &r
		}
		if in > 0 {
			rate := float64(cached) / float64(in)
			u.InputCacheHitRate = &rate
		}
		if t.responsesWithoutUsage > 0 {
			u.UsageStatus = execution.UsagePartial
		} else {
			u.UsageStatus = execution.UsageComplete
		}
	}

	if t.contextWindowTokens != nil && *t.contextWindowTokens > 0 {
		w := *t.contextWindowTokens
		u.ContextWindowTokens = &w
	}
	if t.currentContextTokens != nil {
		c := *t.currentContextTokens
		u.CurrentContextTokens = &c
		if u.ContextWindowTokens != nil && *u.ContextWindowTokens > 0 {
			ratio := float64(c) / float64(*u.ContextWindowTokens)
			u.CurrentContextUtilization = &ratio
		}
	}
	if t.peakContextTokens != nil {
		p := *t.peakContextTokens
		u.PeakContextTokens = &p
		if u.ContextWindowTokens != nil && *u.ContextWindowTokens > 0 {
			ratio := float64(p) / float64(*u.ContextWindowTokens)
			u.PeakContextUtilization = &ratio
		}
	}
	return u
}

func formatPerResponseUsageDiagnostic(reqNum int, responseID, status string, u *providerTokenUsage, currentCtx, ctxWindow *int64) string {
	var parts []string
	parts = append(parts, fmt.Sprintf("req=#%d", reqNum))
	if responseID != "" {
		parts = append(parts, "resp="+responseID)
	}
	parts = append(parts, "status="+status)
	if u.InputTokens != nil {
		if u.CachedInputTokens != nil {
			cached := *u.CachedInputTokens
			in := *u.InputTokens
			uncached := max(int64(0), in-cached)
			if in > 0 {
				parts = append(parts, fmt.Sprintf("in=%d (cached=%d uncached=%d hit=%.1f%%)", in, cached, uncached, 100*float64(cached)/float64(in)))
			} else {
				parts = append(parts, fmt.Sprintf("in=%d (cached=%d uncached=%d)", in, cached, uncached))
			}
		} else {
			parts = append(parts, fmt.Sprintf("in=%d (cached=unavailable)", *u.InputTokens))
		}
	}
	if u.OutputTokens != nil {
		if u.ReasoningTokens != nil {
			parts = append(parts, fmt.Sprintf("out=%d (reasoning=%d)", *u.OutputTokens, *u.ReasoningTokens))
		} else {
			parts = append(parts, fmt.Sprintf("out=%d", *u.OutputTokens))
		}
	}
	if u.TotalTokens != nil {
		parts = append(parts, fmt.Sprintf("total=%d", *u.TotalTokens))
	}
	if currentCtx != nil {
		if ctxWindow != nil && *ctxWindow > 0 {
			parts = append(parts, fmt.Sprintf("ctx=%d/%d (%.1f%%)", *currentCtx, *ctxWindow, 100*float64(*currentCtx)/float64(*ctxWindow)))
		} else {
			parts = append(parts, fmt.Sprintf("ctx=%d", *currentCtx))
		}
	}
	return strings.Join(parts, " ")
}

func formatMissingUsageDiagnostic(reqNum int, responseID, status, quotaCode string) string {
	var parts []string
	parts = append(parts, fmt.Sprintf("req=#%d", reqNum))
	if responseID != "" {
		parts = append(parts, "resp="+responseID)
	}
	parts = append(parts, "status="+status)
	if quotaCode != "" {
		parts = append(parts, "code="+quotaCode)
	}
	parts = append(parts, "tokens=unavailable")
	return strings.Join(parts, " ")
}

func formatRateLimitsDiagnostic(rl *execution.ProviderRateLimits) string {
	if rl == nil {
		return ""
	}
	var parts []string
	if rl.LimitName != "" {
		parts = append(parts, "limit="+rl.LimitName)
	} else if rl.LimitID != "" {
		parts = append(parts, "limit="+rl.LimitID)
	}
	if rl.Primary != nil && rl.Primary.UsedPercent != nil {
		p := fmt.Sprintf("primary=%.1f%%", *rl.Primary.UsedPercent)
		if rl.Primary.WindowMinutes != nil {
			p += fmt.Sprintf("/%dm", *rl.Primary.WindowMinutes)
		}
		parts = append(parts, p)
	}
	if rl.Secondary != nil && rl.Secondary.UsedPercent != nil {
		s := fmt.Sprintf("secondary=%.1f%%", *rl.Secondary.UsedPercent)
		if rl.Secondary.WindowMinutes != nil {
			s += fmt.Sprintf("/%dm", *rl.Secondary.WindowMinutes)
		}
		parts = append(parts, s)
	}
	if rl.RateLimitReachedType != "" {
		parts = append(parts, "reached="+rl.RateLimitReachedType)
	}
	if rl.RemainingRequests != nil && rl.LimitRequests != nil {
		parts = append(parts, fmt.Sprintf("requests=%d/%d", *rl.RemainingRequests, *rl.LimitRequests))
	}
	if rl.RemainingTokens != nil && rl.LimitTokens != nil {
		parts = append(parts, fmt.Sprintf("tokens=%d/%d", *rl.RemainingTokens, *rl.LimitTokens))
	}
	return strings.Join(parts, " ")
}
