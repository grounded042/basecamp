package execution

import (
	"context"
	"errors"
	"strings"
	"testing"
)

func TestReportUsesOnlyAllowlistedFields(t *testing.T) {
	canary := "credential-canary"
	e := Failure(Subscription, SessionUnavailable, errors.Join(errors.New(canary), OSStatus(-25308)))
	if !e.Valid() || e.OSStatus != -25308 || strings.Contains(e.String(), canary) {
		t.Fatalf("unexpected safe event: %+v", e)
	}
	e.Reason = Reason(canary)
	if e.Valid() {
		t.Fatal("accepted arbitrary reason")
	}
	e = Event{Stage: Provider, Outcome: Forwarded, PullRequest: 8}
	if e.Valid() {
		t.Fatal("accepted a draft receipt from the provider stage")
	}
	legacy := Event{Stage: Subscription, Outcome: Failed, Reason: legacySessionUnavailable}
	if !legacy.Valid() {
		t.Fatal("rejected historical Keychain subscription failure reason in version 1 snapshot")
	}
	for _, valid := range []Event{
		{Stage: legacyProtection, Outcome: Passed},
		{Stage: legacyProtection, Outcome: Failed, Reason: legacyProtectionFailed},
		{Stage: Base, Outcome: Failed, Reason: legacyBaseFailed},
		{Stage: Subscription, Outcome: Failed, Reason: EligibilityFailed},
		{Stage: Subscription, Outcome: Failed, Reason: ModelCatalogHTTPFailed, HTTPStatus: 503},
		{Stage: Subscription, Outcome: Failed, Reason: ModelCatalogMalformed},
		{Stage: Subscription, Outcome: Failed, Reason: ModelCatalogNetworkFailed},
		{Stage: SubscriptionRenewal, Outcome: Passed},
		{Stage: SubscriptionRenewal, Outcome: Failed, Reason: RenewalFailed},
		{Stage: SubscriptionRenewal, Outcome: Failed, Reason: RenewalNotReady},
		{Stage: SubscriptionRenewal, Outcome: Failed, Reason: SessionStorage},
		{Stage: Provider, Outcome: Failed, Reason: ProviderUsageExhausted, HTTPStatus: 429},
		{Stage: Provider, Outcome: Recoverable, Reason: ProviderTransient, HTTPStatus: 503},
		{Stage: Provider, Outcome: Recoverable, Reason: ProviderStreamTransient, HTTPStatus: 200},
		{Stage: Provider, Outcome: Recoverable, Reason: ProviderStreamTransient},
		{Stage: Provider, Outcome: Recoverable, Reason: ProviderConnectFailed},
		{Stage: Provider, Outcome: Recoverable, Reason: StreamInterrupted},
		{Stage: Provider, Outcome: Failed, Reason: ProviderUsageExhausted, HTTPStatus: 200},
		{Stage: Provider, Outcome: Failed, Reason: InferenceLimitReached},
		{Stage: Turn, Outcome: Failed, Reason: PolicyExpired},
		{Stage: Turn, Outcome: Failed, Reason: TaskDurationLimit},
	} {
		if !valid.Valid() {
			t.Fatalf("rejected valid execution event: %+v", valid)
		}
	}
	for _, invalid := range []Event{
		{Stage: Provider, Outcome: Recoverable, Reason: ProviderTransient, HTTPStatus: 429},
		{Stage: Provider, Outcome: Recoverable, Reason: ProviderStreamTransient, HTTPStatus: 503},
		{Stage: Provider, Outcome: Recoverable, Reason: ProviderCredential, HTTPStatus: 401},
		{Stage: Turn, Outcome: Recoverable, Reason: StreamInterrupted},
	} {
		if invalid.Valid() {
			t.Fatalf("accepted invalid recovery evidence: %+v", invalid)
		}
	}
	if got := Failure(Turn, TurnFailed, ErrPolicyExpired); got.Reason != PolicyExpired || !errors.Is(ErrPolicyExpired, context.DeadlineExceeded) {
		t.Fatalf("unexpected policy expiry classification: %+v", got)
	}
	if got := Failure(Turn, TurnFailed, ErrTaskDurationLimit); got.Reason != TaskDurationLimit || !errors.Is(ErrTaskDurationLimit, context.DeadlineExceeded) {
		t.Fatalf("unexpected task duration limit classification: %+v", got)
	}
}

func TestInferenceUsageValidation(t *testing.T) {
	i64 := func(v int64) *int64 { return &v }
	f64 := func(v float64) *float64 { return &v }
	valid := &InferenceUsage{
		Model:                     "gpt-6.2-sol",
		ReasoningEffort:           "medium",
		RequestsDispatched:        3,
		ResponsesCompleted:        2,
		ResponsesFailed:           1,
		UsageStatus:               UsagePartial,
		ResponsesWithUsage:        2,
		ResponsesWithoutUsage:     1,
		InputTokens:               i64(2000),
		CachedInputTokens:         i64(1500),
		UncachedInputTokens:       i64(500),
		OutputTokens:              i64(300),
		ReasoningTokens:           i64(80),
		TotalTokens:               i64(2300),
		InputCacheHitRate:         f64(0.75),
		ContextWindowTokens:       i64(272000),
		CurrentContextTokens:      i64(1200),
		PeakContextTokens:         i64(1500),
		CurrentContextUtilization: f64(1200.0 / 272000.0),
		PeakContextUtilization:    f64(1500.0 / 272000.0),
		QuotaErrorCode:            "subscription_sharing_usage_limit_exceeded",
		RateLimits: &ProviderRateLimits{
			LimitID: "codex",
			Primary: &RateLimitWindow{UsedPercent: f64(95.0), WindowMinutes: i64(300)},
		},
	}
	if !valid.Valid() {
		t.Fatalf("valid InferenceUsage rejected: %+v", valid)
	}
	neg := valid.Clone()
	neg.InputTokens = i64(-1)
	if neg.Valid() {
		t.Fatal("accepted negative input_tokens")
	}
	badRate := valid.Clone()
	badRate.InputCacheHitRate = f64(1.5)
	if badRate.Valid() {
		t.Fatal("accepted cache hit rate > 1.0")
	}
	badModel := valid.Clone()
	badModel.Model = "gpt-6.2-sol\ninjected"
	if badModel.Valid() {
		t.Fatal("accepted control character in model")
	}
	badStatus := valid.Clone()
	badStatus.UsageStatus = UsageStatus("bogus")
	if badStatus.Valid() {
		t.Fatal("accepted invalid usage status")
	}
}
