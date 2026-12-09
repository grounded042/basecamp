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
		{Stage: Provider, Outcome: Recoverable, Reason: ProviderConnectFailed},
		{Stage: Provider, Outcome: Recoverable, Reason: StreamInterrupted},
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
