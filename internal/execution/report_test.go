package execution

import (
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
	for _, historical := range []Event{
		{Stage: legacyProtection, Outcome: Passed},
		{Stage: legacyProtection, Outcome: Failed, Reason: legacyProtectionFailed},
		{Stage: Base, Outcome: Failed, Reason: legacyBaseFailed},
	} {
		if !historical.Valid() {
			t.Fatalf("rejected historical publishing event in version 1 snapshot: %+v", historical)
		}
	}
}
