package main

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestControlStandingGrantAndLedger(t *testing.T) {
	root := t.TempDir()
	grants, standing := filepath.Join(root, "profiles"), filepath.Join(root, "standing")
	for _, dir := range []string{grants, standing} {
		if err := os.Mkdir(dir, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	policy := standingPolicy{Repository: "owner/repo", ExpiresAt: time.Now().Add(time.Hour), MaxAttempts: 1, IncludedUsageOnly: true}
	data, err := json.Marshal(policy)
	if err != nil {
		t.Fatal(err)
	}
	name := filepath.Join(standing, "policy.json")
	if err := os.WriteFile(name, data, 0o600); err != nil {
		t.Fatal(err)
	}
	grant := projectGrant{Mode: "standing", Policy: name, SHA256: fmt.Sprintf("%x", sha256.Sum256(data))}
	encoded, err := json.Marshal(grant)
	if err != nil {
		t.Fatal(err)
	}
	profilePath := filepath.Join(grants, "demo.json")
	if err := os.WriteFile(profilePath, encoded, 0o600); err != nil {
		t.Fatal(err)
	}
	r := projectRunner{dir: grants}
	p, err := r.Profile("demo", "")
	if err != nil || p.Allowed || p.AttemptLimit != 1 || p.InferenceRequests != 3 || p.WorkerSeconds != 120 {
		t.Fatalf("disabled standing project displayed unexpected allowances: %+v %v", p, err)
	}
	r.allowStanding = true
	if view, err := r.Profile("demo", p.Pin); err != nil || !view.Allowed {
		t.Fatalf("registered standing authorization was not recognized: %v", err)
	}
	if err := reserveAttempt(standing, "test", 1); err != nil {
		t.Fatal(err)
	}
	if view, err := r.Profile("demo", p.Pin); err != nil || view.Allowed || view.AttemptsUsed != 1 {
		t.Fatal("control did not use the existing standing ledger")
	}
	if err := os.WriteFile(name, append(data, '\n'), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := r.Profile("demo", p.Pin); err == nil {
		t.Fatal("refused pin did not block changed standing policy")
	}
	if err := os.WriteFile(profilePath, []byte(`{"mode":"mock"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := r.Profile("demo", p.Pin); err == nil {
		t.Fatal("executor mode changed without re-registration")
	}
}

func TestControlDraftReceipt(t *testing.T) {
	var output draftOutput
	_, _ = output.Write([]byte("Draft pull request https://github.com/elsewhere/repo/pull/8\n" +
		"Draft pull request https://github.com/owner/repo/pull/012\n" +
		"Draft pull request https://github.com/owner/repo/pull/12?token=synthetic\n" +
		"Draft pull request https://github.com/owner/repo/pull/3"))
	if output.review("owner/repo") != nil {
		t.Fatal("accepted an unrelated or incomplete draft receipt")
	}
	_, _ = output.Write([]byte("\n" + strings.Repeat("x", 8192)))
	if receipt := output.review("owner/repo"); receipt == nil || receipt.URL != "https://github.com/owner/repo/pull/3" || output.data.Len() != 4096 {
		t.Fatal("bounded exact draft receipt was not preserved")
	}
}
