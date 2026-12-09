package main

import (
	"crypto/sha256"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/grounded042/basecamp/internal/control"
)

func TestDaemonIdentity(t *testing.T) {
	for _, tc := range []struct {
		name      string
		ids       [4]int
		groups    []int
		wantError bool
	}{
		{"dedicated account", [4]int{5500, 5500, 5500, 5500}, []int{5500, 12}, false},
		{"other user", [4]int{501, 501, 501, 501}, nil, true},
		{"root", [4]int{0, 0, 0, 0}, nil, true},
		{"different real UID", [4]int{501, 5500, 5500, 5500}, nil, true},
		{"different effective GID", [4]int{5500, 5500, 5500, 20}, nil, true},
		{"admin group", [4]int{5500, 5500, 5500, 5500}, []int{5500, 80}, true},
		{"wheel group", [4]int{5500, 5500, 5500, 5500}, []int{5500, 0}, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if err := checkDaemonIdentity(5500, tc.ids, tc.groups); (err != nil) != tc.wantError {
				t.Fatalf("identity error = %v, want error %v", err, tc.wantError)
			}
		})
	}
}

func TestDaemonConfig(t *testing.T) {
	valid := `{"accountId":5500,"allowStanding":true,"tools":{"tart":"/nix/store/tart/bin/tart","codex":"/Library/Basecamp/codex","publisher":"/nix/store/publisher/bin/basecamp"},"storage":{"TART_HOME":"/Volumes/Basecamp/tart"}}`
	if _, err := parseDaemonConfig(strings.NewReader(valid)); err != nil {
		t.Fatal(err)
	}
	usePolicyTools := `{"accountId":5500,"allowStanding":true,"tools":{"tart":"/nix/store/tart/bin/tart"}}`
	if _, err := parseDaemonConfig(strings.NewReader(usePolicyTools)); err != nil {
		t.Fatal(err)
	}
	for _, invalid := range []string{
		strings.Replace(valid, `"accountId":5500`, `"accountId":0`, 1),
		strings.Replace(valid, `"TART_HOME"`, `"DYLD_INSERT_LIBRARIES"`, 1),
		strings.Replace(valid, `"TART_HOME"`, `"PATH"`, 1),
		strings.Replace(valid, `/Library/Basecamp/codex`, `./codex`, 1),
		strings.Replace(valid, `/nix/store/tart/bin/tart`, ``, 1),
		valid + `{}`,
	} {
		if _, err := parseDaemonConfig(strings.NewReader(invalid)); err == nil {
			t.Errorf("accepted unsafe config %s", invalid)
		}
	}
}

func TestDaemonPolicyToolPins(t *testing.T) {
	pins := daemonToolPins{Tart: "/nix/store/tart/bin/tart", Codex: "/Library/Basecamp/codex", Publisher: "/nix/store/publisher/bin/basecamp"}
	p := standingPolicy{Tart: pins.Tart, Codex: pins.Codex, Publisher: pins.Publisher}
	if err := pins.checkPolicy(p); err != nil {
		t.Fatal(err)
	}
	if err := (daemonToolPins{Tart: pins.Tart}).checkPolicy(p); err != nil {
		t.Fatalf("refused tool paths from the approved policy: %v", err)
	}
	for _, field := range []*string{&p.Tart, &p.Codex, &p.Publisher} {
		original := *field
		*field = "/tmp/other"
		if err := pins.checkPolicy(p); err == nil {
			t.Errorf("accepted a different tool in place of %s", original)
		}
		*field = original
	}
}

func TestSignedDaemonRejectsToolChangeBeforeAttempt(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "standing")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	profiles := filepath.Join(dir, "profiles")
	if err := os.Mkdir(profiles, 0o700); err != nil {
		t.Fatal(err)
	}
	policy := filepath.Join(dir, "policy.json")
	data := []byte(`{"tart":"/nix/store/changed/bin/tart","codex":"/Library/Basecamp/codex","publisher":"/nix/store/publisher/bin/basecamp"}`)
	if err := os.WriteFile(policy, data, 0o600); err != nil {
		t.Fatal(err)
	}
	profile := []byte(fmt.Sprintf(`{"mode":"standing","standing_policy":%q,"standing_sha256":"%x"}`, policy, sha256.Sum256(data)))
	if err := os.WriteFile(filepath.Join(profiles, "demo.json"), profile, 0o600); err != nil {
		t.Fatal(err)
	}
	r := projectRunner{dir: profiles, allowStanding: true, toolPins: &daemonToolPins{
		Tart: "/nix/store/approved/bin/tart", Codex: "/Library/Basecamp/codex", Publisher: "/nix/store/publisher/bin/basecamp",
	}}
	p := control.Project{ID: "demo", Pin: fmt.Sprintf("%x", sha256.Sum256(profile))}
	if _, err := r.Run(t.Context(), p, control.Job{ID: "fixture", Task: "Review fixture"}, func(string) error { return nil }); err == nil ||
		!strings.Contains(err.Error(), "Tart path differs from the deployment pin") {
		t.Fatalf("tool pin refusal = %v", err)
	}
	if count, err := countAttempts(dir); count != 0 || err != nil {
		t.Fatalf("attempts after changed tool = %d, %v", count, err)
	}
}
