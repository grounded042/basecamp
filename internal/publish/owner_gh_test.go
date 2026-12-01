package publish

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

const ownerGHArgumentCheck = `[ "$#" = 8 ] &&
	[ "$1" = api ] && [ "$2" = --hostname ] && [ "$3" = github.com ] &&
	[ "$4" = --method ] && [ "$5" = GET ] && [ "$6" = --header ] &&
	[ "$7" = 'X-GitHub-Api-Version: 2026-03-10' ] &&
	[ -z "${GH_TOKEN+x}${GITHUB_TOKEN+x}${OPENAI_API_KEY+x}${GH_DEBUG+x}${GH_CONFIG_DIR+x}${HTTPS_PROXY+x}" ] &&
	[ "$GH_PROMPT_DISABLED" = 1 ] && [ "$GH_TELEMETRY" = false ] || exit 2
`

func ownerGHFixture(t *testing.T, body string) string {
	t.Helper()
	executable := filepath.Join(t.TempDir(), "gh")
	if err := os.WriteFile(executable, []byte("#!/bin/sh\n"+ownerGHArgumentCheck+body), 0o700); err != nil {
		t.Fatal(err)
	}
	return executable
}

func TestOwnerGHUsesOnlyReadOnlyArgumentsAndIsolatedEnvironment(t *testing.T) {
	for _, variable := range []string{"GH_TOKEN", "GITHUB_TOKEN", "OPENAI_API_KEY", "GH_DEBUG", "GH_CONFIG_DIR", "GH_TELEMETRY", "HTTPS_PROXY"} {
		t.Setenv(variable, "synthetic")
	}
	executable := ownerGHFixture(t, `
	[ "$8" = 'repos/owner/repo/rulesets/4?includes_parents=true' ] || exit 2
	printf '%s\n' '{"id":4,"target":"branch","enforcement":"active","bypass_actors":[]}'
`)
	var detail rulesetDetails
	err := readOwnerRuleset(context.Background(), executable, "/repos/owner/repo/rulesets/4?includes_parents=true", &detail)
	if err != nil || detail.ID != 4 || detail.Bypass == nil || len(detail.Bypass) != 0 {
		t.Fatalf("unexpected owner lookup result: %+v, %v", detail, err)
	}
}

func TestOwnerGHFailuresAreBoundedAndSanitized(t *testing.T) {
	const path = "/repos/owner/repo/rulesets/4?includes_parents=true"
	for _, tc := range []struct {
		name, script string
	}{
		{"signed out", "printf '%s' synthetic-secret >&2; exit 4"},
		{"malformed response", "printf '%s' synthetic-secret"},
		{"overlong response", "/bin/dd if=/dev/zero bs=1048576 count=3 2>/dev/null"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var detail rulesetDetails
			err := readOwnerRuleset(context.Background(), ownerGHFixture(t, tc.script), path, &detail)
			if err == nil || strings.Contains(err.Error(), "synthetic-secret") {
				t.Fatalf("unexpected owner lookup error: %v", err)
			}
		})
	}
	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	var detail rulesetDetails
	err := readOwnerRuleset(ctx, ownerGHFixture(t, "exec /bin/sleep 10"), path, &detail)
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("expected lookup deadline, got %v", err)
	}
}
