package publish

import (
	"bytes"
	"io"
	"net/http"
	"path/filepath"
	"strings"
	"testing"

	"github.com/grounded042/basecamp/internal/gitinput"
)

func TestVerifyEnrollmentTarget(t *testing.T) {
	git, source, base, newer, _, _, _, _, _, trees := linearRepoFixture(t)
	for _, branch := range []string{"trunk", "release/2026"} {
		if err := gitinput.Command(t.Context(), git, source, "branch", branch, base).Run(); err != nil {
			t.Fatal(err)
		}
	}
	keyDir := filepath.Join(evalTempSecretsDir(t), "github-app")
	key := enrollFixtureKey(t, keyDir)
	for _, tc := range []struct {
		name, branch, wantBranch, wantError string
		id                                  int64
	}{
		{name: "default", id: 7, wantBranch: "trunk"},
		{name: "explicit", id: 7, branch: "release/2026", wantBranch: "release/2026"},
		{name: "wrong identity", id: 99, wantError: "not scoped to exactly the reviewed repository"},
		{name: "missing branch", id: 7, branch: "missing", wantError: "HTTP 404"},
		{name: "stale mirror", id: 7, branch: "main", wantError: "current GitHub target branch head"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			st := &syntheticRepoState{
				repoID: 7, fullName: "owner/repo", defaultBranch: "trunk",
				refs:    map[string]string{"trunk": base, "release/2026": base, "main": newer},
				commits: map[string]syntheticCommit{base: {sha: base, tree: trees["b0"]}},
			}
			api := st.newAPI(t, key)
			transport := api.client.Transport
			api.client.Transport = fixtureTransport(func(req *http.Request) (*http.Response, error) {
				switch {
				case req.Method == http.MethodGet, req.Method == http.MethodDelete && req.URL.Path == tokenRevokePath:
				case req.Method == http.MethodPost && req.URL.Path == "/app/installations/6/access_tokens":
					body, err := io.ReadAll(req.Body)
					if err != nil {
						t.Fatal(err)
					}
					req.Body.Close()
					req.Body = io.NopCloser(bytes.NewReader(body))
					jsonFixture(t, req, map[string]any{
						"repository_ids": []int64{tc.id},
						"permissions":    map[string]string{"contents": "write", "pull_requests": "write"},
					})
					req.Body = io.NopCloser(bytes.NewReader(body))
				default:
					t.Fatalf("repository write during enrollment check: %s %s", req.Method, req.URL.Path)
				}
				return transport.RoundTrip(req)
			})
			branch, err := api.verifyEnrollmentTarget(t.Context(), git, Request{
				Repository: "owner/repo", RepositoryID: tc.id, Source: source, TargetBranch: tc.branch,
				AppID: 5, InstallationID: 6, KeyDir: keyDir,
			})
			if branch != tc.wantBranch || (tc.wantError == "" && err != nil) ||
				(tc.wantError != "" && (err == nil || !strings.Contains(err.Error(), tc.wantError))) {
				t.Fatalf("verification got branch %q, %v; want %q / %q", branch, err, tc.wantBranch, tc.wantError)
			}
			if st.nextToken != 1 || len(st.activeTokens) != 0 {
				t.Fatal("repository-scoped installation token was not revoked")
			}
		})
	}
}
