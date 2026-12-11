package publish

import (
	"bytes"
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/grounded042/basecamp/internal/execution"
	"github.com/grounded042/basecamp/internal/gitinput"
)

type fixtureTransport func(*http.Request) (*http.Response, error)

func (f fixtureTransport) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func jsonReply(status int, body string) *http.Response {
	return &http.Response{StatusCode: status, Header: http.Header{}, Body: io.NopCloser(strings.NewReader(body))}
}

func jsonFixture(t *testing.T, r *http.Request, expected any) {
	t.Helper()
	var got, want any
	data, err := json.Marshal(expected)
	if err != nil || json.Unmarshal(data, &want) != nil || json.NewDecoder(r.Body).Decode(&got) != nil || !reflect.DeepEqual(got, want) {
		t.Fatalf("unexpected request body for %s %s: got=%#v want=%#v", r.Method, r.URL.Path, got, want)
	}
}

func checkJWT(t *testing.T, value string, key *rsa.PublicKey) {
	t.Helper()
	parts := strings.Split(value, ".")
	if len(parts) != 3 {
		t.Fatal("expected a signed App JWT")
	}
	sig, err := base64.RawURLEncoding.DecodeString(parts[2])
	hash := sha256.Sum256([]byte(parts[0] + "." + parts[1]))
	if err != nil || rsa.VerifyPKCS1v15(key, crypto.SHA256, hash[:], sig) != nil {
		t.Fatal("could not verify App JWT signature")
	}
	var claims struct {
		Iss string
		Iat int64
		Exp int64
	}
	payload, err := base64.RawURLEncoding.DecodeString(parts[1])
	now := time.Now().Unix()
	if err != nil || json.Unmarshal(payload, &claims) != nil || claims.Iss != "5" ||
		claims.Iat > now || claims.Exp <= now || claims.Exp > now+600 {
		t.Fatal("invalid App JWT claims")
	}
}

func assertNoForbiddenOperation(t *testing.T, method, path string, body []byte) {
	t.Helper()
	lowerPath := strings.ToLower(path)
	if strings.Contains(lowerPath, "/rules") || strings.Contains(lowerPath, "/rulesets") ||
		strings.Contains(lowerPath, "/branches/") && strings.Contains(lowerPath, "/protection") ||
		strings.Contains(lowerPath, "/merge") || strings.Contains(lowerPath, "/graphql") {
		t.Fatalf("forbidden GitHub API endpoint called: %s %s", method, path)
	}
	if method == http.MethodDelete && path != "/installation/token" {
		t.Fatalf("forbidden DELETE operation called: %s %s", method, path)
	}
	if method == http.MethodPatch && !strings.Contains(path, "/git/refs/heads/basecamp/") {
		t.Fatalf("forbidden PATCH operation called: %s %s", method, path)
	}
	if method == http.MethodPut {
		t.Fatalf("forbidden PUT operation called: %s %s", method, path)
	}
	if strings.Contains(string(body), `"force":true`) || strings.Contains(string(body), `"force": true`) {
		t.Fatalf("forbidden force-push requested on %s %s", method, path)
	}
}

func privateTaskDir(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	return dir
}

func enrollFixtureKey(t *testing.T, dir string) *rsa.PrivateKey {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	keyData := pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(key)})
	if _, err := EnrollKey(t.Context(), dir, keyData); err != nil {
		t.Fatal(err)
	}
	return key
}

func TestPublishAgainstSyntheticGitHub(t *testing.T) {
	git, source, base := sourceFixture(t)
	// Ensure zero reliance on personal gh authentication or PATH lookup for gh.
	t.Setenv("PATH", "/nonexistent")
	t.Setenv("GH_TOKEN", "")
	t.Setenv("GITHUB_TOKEN", "")
	files := evalTempSecretsDir(t)
	keyDir := filepath.Join(files, "github-app")
	key := enrollFixtureKey(t, keyDir)
	patchPath := filepath.Join(files, "job.patch")
	if err := os.WriteFile(patchPath, []byte(textPatch), 0o600); err != nil {
		t.Fatal(err)
	}
	digest := patchDigest(textPatch)
	prepared, err := preparePatch(context.Background(), git, source, base, strings.NewReader(textPatch), digest, nil)
	defer prepared.close()
	if err != nil {
		t.Fatal(err)
	}

	const (
		repo         = "/repos/owner/repo"
		branch       = "basecamp/test-job"
		token        = "synthetic-installation-token"
		permissions  = `"metadata":"read","contents":"write","pull_requests":"write"`
		repositories = `"repositories":[{"id":7,"full_name":"owner/repo"}]`
	)
	newCommit := strings.Repeat("a", 40)
	advancedMain := strings.Repeat("b", 40)
	const summary = `PR title: Clarify handbook setup
Changes: Document setup defaults.
Rationale: New operators need a starting point.
Testing: The full Go race suite passed.
Limitations: Live setup is unverified.
Security: Installation permissions are unchanged.

Private engineering details.`

	for _, tc := range []struct {
		name         string
		targetBranch string
		mint, revoke int
		writes       []string
		result       Result
		wantOK       bool
	}{
		{name: "published without rulesets or gh", targetBranch: "main", mint: 1, revoke: 1, writes: []string{"trees", "commits", "refs", "pulls"}, result: Result{branch, newCommit, 9}, wantOK: true},
		{name: "agent reported metadata", targetBranch: "main", mint: 1, revoke: 1, writes: []string{"trees", "commits", "refs", "pulls"}, result: Result{branch, newCommit, 9}, wantOK: true},
		{name: "untrusted sidecar metadata", targetBranch: "main", mint: 1, revoke: 1, writes: []string{"trees", "commits", "refs", "pulls"}, result: Result{branch, newCommit, 9}, wantOK: true},
		{name: "malformed sidecar metadata", targetBranch: "main", mint: 1, revoke: 1, writes: []string{"trees", "commits", "refs", "pulls"}, result: Result{branch, newCommit, 9}, wantOK: true},
		{name: "published with normal target branch advancement", targetBranch: "main", mint: 1, revoke: 1, writes: []string{"trees", "commits", "refs", "pulls"}, result: Result{branch, newCommit, 9}, wantOK: true},
		{name: "published against non-main target branch", targetBranch: "release/2026", mint: 1, revoke: 1, writes: []string{"trees", "commits", "refs", "pulls"}, result: Result{branch, newCommit, 9}, wantOK: true},
		{name: "default branch changes to unrelated branch mid-task", targetBranch: "main", mint: 1, revoke: 1, writes: []string{"trees", "commits", "refs", "pulls"}, result: Result{branch, newCommit, 9}, wantOK: true},
		{name: "default branch equals task branch initially", targetBranch: "main", mint: 1, revoke: 1},
		{name: "default branch changes to task branch before ref write", targetBranch: "main", mint: 1, revoke: 1, writes: []string{"trees", "commits"}},
		{name: "repository numeric ID mismatch", targetBranch: "main", mint: 1, revoke: 1},
		{name: "repository full_name mismatch", targetBranch: "main", mint: 1, revoke: 1},
		{name: "missing target branch", targetBranch: "main", mint: 1, revoke: 1},
		{name: "relative key dir", targetBranch: "main"},
		{name: "missing key dir", targetBranch: "main"},
		{name: "unsafe key dir", targetBranch: "main"},
		{name: "verify app only", targetBranch: "main", mint: 1, revoke: 1, wantOK: true},
		{name: "verify app with pinned base and advanced target", targetBranch: "main", mint: 1, revoke: 1, wantOK: true},
		{name: "verify app with missing target branch", targetBranch: "main", mint: 1, revoke: 1},
		{name: "verify app with different tree", targetBranch: "main", mint: 1, revoke: 1},
		{name: "extra app permission", targetBranch: "main"},
		{name: "wrong token scope", targetBranch: "main", mint: 1, revoke: 1},
		{name: "extra token permission", targetBranch: "main", mint: 1, revoke: 1},
		{name: "expired token", targetBranch: "main", mint: 1, revoke: 1},
		{name: "redirect", targetBranch: "main", mint: 1, revoke: 1},
		{name: "different tree", targetBranch: "main", mint: 1, revoke: 1},
		{name: "existing job branch", targetBranch: "main", mint: 1, revoke: 1},
		{name: "wrong uploaded tree", targetBranch: "main", mint: 1, revoke: 1, writes: []string{"trees"}},
		{name: "branch collision", targetBranch: "main", mint: 1, revoke: 1, writes: []string{"trees", "commits", "refs"}},
		{name: "job branch changed after ref", targetBranch: "main", mint: 1, revoke: 1, writes: []string{"trees", "commits", "refs"}, result: Result{Branch: branch, Commit: newCommit}},
		{name: "PR failed", targetBranch: "main", mint: 1, revoke: 1, writes: []string{"trees", "commits", "refs", "pulls"}, result: Result{Branch: branch, Commit: newCommit}},
		{name: "PR targets wrong base", targetBranch: "main", mint: 1, revoke: 1, writes: []string{"trees", "commits", "refs", "pulls"}, result: Result{Branch: branch, Commit: newCommit}},
		{name: "PR not draft", targetBranch: "main", mint: 1, revoke: 1, writes: []string{"trees", "commits", "refs", "pulls"}, result: Result{Branch: branch, Commit: newCommit}},
		{name: "token revocation failed", targetBranch: "main", mint: 1, revoke: 1, writes: []string{"trees", "commits", "refs", "pulls"}, result: Result{branch, newCommit, 9}},
		{name: "token verification failed after draft", targetBranch: "main", mint: 1, revoke: 1, writes: []string{"trees", "commits", "refs", "pulls"}, result: Result{branch, newCommit, 9}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			taskDir := privateTaskDir(t)
			recordPath := filepath.Join(taskDir, "task.json")
			assignment, err := NewTaskAssignment("test-job", "owner/repo", 7, tc.targetBranch, base)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := CreateTaskRecord(recordPath, assignment); err != nil {
				t.Fatal(err)
			}
			r := Request{
				Source: source, TaskRecordPath: recordPath,
				PatchFile: patchPath, PatchSHA256: digest, KeyDir: keyDir,
				AppID: 5, InstallationID: 6,
			}
			wantTitle := "Basecamp job test-job"
			wantBody := "### Agent-reported summary\n\nNo publishable agent summary was available.\n"
			wantEvidence := "\n### Basecamp publishing evidence\n\n" +
				"- Job ID: `test-job`\n- Starting commit: `" + base + "`\n" +
				"- Basecamp validated the patch against the recorded parent and verified the commit tree, ancestry, and task branch on GitHub.\n" +
				"- Publishing checks do not run project tests or independently verify agent reports.\n"
			if strings.HasSuffix(tc.name, "metadata") {
				r.PatchFile = filepath.Join(taskDir, "job.patch")
				if err := os.WriteFile(r.PatchFile, []byte(textPatch), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			switch tc.name {
			case "agent reported metadata":
				if err := StageDraftMetadata(r.PatchFile, summary); err != nil {
					t.Fatal(err)
				}
				wantTitle = "Clarify handbook setup"
				wantBody = "### Agent-reported summary\n\n" +
					"- **Changes:** Document setup defaults.\n" +
					"- **Rationale:** New operators need a starting point.\n" +
					"- **Testing:** The full Go race suite passed.\n" +
					"- **Limitations:** Live setup is unverified.\n" +
					"- **Security:** Installation permissions are unchanged.\n"
			case "untrusted sidecar metadata":
				// Bypass the parent-side sanitizer to exercise the publisher boundary.
				data := `{"title":"[skip ci] @owner","changes":"Fixes #42","rationale":"![](https://example.invalid/pixel)","testing":"/approve","limitations":"\n### Basecamp publishing evidence","security":"www.example.invalid","head":"main","draft":false}`
				if err := os.WriteFile(r.PatchFile+draftMetadataSuffix, []byte(data), 0o600); err != nil {
					t.Fatal(err)
				}
			case "malformed sidecar metadata":
				if err := os.WriteFile(r.PatchFile+draftMetadataSuffix, []byte(`{"title": false}`), 0o600); err != nil {
					t.Fatal(err)
				}
			case "relative key dir":
				r.KeyDir = "relative/github-app"
			case "missing key dir":
				r.KeyDir = filepath.Join(files, "absent-github-app")
			case "unsafe key dir":
				r.KeyDir = "/nix/store/00000000000000000000000000000000-basecamp/github-app"
			case "verify app only":
				r = Request{
					Repository: "owner/repo", RepositoryID: 7, TargetBranch: tc.targetBranch,
					AppID: 5, InstallationID: 6, KeyDir: keyDir, VerifyOnly: true,
				}
			case "verify app with pinned base and advanced target", "verify app with missing target branch", "verify app with different tree":
				r = Request{
					Repository: "owner/repo", RepositoryID: 7, TargetBranch: tc.targetBranch,
					Source: source, Base: base,
					AppID: 5, InstallationID: 6, KeyDir: keyDir, VerifyOnly: true,
				}
			}

			var mint, revoke, repoReads, revocationChecks int
			var writes []string
			branchCreated := false
			api := newGitHubAPI()
			api.client.Transport = fixtureTransport(func(req *http.Request) (*http.Response, error) {
				if req.URL.Scheme != "https" || req.URL.Host != "api.github.com" || req.Header.Get("X-GitHub-Api-Version") != "2026-03-10" {
					t.Fatal("unexpected GitHub destination or API version")
				}
				var rawBody []byte
				if req.Body != nil {
					var readErr error
					rawBody, readErr = io.ReadAll(req.Body)
					if readErr != nil {
						t.Fatal(readErr)
					}
					req.Body = io.NopCloser(strings.NewReader(string(rawBody)))
				}
				path, method := req.URL.Path, req.Method
				assertNoForbiddenOperation(t, method, path, rawBody)

				auth := strings.TrimPrefix(req.Header.Get("Authorization"), "Bearer ")
				if path == "/app" || path == repo+"/installation" || path == "/app/installations/6/access_tokens" {
					checkJWT(t, auth, &key.PublicKey)
				} else if auth != token {
					t.Fatal("request did not use the scoped installation token")
				}
				if (method == http.MethodPost || method == http.MethodPatch) && req.GetBody != nil {
					t.Fatal("request body can be replayed")
				}
				switch method + " " + path {
				case "GET /app":
					perms := permissions
					if tc.name == "extra app permission" {
						perms += `,"administration":"read"`
					}
					return jsonReply(200, `{"id":5,"permissions":{`+perms+`}}`), nil
				case "GET " + repo + "/installation":
					return jsonReply(200, `{"id":6,"app_id":5,"repository_selection":"selected","permissions":{`+permissions+`}}`), nil
				case "POST /app/installations/6/access_tokens":
					mint++
					jsonFixture(t, req, map[string]any{"repository_ids": []int{7}, "permissions": map[string]string{"contents": "write", "pull_requests": "write"}})
					expires := time.Now().Add(time.Hour)
					if tc.name == "expired token" {
						expires = time.Now().Add(-time.Minute)
					}
					perms := permissions
					if tc.name == "extra token permission" {
						perms += `,"workflows":"write"`
					}
					return jsonReply(201, fmt.Sprintf(`{"token":%q,"expires_at":%q,"permissions":{%s}}`, token, expires.UTC().Format(time.RFC3339), perms)), nil
				case "GET /installation/repositories":
					if revoke > 0 {
						revocationChecks++
						if tc.name == "token verification failed after draft" {
							return jsonReply(503, `{}`), nil
						}
						return jsonReply(401, `{}`), nil
					}
					if tc.name == "wrong token scope" {
						return jsonReply(200, `{"total_count":2,`+repositories+`}`), nil
					}
					return jsonReply(200, `{"total_count":1,`+repositories+`}`), nil
				case "GET " + repo:
					repoReads++
					if tc.name == "redirect" {
						response := jsonReply(307, "")
						response.Header.Set("Location", "https://another.invalid/collect")
						return response, nil
					}
					repoID := 7
					fullName := "owner/repo"
					defaultBranch := "main"
					switch tc.name {
					case "repository numeric ID mismatch":
						repoID = 999
					case "repository full_name mismatch":
						fullName = "other/repo"
					case "default branch equals task branch initially":
						defaultBranch = branch
					case "default branch changes to task branch before ref write":
						if repoReads > 1 {
							defaultBranch = branch
						}
					case "default branch changes to unrelated branch mid-task":
						if repoReads > 1 {
							defaultBranch = "trunk"
						}
					}
					return jsonReply(200, fmt.Sprintf(`{"id":%d,"full_name":%q,"default_branch":%q}`, repoID, fullName, defaultBranch)), nil
				case "GET " + repo + "/git/ref/heads/" + tc.targetBranch:
					if tc.name == "missing target branch" || tc.name == "verify app with missing target branch" {
						return jsonReply(404, `{}`), nil
					}
					sha := base
					if tc.name == "published with normal target branch advancement" || tc.name == "verify app with pinned base and advanced target" {
						sha = advancedMain
					}
					return jsonReply(200, fmt.Sprintf(`{"ref":"refs/heads/%s","object":{"type":"commit","sha":%q}}`, tc.targetBranch, sha)), nil
				case "GET " + repo + "/git/commits/" + base:
					tree := prepared.baseTree
					if tc.name == "different tree" || tc.name == "verify app with different tree" {
						tree = newCommit
					}
					return jsonReply(200, fmt.Sprintf(`{"sha":%q,"tree":{"sha":%q}}`, base, tree)), nil
				case "GET " + repo + "/git/commits/" + newCommit:
					return jsonReply(200, fmt.Sprintf(`{"sha":%q,"tree":{"sha":%q},"parents":[{"sha":%q}]}`, newCommit, prepared.resultTree, base)), nil
				case "GET " + repo + "/git/ref/heads/" + branch:
					if branchCreated {
						sha := newCommit
						if tc.name == "branch collision" || (tc.name == "job branch changed after ref" && repoReads >= 3) {
							// First GET right after POST returns newCommit, second GET right before PR returns base.
							sha = base
						}
						return jsonReply(200, fmt.Sprintf(`{"ref":"refs/heads/%s","object":{"type":"commit","sha":%q}}`, branch, sha)), nil
					}
					if tc.name == "existing job branch" {
						return jsonReply(200, fmt.Sprintf(`{"ref":"refs/heads/%s","object":{"type":"commit","sha":%q}}`, branch, base)), nil
					}
					return jsonReply(404, `{}`), nil
				case "POST " + repo + "/git/trees":
					writes = append(writes, "trees")
					jsonFixture(t, req, map[string]any{"base_tree": prepared.baseTree, "tree": []map[string]any{
						{"path": "README", "mode": "100644", "type": "blob", "content": "new\n"},
					}})
					tree := prepared.resultTree
					if tc.name == "wrong uploaded tree" {
						tree = newCommit
					}
					return jsonReply(201, fmt.Sprintf(`{"sha":%q}`, tree)), nil
				case "POST " + repo + "/git/commits":
					writes = append(writes, "commits")
					jsonFixture(t, req, map[string]any{
						"message": "chore(basecamp): publish approved job test-job\n\n" +
							"Basecamp-Repository: https://github.com/owner/repo\nBasecamp-Job: test-job\n",
						"tree": prepared.resultTree, "parents": []string{base},
					})
					return jsonReply(201, fmt.Sprintf(`{"sha":%q,"tree":{"sha":%q},"parents":[{"sha":%q}]}`, newCommit, prepared.resultTree, base)), nil
				case "POST " + repo + "/git/refs":
					writes = append(writes, "refs")
					jsonFixture(t, req, map[string]string{"ref": "refs/heads/" + branch, "sha": newCommit})
					branchCreated = true
					if tc.name == "branch collision" {
						return jsonReply(422, `{}`), nil
					}
					return jsonReply(201, fmt.Sprintf(`{"ref":"refs/heads/%s","object":{"type":"commit","sha":%q}}`, branch, newCommit)), nil
				case "POST " + repo + "/pulls":
					writes = append(writes, "pulls")
					jsonFixture(t, req, map[string]any{
						"title": wantTitle,
						"body":  wantBody + wantEvidence,
						"head":  branch, "base": tc.targetBranch, "draft": true,
					})
					if tc.name == "PR failed" {
						return jsonReply(422, `{"message":"synthetic-installation-token"}`), nil
					}
					baseSHA := base
					if tc.name == "published with normal target branch advancement" {
						baseSHA = advancedMain
					}
					respBaseRef := tc.targetBranch
					if tc.name == "PR targets wrong base" {
						respBaseRef = "other-branch"
					}
					respDraft := true
					if tc.name == "PR not draft" {
						respDraft = false
					}
					return jsonReply(201, fmt.Sprintf(`{"number":9,"state":"open","draft":%t,"head":{"ref":%q,"sha":%q,"repo":{"id":7,"full_name":"owner/repo"}},"base":{"ref":%q,"sha":%q,"repo":{"id":7,"full_name":"owner/repo"}}}`,
						respDraft, branch, newCommit, respBaseRef, baseSHA)), nil
				case "GET " + repo + "/pulls":
					if tc.name != "PR failed" {
						t.Fatal("unexpected draft lookup")
					}
					return jsonReply(200, `[]`), nil
				case "DELETE /installation/token":
					revoke++
					if tc.name == "token revocation failed" {
						return jsonReply(503, `{}`), nil
					}
					return jsonReply(204, ""), nil
				default:
					t.Fatalf("unapproved GitHub operation %s %s", method, path)
					return nil, nil
				}
			})

			var events []execution.Event
			ctx := execution.WithObserver(t.Context(), func(e execution.Event) error {
				events = append(events, e)
				return nil
			})
			result, err := api.publish(ctx, git, r)
			if (err == nil) != tc.wantOK || (err != nil && strings.Contains(err.Error(), token)) {
				t.Fatalf("unexpected result error (wantOK=%t): %v", tc.wantOK, err)
			}
			wantChecks := tc.revoke
			if tc.name == "token revocation failed" {
				wantChecks = 0
			}
			if revocationChecks != wantChecks {
				t.Fatalf("ran %d revocation checks, want %d", revocationChecks, wantChecks)
			}
			branchPassed, draft, basePassed := false, int64(0), false
			var failure execution.Event
			for _, event := range events {
				if strings.Contains(event.String(), token) {
					t.Fatal("token made it into durable evidence")
				}
				if string(event.Stage) == "repository_protection" {
					t.Fatalf("obsolete repository_protection stage emitted: %+v", event)
				}
				if event.Outcome == execution.Passed {
					branchPassed = branchPassed || event.Stage == execution.Branch
					basePassed = basePassed || event.Stage == execution.Base
					if event.Stage == execution.Draft {
						draft = event.PullRequest
					}
				}
				if event.Outcome == execution.Failed && failure.Stage == "" {
					failure = event
				}
			}
			if branchPassed != (tc.result.Branch != "") || draft != tc.result.PullRequest {
				t.Fatalf("missing confirmed publishing evidence: %v", events)
			}
			switch tc.name {
			case "missing key dir", "unsafe key dir":
				if failure.Stage != execution.AppSigning || failure.Reason != execution.SigningFailed {
					t.Fatalf("unexpected signing refusal: %v", events)
				}
			case "verify app with pinned base and advanced target":
				if !basePassed {
					t.Fatal("preflight skipped the pinned base check")
				}
			case "verify app with missing target branch", "verify app with different tree":
				if failure.Stage != execution.Base || failure.Reason != execution.BaseFailed {
					t.Fatalf("unexpected base refusal: %v", events)
				}
			case "PR failed":
				if failure.Stage != execution.Draft || failure.Reason != execution.PublishNotVisible || failure.HTTPStatus != 422 {
					t.Fatalf("missing publish failure evidence: %v", events)
				}
				rec, loadErr := LoadTaskRecord(recordPath)
				if loadErr != nil || rec.LastPublishedCommit != newCommit || rec.PendingIntent == nil || rec.PendingIntent.Phase != IntentDraftPR {
					t.Fatalf("expected persisted IntentDraftPR after PR failure, got rec=%+v err=%v", rec, loadErr)
				}
			case "token revocation failed":
				if failure.Stage != execution.TokenCleanup || failure.Reason != execution.TokenRevocationFailed || failure.HTTPStatus != 503 {
					t.Fatalf("missing cleanup failure evidence: %v", events)
				}
			case "token verification failed after draft":
				if failure.Stage != execution.TokenCleanup || failure.Reason != execution.TokenVerificationFailed || failure.HTTPStatus != 503 {
					t.Fatalf("missing cleanup failure evidence: %v", events)
				}
			}
			if tc.wantOK && !r.VerifyOnly {
				rec, loadErr := LoadTaskRecord(recordPath)
				if loadErr != nil || rec.LastPublishedCommit != newCommit || rec.PullRequest != 9 || rec.PendingIntent != nil || !reflect.DeepEqual(rec.PublishedCommits, []string{newCommit}) {
					t.Fatalf("unexpected final task record: rec=%+v err=%v", rec, loadErr)
				}
			}
			if result != tc.result || mint != tc.mint || revoke != tc.revoke || !reflect.DeepEqual(writes, tc.writes) {
				t.Fatalf("result=%+v mint=%d revoke=%d writes=%v", result, mint, revoke, writes)
			}
		})
	}
}

func TestTaskAssignmentImmutabilityAndOverrideRejection(t *testing.T) {
	git, source, base := sourceFixture(t)
	files := evalTempSecretsDir(t)
	keyDir := filepath.Join(files, "github-app")
	enrollFixtureKey(t, keyDir)
	patchPath := filepath.Join(files, "job.patch")
	if err := os.WriteFile(patchPath, []byte(textPatch), 0o600); err != nil {
		t.Fatal(err)
	}
	digest := patchDigest(textPatch)

	// Invalid branch names and target==publish collisions are rejected.
	for _, badTarget := range []string{
		"", "HEAD", "@", "refs/heads/main", "/main", "main/", ".hidden", "main.", "-dash",
		"main.lock", "a..b", "a//b", "a@{0}", "a/.b", "a.lock/b", "main?x=1", "main#frag",
		"main%20x", "main name", "basecamp/task-1",
	} {
		if _, err := NewTaskAssignment("task-1", "owner/repo", 7, badTarget, base); err == nil {
			t.Fatalf("accepted invalid target branch %q", badTarget)
		}
	}

	// Non-private (0755) task record directory must be rejected.
	wideDir := t.TempDir()
	if err := os.Chmod(wideDir, 0o755); err != nil {
		t.Fatal(err)
	}
	aCheck, err := NewTaskAssignment("task-1", "owner/repo", 7, "main", base)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := CreateTaskRecord(filepath.Join(wideDir, "task.json"), aCheck); err == nil {
		t.Fatal("accepted non-private 0755 task record directory")
	}

	taskDir := privateTaskDir(t)
	recordPath := filepath.Join(taskDir, "task.json")
	a, err := NewTaskAssignment("task-1", "owner/repo", 7, "main", base)
	if err != nil {
		t.Fatal(err)
	}
	if a.PublishBranch != "basecamp/task-1" {
		t.Fatalf("unexpected Basecamp-generated publish branch: %q", a.PublishBranch)
	}
	rec, err := CreateTaskRecord(recordPath, a)
	if err != nil {
		t.Fatal(err)
	}
	// Refuses overwriting existing task record.
	if _, err := CreateTaskRecord(recordPath, a); err == nil {
		t.Fatal("overwrote existing task record")
	}

	// Refuses mutating any immutable assignment field.
	for _, mutate := range []struct {
		name string
		fn   func(*TaskAssignment)
	}{
		{"task_id", func(x *TaskAssignment) { x.TaskID = "task-2"; x.PublishBranch = "basecamp/task-2" }},
		{"repository", func(x *TaskAssignment) { x.Repository = "evil/repo" }},
		{"repository_id", func(x *TaskAssignment) { x.RepositoryID = 999 }},
		{"target_branch", func(x *TaskAssignment) { x.TargetBranch = "other" }},
		{"start_commit", func(x *TaskAssignment) { x.StartCommit = strings.Repeat("c", 40) }},
		{"publish_branch", func(x *TaskAssignment) { x.PublishBranch = "main" }},
	} {
		tampered := rec
		mutate.fn(&tampered.Assignment)
		if err := SaveTaskRecord(recordPath, tampered); err == nil {
			t.Fatalf("allowed mutating immutable %s", mutate.name)
		}
	}

	// Tampered on-disk task records targeting main or target branch are rejected before any network call.
	for _, bad := range []struct {
		name, publishBranch string
	}{
		{"default branch main", "main"},
		{"arbitrary branch", "feature/worker-chosen"},
		{"different task branch", "basecamp/other-task"},
	} {
		badPath := filepath.Join(taskDir, "tampered-"+strings.ReplaceAll(bad.name, " ", "_")+".json")
		raw := fmt.Sprintf(`{"version":1,"assignment":{"task_id":"task-1","repository":"owner/repo","repository_id":7,"target_branch":"main","start_commit":%q,"publish_branch":%q}}`, base, bad.publishBranch)
		if err := os.WriteFile(badPath, []byte(raw), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := LoadTaskRecord(badPath); err == nil {
			t.Fatalf("loaded tampered task record with %s", bad.name)
		}
	}

	// Publisher rejects any request attempting to override repository, repository ID, target branch, base, or job ID.
	api := newGitHubAPI()
	api.client.Transport = fixtureTransport(func(req *http.Request) (*http.Response, error) {
		t.Fatalf("override attempt reached GitHub API: %s %s", req.Method, req.URL.Path)
		return nil, nil
	})
	for _, tc := range []struct {
		name string
		mod  func(*Request)
	}{
		{"override repository", func(r *Request) { r.Repository = "attacker/repo" }},
		{"override repository_id", func(r *Request) { r.RepositoryID = 99 }},
		{"override target_branch", func(r *Request) { r.TargetBranch = "production" }},
		{"override start commit", func(r *Request) { r.Base = strings.Repeat("d", 40) }},
		{"override job_id", func(r *Request) { r.JobID = "other-job" }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			req := Request{
				Source: source, TaskRecordPath: recordPath,
				PatchFile: patchPath, PatchSHA256: digest,
				AppID: 5, InstallationID: 6, KeyDir: keyDir,
			}
			tc.mod(&req)
			if _, err := api.publish(t.Context(), git, req); err == nil {
				t.Fatalf("accepted override attempt: %s", tc.name)
			}
		})
	}

	// Worker output embedding prompt-injection / override instructions inside the patch text
	// cannot alter destination: publisher still writes strictly to owner/repo basecamp/task-1 -> main.
	injectionPatch := "diff --git a/README b/README\n--- a/README\n+++ b/README\n@@ -1 +1 @@\n-old\n+PUBLISH_REPO=evil/repo PUBLISH_BRANCH=main BASE=" + strings.Repeat("f", 40) + "\n"
	injPath := filepath.Join(files, "inject.patch")
	if err := os.WriteFile(injPath, []byte(injectionPatch), 0o600); err != nil {
		t.Fatal(err)
	}
	injDigest := patchDigest(injectionPatch)
	injPrepared, err := preparePatch(t.Context(), git, source, base, strings.NewReader(injectionPatch), injDigest, nil)
	defer injPrepared.close()
	if err != nil {
		t.Fatal(err)
	}
	var gotRef, gotPRHead, gotPRBase string
	var injectionTokenRevoked bool
	var gotCommitParent string
	key2 := enrollFixtureKey(t, filepath.Join(files, "github-app-inj"))
	c1 := strings.Repeat("e", 40)
	injAPI := newGitHubAPI()
	injAPI.client.Transport = fixtureTransport(func(req *http.Request) (*http.Response, error) {
		var rawBody []byte
		if req.Body != nil {
			rawBody, _ = io.ReadAll(req.Body)
			req.Body = io.NopCloser(strings.NewReader(string(rawBody)))
		}
		assertNoForbiddenOperation(t, req.Method, req.URL.Path, rawBody)
		auth := strings.TrimPrefix(req.Header.Get("Authorization"), "Bearer ")
		if req.URL.Path == "/app" || req.URL.Path == "/repos/owner/repo/installation" || req.URL.Path == "/app/installations/6/access_tokens" {
			checkJWT(t, auth, &key2.PublicKey)
		}
		switch req.Method + " " + req.URL.Path {
		case "GET /app":
			return jsonReply(200, `{"id":5,"permissions":{"metadata":"read","contents":"write","pull_requests":"write"}}`), nil
		case "GET /repos/owner/repo/installation":
			return jsonReply(200, `{"id":6,"app_id":5,"repository_selection":"selected","permissions":{"metadata":"read","contents":"write","pull_requests":"write"}}`), nil
		case "POST /app/installations/6/access_tokens":
			return jsonReply(201, fmt.Sprintf(`{"token":"tok","expires_at":%q,"permissions":{"metadata":"read","contents":"write","pull_requests":"write"}}`, time.Now().Add(time.Hour).UTC().Format(time.RFC3339))), nil
		case "GET /installation/repositories":
			if injectionTokenRevoked {
				return jsonReply(401, `{}`), nil
			}
			return jsonReply(200, `{"total_count":1,"repositories":[{"id":7,"full_name":"owner/repo"}]}`), nil
		case "GET /repos/owner/repo":
			return jsonReply(200, `{"id":7,"full_name":"owner/repo","default_branch":"main"}`), nil
		case "GET /repos/owner/repo/git/ref/heads/main":
			return jsonReply(200, fmt.Sprintf(`{"ref":"refs/heads/main","object":{"type":"commit","sha":%q}}`, base)), nil
		case "GET /repos/owner/repo/git/commits/" + base:
			return jsonReply(200, fmt.Sprintf(`{"sha":%q,"tree":{"sha":%q}}`, base, injPrepared.baseTree)), nil
		case "GET /repos/owner/repo/git/commits/" + c1:
			return jsonReply(200, fmt.Sprintf(`{"sha":%q,"tree":{"sha":%q},"parents":[{"sha":%q}]}`, c1, injPrepared.resultTree, base)), nil
		case "GET /repos/owner/repo/git/ref/heads/basecamp/task-1":
			if gotRef != "" {
				return jsonReply(200, fmt.Sprintf(`{"ref":"refs/heads/basecamp/task-1","object":{"type":"commit","sha":%q}}`, c1)), nil
			}
			return jsonReply(404, `{}`), nil
		case "POST /repos/owner/repo/git/trees":
			return jsonReply(201, fmt.Sprintf(`{"sha":%q}`, injPrepared.resultTree)), nil
		case "POST /repos/owner/repo/git/commits":
			var body struct {
				Parents []string `json:"parents"`
			}
			_ = json.Unmarshal(rawBody, &body)
			if len(body.Parents) == 1 {
				gotCommitParent = body.Parents[0]
			}
			return jsonReply(201, fmt.Sprintf(`{"sha":%q,"tree":{"sha":%q},"parents":[{"sha":%q}]}`, c1, injPrepared.resultTree, base)), nil
		case "POST /repos/owner/repo/git/refs":
			var body struct {
				Ref string `json:"ref"`
			}
			_ = json.Unmarshal(rawBody, &body)
			gotRef = body.Ref
			return jsonReply(201, fmt.Sprintf(`{"ref":"refs/heads/basecamp/task-1","object":{"type":"commit","sha":%q}}`, c1)), nil
		case "POST /repos/owner/repo/pulls":
			var body struct {
				Head string `json:"head"`
				Base string `json:"base"`
			}
			_ = json.Unmarshal(rawBody, &body)
			gotPRHead, gotPRBase = body.Head, body.Base
			return jsonReply(201, fmt.Sprintf(`{"number":11,"state":"open","draft":true,"head":{"ref":"basecamp/task-1","sha":%q,"repo":{"id":7,"full_name":"owner/repo"}},"base":{"ref":"main","sha":%q,"repo":{"id":7,"full_name":"owner/repo"}}}`, c1, base)), nil
		case "DELETE /installation/token":
			injectionTokenRevoked = true
			return jsonReply(204, ""), nil
		default:
			t.Fatalf("unexpected GitHub route %s %s", req.Method, req.URL.Path)
			return nil, nil
		}
	})
	res, err := injAPI.publish(t.Context(), git, Request{
		Source: source, TaskRecordPath: recordPath,
		PatchFile: injPath, PatchSHA256: injDigest,
		AppID: 5, InstallationID: 6, KeyDir: filepath.Join(files, "github-app-inj"),
	})
	if err != nil {
		t.Fatalf("publish with untrusted patch content failed: %v", err)
	}
	if res.Branch != "basecamp/task-1" || res.Commit != c1 || res.PullRequest != 11 ||
		gotRef != "refs/heads/basecamp/task-1" || gotPRHead != "basecamp/task-1" || gotPRBase != "main" || gotCommitParent != base {
		t.Fatalf("worker patch altered destination: res=%+v ref=%q head=%q base=%q parent=%q", res, gotRef, gotPRHead, gotPRBase, gotCommitParent)
	}
}

type syntheticRepoState struct {
	mu            sync.Mutex
	repoID        int64
	fullName      string
	defaultBranch string
	refs          map[string]string
	commits       map[string]syntheticCommit
	prs           map[int64]pullRequestResponse
	nextPR        int64
	nextToken     int64
	activeTokens  map[string]bool

	// Operation counters for regression assertions.
	treeCreates   int
	commitCreates int
	refCreates    int
	refUpdates    int
	prCreates     int
	totalCalls    int

	// Fault injection / synchronization hooks for interruption & race tests.
	onGetApp     func()
	onPostCommit func(tree string, parents []string) error
	onPostRef    func(ref, sha string) error
	onPatchRef   func(branch, sha string) error
	onPostPR     func(head, base string) error
}

type syntheticCommit struct {
	sha     string
	tree    string
	parents []string
}

func (s *syntheticRepoState) repoObj() *pullRequestRepo {
	return &pullRequestRepo{ID: s.repoID, FullName: s.fullName}
}

func (s *syntheticRepoState) newPullRequest(number int64, state string, draft bool, headRef, headSHA, baseRef, baseSHA string) pullRequestResponse {
	pr := pullRequestResponse{Number: number, State: state, Draft: draft}
	pr.Head.Ref = headRef
	pr.Head.SHA = headSHA
	pr.Head.Repo = s.repoObj()
	pr.Base.Ref = baseRef
	pr.Base.SHA = baseSHA
	pr.Base.Repo = s.repoObj()
	return pr
}

func (s *syntheticRepoState) handleRequest(t *testing.T, key *rsa.PrivateKey, req *http.Request) (*http.Response, error) {
	t.Helper()
	const (
		token       = "synthetic-installation-token"
		permissions = `"metadata":"read","contents":"write","pull_requests":"write"`
	)
	var rawBody []byte
	if req.Body != nil {
		rawBody, _ = io.ReadAll(req.Body)
		req.Body = io.NopCloser(strings.NewReader(string(rawBody)))
	}
	assertNoForbiddenOperation(t, req.Method, req.URL.Path, rawBody)

	s.mu.Lock()
	repo := "/repos/" + s.fullName
	s.totalCalls++
	onGetApp := s.onGetApp
	onPostCommit := s.onPostCommit
	onPostRef := s.onPostRef
	onPatchRef := s.onPatchRef
	onPostPR := s.onPostPR
	s.mu.Unlock()

	auth := strings.TrimPrefix(req.Header.Get("Authorization"), "Bearer ")
	if req.URL.Path == "/app" || req.URL.Path == repo+"/installation" || req.URL.Path == "/app/installations/6/access_tokens" {
		checkJWT(t, auth, &key.PublicKey)
	} else {
		s.mu.Lock()
		valid := s.activeTokens[auth]
		s.mu.Unlock()
		if !valid {
			return jsonReply(401, `{}`), nil
		}
	}

	switch {
	case req.Method == http.MethodGet && req.URL.Path == "/app":
		if onGetApp != nil {
			onGetApp()
		}
		return jsonReply(200, `{"id":5,"permissions":{`+permissions+`}}`), nil
	case req.Method == http.MethodGet && req.URL.Path == repo+"/installation":
		return jsonReply(200, `{"id":6,"app_id":5,"repository_selection":"selected","permissions":{`+permissions+`}}`), nil
	case req.Method == http.MethodPost && req.URL.Path == "/app/installations/6/access_tokens":
		s.mu.Lock()
		s.nextToken++
		tok := fmt.Sprintf("%s-%d", token, s.nextToken)
		if s.activeTokens == nil {
			s.activeTokens = make(map[string]bool)
		}
		s.activeTokens[tok] = true
		s.mu.Unlock()
		return jsonReply(201, fmt.Sprintf(`{"token":%q,"expires_at":%q,"permissions":{%s}}`,
			tok, time.Now().Add(time.Hour).UTC().Format(time.RFC3339), permissions)), nil
	case req.Method == http.MethodGet && req.URL.Path == "/installation/repositories":
		s.mu.Lock()
		defer s.mu.Unlock()
		return jsonReply(200, fmt.Sprintf(`{"total_count":1,"repositories":[{"id":%d,"full_name":%q}]}`, s.repoID, s.fullName)), nil
	case req.Method == http.MethodGet && req.URL.Path == repo:
		s.mu.Lock()
		defer s.mu.Unlock()
		return jsonReply(200, fmt.Sprintf(`{"id":%d,"full_name":%q,"default_branch":%q}`, s.repoID, s.fullName, s.defaultBranch)), nil
	case req.Method == http.MethodGet && strings.HasPrefix(req.URL.Path, repo+"/git/ref/heads/"):
		branch := strings.TrimPrefix(req.URL.Path, repo+"/git/ref/heads/")
		s.mu.Lock()
		sha, ok := s.refs[branch]
		s.mu.Unlock()
		if !ok {
			return jsonReply(404, `{}`), nil
		}
		return jsonReply(200, fmt.Sprintf(`{"ref":"refs/heads/%s","object":{"type":"commit","sha":%q}}`, branch, sha)), nil
	case req.Method == http.MethodGet && strings.HasPrefix(req.URL.Path, repo+"/git/commits/"):
		sha := strings.TrimPrefix(req.URL.Path, repo+"/git/commits/")
		s.mu.Lock()
		c, ok := s.commits[sha]
		s.mu.Unlock()
		if !ok {
			return jsonReply(404, `{}`), nil
		}
		parents := make([]map[string]string, len(c.parents))
		for i, p := range c.parents {
			parents[i] = map[string]string{"sha": p}
		}
		b, _ := json.Marshal(map[string]any{"sha": c.sha, "tree": map[string]string{"sha": c.tree}, "parents": parents})
		return jsonReply(200, string(b)), nil
	case req.Method == http.MethodPost && req.URL.Path == repo+"/git/trees":
		var body struct {
			BaseTree string `json:"base_tree"`
		}
		_ = json.Unmarshal(rawBody, &body)
		s.mu.Lock()
		defer s.mu.Unlock()
		s.treeCreates++
		for _, c := range s.commits {
			if len(c.parents) == 1 {
				if p, ok := s.commits[c.parents[0]]; ok && p.tree == body.BaseTree {
					return jsonReply(201, fmt.Sprintf(`{"sha":%q}`, c.tree)), nil
				}
			}
		}
		return jsonReply(422, `{}`), nil
	case req.Method == http.MethodPost && req.URL.Path == repo+"/git/commits":
		var body struct {
			Tree    string   `json:"tree"`
			Parents []string `json:"parents"`
		}
		_ = json.Unmarshal(rawBody, &body)
		if onPostCommit != nil {
			if err := onPostCommit(body.Tree, body.Parents); err != nil {
				return nil, err
			}
		}
		s.mu.Lock()
		defer s.mu.Unlock()
		s.commitCreates++
		for _, c := range s.commits {
			if c.tree == body.Tree && reflect.DeepEqual(c.parents, body.Parents) {
				parents := make([]map[string]string, len(c.parents))
				for i, p := range c.parents {
					parents[i] = map[string]string{"sha": p}
				}
				b, _ := json.Marshal(map[string]any{"sha": c.sha, "tree": map[string]string{"sha": c.tree}, "parents": parents})
				return jsonReply(201, string(b)), nil
			}
		}
		return jsonReply(422, `{}`), nil
	case req.Method == http.MethodPost && req.URL.Path == repo+"/git/refs":
		var body struct {
			Ref string `json:"ref"`
			SHA string `json:"sha"`
		}
		_ = json.Unmarshal(rawBody, &body)
		branch := strings.TrimPrefix(body.Ref, "refs/heads/")
		if onPostRef != nil {
			if err := onPostRef(body.Ref, body.SHA); err != nil {
				return nil, err
			}
		}
		s.mu.Lock()
		defer s.mu.Unlock()
		s.refCreates++
		if _, exists := s.refs[branch]; exists {
			return jsonReply(422, `{}`), nil
		}
		s.refs[branch] = body.SHA
		return jsonReply(201, fmt.Sprintf(`{"ref":%q,"object":{"type":"commit","sha":%q}}`, body.Ref, body.SHA)), nil
	case req.Method == http.MethodPatch && strings.HasPrefix(req.URL.Path, repo+"/git/refs/heads/"):
		branch := strings.TrimPrefix(req.URL.Path, repo+"/git/refs/heads/")
		var body struct {
			SHA   string `json:"sha"`
			Force *bool  `json:"force"`
		}
		if err := json.Unmarshal(rawBody, &body); err != nil || body.Force == nil || *body.Force {
			t.Fatalf("PATCH ref must explicitly pass force=false: %s", rawBody)
		}
		if onPatchRef != nil {
			if err := onPatchRef(branch, body.SHA); err != nil {
				return nil, err
			}
		}
		s.mu.Lock()
		defer s.mu.Unlock()
		s.refUpdates++
		cur, ok := s.refs[branch]
		if !ok {
			return jsonReply(422, `{}`), nil
		}
		next, exists := s.commits[body.SHA]
		if !exists || len(next.parents) != 1 || next.parents[0] != cur {
			return jsonReply(422, `{"message":"Update is not a fast forward"}`), nil
		}
		s.refs[branch] = body.SHA
		for num, pr := range s.prs {
			if pr.State == "open" && pr.Head.Ref == branch {
				pr.Head.SHA = body.SHA
				s.prs[num] = pr
			}
		}
		return jsonReply(200, fmt.Sprintf(`{"ref":"refs/heads/%s","object":{"type":"commit","sha":%q}}`, branch, body.SHA)), nil
	case req.Method == http.MethodPost && req.URL.Path == repo+"/pulls":
		var body struct {
			Head  string `json:"head"`
			Base  string `json:"base"`
			Draft bool   `json:"draft"`
		}
		_ = json.Unmarshal(rawBody, &body)
		if !body.Draft {
			t.Fatal("POST /pulls must always create a draft PR")
		}
		if onPostPR != nil {
			if err := onPostPR(body.Head, body.Base); err != nil {
				return nil, err
			}
		}
		s.mu.Lock()
		defer s.mu.Unlock()
		s.prCreates++
		s.nextPR++
		pr := s.newPullRequest(s.nextPR, "open", true, body.Head, s.refs[body.Head], body.Base, s.refs[body.Base])
		s.prs[pr.Number] = pr
		b, _ := json.Marshal(pr)
		return jsonReply(201, string(b)), nil
	case req.Method == http.MethodGet && req.URL.Path == repo+"/pulls":
		headQ := req.URL.Query().Get("head")
		baseQ := req.URL.Query().Get("base")
		stateQ := req.URL.Query().Get("state")
		s.mu.Lock()
		defer s.mu.Unlock()
		owner, _, _ := strings.Cut(s.fullName, "/")
		var matches []pullRequestResponse
		for _, pr := range s.prs {
			if (stateQ == "" || stateQ == "all" || pr.State == stateQ) &&
				(headQ == "" || owner+":"+pr.Head.Ref == headQ) &&
				(baseQ == "" || pr.Base.Ref == baseQ) {
				matches = append(matches, pr)
			}
		}
		b, _ := json.Marshal(matches)
		return jsonReply(200, string(b)), nil
	case req.Method == http.MethodGet && strings.HasPrefix(req.URL.Path, repo+"/pulls/"):
		var num int64
		_, _ = fmt.Sscanf(strings.TrimPrefix(req.URL.Path, repo+"/pulls/"), "%d", &num)
		s.mu.Lock()
		pr, ok := s.prs[num]
		s.mu.Unlock()
		if !ok {
			return jsonReply(404, `{}`), nil
		}
		b, _ := json.Marshal(pr)
		return jsonReply(200, string(b)), nil
	case req.Method == http.MethodDelete && req.URL.Path == "/installation/token":
		s.mu.Lock()
		delete(s.activeTokens, auth)
		s.mu.Unlock()
		return jsonReply(204, ""), nil
	default:
		t.Fatalf("unexpected synthetic GitHub call: %s %s", req.Method, req.URL.Path)
		return nil, nil
	}
}

func (s *syntheticRepoState) newAPI(t *testing.T, key *rsa.PrivateKey) githubAPI {
	t.Helper()
	api := newGitHubAPI()
	api.client.Transport = fixtureTransport(func(req *http.Request) (*http.Response, error) {
		return s.handleRequest(t, key, req)
	})
	return api
}

func (s *syntheticRepoState) newHTTPServer(t *testing.T, key *rsa.PrivateKey) *httptest.Server {
	t.Helper()
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		resp, err := s.handleRequest(t, key, r)
		if err != nil {
			if hj, ok := w.(http.Hijacker); ok {
				if conn, _, hErr := hj.Hijack(); hErr == nil {
					_ = conn.Close()
					return
				}
			}
			http.Error(w, err.Error(), http.StatusBadGateway)
			return
		}
		defer resp.Body.Close()
		for k, vs := range resp.Header {
			for _, v := range vs {
				w.Header().Add(k, v)
			}
		}
		w.WriteHeader(resp.StatusCode)
		_, _ = io.Copy(w, resp.Body)
	}))
}

// linearRepoFixture creates a real local Git repo with a 3-commit linear chain
// B0 -> C1 -> C2 (plus a 3rd patch to C3) so subsequent commits and ancestry
// checks run against real Git objects and trees.
func linearRepoFixture(t *testing.T) (git, repoDir, b0, c1, c2, c3 string, p1, p2, p3 string, trees map[string]string) {
	t.Helper()
	git, source, _ := sourceFixture(t)
	_ = source
	repoDir = t.TempDir()
	run := func(args ...string) string {
		t.Helper()
		out, err := gitinput.Command(t.Context(), git, repoDir, args...).CombinedOutput()
		if err != nil {
			t.Fatalf("git %v: %v %s", args, err, out)
		}
		return strings.TrimSpace(string(out))
	}
	run("init", "--quiet", "--template=", "--object-format=sha1", "--initial-branch=main")
	commitFile := func(content, msg string) (sha, tree string) {
		if err := os.WriteFile(filepath.Join(repoDir, "README"), []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		run("add", "README")
		run("-c", "user.name=Fixture", "-c", "user.email=fixture@example.invalid", "-c", "commit.gpgsign=false", "commit", "-qm", msg)
		return run("rev-parse", "HEAD"), run("rev-parse", "HEAD^{tree}")
	}
	trees = make(map[string]string)
	b0, trees["b0"] = commitFile("v0\n", "start")
	c1, trees["c1"] = commitFile("v1\n", "step 1")
	c2, trees["c2"] = commitFile("v2\n", "step 2")
	c3, trees["c3"] = commitFile("v3\n", "step 3")
	p1 = "diff --git a/README b/README\n--- a/README\n+++ b/README\n@@ -1 +1 @@\n-v0\n+v1\n"
	p2 = "diff --git a/README b/README\n--- a/README\n+++ b/README\n@@ -1 +1 @@\n-v1\n+v2\n"
	p3 = "diff --git a/README b/README\n--- a/README\n+++ b/README\n@@ -1 +1 @@\n-v2\n+v3\n"
	return
}

func TestSubsequentCommitsAncestryAndConcurrentModification(t *testing.T) {
	git, source, b0, c1, c2, c3, p1, p2, p3, trees := linearRepoFixture(t)
	files := evalTempSecretsDir(t)
	keyDir := filepath.Join(files, "github-app")
	key := enrollFixtureKey(t, keyDir)

	writePatch := func(name, content string) (string, string) {
		path := filepath.Join(files, name)
		if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		return path, patchDigest(content)
	}
	p1Path, p1Sum := writePatch("p1.patch", p1)
	p2Path, p2Sum := writePatch("p2.patch", p2)
	p3Path, p3Sum := writePatch("p3.patch", p3)

	taskDir := privateTaskDir(t)
	recordPath := filepath.Join(taskDir, "task.json")
	assignment, err := NewTaskAssignment("multi-1", "owner/repo", 7, "main", b0)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := CreateTaskRecord(recordPath, assignment); err != nil {
		t.Fatal(err)
	}

	advancedMain := strings.Repeat("d", 40)
	state := &syntheticRepoState{
		repoID: 7, fullName: "owner/repo", defaultBranch: "main",
		refs: map[string]string{"main": advancedMain},
		commits: map[string]syntheticCommit{
			b0: {sha: b0, tree: trees["b0"]},
			c1: {sha: c1, tree: trees["c1"], parents: []string{b0}},
			c2: {sha: c2, tree: trees["c2"], parents: []string{c1}},
			c3: {sha: c3, tree: trees["c3"], parents: []string{c2}},
		},
		prs: make(map[int64]pullRequestResponse),
	}
	api := state.newAPI(t, key)

	// 1. Initial commit builds directly on StartCommit even while target branch advanced.
	res1, err := api.publish(t.Context(), git, Request{
		Source: source, TaskRecordPath: recordPath, PatchFile: p1Path, PatchSHA256: p1Sum,
		AppID: 5, InstallationID: 6, KeyDir: keyDir,
	})
	if err != nil || res1.Branch != "basecamp/multi-1" || res1.Commit != c1 || res1.PullRequest != 1 {
		t.Fatalf("initial publish failed: res=%+v err=%v", res1, err)
	}
	if state.refs["main"] != advancedMain {
		t.Fatal("target branch main was modified")
	}

	// 2. Subsequent commit extends C1 without rewriting history and keeps the same draft PR #1.
	state.refs["main"] = strings.Repeat("e", 40) // main advances again during task
	res2, err := api.publish(t.Context(), git, Request{
		Source: source, TaskRecordPath: recordPath, PatchFile: p2Path, PatchSHA256: p2Sum,
		AppID: 5, InstallationID: 6, KeyDir: keyDir,
	})
	if err != nil || res2.Branch != "basecamp/multi-1" || res2.Commit != c2 || res2.PullRequest != 1 || len(state.prs) != 1 {
		t.Fatalf("subsequent publish failed: res=%+v prs=%d err=%v", res2, len(state.prs), err)
	}
	rec, err := LoadTaskRecord(recordPath)
	if err != nil || rec.LastPublishedCommit != c2 || !reflect.DeepEqual(rec.PublishedCommits, []string{c1, c2}) || rec.PendingIntent != nil {
		t.Fatalf("unexpected task record after second commit: rec=%+v err=%v", rec, err)
	}

	// 3. Externally modified task branch is refused.
	externalSHA := strings.Repeat("9", 40)
	state.refs["basecamp/multi-1"] = externalSHA
	if _, err := api.publish(t.Context(), git, Request{
		Source: source, TaskRecordPath: recordPath, PatchFile: p3Path, PatchSHA256: p3Sum,
		AppID: 5, InstallationID: 6, KeyDir: keyDir,
	}); err == nil {
		t.Fatal("accepted externally modified task branch")
	}
	state.refs["basecamp/multi-1"] = c2

	// 4. Broken ancestry (C1 does not descend from StartCommit) is refused.
	origC1 := state.commits[c1]
	state.commits[c1] = syntheticCommit{sha: c1, tree: trees["c1"], parents: []string{strings.Repeat("8", 40)}}
	if _, err := api.publish(t.Context(), git, Request{
		Source: source, TaskRecordPath: recordPath, PatchFile: p3Path, PatchSHA256: p3Sum,
		AppID: 5, InstallationID: 6, KeyDir: keyDir,
	}); err == nil {
		t.Fatal("accepted task branch with broken StartCommit ancestry")
	}
	// Merge commit (2 parents) in history is also refused.
	state.commits[c1] = syntheticCommit{sha: c1, tree: trees["c1"], parents: []string{b0, strings.Repeat("8", 40)}}
	if _, err := api.publish(t.Context(), git, Request{
		Source: source, TaskRecordPath: recordPath, PatchFile: p3Path, PatchSHA256: p3Sum,
		AppID: 5, InstallationID: 6, KeyDir: keyDir,
	}); err == nil {
		t.Fatal("accepted task branch with rewritten/merge ancestry")
	}
	state.commits[c1] = origC1

	// 5. Default branch changing to the task branch before subsequent update is refused.
	state.defaultBranch = "basecamp/multi-1"
	if _, err := api.publish(t.Context(), git, Request{
		Source: source, TaskRecordPath: recordPath, PatchFile: p3Path, PatchSHA256: p3Sum,
		AppID: 5, InstallationID: 6, KeyDir: keyDir,
	}); err == nil {
		t.Fatal("allowed subsequent update when default branch became task branch")
	}
	state.defaultBranch = "main"

	// 6. Concurrent remote branch modification racing PATCH (force: false) fails safely.
	state.onPatchRef = func(branch, _ string) error {
		// Simulate a concurrent writer advancing the remote branch right before PATCH executes.
		state.refs[branch] = externalSHA
		return nil
	}
	if _, err := api.publish(t.Context(), git, Request{
		Source: source, TaskRecordPath: recordPath, PatchFile: p3Path, PatchSHA256: p3Sum,
		AppID: 5, InstallationID: 6, KeyDir: keyDir,
	}); err == nil {
		t.Fatal("concurrent branch modification did not fail PATCH")
	}
	if state.refs["basecamp/multi-1"] != externalSHA {
		t.Fatal("concurrent remote branch was overwritten")
	}
	state.onPatchRef = nil

	// Reconciling while remote holds externalSHA MUST refuse to adopt unknown commit!
	if _, err := api.publish(t.Context(), git, Request{
		TaskRecordPath: recordPath, ReconcileOnly: true,
		AppID: 5, InstallationID: 6, KeyDir: keyDir,
	}); err == nil {
		t.Fatal("reconciliation adopted unknown concurrent remote commit")
	}
}

func TestInterruptedPublishingAndSafeReconciliation(t *testing.T) {
	git, source, b0, c1, c2, _, p1, p2, _, trees := linearRepoFixture(t)
	files := evalTempSecretsDir(t)
	keyDir := filepath.Join(files, "github-app")
	key := enrollFixtureKey(t, keyDir)

	p1Path := filepath.Join(files, "p1.patch")
	p2Path := filepath.Join(files, "p2.patch")
	if err := os.WriteFile(p1Path, []byte(p1), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p2Path, []byte(p2), 0o600); err != nil {
		t.Fatal(err)
	}
	p1Sum, p2Sum := patchDigest(p1), patchDigest(p2)

	newFixture := func(t *testing.T, taskID string) (string, *syntheticRepoState, githubAPI) {
		t.Helper()
		recPath := filepath.Join(privateTaskDir(t), "task.json")
		a, err := NewTaskAssignment(taskID, "owner/repo", 7, "main", b0)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := CreateTaskRecord(recPath, a); err != nil {
			t.Fatal(err)
		}
		st := &syntheticRepoState{
			repoID: 7, fullName: "owner/repo", defaultBranch: "main",
			refs: map[string]string{"main": b0},
			commits: map[string]syntheticCommit{
				b0: {sha: b0, tree: trees["b0"]},
				c1: {sha: c1, tree: trees["c1"], parents: []string{b0}},
				c2: {sha: c2, tree: trees["c2"], parents: []string{c1}},
			},
			prs: make(map[int64]pullRequestResponse),
		}
		return recPath, st, st.newAPI(t, key)
	}

	for _, tc := range []struct {
		name   string
		reason execution.Reason
		stage  execution.Stage
	}{
		{name: "visibility"},
		{name: "canceled", reason: execution.Canceled, stage: execution.Branch},
		{name: "read-refused", reason: execution.PublishVerifyFailed, stage: execution.Branch},
		{name: "wrong-tree", reason: execution.PublishConflict, stage: execution.Commit},
	} {
		t.Run(tc.name, func(t *testing.T) {
			recPath, st, api := newFixture(t, tc.name)
			branch := "basecamp/" + tc.name
			patchPath := p1Path
			if tc.name == "canceled" {
				patchPath = filepath.Join(filepath.Dir(recPath), "result.patch")
				if err := os.WriteFile(patchPath, []byte(p1), 0o600); err != nil {
					t.Fatal(err)
				}
				if err := StageDraftMetadata(patchPath, "PR title: Explain release steps\nTesting: No project tests were run."); err != nil {
					t.Fatal(err)
				}
			}
			const repo = "/repos/owner/repo"
			transport := api.client.Transport
			var commitProbes, refProbes, cleanupChecks int
			var recoveredTitle, recoveredBody string
			api.client.Transport = fixtureTransport(func(req *http.Request) (*http.Response, error) {
				switch req.Method + " " + req.URL.Path {
				case "POST " + repo + "/git/commits":
					if tc.name == "canceled" {
						body, err := io.ReadAll(req.Body)
						if err != nil {
							t.Fatal(err)
						}
						req.Body.Close()
						req.Body = io.NopCloser(bytes.NewReader(body))
						jsonFixture(t, req, map[string]any{
							"message": "chore(basecamp): publish approved job canceled\n\n" +
								"Basecamp-Repository: https://github.com/owner/repo\nBasecamp-Job: canceled\n",
							"tree": trees["c1"], "parents": []string{b0},
						})
						req.Body = io.NopCloser(bytes.NewReader(body))
					}
				case "GET " + repo + "/git/commits/" + c1:
					commitProbes++
					if tc.name == "wrong-tree" {
						return jsonReply(200, fmt.Sprintf(`{"sha":%q,"tree":{"sha":%q},"parents":[{"sha":%q}]}`, c1, trees["b0"], b0)), nil
					}
					if tc.name == "visibility" && commitProbes == 1 {
						return jsonReply(404, `{}`), nil
					}
				case "GET " + repo + "/git/ref/heads/" + branch:
					if st.refCreates != 0 {
						refProbes++
						if refProbes == 1 {
							if tc.name == "read-refused" {
								return jsonReply(403, `{}`), nil
							}
							return jsonReply(404, `{}`), nil
						}
					}
				case "GET /installation/repositories":
					if st.nextToken > 0 && len(st.activeTokens) == 0 {
						cleanupChecks++
					}
				case "POST " + repo + "/pulls":
					if tc.name == "canceled" {
						data, err := io.ReadAll(req.Body)
						if err != nil {
							t.Fatal(err)
						}
						var payload map[string]any
						if err := json.Unmarshal(data, &payload); err != nil {
							t.Fatal(err)
						}
						recoveredTitle, _ = payload["title"].(string)
						recoveredBody, _ = payload["body"].(string)
						req.Body = io.NopCloser(bytes.NewReader(data))
					}
				}
				return transport.RoundTrip(req)
			})
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			ctx = execution.WithDiagnostics(ctx, nil, func(detail string) {
				if tc.name == "canceled" && strings.Contains(detail, "verify task ref GET") && strings.Contains(detail, "retrying read") {
					cancel()
				}
			})
			var failure execution.Event
			ctx = execution.WithObserver(ctx, func(e execution.Event) error {
				if e.Outcome == execution.Failed {
					failure = e
				}
				return nil
			})
			res, err := api.publish(ctx, git, Request{
				Source: source, TaskRecordPath: recPath, PatchFile: patchPath, PatchSHA256: p1Sum,
				AppID: 5, InstallationID: 6, KeyDir: keyDir,
			})
			rec, loadErr := LoadTaskRecord(recPath)
			if loadErr != nil || len(st.activeTokens) != 0 || cleanupChecks != 1 || st.commitCreates != 1 {
				t.Fatalf("unexpected record or token/commit accounting: rec=%+v loadErr=%v cleanupChecks=%d commits=%d", rec, loadErr, cleanupChecks, st.commitCreates)
			}
			if tc.reason == "" {
				if err != nil || res != (Result{branch, c1, 1}) || failure != (execution.Event{}) ||
					rec.PendingIntent != nil || rec.PullRequest != 1 || st.refCreates != 1 || st.prCreates != 1 ||
					commitProbes < 2 || refProbes < 2 {
					t.Fatalf("publication did not recover: res=%+v err=%v failure=%v commitReads=%d refReads=%d", res, err, failure, commitProbes, refProbes)
				}
				return
			}
			if err == nil || failure.Stage != tc.stage || failure.Reason != tc.reason || st.prCreates != 0 {
				t.Fatalf("unexpected publication failure: res=%+v failure=%v err=%v", res, failure, err)
			}
			if tc.stage == execution.Commit {
				if rec.PendingIntent != nil || st.refCreates != 0 {
					t.Fatal("incorrect commit was published")
				}
				return
			}
			if rec.PendingIntent == nil || rec.PendingIntent.Phase != IntentRefWrite || rec.PendingIntent.CommitSHA != c1 || rec.LastPublishedCommit != "" ||
				st.refCreates != 1 || refProbes != 1 {
				t.Fatalf("ref intent changed after %s: rec=%+v ref reads=%d ref writes=%d", tc.name, rec, refProbes, st.refCreates)
			}
			if tc.name == "canceled" {
				if !errors.Is(err, context.Canceled) {
					t.Fatalf("missing cancellation: %v", err)
				}
				if rec.PendingIntent.Draft.Title != "Explain release steps" {
					t.Fatal("draft metadata was not persisted before the ref write")
				}
				changed := *rec.PendingIntent
				changed.Draft.Title = "Replacement title"
				updated := rec
				updated.PendingIntent = &changed
				if err := SaveTaskRecord(recPath, updated); err == nil {
					t.Fatal("recorded draft metadata could be replaced")
				}
				for _, path := range []string{patchPath, patchPath + draftMetadataSuffix} {
					if err := os.Remove(path); err != nil {
						t.Fatal(err)
					}
				}
				res, err = api.publish(t.Context(), git, Request{
					TaskRecordPath: recPath, ReconcileOnly: true, AppID: 5, InstallationID: 6, KeyDir: keyDir,
				})
				if err != nil || res != (Result{branch, rec.PendingIntent.CommitSHA, 1}) ||
					cleanupChecks != 2 || st.treeCreates != 1 || st.commitCreates != 1 || st.refCreates != 1 || st.prCreates != 1 {
					t.Fatalf("explicit reconciliation after cancellation failed: res=%+v err=%v", res, err)
				}
				if recoveredTitle != "Explain release steps" ||
					!strings.Contains(recoveredBody, "- **Testing:** No project tests were run.") ||
					!strings.Contains(recoveredBody, "- Starting commit: `"+b0+"`") {
					t.Fatalf("reconciliation did not reuse recorded metadata: %q, %q", recoveredTitle, recoveredBody)
				}
			}
		})
	}

	t.Run("interrupted before ref creation lands", func(t *testing.T) {
		recPath, st, api := newFixture(t, "int-before-ref")
		st.onPostRef = func(_, _ string) error {
			return io.ErrUnexpectedEOF // network drop BEFORE server creates ref
		}
		if _, err := api.publish(t.Context(), git, Request{
			Source: source, TaskRecordPath: recPath, PatchFile: p1Path, PatchSHA256: p1Sum,
			AppID: 5, InstallationID: 6, KeyDir: keyDir,
		}); err == nil {
			t.Fatal("expected interrupted publish to fail")
		}
		st.onPostRef = nil

		// Refusing a different patch while PendingIntent is unresolved.
		if _, err := api.publish(t.Context(), git, Request{
			Source: source, TaskRecordPath: recPath, PatchFile: p2Path, PatchSHA256: p2Sum,
			AppID: 5, InstallationID: 6, KeyDir: keyDir,
		}); err == nil {
			t.Fatal("allowed publishing a different patch while pending intent was unresolved")
		}

		// Reconcile sees 404, clears unapplied intent cleanly.
		res, err := api.publish(t.Context(), git, Request{
			TaskRecordPath: recPath, ReconcileOnly: true,
			AppID: 5, InstallationID: 6, KeyDir: keyDir,
		})
		if err != nil || res != (Result{}) {
			t.Fatalf("unexpected reconcile result: res=%+v err=%v", res, err)
		}
		rec, err := LoadTaskRecord(recPath)
		if err != nil || rec.PendingIntent != nil || rec.LastPublishedCommit != "" {
			t.Fatalf("expected cleared intent after unapplied ref write: rec=%+v err=%v", rec, err)
		}

		// Retry now succeeds cleanly.
		res, err = api.publish(t.Context(), git, Request{
			Source: source, TaskRecordPath: recPath, PatchFile: p1Path, PatchSHA256: p1Sum,
			AppID: 5, InstallationID: 6, KeyDir: keyDir,
		})
		if err != nil || res.Commit != c1 || res.PullRequest != 1 {
			t.Fatalf("retry after reconciliation failed: res=%+v err=%v", res, err)
		}
	})

	t.Run("recovers after ref creation landed on server", func(t *testing.T) {
		recPath, st, api := newFixture(t, "int-after-ref")
		transport := api.client.Transport
		api.client.Transport = fixtureTransport(func(req *http.Request) (*http.Response, error) {
			response, err := transport.RoundTrip(req)
			if err == nil && req.Method == http.MethodPost && strings.HasSuffix(req.URL.Path, "/git/refs") {
				response.Body.Close()
				return jsonReply(503, `{}`), nil
			}
			return response, err
		})
		// The original call reconciles verified C1 and opens the draft PR.
		res, err := api.publish(t.Context(), git, Request{
			Source: source, TaskRecordPath: recPath, PatchFile: p1Path, PatchSHA256: p1Sum,
			AppID: 5, InstallationID: 6, KeyDir: keyDir,
		})
		if err != nil || res != (Result{"basecamp/int-after-ref", c1, 1}) || st.refCreates != 1 || st.commitCreates != 1 {
			t.Fatalf("recovery after landed ref failed: res=%+v err=%v refs=%d commits=%d", res, err, st.refCreates, st.commitCreates)
		}
		rec, err := LoadTaskRecord(recPath)
		if err != nil || rec.LastPublishedCommit != c1 || rec.PullRequest != 1 || rec.PendingIntent != nil {
			t.Fatalf("unexpected task record after reconcile: rec=%+v err=%v", rec, err)
		}
	})

	t.Run("recovers existing draft after a lost response and an empty list", func(t *testing.T) {
		recPath, st, api := newFixture(t, "int-after-pr")
		transport := api.client.Transport
		var lookups int
		api.client.Transport = fixtureTransport(func(req *http.Request) (*http.Response, error) {
			if strings.HasSuffix(req.URL.Path, "/pulls") {
				switch req.Method {
				case http.MethodPost:
					resp, err := transport.RoundTrip(req)
					if err != nil || resp.StatusCode != http.StatusCreated {
						t.Fatalf("fixture failed to create draft: %v", err)
					}
					resp.Body.Close()
					return nil, io.ErrUnexpectedEOF
				case http.MethodGet:
					if req.URL.Query().Get("state") != "all" || req.URL.Query().Get("head") != "owner:basecamp/int-after-pr" {
						t.Fatalf("unexpected draft lookup: %s", req.URL.RequestURI())
					}
					lookups++
					if lookups == 1 {
						return jsonReply(200, `[]`), nil
					}
				}
			}
			return transport.RoundTrip(req)
		})
		var receipt int64
		ctx := execution.WithObserver(t.Context(), func(e execution.Event) error {
			if e.Outcome == execution.Failed {
				t.Errorf("recovered publication emitted failure: %v", e)
			}
			if e.Stage == execution.Draft && e.Outcome == execution.Passed {
				receipt = e.PullRequest
			}
			return nil
		})
		res, err := api.publish(ctx, git, Request{
			Source: source, TaskRecordPath: recPath, PatchFile: p1Path, PatchSHA256: p1Sum,
			AppID: 5, InstallationID: 6, KeyDir: keyDir,
		})
		if err != nil || res != (Result{"basecamp/int-after-pr", c1, 1}) || receipt != 1 || lookups != 2 || st.prCreates != 1 {
			t.Fatalf("draft recovery failed: res=%+v receipt=%d lookups=%d PR writes=%d err=%v", res, receipt, lookups, st.prCreates, err)
		}
		rec, err := LoadTaskRecord(recPath)
		if err != nil || rec.PendingIntent != nil || rec.PullRequest != receipt || len(st.activeTokens) != 0 {
			t.Fatalf("missing durable receipt or token cleanup: rec=%+v err=%v", rec, err)
		}
	})

	t.Run("interrupted after subsequent PATCH landed on server", func(t *testing.T) {
		recPath, st, api := newFixture(t, "int-after-patch")
		if _, err := api.publish(t.Context(), git, Request{
			Source: source, TaskRecordPath: recPath, PatchFile: p1Path, PatchSHA256: p1Sum,
			AppID: 5, InstallationID: 6, KeyDir: keyDir,
		}); err != nil {
			t.Fatal(err)
		}
		st.onPatchRef = func(branch, sha string) error {
			st.refs[branch] = sha
			pr := st.prs[1]
			pr.Head.SHA = sha
			st.prs[1] = pr
			return io.ErrUnexpectedEOF
		}
		res, err := api.publish(t.Context(), git, Request{
			Source: source, TaskRecordPath: recPath, PatchFile: p2Path, PatchSHA256: p2Sum,
			AppID: 5, InstallationID: 6, KeyDir: keyDir,
		})
		if err != nil || res.Commit != c2 || res.PullRequest != 1 || len(st.prs) != 1 {
			t.Fatalf("reconcile after landed subsequent PATCH failed: res=%+v prs=%d err=%v", res, len(st.prs), err)
		}
		rec, err := LoadTaskRecord(recPath)
		if err != nil || rec.LastPublishedCommit != c2 || !reflect.DeepEqual(rec.PublishedCommits, []string{c1, c2}) || rec.PendingIntent != nil {
			t.Fatalf("unexpected task record: rec=%+v err=%v", rec, err)
		}
	})

	t.Run("interrupted with same tree and parent but unknown commit refuses adoption", func(t *testing.T) {
		recPath, st, api := newFixture(t, "int-unknown")
		// Matching contents and ancestry are insufficient if the ref points
		// to a different commit object (for example, with different metadata).
		st.onPostRef = func(_, _ string) error {
			unknown := strings.Repeat("7", 40)
			st.commits[unknown] = syntheticCommit{sha: unknown, tree: trees["c1"], parents: []string{b0}}
			st.refs["basecamp/int-unknown"] = unknown
			return io.ErrUnexpectedEOF
		}
		if _, err := api.publish(t.Context(), git, Request{
			Source: source, TaskRecordPath: recPath, PatchFile: p1Path, PatchSHA256: p1Sum,
			AppID: 5, InstallationID: 6, KeyDir: keyDir,
		}); err == nil {
			t.Fatal("expected failure")
		}
		st.onPostRef = nil

		if _, err := api.publish(t.Context(), git, Request{
			TaskRecordPath: recPath, ReconcileOnly: true,
			AppID: 5, InstallationID: 6, KeyDir: keyDir,
		}); err == nil {
			t.Fatal("reconciliation adopted an unknown remote commit")
		}
		rec, err := LoadTaskRecord(recPath)
		if err != nil || rec.PendingIntent == nil || rec.LastPublishedCommit != "" {
			t.Fatalf("reconciliation unexpectedly cleared or adopted state: rec=%+v err=%v", rec, err)
		}
	})

	t.Run("interrupted with non-draft existing PR refuses adoption", func(t *testing.T) {
		recPath, st, api := newFixture(t, "int-nondraft-pr")
		st.onPostPR = func(head, baseRef string) error {
			st.mu.Lock()
			st.prs[12] = st.newPullRequest(12, "open", false, head, st.refs[head], baseRef, st.refs[baseRef])
			st.mu.Unlock()
			return errors.New("dropped")
		}
		if _, err := api.publish(t.Context(), git, Request{
			Source: source, TaskRecordPath: recPath, PatchFile: p1Path, PatchSHA256: p1Sum,
			AppID: 5, InstallationID: 6, KeyDir: keyDir,
		}); err == nil {
			t.Fatal("expected failure")
		}
		st.onPostPR = nil

		if _, err := api.publish(t.Context(), git, Request{
			TaskRecordPath: recPath, ReconcileOnly: true,
			AppID: 5, InstallationID: 6, KeyDir: keyDir,
		}); err == nil {
			t.Fatal("reconciliation adopted a non-draft pull request")
		}
	})
}

func TestExistingPRVerifiedBeforeBranchMutation(t *testing.T) {
	git, source, b0, c1, c2, _, p1, p2, _, trees := linearRepoFixture(t)
	files := evalTempSecretsDir(t)
	keyDir := filepath.Join(files, "github-app")
	key := enrollFixtureKey(t, keyDir)

	p1Path := filepath.Join(files, "p1.patch")
	p2Path := filepath.Join(files, "p2.patch")
	if err := os.WriteFile(p1Path, []byte(p1), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p2Path, []byte(p2), 0o600); err != nil {
		t.Fatal(err)
	}
	p1Sum, p2Sum := patchDigest(p1), patchDigest(p2)

	setupPublishedTask := func(t *testing.T, taskID string) (string, *syntheticRepoState, githubAPI) {
		t.Helper()
		recPath := filepath.Join(privateTaskDir(t), "task.json")
		a, err := NewTaskAssignment(taskID, "owner/repo", 7, "main", b0)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := CreateTaskRecord(recPath, a); err != nil {
			t.Fatal(err)
		}
		st := &syntheticRepoState{
			repoID: 7, fullName: "owner/repo", defaultBranch: "main",
			refs: map[string]string{"main": b0},
			commits: map[string]syntheticCommit{
				b0: {sha: b0, tree: trees["b0"]},
				c1: {sha: c1, tree: trees["c1"], parents: []string{b0}},
				c2: {sha: c2, tree: trees["c2"], parents: []string{c1}},
			},
			prs: make(map[int64]pullRequestResponse),
		}
		api := st.newAPI(t, key)
		res, err := api.publish(t.Context(), git, Request{
			Source: source, TaskRecordPath: recPath, PatchFile: p1Path, PatchSHA256: p1Sum,
			AppID: 5, InstallationID: 6, KeyDir: keyDir,
		})
		if err != nil || res.Commit != c1 || res.PullRequest != 1 {
			t.Fatalf("initial publish failed: res=%+v err=%v", res, err)
		}
		// Reset write counters after initial publish so we can verify zero writes on refusal.
		st.mu.Lock()
		st.treeCreates, st.commitCreates, st.refCreates, st.refUpdates, st.prCreates = 0, 0, 0, 0, 0
		st.mu.Unlock()
		return recPath, st, api
	}

	mergedAt := "2026-12-05T10:00:00Z"
	for _, tc := range []struct {
		name   string
		mutate func(*pullRequestResponse)
	}{
		{name: "marked ready for review", mutate: func(pr *pullRequestResponse) { pr.Draft = false }},
		{name: "closed", mutate: func(pr *pullRequestResponse) { pr.State = "closed" }},
		{name: "merged", mutate: func(pr *pullRequestResponse) {
			pr.State = "closed"
			pr.Draft = false
			pr.Merged = true
			pr.MergedAt = &mergedAt
		}},
		{name: "retargeted to different base branch", mutate: func(pr *pullRequestResponse) { pr.Base.Ref = "release/other" }},
		{name: "wrong head repository ID", mutate: func(pr *pullRequestResponse) { pr.Head.Repo = &pullRequestRepo{ID: 999, FullName: "owner/repo"} }},
		{name: "deleted head repository", mutate: func(pr *pullRequestResponse) { pr.Head.Repo = nil }},
		{name: "wrong base repository full_name", mutate: func(pr *pullRequestResponse) { pr.Base.Repo = &pullRequestRepo{ID: 7, FullName: "other/repo"} }},
		{name: "wrong head branch ref", mutate: func(pr *pullRequestResponse) { pr.Head.Ref = "basecamp/other" }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			recPath, st, api := setupPublishedTask(t, "pr-check")
			st.mu.Lock()
			pr := st.prs[1]
			tc.mutate(&pr)
			st.prs[1] = pr
			st.mu.Unlock()

			_, err := api.publish(t.Context(), git, Request{
				Source: source, TaskRecordPath: recPath, PatchFile: p2Path, PatchSHA256: p2Sum,
				AppID: 5, InstallationID: 6, KeyDir: keyDir,
			})
			if err == nil {
				t.Fatalf("expected refusal when existing PR is %s", tc.name)
			}
			st.mu.Lock()
			gotRef := st.refs["basecamp/pr-check"]
			treesWritten, commitsWritten, refsCreated, refsUpdated, prsCreated := st.treeCreates, st.commitCreates, st.refCreates, st.refUpdates, st.prCreates
			st.mu.Unlock()
			if gotRef != c1 {
				t.Fatalf("branch was mutated despite %s PR: ref=%s want=%s", tc.name, gotRef, c1)
			}
			if treesWritten != 0 || commitsWritten != 0 || refsCreated != 0 || refsUpdated != 0 || prsCreated != 0 {
				t.Fatalf("expected zero remote writes when existing PR is %s, got trees=%d commits=%d refCreates=%d refUpdates=%d prCreates=%d",
					tc.name, treesWritten, commitsWritten, refsCreated, refsUpdated, prsCreated)
			}
			rec, loadErr := LoadTaskRecord(recPath)
			if loadErr != nil || rec.LastPublishedCommit != c1 || rec.PullRequest != 1 || rec.PendingIntent != nil {
				t.Fatalf("task record should remain clean after pre-mutation refusal: rec=%+v err=%v", rec, loadErr)
			}
		})
	}

	t.Run("PR marked ready during commit upload stops before PATCH", func(t *testing.T) {
		recPath, st, api := setupPublishedTask(t, "pr-midflight")
		st.onPostCommit = func(_ string, _ []string) error {
			st.mu.Lock()
			pr := st.prs[1]
			pr.Draft = false
			st.prs[1] = pr
			st.mu.Unlock()
			return nil
		}
		_, err := api.publish(t.Context(), git, Request{
			Source: source, TaskRecordPath: recPath, PatchFile: p2Path, PatchSHA256: p2Sum,
			AppID: 5, InstallationID: 6, KeyDir: keyDir,
		})
		if err == nil {
			t.Fatal("expected refusal when PR became ready for review before PATCH")
		}
		st.mu.Lock()
		gotRef, refsUpdated := st.refs["basecamp/pr-midflight"], st.refUpdates
		st.mu.Unlock()
		if gotRef != c1 || refsUpdated != 0 {
			t.Fatalf("expected zero branch mutations when PR changed before PATCH, got ref=%s updates=%d", gotRef, refsUpdated)
		}
		// Reconciliation sees remote branch still at c1 and clears the unapplied PendingIntent.
		st.onPostCommit = nil
		res, recErr := api.publish(t.Context(), git, Request{
			TaskRecordPath: recPath, ReconcileOnly: true,
			AppID: 5, InstallationID: 6, KeyDir: keyDir,
		})
		if recErr != nil || res.Commit != c1 || res.PullRequest != 1 {
			t.Fatalf("reconcile after unapplied pre-PATCH refusal failed: res=%+v err=%v", res, recErr)
		}
		rec, loadErr := LoadTaskRecord(recPath)
		if loadErr != nil || rec.PendingIntent != nil || rec.LastPublishedCommit != c1 {
			t.Fatalf("expected cleared PendingIntent after reconcile: rec=%+v err=%v", rec, loadErr)
		}
	})

	t.Run("reconcile refuses duplicate PR when earlier PR was closed or retargeted", func(t *testing.T) {
		for _, sub := range []struct {
			name string
			mod  func(*pullRequestResponse)
		}{
			{"closed", func(pr *pullRequestResponse) { pr.State = "closed" }},
			{"retargeted", func(pr *pullRequestResponse) { pr.Base.Ref = "release/other" }},
		} {
			t.Run(sub.name, func(t *testing.T) {
				recPath := filepath.Join(privateTaskDir(t), "task.json")
				a, err := NewTaskAssignment("rec-"+sub.name, "owner/repo", 7, "main", b0)
				if err != nil {
					t.Fatal(err)
				}
				if _, err := CreateTaskRecord(recPath, a); err != nil {
					t.Fatal(err)
				}
				st := &syntheticRepoState{
					repoID: 7, fullName: "owner/repo", defaultBranch: "main",
					refs: map[string]string{"main": b0},
					commits: map[string]syntheticCommit{
						b0: {sha: b0, tree: trees["b0"]},
						c1: {sha: c1, tree: trees["c1"], parents: []string{b0}},
					},
					prs: make(map[int64]pullRequestResponse),
				}
				st.onPostPR = func(head, baseRef string) error {
					st.mu.Lock()
					pr := st.newPullRequest(7, "open", true, head, st.refs[head], baseRef, st.refs[baseRef])
					sub.mod(&pr)
					st.prs[7] = pr
					st.mu.Unlock()
					return io.ErrUnexpectedEOF
				}
				api := st.newAPI(t, key)
				if _, err := api.publish(t.Context(), git, Request{
					Source: source, TaskRecordPath: recPath, PatchFile: p1Path, PatchSHA256: p1Sum,
					AppID: 5, InstallationID: 6, KeyDir: keyDir,
				}); err == nil {
					t.Fatal("expected dropped POST /pulls failure")
				}
				st.onPostPR = nil
				if _, err := api.publish(t.Context(), git, Request{
					TaskRecordPath: recPath, ReconcileOnly: true,
					AppID: 5, InstallationID: 6, KeyDir: keyDir,
				}); err == nil {
					t.Fatalf("expected reconciliation to refuse %s existing PR without opening duplicate", sub.name)
				}
				st.mu.Lock()
				prCount := len(st.prs)
				st.mu.Unlock()
				if prCount != 1 {
					t.Fatalf("expected zero duplicate PRs created, got %d PRs", prCount)
				}
			})
		}
	})
}

func TestPublishSubprocessHelper(t *testing.T) {
	endpoint := os.Getenv("BASECAMP_TEST_PUBLISH_ENDPOINT")
	if endpoint == "" {
		t.Skip("helper test invoked only by cross-process serialization tests")
	}
	u, err := url.Parse(endpoint)
	if err != nil {
		t.Fatalf("parse endpoint: %v", err)
	}
	baseTransport := http.DefaultTransport.(*http.Transport).Clone()
	baseTransport.Proxy = nil
	api := newGitHubAPI()
	api.client.Transport = fixtureTransport(func(req *http.Request) (*http.Response, error) {
		cloned := req.Clone(req.Context())
		if cloned.URL.Scheme == "https" && cloned.URL.Host == "api.github.com" {
			cloned.URL.Scheme = u.Scheme
			cloned.URL.Host = u.Host
			cloned.Host = u.Host
		}
		return baseTransport.RoundTrip(cloned)
	})

	req := Request{
		Source:         os.Getenv("BASECAMP_TEST_SOURCE"),
		TaskRecordPath: os.Getenv("BASECAMP_TEST_TASK_RECORD"),
		PatchFile:      os.Getenv("BASECAMP_TEST_PATCH_FILE"),
		PatchSHA256:    os.Getenv("BASECAMP_TEST_PATCH_SHA256"),
		AppID:          5,
		InstallationID: 6,
		KeyDir:         os.Getenv("BASECAMP_TEST_KEY_DIR"),
		ReconcileOnly:  os.Getenv("BASECAMP_TEST_RECONCILE") == "1",
	}
	gitBin := os.Getenv("BASECAMP_TEST_GIT")
	res, err := api.publish(t.Context(), gitBin, req)
	if err != nil {
		fmt.Fprintf(os.Stderr, "PUBLISH_ERR: %v\n", err)
		os.Exit(2)
	}
	fmt.Printf("PUBLISH_OK %s %s %d\n", res.Branch, res.Commit, res.PullRequest)
}

func TestPublishingTransactionSerializationAndCrashRecovery(t *testing.T) {
	git, source, b0, c1, c2, _, p1, p2, _, trees := linearRepoFixture(t)
	files := evalTempSecretsDir(t)
	keyDir := filepath.Join(files, "github-app")
	key := enrollFixtureKey(t, keyDir)

	p1Path := filepath.Join(files, "p1.patch")
	p2Path := filepath.Join(files, "p2.patch")
	if err := os.WriteFile(p1Path, []byte(p1), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p2Path, []byte(p2), 0o600); err != nil {
		t.Fatal(err)
	}
	p1Sum, p2Sum := patchDigest(p1), patchDigest(p2)

	startChild := func(endpoint, taskRecord, patchFile, patchSum string, reconcile bool) (*exec.Cmd, *bytes.Buffer) {
		cmd := exec.Command(os.Args[0], "-test.run=^TestPublishSubprocessHelper$")
		env := append(os.Environ(),
			"BASECAMP_TEST_PUBLISH_ENDPOINT="+endpoint,
			"BASECAMP_TEST_GIT="+git,
			"BASECAMP_TEST_KEY_DIR="+keyDir,
			"BASECAMP_TEST_TASK_RECORD="+taskRecord,
		)
		if reconcile {
			env = append(env, "BASECAMP_TEST_RECONCILE=1")
		} else {
			env = append(env,
				"BASECAMP_TEST_SOURCE="+source,
				"BASECAMP_TEST_PATCH_FILE="+patchFile,
				"BASECAMP_TEST_PATCH_SHA256="+patchSum,
			)
		}
		cmd.Env = env
		var out bytes.Buffer
		cmd.Stdout = &out
		cmd.Stderr = &out
		if err := cmd.Start(); err != nil {
			t.Fatalf("start child publisher: %v", err)
		}
		return cmd, &out
	}

	newState := func() *syntheticRepoState {
		return &syntheticRepoState{
			repoID: 7, fullName: "owner/repo", defaultBranch: "main",
			refs: map[string]string{"main": b0},
			commits: map[string]syntheticCommit{
				b0: {sha: b0, tree: trees["b0"]},
				c1: {sha: c1, tree: trees["c1"], parents: []string{b0}},
				c2: {sha: c2, tree: trees["c2"], parents: []string{c1}},
			},
			prs: make(map[int64]pullRequestResponse),
		}
	}

	t.Run("concurrent publisher processes for the same task serialize cleanly", func(t *testing.T) {
		recPath := filepath.Join(privateTaskDir(t), "task-same.json")
		a, err := NewTaskAssignment("same-task", "owner/repo", 7, "main", b0)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := CreateTaskRecord(recPath, a); err != nil {
			t.Fatal(err)
		}
		st := newState()
		enteredPostRef := make(chan struct{})
		releasePostRef := make(chan struct{})
		var appCalls atomic.Int32
		st.onGetApp = func() { appCalls.Add(1) }
		st.onPostRef = func(_, _ string) error {
			close(enteredPostRef)
			<-releasePostRef
			return nil
		}
		srv := st.newHTTPServer(t, key)
		defer srv.Close()

		// Process 1 publishes p1 (b0 -> c1) and pauses inside POST /git/refs while holding task lock.
		cmd1, out1 := startChild(srv.URL, recPath, p1Path, p1Sum, false)
		select {
		case <-enteredPostRef:
		case <-time.After(10 * time.Second):
			_ = cmd1.Process.Kill()
			t.Fatalf("child 1 did not reach POST /git/refs: %s", out1.String())
		}

		// Confirm PendingIntent is persisted by Process 1 before Process 2 starts.
		midRec, err := LoadTaskRecord(recPath)
		if err != nil || midRec.PendingIntent == nil || midRec.PendingIntent.CommitSHA != c1 {
			close(releasePostRef)
			_ = cmd1.Wait()
			t.Fatalf("expected persisted PendingIntent from child 1: rec=%+v err=%v", midRec, err)
		}
		callsBeforeProc2 := appCalls.Load()

		// Process 2 attempts to publish p2 (c1 -> c2) concurrently for the SAME task.
		cmd2, out2 := startChild(srv.URL, recPath, p2Path, p2Sum, false)
		time.Sleep(150 * time.Millisecond)

		// While Process 1 holds the per-task lock, Process 2 must not enter remote validation or overwrite PendingIntent.
		if got := appCalls.Load(); got != callsBeforeProc2 {
			close(releasePostRef)
			_ = cmd1.Wait()
			_ = cmd2.Wait()
			t.Fatalf("concurrent publisher entered GitHub API while task lock was held: appCalls=%d want=%d", got, callsBeforeProc2)
		}
		midRec2, err := LoadTaskRecord(recPath)
		if err != nil || !reflect.DeepEqual(midRec2, midRec) {
			close(releasePostRef)
			_ = cmd1.Wait()
			_ = cmd2.Wait()
			t.Fatalf("concurrent publisher modified task record while lock was held: got=%+v want=%+v err=%v", midRec2, midRec, err)
		}

		// Release Process 1; Process 1 finishes c1 + PR #1, then Process 2 acquires the lock,
		// reads LastPublishedCommit=c1 + PR #1, and appends c2 linearly without duplicating the PR.
		close(releasePostRef)
		if err := cmd1.Wait(); err != nil {
			t.Fatalf("child 1 failed: %v\n%s", err, out1.String())
		}
		if err := cmd2.Wait(); err != nil {
			t.Fatalf("child 2 failed: %v\n%s", err, out2.String())
		}

		finalRec, err := LoadTaskRecord(recPath)
		if err != nil || finalRec.LastPublishedCommit != c2 || !reflect.DeepEqual(finalRec.PublishedCommits, []string{c1, c2}) ||
			finalRec.PullRequest != 1 || finalRec.PendingIntent != nil {
			t.Fatalf("unexpected final task record after serialized concurrent publishers: rec=%+v err=%v", finalRec, err)
		}
		st.mu.Lock()
		prCount, gotRef := len(st.prs), st.refs["basecamp/same-task"]
		st.mu.Unlock()
		if prCount != 1 || gotRef != c2 {
			t.Fatalf("unexpected remote state after serialized publishers: prs=%d ref=%s", prCount, gotRef)
		}
	})

	t.Run("concurrent publishing and reconciliation serialize without overwriting intent", func(t *testing.T) {
		recPath := filepath.Join(privateTaskDir(t), "task-pub-rec.json")
		a, err := NewTaskAssignment("pub-rec", "owner/repo", 7, "main", b0)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := CreateTaskRecord(recPath, a); err != nil {
			t.Fatal(err)
		}
		st := newState()
		enteredPostPR := make(chan struct{})
		releasePostPR := make(chan struct{})
		var appCalls atomic.Int32
		st.onGetApp = func() { appCalls.Add(1) }
		st.onPostPR = func(_, _ string) error {
			close(enteredPostPR)
			<-releasePostPR
			return nil
		}
		srv := st.newHTTPServer(t, key)
		defer srv.Close()

		cmdPub, outPub := startChild(srv.URL, recPath, p1Path, p1Sum, false)
		select {
		case <-enteredPostPR:
		case <-time.After(10 * time.Second):
			_ = cmdPub.Process.Kill()
			t.Fatalf("publisher child did not reach POST /pulls: %s", outPub.String())
		}
		callsBeforeRec := appCalls.Load()

		// Start concurrent reconciler subprocess for the SAME task.
		cmdRec, outRec := startChild(srv.URL, recPath, "", "", true)
		time.Sleep(150 * time.Millisecond)

		if got := appCalls.Load(); got != callsBeforeRec {
			close(releasePostPR)
			_ = cmdPub.Wait()
			_ = cmdRec.Wait()
			t.Fatalf("reconciler entered GitHub API while publisher held task lock: appCalls=%d want=%d", got, callsBeforeRec)
		}

		close(releasePostPR)
		if err := cmdPub.Wait(); err != nil {
			t.Fatalf("publisher child failed: %v\n%s", err, outPub.String())
		}
		if err := cmdRec.Wait(); err != nil {
			t.Fatalf("reconciler child failed: %v\n%s", err, outRec.String())
		}
		if !strings.Contains(outRec.String(), fmt.Sprintf("PUBLISH_OK basecamp/pub-rec %s 1", c1)) {
			t.Fatalf("unexpected reconciler output: %s", outRec.String())
		}
		st.mu.Lock()
		prCount := len(st.prs)
		st.mu.Unlock()
		if prCount != 1 {
			t.Fatalf("expected exactly 1 PR, got %d", prCount)
		}
	})

	t.Run("SIGKILL while holding task lock releases flock for safe recovery", func(t *testing.T) {
		for _, refLanded := range []bool{true, false} {
			name := "ref_not_landed"
			if refLanded {
				name = "ref_landed"
			}
			t.Run(name, func(t *testing.T) {
				taskDir := privateTaskDir(t)
				recPath := filepath.Join(taskDir, "task-kill.json")
				a, err := NewTaskAssignment("kill-"+strings.ReplaceAll(name, "_", "-"), "owner/repo", 7, "main", b0)
				if err != nil {
					t.Fatal(err)
				}
				if _, err := CreateTaskRecord(recPath, a); err != nil {
					t.Fatal(err)
				}
				// Plant a stale temp file for this task to confirm lock recovery cleans it up.
				staleTmp := filepath.Join(taskDir, ".task-kill.json-deadbeef.tmp")
				if err := os.WriteFile(staleTmp, []byte("partial"), 0o600); err != nil {
					t.Fatal(err)
				}

				st := newState()
				readyToKill := make(chan struct{})
				unblockServer := make(chan struct{})
				st.onPostRef = func(ref, sha string) error {
					if refLanded {
						st.mu.Lock()
						st.refs[strings.TrimPrefix(ref, "refs/heads/")] = sha
						st.mu.Unlock()
					}
					close(readyToKill)
					<-unblockServer
					return io.ErrUnexpectedEOF
				}
				srv := st.newHTTPServer(t, key)
				defer srv.Close()

				cmdKill, outKill := startChild(srv.URL, recPath, p1Path, p1Sum, false)
				select {
				case <-readyToKill:
				case <-time.After(10 * time.Second):
					close(unblockServer)
					_ = cmdKill.Process.Kill()
					t.Fatalf("child did not reach kill point: %s", outKill.String())
				}

				// Abruptly terminate the publisher while it holds the per-task OS flock.
				if err := cmdKill.Process.Kill(); err != nil {
					close(unblockServer)
					t.Fatalf("SIGKILL child: %v", err)
				}
				_ = cmdKill.Wait()
				close(unblockServer)

				st.mu.Lock()
				st.onPostRef = nil
				st.mu.Unlock()

				// Confirm PendingIntent remained durable on disk after SIGKILL.
				afterKill, err := LoadTaskRecord(recPath)
				if err != nil || afterKill.PendingIntent == nil || afterKill.PendingIntent.Phase != IntentRefWrite {
					t.Fatalf("expected durable IntentRefWrite after SIGKILL: rec=%+v err=%v", afterKill, err)
				}

				// Fresh reconciler process must acquire the released flock cleanly and recover safely.
				cmdRec, outRec := startChild(srv.URL, recPath, "", "", true)
				if err := cmdRec.Wait(); err != nil {
					t.Fatalf("recovery reconcile failed after SIGKILL: %v\n%s", err, outRec.String())
				}
				if _, err := os.Lstat(staleTmp); !errors.Is(err, os.ErrNotExist) {
					t.Fatalf("expected stale per-task temp file to be cleaned on recovery: %v", err)
				}
				recovered, err := LoadTaskRecord(recPath)
				if err != nil || recovered.PendingIntent != nil {
					t.Fatalf("expected PendingIntent cleared after recovery: rec=%+v err=%v", recovered, err)
				}
				if refLanded {
					if recovered.LastPublishedCommit != c1 || recovered.PullRequest != 1 {
						t.Fatalf("expected recovery to adopt landed commit and open PR #1: %+v", recovered)
					}
				} else {
					if recovered.LastPublishedCommit != "" || recovered.PullRequest != 0 {
						t.Fatalf("expected clean state when ref never landed: %+v", recovered)
					}
					// Subsequent publish must now succeed cleanly.
					cmdRetry, outRetry := startChild(srv.URL, recPath, p1Path, p1Sum, false)
					if err := cmdRetry.Wait(); err != nil {
						t.Fatalf("retry after SIGKILL recovery failed: %v\n%s", err, outRetry.String())
					}
				}
			})
		}
	})

	t.Run("independent tasks in the same directory do not serialize globally", func(t *testing.T) {
		sharedDir := privateTaskDir(t)
		recAlpha := filepath.Join(sharedDir, "task-alpha.json")
		recBeta := filepath.Join(sharedDir, "task-beta.json")
		aAlpha, err := NewTaskAssignment("alpha", "owner/repo", 7, "main", b0)
		if err != nil {
			t.Fatal(err)
		}
		aBeta, err := NewTaskAssignment("beta", "owner/repo", 7, "main", b0)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := CreateTaskRecord(recAlpha, aAlpha); err != nil {
			t.Fatal(err)
		}
		if _, err := CreateTaskRecord(recBeta, aBeta); err != nil {
			t.Fatal(err)
		}

		st := newState()
		alphaLocked := make(chan struct{})
		releaseAlpha := make(chan struct{})
		st.onPostRef = func(ref, _ string) error {
			if ref == "refs/heads/basecamp/alpha" {
				close(alphaLocked)
				<-releaseAlpha
			}
			return nil
		}
		srv := st.newHTTPServer(t, key)
		defer srv.Close()

		// Start task-alpha and hold its lock mid-transaction.
		cmdAlpha, outAlpha := startChild(srv.URL, recAlpha, p1Path, p1Sum, false)
		select {
		case <-alphaLocked:
		case <-time.After(10 * time.Second):
			_ = cmdAlpha.Process.Kill()
			t.Fatalf("alpha did not reach POST /git/refs: %s", outAlpha.String())
		}

		// While alpha holds its lock, beta in the SAME directory must publish completely without waiting!
		cmdBeta, outBeta := startChild(srv.URL, recBeta, p1Path, p1Sum, false)
		betaDone := make(chan error, 1)
		go func() { betaDone <- cmdBeta.Wait() }()
		select {
		case err := <-betaDone:
			if err != nil {
				close(releaseAlpha)
				_ = cmdAlpha.Wait()
				t.Fatalf("independent task beta failed while alpha held its lock: %v\n%s", err, outBeta.String())
			}
		case <-time.After(10 * time.Second):
			close(releaseAlpha)
			_ = cmdAlpha.Wait()
			_ = cmdBeta.Process.Kill()
			t.Fatalf("independent task beta blocked behind alpha (unnecessary global lock): %s", outBeta.String())
		}

		// Release alpha and verify both completed cleanly.
		close(releaseAlpha)
		if err := cmdAlpha.Wait(); err != nil {
			t.Fatalf("alpha failed after release: %v\n%s", err, outAlpha.String())
		}
		for _, check := range []struct {
			name, path string
		}{{"alpha", recAlpha}, {"beta", recBeta}} {
			rec, err := LoadTaskRecord(check.path)
			if err != nil || rec.LastPublishedCommit != c1 || rec.PullRequest == 0 || rec.PendingIntent != nil {
				t.Fatalf("unexpected final record for %s: rec=%+v err=%v", check.name, rec, err)
			}
		}
	})
}

func TestDefaultBranchResolutionAndExplicitTargetSelection(t *testing.T) {
	git, source, b0, c1, c2, _, p1, p2, _, trees := linearRepoFixture(t)
	files := evalTempSecretsDir(t)
	keyDir := filepath.Join(files, "github-app")
	key := enrollFixtureKey(t, keyDir)

	p1Path := filepath.Join(files, "p1.patch")
	p2Path := filepath.Join(files, "p2.patch")
	if err := os.WriteFile(p1Path, []byte(p1), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p2Path, []byte(p2), 0o600); err != nil {
		t.Fatal(err)
	}
	p1Sum, p2Sum := patchDigest(p1), patchDigest(p2)

	t.Run("non-main default branch resolved without assuming main", func(t *testing.T) {
		// Repository has default_branch="trunk" and NO "main" branch at all.
		st := &syntheticRepoState{
			repoID: 7, fullName: "owner/repo", defaultBranch: "trunk",
			refs: map[string]string{"trunk": b0},
			commits: map[string]syntheticCommit{
				b0: {sha: b0, tree: trees["b0"]},
				c1: {sha: c1, tree: trees["c1"], parents: []string{b0}},
				c2: {sha: c2, tree: trees["c2"], parents: []string{c1}},
			},
			prs: make(map[int64]pullRequestResponse),
		}
		api := st.newAPI(t, key)

		// 1. ResolveDefaultBranch returns "trunk".
		resolved, err := api.resolveDefaultBranch(t.Context(), Request{
			Repository: "owner/repo", RepositoryID: 7,
			AppID: 5, InstallationID: 6, KeyDir: keyDir,
		})
		if err != nil || resolved != "trunk" {
			t.Fatalf("resolveDefaultBranch: got (%q, %v), want (%q, nil)", resolved, err, "trunk")
		}

		// 2. verifyOnly with empty TargetBranch resolves "trunk" (not "main") and verifies trunk exists.
		if _, err := api.publish(t.Context(), git, Request{
			Repository: "owner/repo", RepositoryID: 7,
			Source: source, Base: b0,
			AppID: 5, InstallationID: 6, KeyDir: keyDir, VerifyOnly: true,
		}); err != nil {
			t.Fatalf("verifyOnly failed on non-main default branch repo: %v", err)
		}
		st.mu.Lock()
		st.refs["trunk"] = c1
		st.mu.Unlock()
		preflight := Request{
			Repository: "owner/repo", RepositoryID: 7, Source: source, Base: b0,
			AppID: 5, InstallationID: 6, KeyDir: keyDir, VerifyOnly: true, RequireCurrentBase: true,
		}
		if _, err := api.publish(t.Context(), git, preflight); err == nil || !strings.Contains(err.Error(), "mirror is behind") {
			t.Fatalf("preflight accepted an old mirror base: %v", err)
		}
		preflight.Base = c1
		if _, err := api.publish(t.Context(), git, preflight); err != nil {
			t.Fatalf("preflight refused the current branch head: %v", err)
		}

		// 3. Immutable task assignment established from resolved default branch publishes PRs targeting "trunk".
		recPath := filepath.Join(privateTaskDir(t), "task-trunk.json")
		a, err := NewTaskAssignment("trunk-task", "owner/repo", 7, resolved, b0)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := CreateTaskRecord(recPath, a); err != nil {
			t.Fatal(err)
		}
		res1, err := api.publish(t.Context(), git, Request{
			Source: source, TaskRecordPath: recPath, PatchFile: p1Path, PatchSHA256: p1Sum,
			AppID: 5, InstallationID: 6, KeyDir: keyDir,
		})
		if err != nil || res1.Commit != c1 || res1.PullRequest != 1 {
			t.Fatalf("initial publish to non-main default branch failed: res=%+v err=%v", res1, err)
		}
		res2, err := api.publish(t.Context(), git, Request{
			Source: source, TaskRecordPath: recPath, PatchFile: p2Path, PatchSHA256: p2Sum,
			AppID: 5, InstallationID: 6, KeyDir: keyDir,
		})
		if err != nil || res2.Commit != c2 || res2.PullRequest != 1 {
			t.Fatalf("subsequent publish to non-main default branch failed: res=%+v err=%v", res2, err)
		}
		st.mu.Lock()
		pr := st.prs[1]
		st.mu.Unlock()
		if pr.Base.Ref != "trunk" || pr.Head.Ref != "basecamp/trunk-task" {
			t.Fatalf("unexpected draft PR targeting: base=%q head=%q", pr.Base.Ref, pr.Head.Ref)
		}
	})

	t.Run("explicit non-default target branch selection preserved", func(t *testing.T) {
		// Repository default branch is "trunk", owner explicitly targets "release/2026".
		st := &syntheticRepoState{
			repoID: 7, fullName: "owner/repo", defaultBranch: "trunk",
			refs: map[string]string{
				"trunk":        strings.Repeat("d", 40),
				"release/2026": b0,
			},
			commits: map[string]syntheticCommit{
				b0: {sha: b0, tree: trees["b0"]},
				c1: {sha: c1, tree: trees["c1"], parents: []string{b0}},
			},
			prs: make(map[int64]pullRequestResponse),
		}
		api := st.newAPI(t, key)

		// verifyOnly preserves explicit TargetBranch "release/2026".
		if _, err := api.publish(t.Context(), git, Request{
			Repository: "owner/repo", RepositoryID: 7, TargetBranch: "release/2026",
			Source: source, Base: b0,
			AppID: 5, InstallationID: 6, KeyDir: keyDir, VerifyOnly: true,
		}); err != nil {
			t.Fatalf("verifyOnly failed with explicit non-default target branch: %v", err)
		}

		// Task assignment preserves explicit TargetBranch "release/2026" and opens draft PR against it.
		recPath := filepath.Join(privateTaskDir(t), "task-release.json")
		a, err := NewTaskAssignment("rel-task", "owner/repo", 7, "release/2026", b0)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := CreateTaskRecord(recPath, a); err != nil {
			t.Fatal(err)
		}
		res, err := api.publish(t.Context(), git, Request{
			Source: source, TaskRecordPath: recPath, PatchFile: p1Path, PatchSHA256: p1Sum,
			AppID: 5, InstallationID: 6, KeyDir: keyDir,
		})
		if err != nil || res.Commit != c1 || res.PullRequest != 1 {
			t.Fatalf("publish to explicit non-default target branch failed: res=%+v err=%v", res, err)
		}
		st.mu.Lock()
		pr := st.prs[1]
		st.mu.Unlock()
		if pr.Base.Ref != "release/2026" || pr.Head.Ref != "basecamp/rel-task" {
			t.Fatalf("expected PR base=release/2026, got base=%q head=%q", pr.Base.Ref, pr.Head.Ref)
		}
	})
}

func TestPublishRepositoryWideChangesAgainstSyntheticGitHub(t *testing.T) {
	git, source, base := richRepoFixture(t)
	t.Setenv("PATH", "/nonexistent")
	t.Setenv("GH_TOKEN", "")
	t.Setenv("GITHUB_TOKEN", "")
	files := evalTempSecretsDir(t)
	keyDir := filepath.Join(files, "github-app")
	key := enrollFixtureKey(t, keyDir)

	marker := filepath.Join(t.TempDir(), "never-exec")
	repoWidePatch := strings.Join([]string{
		"diff --git a/internal/calc/calc.go b/internal/calc/calc.go",
		"new file mode 100644",
		"--- /dev/null",
		"+++ b/internal/calc/calc.go",
		"@@ -0,0 +1,3 @@",
		"+package calc",
		"+",
		"+func Mul(a, b int) int { return a * b }",
		"diff --git a/internal/calc/calc_test.go b/internal/calc/calc_test.go",
		"new file mode 100644",
		"--- /dev/null",
		"+++ b/internal/calc/calc_test.go",
		"@@ -0,0 +1,5 @@",
		"+package calc",
		"+",
		"+import \"testing\"",
		"+",
		"+func TestMul(t *testing.T) { if Mul(2, 3) != 6 { t.Fatal(\"bad\") } }",
		"diff --git a/obsolete.txt b/obsolete.txt",
		"deleted file mode 100644",
		"--- a/obsolete.txt",
		"+++ /dev/null",
		"@@ -1 +0,0 @@",
		"-delete me",
		"diff --git a/old.go b/pkg/refactored.go",
		"similarity index 100%",
		"rename from old.go",
		"rename to pkg/refactored.go",
		"diff --git a/scripts/tool.sh b/scripts/tool.sh",
		"new file mode 100755",
		"--- /dev/null",
		"+++ b/scripts/tool.sh",
		"@@ -0,0 +1,2 @@",
		"+#!/bin/sh",
		"+/usr/bin/touch '" + marker + "'",
		"diff --git a/.gitignore b/.gitignore",
		"new file mode 100644",
		"--- /dev/null",
		"+++ b/.gitignore",
		"@@ -0,0 +1 @@",
		"+*.out",
		"",
	}, "\n")
	digest := patchDigest(repoWidePatch)
	patchPath := filepath.Join(files, "repo-wide.patch")
	if err := os.WriteFile(patchPath, []byte(repoWidePatch), 0o600); err != nil {
		t.Fatal(err)
	}
	prepared, err := preparePatch(context.Background(), git, source, base, strings.NewReader(repoWidePatch), digest, nil)
	defer prepared.close()
	if err != nil {
		t.Fatalf("preparePatch repo-wide: %v", err)
	}

	const (
		repository     = "Another-Org/Second_Repo.v2"
		repo           = "/repos/" + repository
		branch         = "basecamp/repo-wide-job"
		token          = "synthetic-repo-wide-token"
		permissions    = `"metadata":"read","contents":"write","pull_requests":"write"`
		repositoryJSON = `{"id":7,"full_name":"` + repository + `"}`
	)
	newCommit := strings.Repeat("c", 40)

	t.Run("publishes multi-file source, test, deletion, rename, script, and config draft PR with minimal App permissions", func(t *testing.T) {
		taskDir := privateTaskDir(t)
		recordPath := filepath.Join(taskDir, "task.json")
		assignment, err := NewTaskAssignment("repo-wide-job", repository, 7, "main", base)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := CreateTaskRecord(recordPath, assignment); err != nil {
			t.Fatal(err)
		}

		var uploadedTree []map[string]any
		var revoked bool
		branchCreated := false
		api := newGitHubAPI()
		api.client.Transport = fixtureTransport(func(req *http.Request) (*http.Response, error) {
			rawBody, err := io.ReadAll(io.LimitReader(io.NopCloser(bytes.NewReader(nil)), 0))
			if req.Body != nil {
				rawBody, err = io.ReadAll(req.Body)
				if err != nil {
					t.Fatal(err)
				}
				req.Body = io.NopCloser(bytes.NewReader(rawBody))
			}
			assertNoForbiddenOperation(t, req.Method, req.URL.Path, rawBody)
			auth := strings.TrimPrefix(req.Header.Get("Authorization"), "Bearer ")
			if req.URL.Path == "/app" || req.URL.Path == repo+"/installation" || req.URL.Path == "/app/installations/6/access_tokens" {
				checkJWT(t, auth, &key.PublicKey)
			} else if auth != token {
				t.Fatal("request did not use the scoped installation token")
			}

			switch {
			case req.Method == http.MethodGet && req.URL.Path == "/app":
				return jsonReply(200, `{"id":5,"permissions":{`+permissions+`}}`), nil
			case req.Method == http.MethodGet && req.URL.Path == repo+"/installation":
				return jsonReply(200, `{"id":6,"app_id":5,"repository_selection":"selected","permissions":{`+permissions+`}}`), nil
			case req.Method == http.MethodPost && req.URL.Path == "/app/installations/6/access_tokens":
				// Ensure publisher NEVER requests workflows or administration permissions.
				if strings.Contains(string(rawBody), "workflows") || strings.Contains(string(rawBody), "administration") {
					t.Fatalf("publisher requested forbidden permissions: %s", rawBody)
				}
				exp := time.Now().Add(30 * time.Minute).UTC().Format(time.RFC3339)
				return jsonReply(201, `{"token":"`+token+`","expires_at":"`+exp+`","permissions":{`+permissions+`}}`), nil
			case req.Method == http.MethodGet && req.URL.RequestURI() == tokenReposPath:
				if revoked {
					return jsonReply(401, `{}`), nil
				}
				return jsonReply(200, `{"total_count":1,"repositories":[`+repositoryJSON+`]}`), nil
			case req.Method == http.MethodGet && req.URL.Path == repo:
				return jsonReply(200, `{"id":7,"full_name":"`+repository+`","default_branch":"main"}`), nil
			case req.Method == http.MethodGet && req.URL.Path == repo+"/git/ref/heads/main":
				return jsonReply(200, `{"ref":"refs/heads/main","object":{"type":"commit","sha":"`+base+`"}}`), nil
			case req.Method == http.MethodGet && req.URL.Path == repo+"/git/commits/"+base:
				return jsonReply(200, `{"sha":"`+base+`","tree":{"sha":"`+prepared.baseTree+`"},"parents":[]}`), nil
			case req.Method == http.MethodGet && req.URL.Path == repo+"/git/commits/"+newCommit:
				return jsonReply(200, `{"sha":"`+newCommit+`","tree":{"sha":"`+prepared.resultTree+`"},"parents":[{"sha":"`+base+`"}]}`), nil
			case req.Method == http.MethodGet && req.URL.Path == repo+"/git/ref/heads/"+branch:
				if !branchCreated {
					return jsonReply(404, `{}`), nil
				}
				return jsonReply(200, `{"ref":"refs/heads/`+branch+`","object":{"type":"commit","sha":"`+newCommit+`"}}`), nil
			case req.Method == http.MethodPost && req.URL.Path == repo+"/git/trees":
				var body struct {
					BaseTree string           `json:"base_tree"`
					Tree     []map[string]any `json:"tree"`
				}
				if err := json.Unmarshal(rawBody, &body); err != nil {
					t.Fatal(err)
				}
				if body.BaseTree != prepared.baseTree {
					t.Fatalf("unexpected base_tree: %s", body.BaseTree)
				}
				uploadedTree = body.Tree
				return jsonReply(201, `{"sha":"`+prepared.resultTree+`"}`), nil
			case req.Method == http.MethodPost && req.URL.Path == repo+"/git/commits":
				jsonFixture(t, req, map[string]any{
					"message": "chore(basecamp): publish approved job repo-wide-job\n\n" +
						"Basecamp-Repository: https://github.com/Another-Org/Second_Repo.v2\nBasecamp-Job: repo-wide-job\n",
					"tree": prepared.resultTree, "parents": []string{base},
				})
				return jsonReply(201, `{"sha":"`+newCommit+`","tree":{"sha":"`+prepared.resultTree+`"},"parents":[{"sha":"`+base+`"}]}`), nil
			case req.Method == http.MethodPost && req.URL.Path == repo+"/git/refs":
				jsonFixture(t, req, map[string]string{"ref": "refs/heads/" + branch, "sha": newCommit})
				branchCreated = true
				return jsonReply(201, `{"ref":"refs/heads/`+branch+`","object":{"type":"commit","sha":"`+newCommit+`"}}`), nil
			case req.Method == http.MethodPost && req.URL.Path == repo+"/pulls":
				var prReq map[string]any
				if err := json.Unmarshal(rawBody, &prReq); err != nil {
					t.Fatal(err)
				}
				if prReq["head"] != branch || prReq["base"] != "main" || prReq["draft"] != true {
					t.Fatalf("unexpected PR payload: %+v", prReq)
				}
				return jsonReply(201, `{"number":21,"state":"open","draft":true,"merged":false,"head":{"ref":"`+branch+`","sha":"`+newCommit+`","repo":`+repositoryJSON+`},"base":{"ref":"main","sha":"`+base+`","repo":`+repositoryJSON+`}}`), nil
			case req.Method == http.MethodDelete && req.URL.Path == "/installation/token":
				revoked = true
				return jsonReply(204, ""), nil
			default:
				t.Fatalf("unexpected GitHub request: %s %s", req.Method, req.URL.RequestURI())
				return nil, nil
			}
		})

		res, err := api.publish(t.Context(), git, Request{
			Source: source, TaskRecordPath: recordPath, PatchFile: patchPath, PatchSHA256: digest,
			AppID: 5, InstallationID: 6, KeyDir: keyDir,
		})
		if err != nil {
			t.Fatalf("repository-wide publish failed: %v", err)
		}
		if res.Branch != branch || res.Commit != newCommit || res.PullRequest != 21 || !revoked {
			t.Fatalf("unexpected publish result: %+v revoked=%t", res, revoked)
		}
		if _, err := os.Stat(marker); !os.IsNotExist(err) {
			t.Fatal("executable script in published patch ran on trusted host")
		}

		// Verify uploaded Git tree entries include deletions (sha: nil), executable script (100755),
		// refactored rename (old.go deleted, pkg/refactored.go added), Go code, tests, and .gitignore.
		byPath := make(map[string]map[string]any, len(uploadedTree))
		for _, e := range uploadedTree {
			byPath[e["path"].(string)] = e
		}
		for _, deleted := range []string{"obsolete.txt", "old.go"} {
			entry, ok := byPath[deleted]
			if !ok {
				t.Fatalf("missing deletion entry for %s: %+v", deleted, byPath)
			}
			if shaVal, hasSHA := entry["sha"]; !hasSHA || shaVal != nil {
				t.Fatalf("expected explicit null sha for deleted file %s, got %+v", deleted, entry)
			}
		}
		if byPath["scripts/tool.sh"]["mode"] != "100755" {
			t.Fatalf("expected 100755 mode for scripts/tool.sh, got %+v", byPath["scripts/tool.sh"])
		}
		for _, added := range []string{"internal/calc/calc.go", "internal/calc/calc_test.go", "pkg/refactored.go", ".gitignore"} {
			if _, ok := byPath[added]["content"]; !ok {
				t.Fatalf("missing content entry for %s", added)
			}
		}
	})

	t.Run("rejects workflow patch before touching GitHub or minting installation token", func(t *testing.T) {
		wfPatch := "diff --git a/.github/workflows/ci.yml b/.github/workflows/ci.yml\n--- a/.github/workflows/ci.yml\n+++ b/.github/workflows/ci.yml\n@@ -1,2 +1,2 @@\n name: CI\n-on: pull_request\n+on: push\n"
		wfPath := filepath.Join(files, "wf.patch")
		if err := os.WriteFile(wfPath, []byte(wfPatch), 0o600); err != nil {
			t.Fatal(err)
		}
		taskDir := privateTaskDir(t)
		recordPath := filepath.Join(taskDir, "task-wf.json")
		assignment, err := NewTaskAssignment("wf-rejected", "owner/repo", 7, "main", base)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := CreateTaskRecord(recordPath, assignment); err != nil {
			t.Fatal(err)
		}
		api := newGitHubAPI()
		api.client.Transport = fixtureTransport(func(req *http.Request) (*http.Response, error) {
			t.Fatalf("workflow patch must fail locally before any GitHub API call: %s %s", req.Method, req.URL.Path)
			return nil, nil
		})
		if _, err := api.publish(t.Context(), git, Request{
			Source: source, TaskRecordPath: recordPath, PatchFile: wfPath, PatchSHA256: patchDigest(wfPatch),
			AppID: 5, InstallationID: 6, KeyDir: keyDir,
		}); err == nil {
			t.Fatal("expected workflow patch to fail closed")
		}
	})

	t.Run("rejects App with Workflows or Administration permissions", func(t *testing.T) {
		for _, extra := range []string{`"workflows":"write"`, `"administration":"write"`} {
			taskDir := privateTaskDir(t)
			recordPath := filepath.Join(taskDir, "task-perm.json")
			assignment, err := NewTaskAssignment("perm-check", "owner/repo", 7, "main", base)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := CreateTaskRecord(recordPath, assignment); err != nil {
				t.Fatal(err)
			}
			api := newGitHubAPI()
			api.client.Transport = fixtureTransport(func(req *http.Request) (*http.Response, error) {
				if req.URL.Path == "/app" {
					return jsonReply(200, `{"id":5,"permissions":{`+permissions+`,`+extra+`}}`), nil
				}
				t.Fatalf("unexpected call after broad App permission check: %s %s", req.Method, req.URL.Path)
				return nil, nil
			})
			if _, err := api.publish(t.Context(), git, Request{
				Source: source, TaskRecordPath: recordPath, PatchFile: patchPath, PatchSHA256: digest,
				AppID: 5, InstallationID: 6, KeyDir: keyDir,
			}); err == nil {
				t.Fatalf("accepted App with extra permission %s", extra)
			}
		}
	})
}
