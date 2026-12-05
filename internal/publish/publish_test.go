package publish

import (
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
	"os"
	"path/filepath"
	"reflect"
	"strings"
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
	prepared, err := preparePatch(context.Background(), git, source, base, []byte(textPatch), digest)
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

	for _, tc := range []struct {
		name         string
		targetBranch string
		mint, revoke int
		writes       []string
		result       Result
		wantOK       bool
	}{
		{name: "published without rulesets or gh", targetBranch: "main", mint: 1, revoke: 1, writes: []string{"trees", "commits", "refs", "pulls"}, result: Result{branch, newCommit, 9}, wantOK: true},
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
		{name: "verify app token remains usable", targetBranch: "main", mint: 1, revoke: 1},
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
			switch tc.name {
			case "relative key dir":
				r.KeyDir = "relative/github-app"
			case "missing key dir":
				r.KeyDir = filepath.Join(files, "absent-github-app")
			case "unsafe key dir":
				r.KeyDir = "/nix/store/00000000000000000000000000000000-basecamp/github-app"
			case "verify app only", "verify app token remains usable":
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
						if tc.name != "verify app token remains usable" {
							return jsonReply(401, `{}`), nil
						}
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
				case "GET " + repo + "/git/ref/heads/" + branch:
					if branchCreated {
						sha := newCommit
						if tc.name == "job branch changed after ref" && len(writes) == 3 {
							// First GET right after POST returns newCommit, second GET right before PR returns base.
							if repoReads >= 3 {
								sha = base
							}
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
						"message": "chore(basecamp): publish approved job test-job",
						"tree":    prepared.resultTree, "parents": []string{base},
					})
					return jsonReply(201, fmt.Sprintf(`{"sha":%q,"tree":{"sha":%q},"parents":[{"sha":%q}]}`, newCommit, prepared.resultTree, base)), nil
				case "POST " + repo + "/git/refs":
					writes = append(writes, "refs")
					jsonFixture(t, req, map[string]string{"ref": "refs/heads/" + branch, "sha": newCommit})
					if tc.name == "branch collision" {
						return jsonReply(422, `{}`), nil
					}
					branchCreated = true
					return jsonReply(201, fmt.Sprintf(`{"ref":"refs/heads/%s","object":{"type":"commit","sha":%q}}`, branch, newCommit)), nil
				case "POST " + repo + "/pulls":
					writes = append(writes, "pulls")
					jsonFixture(t, req, map[string]any{
						"title": "Basecamp job test-job",
						"body":  "Patch validated against `" + base + "`. Review the changes before merging.",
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
					return jsonReply(201, fmt.Sprintf(`{"number":9,"state":"open","draft":%t,"head":{"ref":%q,"sha":%q},"base":{"ref":%q,"sha":%q}}`,
						respDraft, branch, newCommit, respBaseRef, baseSHA)), nil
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
			if r.VerifyOnly && revocationChecks != 1 {
				t.Fatalf("app verification ran %d revocation checks", revocationChecks)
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
				if failure.Stage != execution.Draft || failure.HTTPStatus != 422 {
					t.Fatalf("missing publish failure evidence: %v", events)
				}
				rec, loadErr := LoadTaskRecord(recordPath)
				if loadErr != nil || rec.LastPublishedCommit != newCommit || rec.PendingIntent == nil || rec.PendingIntent.Phase != IntentDraftPR {
					t.Fatalf("expected persisted IntentDraftPR after PR failure, got rec=%+v err=%v", rec, loadErr)
				}
			case "token revocation failed":
				if failure.Stage != execution.TokenCleanup || failure.HTTPStatus != 503 {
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
	injPrepared, err := preparePatch(t.Context(), git, source, base, []byte(injectionPatch), injDigest)
	if err != nil {
		t.Fatal(err)
	}
	var gotRef, gotPRHead, gotPRBase string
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
			return jsonReply(200, `{"total_count":1,"repositories":[{"id":7,"full_name":"owner/repo"}]}`), nil
		case "GET /repos/owner/repo":
			return jsonReply(200, `{"id":7,"full_name":"owner/repo","default_branch":"main"}`), nil
		case "GET /repos/owner/repo/git/ref/heads/main":
			return jsonReply(200, fmt.Sprintf(`{"ref":"refs/heads/main","object":{"type":"commit","sha":%q}}`, base)), nil
		case "GET /repos/owner/repo/git/commits/" + base:
			return jsonReply(200, fmt.Sprintf(`{"sha":%q,"tree":{"sha":%q}}`, base, injPrepared.baseTree)), nil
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
			return jsonReply(201, fmt.Sprintf(`{"number":11,"state":"open","draft":true,"head":{"ref":"basecamp/task-1","sha":%q},"base":{"ref":"main","sha":%q}}`, c1, base)), nil
		case "DELETE /installation/token":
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
	repoID        int64
	fullName      string
	defaultBranch string
	refs          map[string]string
	commits       map[string]syntheticCommit
	prs           map[int64]pullRequestResponse
	nextPR        int64

	// Fault injection hooks for interruption & race tests.
	onPostRef  func(ref, sha string) error
	onPatchRef func(branch, sha string) error
	onPostPR   func(head, base string) error
}

type syntheticCommit struct {
	sha     string
	tree    string
	parents []string
}

func (s *syntheticRepoState) newAPI(t *testing.T, key *rsa.PrivateKey) githubAPI {
	t.Helper()
	const (
		repo        = "/repos/owner/repo"
		token       = "synthetic-installation-token"
		permissions = `"metadata":"read","contents":"write","pull_requests":"write"`
	)
	api := newGitHubAPI()
	api.client.Transport = fixtureTransport(func(req *http.Request) (*http.Response, error) {
		var rawBody []byte
		if req.Body != nil {
			rawBody, _ = io.ReadAll(req.Body)
			req.Body = io.NopCloser(strings.NewReader(string(rawBody)))
		}
		assertNoForbiddenOperation(t, req.Method, req.URL.Path, rawBody)

		auth := strings.TrimPrefix(req.Header.Get("Authorization"), "Bearer ")
		if req.URL.Path == "/app" || req.URL.Path == repo+"/installation" || req.URL.Path == "/app/installations/6/access_tokens" {
			checkJWT(t, auth, &key.PublicKey)
		} else if auth != token {
			t.Fatal("request did not use scoped installation token")
		}
		switch {
		case req.Method == http.MethodGet && req.URL.Path == "/app":
			return jsonReply(200, `{"id":5,"permissions":{`+permissions+`}}`), nil
		case req.Method == http.MethodGet && req.URL.Path == repo+"/installation":
			return jsonReply(200, `{"id":6,"app_id":5,"repository_selection":"selected","permissions":{`+permissions+`}}`), nil
		case req.Method == http.MethodPost && req.URL.Path == "/app/installations/6/access_tokens":
			return jsonReply(201, fmt.Sprintf(`{"token":%q,"expires_at":%q,"permissions":{%s}}`,
				token, time.Now().Add(time.Hour).UTC().Format(time.RFC3339), permissions)), nil
		case req.Method == http.MethodGet && req.URL.Path == "/installation/repositories":
			return jsonReply(200, fmt.Sprintf(`{"total_count":1,"repositories":[{"id":%d,"full_name":%q}]}`, s.repoID, s.fullName)), nil
		case req.Method == http.MethodGet && req.URL.Path == repo:
			return jsonReply(200, fmt.Sprintf(`{"id":%d,"full_name":%q,"default_branch":%q}`, s.repoID, s.fullName, s.defaultBranch)), nil
		case req.Method == http.MethodGet && strings.HasPrefix(req.URL.Path, repo+"/git/ref/heads/"):
			branch := strings.TrimPrefix(req.URL.Path, repo+"/git/ref/heads/")
			sha, ok := s.refs[branch]
			if !ok {
				return jsonReply(404, `{}`), nil
			}
			return jsonReply(200, fmt.Sprintf(`{"ref":"refs/heads/%s","object":{"type":"commit","sha":%q}}`, branch, sha)), nil
		case req.Method == http.MethodGet && strings.HasPrefix(req.URL.Path, repo+"/git/commits/"):
			sha := strings.TrimPrefix(req.URL.Path, repo+"/git/commits/")
			c, ok := s.commits[sha]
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
			// Return the pre-registered result tree matching this base_tree.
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
			if s.onPostRef != nil {
				if err := s.onPostRef(body.Ref, body.SHA); err != nil {
					return nil, err
				}
			}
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
			if s.onPatchRef != nil {
				if err := s.onPatchRef(branch, body.SHA); err != nil {
					return nil, err
				}
			}
			cur, ok := s.refs[branch]
			if !ok {
				return jsonReply(422, `{}`), nil
			}
			// Enforce fast-forward: current tip must be an ancestor of body.SHA.
			next, exists := s.commits[body.SHA]
			if !exists || len(next.parents) != 1 || next.parents[0] != cur {
				return jsonReply(422, `{"message":"Update is not a fast forward"}`), nil
			}
			s.refs[branch] = body.SHA
			// Update any open PR head SHA for this branch (matching GitHub behavior).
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
			if s.onPostPR != nil {
				if err := s.onPostPR(body.Head, body.Base); err != nil {
					return nil, err
				}
			}
			s.nextPR++
			pr := pullRequestResponse{Number: s.nextPR, State: "open", Draft: true}
			pr.Head.Ref = body.Head
			pr.Head.SHA = s.refs[body.Head]
			pr.Base.Ref = body.Base
			pr.Base.SHA = s.refs[body.Base]
			s.prs[pr.Number] = pr
			b, _ := json.Marshal(pr)
			return jsonReply(201, string(b)), nil
		case req.Method == http.MethodGet && req.URL.Path == repo+"/pulls":
			headQ := req.URL.Query().Get("head")
			baseQ := req.URL.Query().Get("base")
			stateQ := req.URL.Query().Get("state")
			owner, _, _ := strings.Cut(s.fullName, "/")
			var matches []pullRequestResponse
			for _, pr := range s.prs {
				if (stateQ == "" || pr.State == stateQ) &&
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
			pr, ok := s.prs[num]
			if !ok {
				return jsonReply(404, `{}`), nil
			}
			b, _ := json.Marshal(pr)
			return jsonReply(200, string(b)), nil
		case req.Method == http.MethodDelete && req.URL.Path == "/installation/token":
			return jsonReply(204, ""), nil
		default:
			t.Fatalf("unexpected synthetic GitHub call: %s %s", req.Method, req.URL.Path)
			return nil, nil
		}
	})
	return api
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

	t.Run("interrupted after ref creation landed on server", func(t *testing.T) {
		recPath, st, api := newFixture(t, "int-after-ref")
		st.onPostRef = func(ref, sha string) error {
			// Server creates ref, then response is dropped.
			st.refs[strings.TrimPrefix(ref, "refs/heads/")] = sha
			return io.ErrUnexpectedEOF
		}
		if _, err := api.publish(t.Context(), git, Request{
			Source: source, TaskRecordPath: recPath, PatchFile: p1Path, PatchSHA256: p1Sum,
			AppID: 5, InstallationID: 6, KeyDir: keyDir,
		}); err == nil {
			t.Fatal("expected dropped POST /git/refs response to fail")
		}
		st.onPostRef = nil

		// Reconcile adopts verified C1 and opens the draft PR without recreating the branch or commit.
		res, err := api.publish(t.Context(), git, Request{
			TaskRecordPath: recPath, ReconcileOnly: true,
			AppID: 5, InstallationID: 6, KeyDir: keyDir,
		})
		if err != nil || res.Branch != "basecamp/int-after-ref" || res.Commit != c1 || res.PullRequest != 1 {
			t.Fatalf("reconcile after landed ref failed: res=%+v err=%v", res, err)
		}
		rec, err := LoadTaskRecord(recPath)
		if err != nil || rec.LastPublishedCommit != c1 || rec.PullRequest != 1 || rec.PendingIntent != nil {
			t.Fatalf("unexpected task record after reconcile: rec=%+v err=%v", rec, err)
		}
	})

	t.Run("interrupted after draft PR created on server", func(t *testing.T) {
		recPath, st, api := newFixture(t, "int-after-pr")
		st.onPostPR = func(head, baseRef string) error {
			// Server creates draft PR #7, then response is dropped.
			pr := pullRequestResponse{Number: 7, State: "open", Draft: true}
			pr.Head.Ref, pr.Head.SHA = head, st.refs[head]
			pr.Base.Ref, pr.Base.SHA = baseRef, st.refs[baseRef]
			st.prs[7] = pr
			return io.ErrUnexpectedEOF
		}
		if _, err := api.publish(t.Context(), git, Request{
			Source: source, TaskRecordPath: recPath, PatchFile: p1Path, PatchSHA256: p1Sum,
			AppID: 5, InstallationID: 6, KeyDir: keyDir,
		}); err == nil {
			t.Fatal("expected dropped POST /pulls response to fail")
		}
		st.onPostPR = nil

		// Retrying with the exact same patch reconciles and adopts PR #7 without opening a duplicate PR.
		res, err := api.publish(t.Context(), git, Request{
			Source: source, TaskRecordPath: recPath, PatchFile: p1Path, PatchSHA256: p1Sum,
			AppID: 5, InstallationID: 6, KeyDir: keyDir,
		})
		if err != nil || res.PullRequest != 7 || res.Commit != c1 || len(st.prs) != 1 {
			t.Fatalf("reconcile did not adopt existing draft PR without duplication: res=%+v prs=%d err=%v", res, len(st.prs), err)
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
		if _, err := api.publish(t.Context(), git, Request{
			Source: source, TaskRecordPath: recPath, PatchFile: p2Path, PatchSHA256: p2Sum,
			AppID: 5, InstallationID: 6, KeyDir: keyDir,
		}); err == nil {
			t.Fatal("expected dropped PATCH /git/refs response to fail")
		}
		st.onPatchRef = nil

		res, err := api.publish(t.Context(), git, Request{
			TaskRecordPath: recPath, ReconcileOnly: true,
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

	t.Run("interrupted with unknown remote commit refuses adoption", func(t *testing.T) {
		recPath, st, api := newFixture(t, "int-unknown")
		st.onPostRef = func(_, _ string) error {
			st.refs["basecamp/int-unknown"] = strings.Repeat("7", 40)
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
			pr := pullRequestResponse{Number: 12, State: "open", Draft: false}
			pr.Head.Ref, pr.Head.SHA = head, st.refs[head]
			pr.Base.Ref, pr.Base.SHA = baseRef, st.refs[baseRef]
			st.prs[12] = pr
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
