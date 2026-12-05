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
		t.Fatalf("unexpected request body for %s", r.URL.Path)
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

func TestPublishAgainstSyntheticGitHub(t *testing.T) {
	git, source, base := sourceFixture(t)
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	files := evalTempSecretsDir(t)
	keyDir := filepath.Join(files, "github-app")
	patchPath := filepath.Join(files, "job.patch")
	keyData := pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(key)})
	if _, err := EnrollKey(t.Context(), keyDir, keyData); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(patchPath, []byte(textPatch), 0o600); err != nil {
		t.Fatal(err)
	}
	r := Request{
		Repository: "owner/repo", Source: source, Base: base, JobID: "test-job", Check: "checks/test",
		PatchFile: patchPath, PatchSHA256: patchDigest(textPatch), KeyDir: keyDir,
		RepositoryID: 7, AppID: 5, InstallationID: 6, CIAppID: 42,
	}
	prepared, err := preparePatch(context.Background(), git, source, base, []byte(textPatch), r.PatchSHA256)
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
	for _, tc := range []struct {
		name         string
		mint, revoke int
		writes       []string
		result       Result
		useOwnerGH   bool
		ownerChanges int
	}{
		{name: "published", mint: 1, revoke: 1, writes: []string{"trees", "commits", "refs", "pulls"}, result: Result{branch, 9}},
		{name: "published with owner lookup", mint: 1, revoke: 1, writes: []string{"trees", "commits", "refs", "pulls"}, result: Result{branch, 9}, useOwnerGH: true},
		{name: "owner login lost", mint: 1, revoke: 1, useOwnerGH: true, ownerChanges: 1},
		{name: "owner ruleset changed before ref", mint: 1, revoke: 1, writes: []string{"trees", "commits"}, useOwnerGH: true, ownerChanges: 2},
		{name: "owner ruleset changed before PR", mint: 1, revoke: 1, writes: []string{"trees", "commits", "refs"}, result: Result{Branch: branch}, useOwnerGH: true, ownerChanges: 3},
		{name: "relative key dir"},
		{name: "missing key dir"},
		{name: "unsafe key dir"},
		{name: "verify app only", mint: 1, revoke: 1, useOwnerGH: true},
		{name: "verify app with pinned base", mint: 1, revoke: 1, useOwnerGH: true},
		{name: "verify app with stale base", mint: 1, revoke: 1},
		{name: "verify app with denied owner lookup", mint: 1, revoke: 1, useOwnerGH: true, ownerChanges: 1},
		{name: "verify app with missing protection evidence", mint: 1, revoke: 1},
		{name: "verify app token remains usable", mint: 1, revoke: 1},
		{name: "extra app permission"},
		{name: "wrong token scope", mint: 1, revoke: 1},
		{name: "extra token permission", mint: 1, revoke: 1},
		{name: "expired token", mint: 1, revoke: 1},
		{name: "hidden bypass", mint: 1, revoke: 1},
		{name: "redirect", mint: 1, revoke: 1},
		{name: "stale revision", mint: 1, revoke: 1},
		{name: "different tree", mint: 1, revoke: 1},
		{name: "existing job branch", mint: 1, revoke: 1},
		{name: "wrong uploaded tree", mint: 1, revoke: 1, writes: []string{"trees"}},
		{name: "protection changed before ref", mint: 1, revoke: 1, writes: []string{"trees", "commits"}},
		{name: "branch collision", mint: 1, revoke: 1, writes: []string{"trees", "commits", "refs"}},
		{name: "protection changed after ref", mint: 1, revoke: 1, writes: []string{"trees", "commits", "refs"}, result: Result{Branch: branch}},
		{name: "job branch changed after ref", mint: 1, revoke: 1, writes: []string{"trees", "commits", "refs"}, result: Result{Branch: branch}},
		{name: "PR failed", mint: 1, revoke: 1, writes: []string{"trees", "commits", "refs", "pulls"}, result: Result{Branch: branch}},
		{name: "token revocation failed", mint: 1, revoke: 1, writes: []string{"trees", "commits", "refs", "pulls"}, result: Result{branch, 9}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := r
			switch tc.name {
			case "relative key dir":
				r.KeyDir = "relative/github-app"
			case "missing key dir":
				r.KeyDir = filepath.Join(files, "absent-github-app")
			case "unsafe key dir":
				r.KeyDir = "/nix/store/00000000000000000000000000000000-basecamp/github-app"
			case "verify app only", "verify app token remains usable":
				r.VerifyOnly = true
				r.Source, r.Base, r.JobID, r.PatchFile, r.PatchSHA256 = "", "", "", "", ""
			case "verify app with pinned base", "verify app with stale base", "verify app with denied owner lookup", "verify app with missing protection evidence":
				r.VerifyOnly = true
				r.JobID, r.PatchFile, r.PatchSHA256 = "", "", ""
			}
			if tc.useOwnerGH {
				r.OwnerGH = ownerGHFixture(t, `
	case "$8" in
		'repos/owner/repo/rulesets/1?includes_parents=true') id=1 ;;
		'repos/owner/repo/rulesets/2?includes_parents=true') id=2 ;;
		*) exit 2 ;;
	esac
	IFS= read -r updated < "${0%/*}/revision" || exit 2
	[ "$updated" != denied ] || exit 4
	printf '{"id":%s,"target":"branch","enforcement":"active","updated_at":"%s","bypass_actors":[]}\n' "$id" "$updated"
`)
			}
			var mint, revoke, rulesReads, revocationChecks int
			var writes []string
			branchCreated := false
			api := newGitHubAPI()
			api.client.Transport = fixtureTransport(func(req *http.Request) (*http.Response, error) {
				if req.URL.Scheme != "https" || req.URL.Host != "api.github.com" || req.Header.Get("X-GitHub-Api-Version") != "2026-03-10" {
					t.Fatal("unexpected GitHub destination or API version")
				}
				path, method := req.URL.Path, req.Method
				auth := strings.TrimPrefix(req.Header.Get("Authorization"), "Bearer ")
				if path == "/app" || path == repo+"/installation" || path == "/app/installations/6/access_tokens" {
					checkJWT(t, auth, &key.PublicKey)
				} else if auth != token {
					t.Fatal("request did not use the scoped installation token")
				}
				if method == http.MethodPost && req.GetBody != nil {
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
				case "GET " + repo + "/rules/branches/main":
					rulesReads++
					if tc.useOwnerGH {
						revision := "2026-11-28T00:00:00Z"
						if tc.ownerChanges > 0 && rulesReads >= tc.ownerChanges {
							revision = "2026-11-29T00:00:00Z"
							if tc.name == "owner login lost" || tc.name == "verify app with denied owner lookup" {
								revision = "denied"
							}
						}
						if err := os.WriteFile(filepath.Join(filepath.Dir(r.OwnerGH), "revision"), []byte(revision+"\n"), 0o600); err != nil {
							t.Fatal(err)
						}
					}
					if tc.name == "redirect" {
						response := jsonReply(307, "")
						response.Header.Set("Location", "https://another.invalid/collect")
						return response, nil
					}
					if (tc.name == "protection changed before ref" && rulesReads > 1) ||
						(tc.name == "protection changed after ref" && rulesReads > 2) {
						return jsonReply(200, `[]`), nil
					}
					return jsonReply(200, effectiveRulesFixture), nil
				case "GET " + repo + "/rulesets/1":
					if tc.useOwnerGH {
						t.Fatal("supervised verification used the App token to read ruleset details")
					}
					if tc.name == "hidden bypass" || tc.name == "verify app with missing protection evidence" {
						return jsonReply(200, `{"id":1,"target":"branch","enforcement":"active"}`), nil
					}
					return jsonReply(200, `{"id":1,"target":"branch","enforcement":"active","bypass_actors":[]}`), nil
				case "GET " + repo + "/rulesets/2":
					if tc.useOwnerGH {
						t.Fatal("supervised verification used the App token to read ruleset details")
					}
					return jsonReply(200, `{"id":2,"target":"branch","enforcement":"active","bypass_actors":[]}`), nil
				case "GET " + repo + "/git/ref/heads/main":
					sha := base
					if tc.name == "stale revision" || tc.name == "verify app with stale base" {
						sha = newCommit
					}
					return jsonReply(200, fmt.Sprintf(`{"ref":"refs/heads/main","object":{"type":"commit","sha":%q}}`, sha)), nil
				case "GET " + repo + "/git/commits/" + base:
					tree := prepared.baseTree
					if tc.name == "different tree" {
						tree = newCommit
					}
					return jsonReply(200, fmt.Sprintf(`{"sha":%q,"tree":{"sha":%q}}`, base, tree)), nil
				case "GET " + repo + "/git/ref/heads/" + branch:
					if branchCreated {
						sha := newCommit
						if tc.name == "job branch changed after ref" {
							sha = base
						}
						return jsonReply(200, fmt.Sprintf(`{"ref":"refs/heads/%s","object":{"type":"commit","sha":%q}}`, branch, sha)), nil
					}
					if tc.name == "existing job branch" {
						return jsonReply(200, `{}`), nil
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
						"body":  "Patch validated against `" + base + "`. Review the changes before merging.", "head": branch, "base": "main", "draft": true,
					})
					if tc.name == "PR failed" {
						return jsonReply(422, `{"message":"synthetic-installation-token"}`), nil
					}
					return jsonReply(201, fmt.Sprintf(`{"number":9,"draft":true,"head":{"ref":%q,"sha":%q},"base":{"ref":"main","sha":%q}}`, branch, newCommit, base)), nil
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
			if (err == nil) != (tc.name == "published" || tc.name == "published with owner lookup" || tc.name == "verify app only" || tc.name == "verify app with pinned base") ||
				(err != nil && strings.Contains(err.Error(), token)) {
				t.Fatalf("unexpected result error: %v", err)
			}
			if r.VerifyOnly && (revocationChecks != 1 || rulesReads != 1) {
				t.Fatalf("app verification ran %d rules checks and %d revocation checks", rulesReads, revocationChecks)
			}
			branch, draft, basePassed := false, int64(0), false
			var failure execution.Event
			for _, event := range events {
				if strings.Contains(event.String(), token) {
					t.Fatal("token made it into durable evidence")
				}
				if event.Outcome == execution.Passed {
					branch = branch || event.Stage == execution.Branch
					basePassed = basePassed || event.Stage == execution.Base
					if event.Stage == execution.Draft {
						draft = event.PullRequest
					}
				}
				if event.Outcome == execution.Failed && failure.Stage == "" {
					failure = event
				}
			}
			if branch != (tc.result.Branch != "") || draft != tc.result.PullRequest {
				t.Fatalf("missing confirmed publishing evidence: %v", events)
			}
			switch tc.name {
			case "missing key dir", "unsafe key dir":
				if failure.Stage != execution.AppSigning || failure.Reason != execution.SigningFailed {
					t.Fatalf("unexpected signing refusal: %v", events)
				}
			case "verify app with pinned base":
				if !basePassed {
					t.Fatal("preflight skipped the pinned base check")
				}
			case "verify app with stale base":
				if failure.Stage != execution.Base || failure.Reason != execution.BaseFailed {
					t.Fatalf("unexpected base refusal: %v", events)
				}
			case "verify app with denied owner lookup", "verify app with missing protection evidence":
				if failure.Stage != execution.Protection || failure.Reason != execution.ProtectionFailed {
					t.Fatalf("unexpected ruleset refusal: %v", events)
				}
			case "PR failed":
				if failure.Stage != execution.Draft || failure.HTTPStatus != 422 {
					t.Fatalf("missing publish failure evidence: %v", events)
				}
			case "token revocation failed":
				if failure.Stage != execution.TokenCleanup || failure.HTTPStatus != 503 {
					t.Fatalf("missing cleanup failure evidence: %v", events)
				}
			}
			if result != tc.result || mint != tc.mint || revoke != tc.revoke || !reflect.DeepEqual(writes, tc.writes) {
				t.Fatalf("result=%+v mint=%d revoke=%d writes=%v", result, mint, revoke, writes)
			}
		})
	}
}
