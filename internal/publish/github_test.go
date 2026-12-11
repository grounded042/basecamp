package publish

import (
	"context"
	"crypto/rsa"
	"errors"
	"fmt"
	"net/http"
	"path/filepath"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/grounded042/basecamp/internal/execution"
)

const (
	readToken  = "synthetic-contents-read-token"
	readRepo   = "Owner/Repo"
	readBranch = "release/trunk"
)

// The fixture accepts only the endpoint and credential pairs used to enroll
// and fetch source, plus revocation. It never issues an anonymous response.
type readInstallationFixture struct {
	enrollment, private bool
	installation        string
	grantPermissions    string
	repositoryList      string
	metadataID          int64
	head                string
	revokeStatus        int
	probeStatus         int
	issued, revoked     bool
	probes              int
}

func (f *readInstallationFixture) api(t *testing.T, key *rsa.PrivateKey) githubAPI {
	t.Helper()
	const appPermissions = `"metadata":"read","contents":"write","pull_requests":"write"`
	api := newGitHubAPI()
	api.client.Transport = fixtureTransport(func(req *http.Request) (*http.Response, error) {
		route := req.Method + " " + req.URL.Path
		auth := req.Header.Get("Authorization")
		installationRepo := readRepo
		if f.enrollment {
			installationRepo = "owner/repo"
		}
		switch route {
		case "GET /app", "GET /repos/" + installationRepo + "/installation", "POST /app/installations/6/access_tokens":
			checkJWT(t, strings.TrimPrefix(auth, "Bearer "), &key.PublicKey)
		default:
			if !f.issued || auth != "Bearer "+readToken {
				t.Fatal("repository request did not use the issued read token")
			}
		}
		switch route {
		case "GET /app":
			return jsonReply(200, `{"id":5,"permissions":{`+appPermissions+`}}`), nil
		case "GET /repos/" + installationRepo + "/installation":
			switch f.installation {
			case "missing":
				return jsonReply(404, `{}`), nil
			case "wrong":
				return jsonReply(200, `{"id":9,"app_id":5,"repository_selection":"selected","permissions":{`+appPermissions+`}}`), nil
			case "all":
				return jsonReply(200, `{"id":6,"app_id":5,"repository_selection":"all","permissions":{`+appPermissions+`}}`), nil
			default:
				return jsonReply(200, `{"id":6,"app_id":5,"repository_selection":"selected","permissions":{`+appPermissions+`}}`), nil
			}
		case "POST /app/installations/6/access_tokens":
			want := map[string]any{"permissions": map[string]string{"contents": "read"}}
			if f.enrollment {
				want["repositories"] = []string{"repo"}
			} else {
				want["repository_ids"] = []int64{7}
			}
			jsonFixture(t, req, want)
			f.issued = true
			permissions := f.grantPermissions
			if permissions == "" {
				permissions = `"metadata":"read","contents":"read"`
			}
			return jsonReply(201, fmt.Sprintf(`{"token":%q,"expires_at":%q,"permissions":{%s}}`,
				readToken, time.Now().Add(time.Hour).UTC().Format(time.RFC3339), permissions)), nil
		case "GET /installation/repositories":
			if req.URL.RawQuery != "per_page=2" {
				t.Fatal("repository scope check did not request two entries")
			}
			if f.revoked {
				f.probes++
				if f.probeStatus != 0 {
					return jsonReply(f.probeStatus, `{}`), nil
				}
				return jsonReply(401, `{}`), nil
			}
			if f.repositoryList != "" {
				return jsonReply(200, f.repositoryList), nil
			}
			return jsonReply(200, `{"total_count":1,"repositories":[{"id":7,"full_name":"Owner/Repo"}]}`), nil
		case "GET /repos/" + readRepo:
			id := f.metadataID
			if id == 0 {
				id = 7
			}
			return jsonReply(200, fmt.Sprintf(`{"id":%d,"full_name":%q,"default_branch":%q,"private":%t}`, id, readRepo, readBranch, f.private)), nil
		case "GET /repos/" + readRepo + "/git/ref/heads/" + readBranch:
			return jsonReply(200, fmt.Sprintf(`{"ref":"refs/heads/%s","object":{"type":"commit","sha":%q}}`, readBranch, f.head)), nil
		case "DELETE /installation/token":
			if f.revokeStatus != 0 {
				return jsonReply(f.revokeStatus, fmt.Sprintf(`{"message":%q}`, readToken)), nil
			}
			f.revoked = true
			return jsonReply(204, ""), nil
		default:
			t.Fatalf("unexpected GitHub request: %s", route)
			return nil, nil
		}
	})
	return api
}

func TestResolveRepository(t *testing.T) {
	keyDir := filepath.Join(evalTempSecretsDir(t), "github-app")
	key := enrollFixtureKey(t, keyDir)
	for _, tc := range []struct {
		name      string
		fixture   readInstallationFixture
		wantError string
		wantToken bool
	}{
		{name: "canonical public name and non-main default", wantToken: true},
		{name: "private repository uses the same grant", fixture: readInstallationFixture{private: true}, wantToken: true},
		{name: "private repository outside installation", fixture: readInstallationFixture{installation: "missing"}, wantError: "HTTP 404"},
		{name: "wrong installation", fixture: readInstallationFixture{installation: "wrong"}, wantError: "not an active, repository-selected installation"},
		{name: "all-repository installation", fixture: readInstallationFixture{installation: "all"}, wantError: "not an active, repository-selected installation"},
		{name: "wrong owner from token scope", fixture: readInstallationFixture{repositoryList: `{"total_count":1,"repositories":[{"id":7,"full_name":"Other/Repo"}]}`}, wantError: "not scoped to exactly", wantToken: true},
		{name: "different ID in repository metadata", fixture: readInstallationFixture{metadataID: 8}, wantError: "does not match the trusted assignment", wantToken: true},
		{name: "unconfirmed cleanup prevents enrollment", fixture: readInstallationFixture{revokeStatus: 503}, wantError: "revocation request failed", wantToken: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := tc.fixture
			f.enrollment, f.head = true, strings.Repeat("a", 40)
			got, err := f.api(t, key).resolveRepository(t.Context(), Request{
				Repository: "owner/repo", AppID: 5, InstallationID: 6, KeyDir: keyDir,
			})
			if tc.wantError == "" {
				if want := (RepositoryIdentity{ID: 7, FullName: readRepo, DefaultBranch: readBranch}); err != nil || got != want {
					t.Fatalf("resolution = %+v, %v; want %+v", got, err, want)
				}
			} else if err == nil || !strings.Contains(err.Error(), tc.wantError) || got != (RepositoryIdentity{}) {
				t.Fatalf("resolution = %+v, %v; want no identity and error containing %q", got, err, tc.wantError)
			}
			wantRevoked := tc.wantToken && f.revokeStatus == 0
			if f.issued != tc.wantToken || f.revoked != wantRevoked || (f.probes == 1) != wantRevoked {
				t.Fatalf("token lifecycle: issued %t, revoked %t, probes %d", f.issued, f.revoked, f.probes)
			}
		})
	}
}

func TestInstallationTokenCleanup(t *testing.T) {
	const token = "synthetic-installation-token-1"
	keyDir := filepath.Join(evalTempSecretsDir(t), "github-app")
	key := enrollFixtureKey(t, keyDir)
	for _, tc := range []struct {
		name          string
		deleteStatus  int
		probeStatuses []int
		resolveOnly   bool
		cancelAt      string
		wantProbes    int
		wantElapsed   time.Duration
		wantErr       error
		wantReason    execution.Reason
		wantStatus    int
	}{
		{name: "immediate", probeStatuses: []int{401}, wantProbes: 1},
		{name: "delayed", probeStatuses: []int{200, 200, 401}, wantProbes: 3, wantElapsed: 300 * time.Millisecond},
		{name: "still usable at deadline", probeStatuses: []int{200}, wantProbes: 13, wantElapsed: 10 * time.Second,
			wantErr: context.DeadlineExceeded, wantReason: "token_revocation_verification_failed", wantStatus: 200},
		{name: "unexpected response to DELETE", deleteStatus: 200,
			wantReason: "token_revocation_request_failed", wantStatus: 200},
		{name: "unexpected response to probe", probeStatuses: []int{403}, wantProbes: 1,
			wantReason: "token_revocation_verification_failed", wantStatus: 403},
		{name: "failed probe transport", probeStatuses: []int{0}, wantProbes: 1,
			wantReason: "token_revocation_verification_failed"},
		{name: "probe stalls until deadline", probeStatuses: []int{-1}, wantProbes: 1, wantElapsed: 10 * time.Second,
			wantErr: context.DeadlineExceeded, wantReason: "token_revocation_verification_failed"},
		{name: "canceled before cleanup", cancelAt: "GET /repos/owner/repo", probeStatuses: []int{401}, wantProbes: 1,
			wantErr: context.Canceled},
		{name: "canceled during polling", cancelAt: "GET /installation/repositories", probeStatuses: []int{200, 401},
			wantProbes: 2, wantElapsed: 100 * time.Millisecond},
		{name: "default branch resolution requires confirmation", resolveOnly: true, probeStatuses: []int{503}, wantProbes: 1,
			wantReason: "token_revocation_verification_failed", wantStatus: 503},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				state := &syntheticRepoState{repoID: 7, fullName: "owner/repo", defaultBranch: "main"}
				ctx, cancel := context.WithCancel(t.Context())
				defer cancel()
				var cleanupEvents []execution.Event
				ctx = execution.WithObserver(ctx, func(e execution.Event) error {
					if e.Stage == execution.TokenCleanup {
						cleanupEvents = append(cleanupEvents, e)
					}
					return nil
				})
				var deletes, probes int
				api := newGitHubAPI()
				api.client.Transport = fixtureTransport(func(req *http.Request) (*http.Response, error) {
					route := req.Method + " " + req.URL.Path
					switch {
					case route == "DELETE /installation/token":
						deletes++
						if tc.deleteStatus != 0 {
							return jsonReply(tc.deleteStatus, token), nil
						}
					case deletes != 0 && route == "GET /installation/repositories":
						if req.Header.Get("Authorization") != "Bearer "+token {
							t.Fatal("probe must use the token sent for revocation")
						}
						if route == tc.cancelAt {
							cancel()
						}
						if err := req.Context().Err(); err != nil {
							return nil, err
						}
						if len(tc.probeStatuses) == 0 {
							t.Fatal("unexpected probe after the revocation request failed")
						}
						status := tc.probeStatuses[min(probes, len(tc.probeStatuses)-1)]
						probes++
						switch status {
						case 0:
							return nil, errors.New(token)
						case -1:
							<-req.Context().Done()
							return nil, req.Context().Err()
						default:
							return jsonReply(status, token), nil
						}
					case route == tc.cancelAt && route == "GET /repos/owner/repo":
						cancel()
						return nil, req.Context().Err()
					}
					return state.handleRequest(t, key, req)
				})

				r := Request{Repository: "owner/repo", RepositoryID: 7, AppID: 5, InstallationID: 6, KeyDir: keyDir}
				start := time.Now()
				var err error
				if tc.resolveOnly {
					_, err = api.resolveDefaultBranch(ctx, r)
				} else {
					_, err = api.verifyOnly(ctx, "", r)
				}
				wantFailure := tc.wantReason != "" || tc.wantErr != nil
				if (err != nil) != wantFailure || (tc.wantErr != nil && !errors.Is(err, tc.wantErr)) {
					t.Fatalf("unexpected error (want failure %t, cause %v): %v", wantFailure, tc.wantErr, err)
				}
				if err != nil && strings.Contains(err.Error(), token) {
					t.Fatal("token leaked into a cleanup error")
				}
				if elapsed := time.Since(start); deletes != 1 || probes != tc.wantProbes || elapsed != tc.wantElapsed {
					t.Fatalf("cleanup sent %d DELETEs and %d probes in %s, want 1 DELETE and %d probes in %s",
						deletes, probes, elapsed, tc.wantProbes, tc.wantElapsed)
				}
				want := execution.Event{Stage: execution.TokenCleanup, Outcome: execution.Passed}
				if tc.wantReason != "" {
					want.Outcome, want.Reason, want.HTTPStatus = execution.Failed, tc.wantReason, tc.wantStatus
				}
				started := execution.Event{Stage: execution.TokenCleanup, Outcome: execution.Started}
				if len(cleanupEvents) != 2 || cleanupEvents[0] != started || cleanupEvents[1] != want {
					t.Fatalf("cleanup evidence = %v, want [%v %v]", cleanupEvents, started, want)
				}
			})
		})
	}
}
