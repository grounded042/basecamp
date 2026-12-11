package publish

import (
	"context"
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

func TestResolvePublicRepository(t *testing.T) {
	keyDir := filepath.Join(evalTempSecretsDir(t), "github-app")
	key := enrollFixtureKey(t, keyDir)
	const canonical = "/repos/Owner/Repo"
	for _, tc := range []struct {
		name           string
		discoveredName string
		publicFlag     string
		installation   int64
		verifiedID     int64
		verifiedFlag   string
		wantError      string
		wantToken      bool
	}{
		{name: "canonical name and non-main default", wantToken: true},
		{name: "lookup returns another repository", discoveredName: "Other/Repo", wantError: "does not match the requested"},
		{name: "private repository", publicFlag: "true", wantError: "requires a public GitHub repository"},
		{name: "wrong App installation", installation: 9, wantError: "not an active, repository-selected installation"},
		{name: "different ID when verified by installation", verifiedID: 8, wantError: "does not match the trusted assignment", wantToken: true},
		{name: "became private before verification", verifiedFlag: "true", wantError: "requires a public GitHub repository", wantToken: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			name, publicFlag, verifiedID, verifiedFlag := "Owner/Repo", "false", int64(7), "false"
			if tc.discoveredName != "" {
				name = tc.discoveredName
			}
			if tc.publicFlag != "" {
				publicFlag = tc.publicFlag
			}
			if tc.verifiedID != 0 {
				verifiedID = tc.verifiedID
			}
			if tc.verifiedFlag != "" {
				verifiedFlag = tc.verifiedFlag
			}
			st := &syntheticRepoState{
				repoID: 7, fullName: "Owner/Repo", refs: map[string]string{"release/trunk": strings.Repeat("a", 40)},
			}
			var scoped, revoked bool
			api := newGitHubAPI()
			api.client.Transport = fixtureTransport(func(req *http.Request) (*http.Response, error) {
				route := req.Method + " " + req.URL.Path
				switch route {
				case "GET /repos/owner/repo":
					if req.Header.Get("Authorization") != "" {
						t.Fatal("public discovery sent credentials")
					}
					return jsonReply(200, fmt.Sprintf(`{"id":7,"full_name":%q,"private":%s}`, name, publicFlag)), nil
				case "POST /app/installations/6/access_tokens":
					jsonFixture(t, req, map[string]any{
						"repository_ids": []int64{7},
						"permissions":    map[string]string{"contents": "write", "pull_requests": "write"},
					})
					// jsonFixture consumes the body; the shared fixture does not need it for this route.
					req.Body = nil
					scoped = true
				case "GET " + canonical:
					if !scoped || req.Header.Get("Authorization") != "Bearer synthetic-installation-token-1" {
						t.Fatal("identity verification did not use the installation token")
					}
					return jsonReply(200, fmt.Sprintf(`{"id":%d,"full_name":"Owner/Repo","default_branch":"release/trunk","private":%s}`,
						verifiedID, verifiedFlag)), nil
				case "DELETE /installation/token":
					revoked = true
				}
				return st.handleRequest(t, key, req)
			})
			installation := int64(6)
			if tc.installation != 0 {
				installation = tc.installation
			}
			got, err := api.resolvePublicRepository(t.Context(), Request{
				Repository: "owner/repo", AppID: 5, InstallationID: installation, KeyDir: keyDir,
			})
			if tc.wantError == "" {
				if want := (RepositoryIdentity{ID: 7, FullName: "Owner/Repo", DefaultBranch: "release/trunk"}); err != nil || got != want {
					t.Fatalf("resolution = %+v, %v; want %+v", got, err, want)
				}
			} else if err == nil || !strings.Contains(err.Error(), tc.wantError) {
				t.Fatalf("resolution = %+v, %v; want error containing %q", got, err, tc.wantError)
			}
			if scoped != tc.wantToken || revoked != tc.wantToken || len(st.activeTokens) != 0 {
				t.Fatalf("token lifecycle: issued %t, revoked %t, active %d", scoped, revoked, len(st.activeTokens))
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
