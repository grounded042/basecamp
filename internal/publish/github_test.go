package publish

import (
	"context"
	"errors"
	"net/http"
	"path/filepath"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/grounded042/basecamp/internal/execution"
)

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
