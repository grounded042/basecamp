package control

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/grounded042/basecamp/internal/execution"
)

func TestAgentSummarySurvivesRestart(t *testing.T) {
	for _, status := range []string{Succeeded, Failed, Canceled} {
		t.Run(status, func(t *testing.T) {
			dir := shortTestDir(t)
			const secret = "fixture-capability"
			long := strings.Repeat("Checked the workspace and its fixtures. 詳細\n", 4096)
			const prefix = "The agent reports all tests passed."
			want := prefix + "\n\n[redacted]\t[redacted]\n" + long + "End of report."
			runner := standingFixture{run: func(ctx context.Context) error {
				execution.Progress(ctx, "Starting fixture.")
				if status == Canceled {
					<-ctx.Done()
				}
				ctx = execution.WithDiagnosticSecrets(ctx, secret)
				execution.ReportAgentSummary(ctx, prefix+"\r\n\u2029fixture-\u200bcapability\t\x1bBearer synthetic-token\n"+long+"End of report.")
				if status == Failed {
					return execution.Finish(ctx, execution.Patch, execution.PatchRejected, errors.New("fixture patch rejected"))
				}
				return ctx.Err()
			}}
			stop := startControl(t, dir, runner)
			defer func() { stop() }()
			request[ProjectView](t, dir, "POST", "/projects", map[string]string{"id": "demo"})
			request[ProjectView](t, dir, "POST", "/projects/demo/resume", nil)
			const jobs = "/projects/demo/jobs"
			j := request[Job](t, dir, "POST", jobs, map[string]string{"task": "exercise summary"})
			path := jobs + "/" + j.ID
			if status == Canceled {
				waitStatus(t, dir, path, Checking)
				request[Job](t, dir, "POST", path+"/cancel", nil)
			}
			waitStatus(t, dir, path, status)
			stop()

			// Log eviction must not remove the first-class result.
			if err := os.Remove(filepath.Join(dir, "job-"+j.ID+".log")); err != nil {
				t.Fatal(err)
			}
			file := filepath.Join(dir, agentSummaryFile(j.ID))
			if info, err := os.Stat(file); err != nil || info.Mode().Perm() != 0o600 {
				t.Fatalf("summary file is missing or exposed: %v", err)
			}
			data, err := os.ReadFile(file)
			if err != nil || strings.Contains(string(data), secret) || strings.Contains(string(data), "synthetic-token") {
				t.Fatal("summary file could not be read or contains a credential")
			}

			stop = startControl(t, dir, runner)
			got := request[Job](t, dir, "GET", path, nil)
			if got.AgentSummary != want || got.Status != status {
				t.Fatalf("job status = %s; retained summary is %d bytes, want %d bytes with original formatting", got.Status, len(got.AgentSummary), len(want))
			}
			if status == Failed && (got.Failure == nil || got.Failure.Reason != execution.PatchRejected) {
				t.Fatalf("agent claims displaced recorded failure: %+v", got.Failure)
			}
			if list := request[[]Job](t, dir, "GET", jobs, nil); len(list) != 1 || list[0].AgentSummary != "" {
				t.Fatal("agent summary was included in job listing")
			}
		})
	}
}

func TestJobInspectWithoutAgentSummary(t *testing.T) {
	dir := shortTestDir(t)
	const historical = `{"version":1,"projects":{"demo":{"id":"demo","profile_sha256":"fixture"}},"jobs":{"historical":{"id":"historical","project":"demo","status":"succeeded","budget":{}}}}`
	if err := os.WriteFile(filepath.Join(dir, "state.json"), []byte(historical), 0o600); err != nil {
		t.Fatal(err)
	}
	runner := standingFixture{run: func(ctx context.Context) error {
		execution.ReportAgentSummary(ctx, "\t\u200b\x1b\n")
		return errors.New("no final response")
	}}
	stop := startControl(t, dir, runner)
	defer stop()
	const jobs = "/projects/demo/jobs"
	j := request[Job](t, dir, "POST", jobs, map[string]string{"task": "produce no summary"})
	waitStatus(t, dir, jobs+"/"+j.ID, Failed)
	for _, id := range []string{"historical", j.ID} {
		fields := request[map[string]json.RawMessage](t, dir, "GET", jobs+"/"+id, nil)
		if _, ok := fields["agent_summary"]; ok {
			t.Fatalf("job %q has an invented summary", id)
		}
		if _, err := os.Stat(filepath.Join(dir, agentSummaryFile(id))); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("job %q has an unexpected summary file: %v", id, err)
		}
	}
}
