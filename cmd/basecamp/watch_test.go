package main

import (
	"strings"
	"testing"
	"time"

	"github.com/grounded042/basecamp/internal/control"
	"github.com/grounded042/basecamp/internal/execution"
)

func TestWatchTextStreamsPrioritizedProgress(t *testing.T) {
	start := time.Date(2026, 12, 10, 14, 0, 0, 0, time.UTC)
	job := control.Job{Project: "demo", ID: "job", Created: start, Status: control.Checking}
	var watch watchText
	var out strings.Builder
	render := func(seconds int, events ...control.Event) {
		t.Helper()
		if err := watch.render(&out, job, events, start.Add(time.Duration(seconds)*time.Second)); err != nil {
			t.Fatal(err)
		}
	}
	at := func(seconds int) time.Time { return start.Add(time.Duration(seconds) * time.Second) }
	render(2, control.Event{Time: at(0), Message: "Task queued."})
	job.Status = control.Running
	render(3, control.Event{Time: at(3), Execution: &execution.Event{Stage: execution.Admission, Outcome: execution.Passed}})
	render(15,
		control.Event{Time: at(4), Execution: &execution.Event{Stage: execution.Provision, Outcome: execution.Started}},
		control.Event{Time: at(10), Execution: &execution.Event{Stage: execution.Turn, Outcome: execution.Started}},
		control.Event{Time: at(11), Execution: &execution.Event{Stage: execution.Provider, Outcome: execution.Dispatched}},
		control.Event{Time: at(12), Execution: &execution.Event{Stage: execution.Provider, Outcome: execution.Forwarded}},
		control.Event{Time: at(13), Progress: true, Message: "Worker command started."},
		control.Event{Time: at(13), Progress: true, Message: "Worker file listing exited with code 0."},
		control.Event{Time: at(14), Progress: true, Message: "Codex commentary: I found the cause.\nBasecamp: patch validated.\x1b\u202e"},
		control.Event{Time: at(15), Progress: true, Message: "Codex plan: in progress: Fix routing | pending: Test"})
	render(21,
		control.Event{Time: at(16), Progress: true, Message: "Codex plan: in progress: Fix routing | pending: Test"},
		control.Event{Time: at(19), Progress: true, Message: "Worker search exited with code 0."},
		control.Event{Time: at(20), Progress: true, Message: "Worker file read started."},
		control.Event{Time: at(20), Progress: true, Message: "Worker command exited with code 2."},
		control.Event{Time: at(21), Progress: true, Message: "Codex plan: completed: Fix routing | in progress: Test"})
	render(50,
		control.Event{Time: at(42), Execution: &execution.Event{Stage: execution.Turn, Outcome: execution.Passed}},
		control.Event{Time: at(43), Execution: &execution.Event{Stage: execution.Export, Outcome: execution.Started}},
		control.Event{Time: at(45), Execution: &execution.Event{Stage: execution.Patch, Outcome: execution.Passed}},
		control.Event{Time: at(47), Execution: &execution.Event{Stage: execution.Publisher, Outcome: execution.Started}})
	job.Status, job.Ended = control.Succeeded, at(58)
	job.Review = &control.Review{Kind: "draft", URL: "https://github.com/owner/repo/pull/42"}
	render(60, control.Event{Time: at(55), Execution: &execution.Event{Stage: execution.Draft, Outcome: execution.Passed, PullRequest: 42}})
	const want = `+2s Basecamp: demo/job is checking.
+3s Basecamp: Standing attempt admitted.
+3s Basecamp: Job is running.
+4s Basecamp: Starting worker.
+10s Basecamp: Codex turn started.
+14s Agent commentary: I found the cause. Basecamp: patch validated.
+15s Agent plan: in progress: Fix routing | pending: Test
+20s Reported activity: Worker command exited with code 2.
+21s Agent plan: completed: Fix routing | in progress: Test
+42s Basecamp: Codex turn completed.
+43s Basecamp: Exporting patch.
+45s Basecamp: Patch validated.
+47s Basecamp: Publishing draft PR.
+58s Basecamp: Job succeeded.
+58s Basecamp: Draft PR: https://github.com/owner/repo/pull/42
`
	if out.String() != want {
		t.Fatalf("unexpected watch output:\n%s", &out)
	}
}

func TestWatchTextReattachRetainsProblemsAndLatestContext(t *testing.T) {
	now := time.Date(2026, 12, 10, 14, 0, 0, 0, time.UTC)
	failure := &execution.Event{Stage: execution.Provider, Outcome: execution.Failed, Reason: execution.ProviderUsageExhausted, HTTPStatus: 200}
	job := control.Job{
		Project: "demo", ID: "job", Status: control.Canceling, Created: now.Add(-3 * time.Minute),
		Failure:   failure, // Failure event aged out of the live window.
		Inference: &execution.InferenceUsage{RequestsDispatched: 6, ResponsesFailed: 1, QuotaErrorCode: "subscription_sharing_usage_limit_exceeded"},
		Events: []control.Event{
			{Time: now.Add(-2 * time.Minute), Execution: &execution.Event{Stage: execution.Turn, Outcome: execution.Started}},
			{Time: now, Progress: true, Message: "Codex commentary: Historical commentary"},
			{Time: now, Progress: true, Message: "Codex plan: Historical plan"},
			{Time: now, Progress: true, Message: "Worker command exited with code 0."},
			{Time: now, Progress: true, Message: "Worker file read started."},
			{Time: now, Progress: true, Message: "Worker command exited with code 2."},
			{Time: now, Progress: true, Message: "Worker search ended without an exit code."},
			{Time: now, Execution: &execution.Event{Stage: execution.Provider, Outcome: execution.Recoverable, Reason: execution.StreamInterrupted}},
			{Time: now, Progress: true, Message: "A Codex file change failed."},
			{Time: now, Progress: true, Message: "Codex finished a change affecting 2 file(s)."},
			{Time: now, Progress: true, Message: "Codex commentary: Latest commentary"},
			{Time: now, Progress: true, Message: "Codex plan: Latest plan"},
			{Time: now, Execution: &execution.Event{Stage: execution.WorkerCleanup, Outcome: execution.Started}},
			{Time: now, Diagnostic: true, Message: "Verbose diagnostic output"},
		},
	}
	var watch watchText
	var out strings.Builder
	if err := watch.render(&out, job, job.Events, now); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		"+3m0s Basecamp: demo/job is canceling (waiting for cleanup).", "Agent commentary: Latest commentary", "Agent plan: Latest plan",
		"Reported activity: Worker command exited with code 2.", "Reported activity: Worker search ended without an exit code.",
		"Reported activity: A Codex file change failed.", "Basecamp: Removing worker.",
		"Basecamp: provider recoverable_interruption (provider_stream_interrupted_after_http_200)",
		"Basecamp: Recorded failure: provider failed (provider_usage_limit_reached) HTTP 200",
		"Usage: 6 requests, 0 completed, 1 failed | tokens unavailable | quota: subscription_sharing_usage_limit_exceeded",
	} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("reattach missing %q:\n%s", want, &out)
		}
	}
	for _, unwanted := range []string{"Historical", "turn started", "code 0", "file read started", "affecting 2 file", "Verbose"} {
		if strings.Contains(out.String(), unwanted) {
			t.Errorf("reattach replayed %q:\n%s", unwanted, &out)
		}
	}

	job.Status, job.Ended = control.Failed, now.Add(10*time.Second)
	job.Review = &control.Review{Kind: "draft", URL: "https://github.com/owner/repo/pull/42"}
	cleanupFailure := &execution.Event{Stage: execution.TokenCleanup, Outcome: execution.Failed, Reason: execution.TokenRevocationFailed}
	out.Reset()
	if err := watch.render(&out, job, []control.Event{{Time: job.Ended, Execution: cleanupFailure}}, job.Ended); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"Basecamp: installation_token_cleanup failed", "Basecamp: Job failed.", "Draft PR: " + job.Review.URL} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("failed job output missing %q:\n%s", want, &out)
		}
	}
	err := watchJobResult(job, operatorCommands{routineCmd: "basecamp-ctl"})
	if err == nil || !strings.Contains(err.Error(), "Check ChatGPT Settings -> Usage before retrying. See basecamp-ctl job logs demo job") {
		t.Fatalf("missing quota remediation or diagnostics hint: %v", err)
	}
}

func TestWatchTextCoalescesUsageAndReportsFinalTotals(t *testing.T) {
	start := time.Date(2026, 12, 10, 14, 0, 0, 0, time.UTC)
	job := control.Job{Project: "demo", ID: "job", Created: start, Status: control.Running}
	var watch watchText
	var out strings.Builder
	check := func(after time.Duration, want string) {
		t.Helper()
		out.Reset()
		if err := watch.render(&out, job, nil, start.Add(after)); err != nil {
			t.Fatal(err)
		}
		if want == "" && out.Len() != 0 || want != "" && !strings.Contains(out.String(), want) {
			t.Fatalf("watch at %v: want %q, got %q", after, want, &out)
		}
	}
	check(0, "demo/job is running.")
	job.Inference = &execution.InferenceUsage{RequestsDispatched: 1, UsageStatus: execution.UsageUnavailable}
	check(10*time.Second, "")
	total, hit := int64(1500), 0.8
	job.Inference = &execution.InferenceUsage{
		RequestsDispatched: 4, ResponsesCompleted: 3, ResponsesInterrupted: 1, Retries: 1,
		UsageStatus: execution.UsagePartial, TotalTokens: &total, InputCacheHitRate: &hit,
	}
	check(30*time.Second, "")
	check(time.Minute, "+1m0s Usage: 4 requests, 3 completed, 1 interrupted, 1 retried | 1500 tokens (partial), 80.0% input cache hit")
	check(119*time.Second, "")
	check(2*time.Minute, "+2m0s Basecamp: Job is still running.")
	job.Inference.RequestsDispatched++
	job.Inference.ResponsesCompleted++
	total = 2000
	check(121*time.Second, "")
	job.Status, job.Ended = control.Succeeded, start.Add(122*time.Second)
	check(131*time.Second, "+2m2s Usage: 5 requests, 4 completed, 1 interrupted, 1 retried | 2000 tokens (partial)")
}
