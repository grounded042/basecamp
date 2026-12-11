package main

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"slices"
	"strings"
	"time"
	"unicode"

	"github.com/grounded042/basecamp/internal/control"
	"github.com/grounded042/basecamp/internal/execution"
)

func watchJob(ctx context.Context, w io.Writer, dir, source, path string, jsonLines bool, op operatorCommands) error {
	ticker := time.NewTicker(500 * time.Millisecond)
	defer ticker.Stop()
	type eventKey struct {
		time    time.Time
		message string
	}
	seen := make(map[eventKey]bool)
	text := watchText{}
	enc := json.NewEncoder(w)
	for {
		raw, err := control.Request(ctx, dir, "GET", path, nil)
		if err != nil {
			return describeControlError(dir, source, err, op)
		}
		var j control.Job
		if err := json.Unmarshal(raw, &j); err != nil {
			return err
		}
		current := make(map[eventKey]bool, len(j.Events))
		var fresh []control.Event
		for _, e := range j.Events {
			key := eventKey{e.Time, e.Message}
			current[key] = true
			if seen[key] {
				continue
			}
			if jsonLines {
				if err := enc.Encode(e); err != nil {
					return err
				}
			} else {
				fresh = append(fresh, e)
			}
		}
		seen = current
		if !jsonLines {
			if err := text.render(w, j, fresh, time.Now()); err != nil {
				return err
			}
		}
		if watchDone(j.Status) {
			return watchJobResult(j, op)
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-ticker.C:
		}
	}
}

func watchDone(status string) bool {
	switch status {
	case control.Queued, control.Checking, control.Running, control.Canceling:
		return false
	default:
		return true
	}
}

func watchJobResult(j control.Job, op operatorCommands) error {
	if j.Status == control.Succeeded {
		return nil
	}
	logs := op.routine("job", "logs", j.Project, j.ID)
	if j.Failure != nil {
		if j.Failure.Reason == execution.ProviderUsageExhausted {
			code := ""
			if j.Inference != nil && j.Inference.QuotaErrorCode != "" {
				code = " [" + safeWatchText(j.Inference.QuotaErrorCode) + "]"
			}
			return fmt.Errorf("job ended with status %s: subscription usage limit reached%s. Check ChatGPT Settings -> Usage before retrying. See %s", j.Status, code, logs)
		}
		return fmt.Errorf("job ended with status %s (%s). See %s", j.Status, j.Failure.String(), logs)
	}
	return fmt.Errorf("job ended with status %s. See %s", j.Status, logs)
}

const watchSummaryInterval = time.Minute

type watchText struct {
	status, plan, usage     string
	lastOutput, nextSummary time.Time
	failure                 *execution.Event
}

func (s *watchText) render(w io.Writer, j control.Job, fresh []control.Event, now time.Time) error {
	first := s.status == ""
	done := watchDone(j.Status)
	showReview := (first || done) && j.Review != nil && j.Review.URL != ""
	stamp := now
	if !j.Ended.IsZero() {
		stamp = j.Ended
	}
	var out strings.Builder
	line := func(at time.Time, text string) {
		if at.IsZero() || j.Created.IsZero() {
			fmt.Fprintln(&out, safeWatchText(text))
			return
		}
		elapsed := max(0, at.Sub(j.Created)).Truncate(time.Second)
		fmt.Fprintf(&out, "+%s %s\n", elapsed, safeWatchText(text))
	}
	status := j.Status
	if status == control.Canceling {
		status += " (waiting for cleanup)"
	}
	state := "is " + status
	if done {
		state = status
	}
	if first {
		line(stamp, fmt.Sprintf("Basecamp: %s/%s %s.", j.Project, j.ID, state))
	}

	// On attach, show the latest milestone, commentary and plan in their
	// original order, plus retained problems. The full history is in job logs.
	var latest [watchKindCount]int
	if first {
		for i, e := range fresh {
			kind, _ := watchEventText(e)
			latest[kind] = i
		}
	}
	for i, e := range fresh {
		kind, text := watchEventText(e)
		if kind == watchHidden || (first && kind != watchProblem && (kind == watchActivity || i != latest[kind])) {
			continue
		}
		if showReview && e.Execution != nil && e.Execution.Stage == execution.Draft && e.Execution.Outcome == execution.Passed {
			continue
		}
		if kind == watchPlan {
			if text == s.plan {
				continue
			}
			s.plan = text
		}
		line(e.Time, text)
	}
	// The daemon retains the first failure separately from its live event window.
	if j.Failure != nil && (s.failure == nil || *j.Failure != *s.failure) {
		if !slices.ContainsFunc(j.Events, func(e control.Event) bool {
			return e.Execution != nil && *e.Execution == *j.Failure
		}) {
			line(stamp, "Basecamp: Recorded failure: "+j.Failure.String())
		}
		s.failure = j.Failure
	}
	if !first && s.status != j.Status {
		line(stamp, "Basecamp: Job "+state+".")
	}
	s.status = j.Status

	if first || done || !now.Before(s.nextSummary) {
		usage := formatWatchUsageLine(j.Inference)
		if usage != "" && (done || usage != s.usage) {
			line(stamp, usage)
			s.usage = usage
		}
		s.nextSummary = now.Add(watchSummaryInterval)
	}
	if showReview {
		line(stamp, "Basecamp: Draft PR: "+j.Review.URL)
	}
	if out.Len() == 0 && now.Sub(s.lastOutput) >= watchSummaryInterval {
		line(stamp, "Basecamp: Job is still "+status+".")
	}
	if out.Len() == 0 {
		return nil
	}
	s.lastOutput = now
	_, err := io.WriteString(w, out.String())
	return err
}

type watchEventKind int

const (
	watchHidden watchEventKind = iota
	watchMilestone
	watchCommentary
	watchPlan
	watchProblem
	watchActivity
	watchKindCount
)

func watchEventText(e control.Event) (watchEventKind, string) {
	if e.Diagnostic {
		return watchHidden, ""
	}
	if ev := e.Execution; ev != nil {
		switch ev.Outcome {
		case execution.Failed, execution.Recoverable:
			return watchProblem, "Basecamp: " + ev.String()
		case execution.Dispatched, execution.Forwarded:
			return watchHidden, ""
		}
		milestone := watchMilestones[ev.Stage]
		text := milestone.started
		if ev.Outcome == execution.Passed {
			text = milestone.passed
		}
		if ev.Stage == execution.Draft && ev.Outcome == execution.Passed {
			text = fmt.Sprintf("Draft PR #%d confirmed.", ev.PullRequest)
		}
		if text != "" {
			return watchMilestone, "Basecamp: " + text
		}
		return watchHidden, ""
	}
	if e.Progress {
		if text, ok := strings.CutPrefix(e.Message, "Codex commentary: "); ok {
			return watchCommentary, "Agent commentary: " + text
		}
		if text, ok := strings.CutPrefix(e.Message, "Codex plan: "); ok {
			return watchPlan, "Agent plan: " + text
		}
		for _, action := range []string{"Worker command", "Worker file read", "Worker search", "Worker file listing"} {
			if rest, ok := strings.CutPrefix(e.Message, action+" "); ok && (rest == "started." || rest == "exited with code 0.") {
				return watchHidden, ""
			}
		}
		kind := watchProblem
		if strings.HasPrefix(e.Message, "Codex finished a change affecting ") || e.Message == "Codex compacted its context." {
			kind = watchActivity
		}
		return kind, "Reported activity: " + e.Message
	}
	// Job.Status already represents these lifecycle messages.
	switch e.Message {
	case "Task queued.", "Checking standing prerequisites before attempt admission.", "Execution started.", "Execution completed.", "Execution failed.",
		"Queued task canceled.", "Cancellation requested. Waiting for cleanup.", "Execution stopped after a cancellation request.":
		return watchHidden, ""
	case "Job diagnostics could not be saved.", "Execution interrupted by daemon shutdown.",
		"Daemon restarted during execution. Verify attempt ledger, worker cleanup and publishing before resuming.":
		return watchProblem, "Basecamp: " + e.Message
	default:
		return watchMilestone, "Basecamp: " + e.Message
	}
}

// Keep the main milestones visible. The detailed evidence for intermediate
// checks is still in the event stream (-json) and in job logs.
var watchMilestones = map[execution.Stage]struct{ started, passed string }{
	execution.Admission:           {passed: "Standing attempt admitted."},
	execution.Provision:           {started: "Starting worker."},
	execution.Executor:            {started: "Connecting Codex to the worker."},
	execution.Turn:                {started: "Codex turn started.", passed: "Codex turn completed."},
	execution.SubscriptionRenewal: {started: "Renewing subscription session.", passed: "Subscription session renewed."},
	execution.Export:              {started: "Exporting patch.", passed: "Patch exported."},
	execution.WorkerCleanup:       {started: "Removing worker.", passed: "Worker removed."},
	execution.Patch:               {passed: "Patch validated."},
	execution.Publisher:           {started: "Publishing draft PR."},
	execution.Branch:              {passed: "Task branch confirmed."},
}

// The daemon redacts progress before storing it. Keep each text entry on a
// single terminal-safe line, including when stdout is redirected.
func safeWatchText(s string) string {
	return strings.Join(strings.Fields(strings.Map(func(r rune) rune {
		if unicode.IsSpace(r) {
			return ' '
		}
		if unicode.IsControl(r) || unicode.Is(unicode.Cf, r) {
			return -1
		}
		return r
	}, s)), " ")
}

func formatWatchUsageLine(u *execution.InferenceUsage) string {
	if u == nil || (u.RequestsDispatched == 0 && u.ResponsesCompleted == 0 && u.ResponsesFailed == 0 &&
		u.ResponsesInterrupted == 0 && u.Retries == 0 && u.TotalTokens == nil && u.InputTokens == nil && u.OutputTokens == nil && u.QuotaErrorCode == "") {
		return ""
	}
	counts := fmt.Sprintf("Usage: %d requests, %d completed", u.RequestsDispatched, u.ResponsesCompleted)
	for _, n := range []struct {
		count int
		label string
	}{{u.ResponsesFailed, "failed"}, {u.ResponsesInterrupted, "interrupted"}, {u.Retries, "retried"}} {
		if n.count > 0 {
			counts += fmt.Sprintf(", %d %s", n.count, n.label)
		}
	}
	tokens := "tokens unavailable"
	if u.UsageStatus == execution.UsageComplete || u.UsageStatus == execution.UsagePartial {
		switch {
		case u.TotalTokens != nil:
			tokens = fmt.Sprintf("%d tokens", *u.TotalTokens)
		case u.InputTokens != nil && u.OutputTokens != nil:
			tokens = fmt.Sprintf("%d input / %d output tokens", *u.InputTokens, *u.OutputTokens)
		case u.InputTokens != nil:
			tokens = fmt.Sprintf("%d input tokens", *u.InputTokens)
		case u.OutputTokens != nil:
			tokens = fmt.Sprintf("%d output tokens", *u.OutputTokens)
		}
		if tokens != "tokens unavailable" && u.UsageStatus == execution.UsagePartial {
			tokens += " (partial)"
		}
		if u.InputCacheHitRate != nil {
			tokens += fmt.Sprintf(", %.1f%% input cache hit", *u.InputCacheHitRate*100)
		}
	}
	if u.QuotaErrorCode != "" {
		tokens += " | quota: " + u.QuotaErrorCode
	}
	return counts + " | " + tokens
}
