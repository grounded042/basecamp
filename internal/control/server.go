package control

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"maps"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/grounded042/basecamp/internal/diskio"
	"github.com/grounded042/basecamp/internal/execution"
)

var (
	missing  = errors.New("project or job was not found")
	conflict = errors.New("operation is unavailable in the current state")
	invalid  = errors.New("invalid project ID or task")
	storage  = errors.New("control state could not be persisted")
)

type server struct {
	dir    string
	runner Runner
	wake   chan struct{}
	fault  chan error
	mu     sync.Mutex
	logMu  sync.Mutex
	state  snapshot
	broken bool
	active context.CancelFunc
}

func Serve(ctx context.Context, dir string, runner Runner) error {
	lock, err := acquire(dir)
	if err != nil {
		return err
	}
	defer lock.Close()
	profiles := filepath.Join(dir, "profiles")
	if err := os.Mkdir(profiles, 0o700); err != nil && !errors.Is(err, os.ErrExist) {
		return err
	}
	if err := PrivateDir(profiles); err != nil {
		return err
	}
	state, err := load(dir)
	if err != nil {
		return err
	}
	if err := recoverJobs(dir, state); err != nil {
		return err
	}
	listener, err := listen(dir)
	if err != nil {
		return err
	}
	defer listener.Close()
	s := &server{dir: dir, runner: runner, state: state, wake: make(chan struct{}, 1), fault: make(chan error, 1)}
	httpd := &http.Server{
		Handler: s.routes(), ReadTimeout: 5 * time.Second, WriteTimeout: 10 * time.Second,
		IdleTimeout: 5 * time.Second, MaxHeaderBytes: 4 << 10,
	}
	workCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	done := make(chan struct{})
	go func() { defer close(done); s.work(workCtx) }()
	serving := make(chan error, 1)
	go func() { serving <- httpd.Serve(listener) }()
	select {
	case <-ctx.Done():
	case err = <-s.fault:
	case err = <-serving:
	}
	cancel()
	stopHTTP, stop := context.WithTimeout(context.Background(), 5*time.Second)
	defer stop()
	shutdownErr := httpd.Shutdown(stopHTTP)
	if shutdownErr != nil {
		_ = httpd.Close()
	}
	<-done
	return errors.Join(err, shutdownErr)
}

func listen(dir string) (*net.UnixListener, error) {
	path := Socket(dir)
	if _, err := os.Lstat(path); err == nil {
		if err := SafeSocket(dir); err != nil {
			return nil, err
		}
		conn, err := net.DialTimeout("unix", path, time.Second)
		if err == nil {
			conn.Close()
			return nil, errors.New("control socket is already serving")
		}
		if !errors.Is(err, syscall.ECONNREFUSED) {
			return nil, err
		}
		if err := os.Remove(path); err != nil {
			return nil, err
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	l, err := net.ListenUnix("unix", &net.UnixAddr{Name: path, Net: "unix"})
	if err != nil {
		return nil, err
	}
	if err := os.Chmod(path, 0o600); err != nil {
		l.Close()
		return nil, err
	}
	return l, nil
}

func (s *server) commit(next snapshot) error {
	if s.broken {
		return storage
	}
	if err := save(s.dir, next); err != nil {
		s.broken = true
		s.fault <- errors.Join(storage, err)
		return storage
	}
	s.state = next
	return nil
}

func (s *server) schedule() {
	select {
	case s.wake <- struct{}{}:
	default:
	}
}

func (s *server) status() Status {
	s.mu.Lock()
	activeJobs := 0
	pending := 0
	for _, job := range s.state.Jobs {
		if active(job.Status) {
			activeJobs++
		}
		if job.Review != nil && job.Review.Acknowledged.IsZero() {
			pending++
		}
	}
	st := Status{
		Service:        "basecamp",
		StateDir:       s.dir,
		Projects:       len(s.state.Projects),
		Jobs:           len(s.state.Jobs),
		ActiveJobs:     activeJobs,
		PendingReviews: pending,
	}
	s.mu.Unlock()
	if dp, ok := s.runner.(DiagnosticsProvider); ok {
		d := dp.Diagnostics()
		st.AllowStanding = d.AllowStanding
		st.SecretsDir = d.SecretsDir
		st.Credentials = d.Credentials
		st.TartStorage = d.TartStorage
	}
	if !st.AllowStanding {
		st.StandingBlockedReasons = append(st.StandingBlockedReasons, "standing_execution_disabled")
	}
	if st.Credentials != nil {
		if st.Credentials.SIWC != "present" {
			st.StandingBlockedReasons = append(st.StandingBlockedReasons, "siwc_"+st.Credentials.SIWC)
		}
		if st.Credentials.GitHubAppKey != "present" {
			st.StandingBlockedReasons = append(st.StandingBlockedReasons, "github_app_key_"+st.Credentials.GitHubAppKey)
		}
	} else if st.SecretsDir == "" {
		st.StandingBlockedReasons = append(st.StandingBlockedReasons, "secrets_dir_unconfigured")
	}
	if st.TartStorage != nil && st.TartStorage.State == "blocked" {
		st.StandingBlockedReasons = append(st.StandingBlockedReasons, ReasonTartStorageUnavailable)
	}
	st.StandingReady = len(st.StandingBlockedReasons) == 0
	return st
}

func (s *server) view(p Project) ProjectView {
	v := ProjectView{Project: p}
	var reasons []string
	var customHint string
	if p.Paused {
		reasons = append(reasons, ReasonProjectPaused)
	}
	profile, err := s.runner.Profile(p.ID, p.Pin)
	if err != nil {
		v.Blocked = err.Error()
		var pe *ProfileError
		if errors.As(err, &pe) && pe.Reason != "" {
			reasons = appendReason(reasons, pe.Reason)
			customHint = pe.Hint
		} else {
			reasons = appendReason(reasons, ErrCodeProfileUnavailable)
		}
	} else {
		v.Profile = &profile
		for _, r := range profile.BlockedReasons {
			reasons = appendReason(reasons, r)
		}
		if !profile.Allowed && len(profile.BlockedReasons) == 0 {
			reasons = appendReason(reasons, ErrCodeAuthorizationDenied)
		}
	}
	v.BlockedReasons = reasons
	if len(reasons) > 0 {
		v.Hint = remediationHint(p.ID, reasons, customHint)
	}
	v.Usage = s.projectUsage(p.ID)
	return v
}

func (s *server) projectUsage(projectID string) *ProjectUsage {
	var (
		agg                    ProjectUsage
		hasInput, hasCached    bool
		hasUncached, hasOutput bool
		hasReasoning, hasTotal bool
		inputSum, cachedSum    int64
		uncachedSum, outputSum int64
		reasoningSum, totalSum int64
		cacheHitInputSum       int64
		cacheHitCachedSum      int64
		hasPeakCtx             bool
		peakCtx                int64
		latestRL               *execution.ProviderRateLimits
		latestRLTime           time.Time
		anyPartial             bool
		anyComplete            bool
	)
	for _, j := range s.state.Jobs {
		if j.Project != projectID {
			continue
		}
		agg.JobsTotal++
		if dur := jobDurationSeconds(j); dur != nil {
			agg.TotalDurationSeconds += *dur
		}
		if j.Inference == nil {
			if j.InferenceDispatched > 0 || j.InferenceForwarded > 0 {
				agg.JobsWithInference++
				agg.JobsWithIncompleteUsage++
				agg.RequestsDispatched += j.InferenceDispatched
				agg.ResponsesCompleted += j.InferenceForwarded
				anyPartial = true
			}
			continue
		}
		inf := j.Inference
		if inf.RequestsDispatched > 0 || inf.ResponsesCompleted > 0 || inf.ResponsesFailed > 0 ||
			inf.ResponsesInterrupted > 0 || inf.TotalTokens != nil || inf.InputTokens != nil {
			agg.JobsWithInference++
		}
		agg.RequestsDispatched += inf.RequestsDispatched
		agg.ResponsesCompleted += inf.ResponsesCompleted
		agg.ResponsesFailed += inf.ResponsesFailed
		agg.ResponsesInterrupted += inf.ResponsesInterrupted
		agg.Retries += inf.Retries

		hasJobTokens := inf.InputTokens != nil || inf.OutputTokens != nil || inf.TotalTokens != nil
		if hasJobTokens {
			agg.JobsWithTokenUsage++
		}
		switch inf.UsageStatus {
		case execution.UsageComplete:
			anyComplete = true
		case execution.UsagePartial:
			agg.JobsWithIncompleteUsage++
			anyPartial = true
		case execution.UsageUnavailable:
			if inf.RequestsDispatched > 0 {
				agg.JobsWithIncompleteUsage++
				anyPartial = true
			}
		}

		if inf.InputTokens != nil {
			hasInput = true
			inputSum += *inf.InputTokens
		}
		if inf.CachedInputTokens != nil {
			hasCached = true
			cachedSum += *inf.CachedInputTokens
		}
		if inf.UncachedInputTokens != nil {
			hasUncached = true
			uncachedSum += *inf.UncachedInputTokens
		}
		if inf.InputTokens != nil && inf.CachedInputTokens != nil && inf.UncachedInputTokens != nil {
			cacheHitInputSum += *inf.InputTokens
			cacheHitCachedSum += *inf.CachedInputTokens
		}
		if inf.OutputTokens != nil {
			hasOutput = true
			outputSum += *inf.OutputTokens
		}
		if inf.ReasoningTokens != nil {
			hasReasoning = true
			reasoningSum += *inf.ReasoningTokens
		}
		if inf.TotalTokens != nil {
			hasTotal = true
			totalSum += *inf.TotalTokens
		}
		if inf.PeakContextTokens != nil && (!hasPeakCtx || *inf.PeakContextTokens > peakCtx) {
			hasPeakCtx = true
			peakCtx = *inf.PeakContextTokens
		}
		if inf.RateLimits != nil {
			ts := inf.RateLimits.UpdatedAt
			if ts.IsZero() {
				ts = j.Ended
				if ts.IsZero() {
					ts = j.Started
				}
			}
			if latestRL == nil || ts.After(latestRLTime) {
				latestRL = inf.RateLimits.Clone()
				latestRLTime = ts
			}
		}
	}
	if agg.JobsTotal == 0 {
		return nil
	}
	switch {
	case agg.JobsWithTokenUsage == 0:
		agg.UsageStatus = execution.UsageUnavailable
	case anyPartial || agg.JobsWithIncompleteUsage > 0:
		agg.UsageStatus = execution.UsagePartial
	case anyComplete:
		agg.UsageStatus = execution.UsageComplete
	default:
		agg.UsageStatus = execution.UsageUnavailable
	}
	if hasInput {
		v := inputSum
		agg.InputTokens = &v
	}
	if hasCached {
		v := cachedSum
		agg.CachedInputTokens = &v
	}
	if hasUncached {
		v := uncachedSum
		agg.UncachedInputTokens = &v
	}
	if hasOutput {
		v := outputSum
		agg.OutputTokens = &v
	}
	if hasReasoning {
		v := reasoningSum
		agg.ReasoningTokens = &v
	}
	if hasTotal {
		v := totalSum
		agg.TotalTokens = &v
	}
	if cacheHitInputSum > 0 && agg.JobsWithTokenUsage > 0 {
		rate := float64(cacheHitCachedSum) / float64(cacheHitInputSum)
		agg.InputCacheHitRate = &rate
	}
	if hasPeakCtx {
		v := peakCtx
		agg.PeakContextTokens = &v
	}
	agg.LatestRateLimits = latestRL
	return &agg
}

func jobDurationSeconds(j Job) *float64 {
	if j.DurationSeconds != nil {
		v := *j.DurationSeconds
		return &v
	}
	if j.Started.IsZero() {
		return nil
	}
	end := j.Ended
	if end.IsZero() {
		end = now()
	}
	d := max(0.0, end.Sub(j.Started).Seconds())
	return &d
}

func (s *server) register(id string) (ProjectView, error) {
	if !ValidID(id) {
		return ProjectView{}, &APIError{
			Status:  http.StatusBadRequest,
			Code:    ErrCodeInvalidRequest,
			Message: "invalid project ID (use lowercase letters, digits, and internal hyphens)",
		}
	}
	profile, err := s.runner.Profile(id, "")
	if err != nil {
		return ProjectView{}, profileAPIError(id, err)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	p, exists := s.state.Projects[id]
	if exists {
		if !p.Paused {
			return ProjectView{}, &APIError{
				Status:  http.StatusConflict,
				Code:    ErrCodeProjectMustBePaused,
				Message: fmt.Sprintf("project %q must be paused before re-registering its profile", id),
				Hint:    fmt.Sprintf("Pause the project with 'basecamp project pause %s', register again, and then resume.", id),
			}
		}
		if slices.ContainsFunc(s.jobList(id), func(j Job) bool { return active(j.Status) }) {
			return ProjectView{}, &APIError{
				Status:  http.StatusConflict,
				Code:    ErrCodeProjectHasActiveJob,
				Message: fmt.Sprintf("project %q still has active or queued jobs and cannot be re-registered", id),
				Hint:    fmt.Sprintf("Wait for active jobs on %q to finish or cancel them with 'basecamp job cancel %s <job-id>' before re-registering.", id, id),
			}
		}
	} else {
		if len(s.state.Projects) >= maxProjects {
			return ProjectView{}, &APIError{
				Status:  http.StatusConflict,
				Code:    ErrCodeProjectLimitReached,
				Message: fmt.Sprintf("project limit reached (%d projects)", maxProjects),
			}
		}
		p = Project{ID: id, Created: now()}
	}
	p.Pin = profile.Pin
	next := s.state
	next.Projects = maps.Clone(next.Projects)
	next.Projects[id] = p
	if err := s.commit(next); err != nil {
		return ProjectView{}, err
	}
	return s.view(p), nil
}

func (s *server) pause(id string, paused bool) (ProjectView, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	p, ok := s.state.Projects[id]
	if !ok {
		return ProjectView{}, projectNotFoundError(id)
	}
	p.Paused = paused
	next := s.state
	next.Projects = maps.Clone(next.Projects)
	next.Projects[id] = p
	if err := s.commit(next); err != nil {
		return ProjectView{}, err
	}
	s.schedule()
	return s.view(p), nil
}

func (s *server) submit(id, task string) (Job, error) {
	if err := diskio.ValidateTask(task); err != nil {
		return Job{}, &APIError{
			Status:  http.StatusBadRequest,
			Code:    ErrCodeInvalidRequest,
			Message: err.Error(),
		}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	p, ok := s.state.Projects[id]
	if !ok {
		return Job{}, projectNotFoundError(id)
	}
	if len(s.state.Jobs) >= maxJobs {
		return Job{}, &APIError{
			Status:  http.StatusConflict,
			Code:    ErrCodeJobHistoryFull,
			Message: fmt.Sprintf("persisted job history limit reached (%d jobs)", maxJobs),
		}
	}
	pending := 0
	for _, job := range s.state.Jobs {
		if active(job.Status) {
			pending++
		}
	}
	if pending >= maxPending {
		return Job{}, &APIError{
			Status:  http.StatusConflict,
			Code:    ErrCodeQueueFull,
			Message: fmt.Sprintf("active/queued job limit reached (%d jobs)", maxPending),
			Hint:    "Wait for queued jobs to finish or cancel an active job before submitting another.",
		}
	}
	profile, err := s.runner.Profile(id, p.Pin)
	if p.Paused || err != nil || !profile.Allowed {
		return Job{}, submitDeniedError(id, p.Paused, profile, err)
	}
	var nonce [12]byte
	rand.Read(nonce[:])
	jobID := hex.EncodeToString(nonce[:])
	j := Job{
		ID: jobID, Project: id, Task: task, Status: Queued, Created: now(), Budget: profile.Budget,
		Standing: profile.Mode == "standing", Repository: profile.Repository,
		RepositoryID: profile.RepositoryID, TargetBranch: profile.TargetBranch,
	}
	if j.Standing {
		j.PublishBranch = "basecamp/" + jobID
	}
	addEvent(&j, "Task queued.")
	if err := s.setJob(j); err != nil {
		return Job{}, err
	}
	s.schedule()
	return j, nil
}

func (s *server) cancel(id, jobID string) (Job, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	j, ok := s.state.Jobs[jobID]
	if !ok || j.Project != id {
		return Job{}, jobNotFoundError(id, jobID)
	}
	switch j.Status {
	case Queued:
		j.Status, j.Ended = Canceled, now()
		addEvent(&j, "Queued task canceled.")
	case Checking, Running:
		j.Status = Canceling
		addEvent(&j, "Cancellation requested. Waiting for cleanup.")
	case Canceling:
		return j, nil
	default:
		return Job{}, &APIError{
			Status:  http.StatusConflict,
			Code:    ErrCodeJobNotCancelable,
			Message: fmt.Sprintf("job %q is already %s and cannot be canceled", jobID, j.Status),
		}
	}
	if err := s.setJob(j); err != nil {
		return Job{}, err
	}
	if j.Status == Canceling {
		s.active()
	}
	return j, nil
}

func (s *server) acknowledge(id, jobID string) (Job, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	j, ok := s.state.Jobs[jobID]
	if !ok || j.Project != id {
		return Job{}, jobNotFoundError(id, jobID)
	}
	if j.Review == nil {
		return Job{}, &APIError{
			Status:  http.StatusNotFound,
			Code:    ErrCodeReviewNotFound,
			Message: fmt.Sprintf("job %q has no review receipt to acknowledge", jobID),
		}
	}
	if j.Review.Acknowledged.IsZero() {
		review := *j.Review
		review.Acknowledged = now()
		j.Review = &review
		addEvent(&j, "Review inbox entry acknowledged.")
		return j, s.setJob(j)
	}
	return j, nil
}

func (s *server) setJob(j Job) error {
	next := s.state
	next.Jobs = maps.Clone(next.Jobs)
	next.Jobs[j.ID] = j
	return s.commit(next)
}

func (s *server) jobList(id string) []Job {
	list := make([]Job, 0)
	for _, job := range s.state.Jobs {
		if id == "" || job.Project == id {
			job.Task, job.Events = "", nil
			job.DurationSeconds = jobDurationSeconds(job)
			list = append(list, job)
		}
	}
	slices.SortFunc(list, func(a, b Job) int { return a.Created.Compare(b.Created) })
	return list
}

func (s *server) work(ctx context.Context) {
	for ctx.Err() == nil {
		if s.runNext(ctx) {
			continue
		}
		select {
		case <-ctx.Done():
		case <-s.wake:
		}
	}
}

func (s *server) runNext(ctx context.Context) bool {
	s.mu.Lock()
	if ctx.Err() != nil || s.broken {
		s.mu.Unlock()
		return false
	}
	var j Job
	for _, candidate := range s.state.Jobs {
		if candidate.Status == Queued && !s.state.Projects[candidate.Project].Paused &&
			(j.ID == "" || candidate.Created.Before(j.Created)) {
			j = candidate
		}
	}
	if j.ID == "" {
		s.mu.Unlock()
		return false
	}
	p := s.state.Projects[j.Project]
	if !j.Standing {
		// Version 1 snapshots may contain standing submissions from before the
		// job stored its execution mode and repository assignment.
		if profile, err := s.runner.Profile(p.ID, p.Pin); err == nil && profile.Mode == "standing" {
			j.Standing = true
			j.Repository, j.RepositoryID, j.TargetBranch = profile.Repository, profile.RepositoryID, profile.TargetBranch
			j.PublishBranch = "basecamp/" + j.ID
		}
	}
	j.Status, j.Started = Running, now()
	if j.Standing {
		j.Status = Checking
		addEvent(&j, "Checking standing prerequisites before attempt admission.")
	} else {
		addEvent(&j, "Execution started.")
	}
	if err := s.setJob(j); err != nil {
		s.mu.Unlock()
		return false
	}
	jobCtx, cancel := context.WithCancel(ctx)
	s.active = cancel
	s.mu.Unlock()
	defer cancel()
	jobCtx = execution.WithAdmission(jobCtx, func(reservationCtx context.Context, reserve func() error) error {
		s.mu.Lock()
		defer s.mu.Unlock()
		if err := reservationCtx.Err(); err != nil {
			return err
		}
		current := s.state.Jobs[j.ID]
		if s.broken {
			return storage
		}
		if current.Status != Checking || s.state.Projects[j.Project].Paused {
			return execution.ErrAdmissionBlocked
		}
		return reserve()
	})
	jobCtx = execution.WithObserver(jobCtx, func(report execution.Event) error {
		s.mu.Lock()
		defer s.mu.Unlock()
		current := s.state.Jobs[j.ID]
		if report.Stage == execution.Provider {
			switch report.Outcome {
			case execution.Dispatched:
				current.InferenceDispatched++
			case execution.Forwarded:
				current.InferenceForwarded++
			}
		}
		if len(current.Events) >= maxExecutionEvents {
			current.Events = compactEvents(current.Events)
		}
		if current.Failure == nil && report.Outcome == execution.Failed {
			current.Failure = &report
		}
		if report.Stage == execution.Admission && report.Outcome == execution.Passed && current.Status == Checking {
			current.Status = Running
		}
		if report.Stage == execution.Draft && report.Outcome == execution.Passed && current.Repository != "" {
			current.Review = &Review{Kind: "draft", URL: fmt.Sprintf("https://github.com/%s/pull/%d", current.Repository, report.PullRequest)}
		}
		current.Events = append(slices.Clone(current.Events), Event{Time: now(), Message: report.String(), Execution: &report})
		return s.setJob(current)
	})
	jobCtx = execution.WithUsageObserver(jobCtx, func(usage execution.InferenceUsage) error {
		s.mu.Lock()
		defer s.mu.Unlock()
		current := s.state.Jobs[j.ID]
		if current.Inference != nil && reflect.DeepEqual(*current.Inference, usage) {
			return nil
		}
		current.Inference = usage.Clone()
		return s.setJob(current)
	})
	jobCtx = execution.WithDiagnostics(jobCtx, func(message string) {
		event := Event{Time: now(), Message: message, Progress: true}
		_ = s.appendDiagnostic(j.ID, event)
		s.mu.Lock()
		defer s.mu.Unlock()
		current := s.state.Jobs[j.ID]
		if len(current.Events) >= maxExecutionEvents {
			current.Events = compactEvents(current.Events)
		}
		current.Events = append(slices.Clone(current.Events), event)
		s.state.Jobs[j.ID] = current
	}, func(message string) {
		if err := s.appendDiagnostic(j.ID, Event{Time: now(), Message: message, Diagnostic: true}); err != nil {
			s.mu.Lock()
			defer s.mu.Unlock()
			current := s.state.Jobs[j.ID]
			const lost = "Job diagnostics could not be saved."
			if !slices.ContainsFunc(current.Events, func(ev Event) bool { return ev.Message == lost }) {
				addEvent(&current, lost)
				s.state.Jobs[j.ID] = current
			}
		}
	})
	review, err := s.runner.Run(jobCtx, p, j, func(message string) error {
		s.mu.Lock()
		defer s.mu.Unlock()
		current := s.state.Jobs[j.ID]
		addEvent(&current, message)
		return s.setJob(current)
	})
	if err != nil {
		execution.Detail(jobCtx, "Job", err.Error())
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.active = nil
	j = s.state.Jobs[j.ID]
	j.Ended = now()
	if !j.Started.IsZero() {
		d := max(0.0, j.Ended.Sub(j.Started).Seconds())
		j.DurationSeconds = &d
	}
	if j.Review == nil {
		j.Review = review
	}
	switch {
	case j.Status == Canceling:
		j.Status = Canceled
		addEvent(&j, "Execution stopped after a cancellation request.")
	case ctx.Err() != nil:
		j.Status = Interrupted
		addEvent(&j, "Execution interrupted by daemon shutdown.")
	case err != nil:
		j.Status = Failed
		addEvent(&j, "Execution failed.")
	default:
		j.Status = Succeeded
		addEvent(&j, "Execution completed.")
	}
	if j.Inference != nil && (j.Status == Canceled || j.Status == Interrupted) &&
		j.Inference.UsageStatus == execution.UsageComplete &&
		j.Inference.RequestsDispatched > j.Inference.ResponsesCompleted+j.Inference.ResponsesFailed+j.Inference.ResponsesInterrupted {
		inf := j.Inference.Clone()
		inf.UsageStatus = execution.UsagePartial
		j.Inference = inf
	}
	if j.Status != Interrupted {
		return s.setJob(j) == nil
	}
	next := s.state
	next.Jobs, next.Projects = maps.Clone(next.Jobs), maps.Clone(next.Projects)
	p = next.Projects[j.Project]
	p.Paused = true
	next.Projects[p.ID], next.Jobs[j.ID] = p, j
	return s.commit(next) == nil
}

func active(status string) bool {
	return status == Queued || status == Checking || status == Running || status == Canceling
}

// Bound per-job event retention in state.json while keeping long-running tasks
// with many inference requests running without aborting. Routine intermediate
// dispatch, forwarding, and recoverable provider interruptions can be
// compacted at the ceiling. The dispatch and forwarding totals remain durable,
// and lifecycle, renewal, failure, publishing, and cleanup events are kept.
const maxExecutionEvents = 512

func compactEvents(events []Event) []Event {
	seenProvider := false
	drop := 1 // admission and terminal failure/review are also saved on Job
	for i, ev := range events {
		if ev.Execution != nil && ev.Execution.Stage == execution.Provider &&
			(ev.Execution.Outcome == execution.Dispatched || ev.Execution.Outcome == execution.Forwarded ||
				ev.Execution.Outcome == execution.Recoverable) {
			if !seenProvider {
				// Preserve the earliest provider event for first-dispatch forensics.
				seenProvider = true
				continue
			}
			drop = i
			break
		}
		if ev.Progress {
			drop = i
			break
		}
	}
	out := make([]Event, 0, len(events)-1)
	out = append(out, events[:drop]...)
	return append(out, events[drop+1:]...)
}

func addEvent(j *Job, message string) {
	if len(j.Events) < maxExecutionEvents+4 && len(message) <= 240 {
		j.Events = append(slices.Clone(j.Events), Event{Time: now(), Message: message})
	}
}

func now() time.Time { return time.Now().UTC() }

func appendReason(reasons []string, reason string) []string {
	if reason == "" || slices.Contains(reasons, reason) {
		return reasons
	}
	return append(reasons, reason)
}

func projectNotFoundError(id string) *APIError {
	return &APIError{
		Status:  http.StatusNotFound,
		Code:    ErrCodeProjectNotFound,
		Message: fmt.Sprintf("project %q is not registered", id),
		Hint:    fmt.Sprintf("List registered projects with 'basecamp project list' or register %q with 'basecamp project register %s'.", id, id),
	}
}

func jobNotFoundError(projectID, jobID string) *APIError {
	return &APIError{
		Status:  http.StatusNotFound,
		Code:    ErrCodeJobNotFound,
		Message: fmt.Sprintf("job %q was not found in project %q", jobID, projectID),
		Hint:    fmt.Sprintf("List project jobs with 'basecamp project jobs %s'.", projectID),
	}
}

func profileAPIError(id string, err error) *APIError {
	var pe *ProfileError
	if errors.As(err, &pe) {
		reasons := []string{}
		if pe.Reason != "" {
			reasons = append(reasons, pe.Reason)
		}
		return &APIError{
			Status:  http.StatusConflict,
			Code:    ErrCodeProfileUnavailable,
			Message: pe.Message,
			Reasons: reasons,
			Hint:    remediationHint(id, reasons, pe.Hint),
		}
	}
	return &APIError{
		Status:  http.StatusConflict,
		Code:    ErrCodeProfileUnavailable,
		Message: err.Error(),
		Reasons: []string{ErrCodeProfileUnavailable},
		Hint:    fmt.Sprintf("Inspect project %q with 'basecamp project inspect %s'.", id, id),
	}
}

func submitDeniedError(id string, paused bool, profile Profile, profileErr error) *APIError {
	var reasons []string
	var details []string
	var customHint string
	if paused {
		reasons = appendReason(reasons, ReasonProjectPaused)
		details = append(details, "project is paused")
	}
	if profileErr != nil {
		var pe *ProfileError
		if errors.As(profileErr, &pe) && pe.Reason != "" {
			reasons = appendReason(reasons, pe.Reason)
			details = append(details, pe.Message)
			customHint = pe.Hint
		} else {
			reasons = appendReason(reasons, ErrCodeProfileUnavailable)
			details = append(details, profileErr.Error())
		}
	} else if !profile.Allowed {
		if len(profile.BlockedReasons) == 0 {
			reasons = appendReason(reasons, ErrCodeAuthorizationDenied)
			details = append(details, "standing authorization is not currently permitted")
		} else {
			for _, r := range profile.BlockedReasons {
				reasons = appendReason(reasons, r)
				details = append(details, describeProfileReason(r, profile))
			}
		}
	}
	code := ErrCodeAuthorizationDenied
	if len(reasons) == 1 && reasons[0] == ReasonProjectPaused {
		code = ErrCodeProjectPaused
	} else if profileErr != nil {
		code = ErrCodeProfileUnavailable
	}
	return &APIError{
		Status:  http.StatusConflict,
		Code:    code,
		Message: fmt.Sprintf("task submission denied for project %q: %s", id, strings.Join(details, "; ")),
		Reasons: reasons,
		Hint:    remediationHint(id, reasons, customHint),
	}
}

func describeProfileReason(reason string, p Profile) string {
	switch reason {
	case ReasonStandingExecutionDisabled:
		return "standing execution is disabled on the daemon"
	case ReasonStandingAuthorizationExpired:
		if !p.ExpiresAt.IsZero() {
			return fmt.Sprintf("standing authorization expired at %s", p.ExpiresAt.UTC().Format(time.RFC3339))
		}
		return "standing authorization has expired"
	case ReasonStandingAllowanceExhausted:
		return fmt.Sprintf("standing attempt allowance is exhausted (%d/%d attempts used)", p.AttemptsUsed, p.AttemptLimit)
	case ReasonStandingIncludedUsageRequired:
		return "standing policy must attest included_usage_only: true"
	case ReasonStandingAttemptLimitInvalid:
		return fmt.Sprintf("standing policy max_attempts (%d) must be between 1 and 100", p.AttemptLimit)
	case ReasonStandingLimitsInvalid:
		return "standing policy optional limits must be positive integers when set"
	case ReasonStandingModelMissing:
		return "standing policy has no subscription.model configured"
	case ReasonStandingModelInvalid:
		return "standing policy subscription.model is invalid"
	case ReasonStandingScopeInvalid:
		return "standing policy scope or allowed_paths configuration is invalid"
	default:
		return reason
	}
}

func remediationHint(id string, reasons []string, customHint string) string {
	var hints []string
	addHint := func(h string) {
		if h != "" && !slices.Contains(hints, h) {
			hints = append(hints, h)
		}
	}
	has := func(r string) bool { return slices.Contains(reasons, r) }

	expired := has(ReasonStandingAuthorizationExpired)
	exhausted := has(ReasonStandingAllowanceExhausted)
	switch {
	case expired && exhausted:
		addHint(fmt.Sprintf("Renew standing authorization with owner approval (for example 'basecamp standing renew %s -extend 24h -add-attempts 2', preserving cumulative attempt accounting).", id))
	case expired:
		addHint(fmt.Sprintf("Renew standing authorization expiry with owner approval (for example 'basecamp standing renew %s -extend 24h').", id))
	case exhausted:
		addHint(fmt.Sprintf("Extend standing attempt allowance with owner approval (for example 'basecamp standing renew %s -add-attempts 2', preserving cumulative attempt accounting).", id))
	}
	if has(ReasonStandingExecutionDisabled) {
		addHint("Enable standing execution on the daemon (-allow-standing or services.basecamp.allowStanding = true) with owner approval.")
	}
	if has(ReasonProfileModified) {
		addHint(fmt.Sprintf("Verify profile changes, then run 'basecamp project pause %s', 'basecamp project register %s', and 'basecamp project resume %s'.", id, id, id))
	}
	if has(ReasonStandingPolicyModified) {
		addHint(fmt.Sprintf("Verify standing policy changes, update standing_sha256 in the project profile (or run 'basecamp standing inspect %s'), then pause, re-register, and resume.", id))
	}
	if has(ReasonProfileMissing) || has(ReasonStandingPolicyMissing) || has(ReasonProfileDirUnsafe) || has(ReasonProfileUnsafe) ||
		has(ReasonStandingDirUnsafe) || has(ReasonStandingPolicyUnsafe) || has(ReasonProfileInvalid) || has(ReasonStandingPolicyInvalid) ||
		has(ReasonStandingLedgerUnavailable) {
		addHint(customHint)
	}
	if has(ReasonStandingModelMissing) || has(ReasonStandingModelInvalid) {
		addHint("Inspect listed models with 'basecamp subscription -policy <policy.json> models', set subscription.model, re-pin the profile, and re-register.")
	}
	if has(ReasonStandingScopeInvalid) {
		addHint(fmt.Sprintf("Set an explicit valid standing scope with owner approval (for example 'basecamp standing scope %s -repository' or 'basecamp standing scope %s -paths <file1,file2>').", id, id))
	}
	if has(ReasonStandingIncludedUsageRequired) || has(ReasonStandingAttemptLimitInvalid) || has(ReasonStandingLimitsInvalid) {
		addHint("Fix the standing policy fields, re-pin its SHA-256 in the project profile, pause, re-register, and resume.")
	}
	if has(ReasonProjectPaused) {
		addHint(fmt.Sprintf("Resume the project with 'basecamp project resume %s' once ready.", id))
	}
	if len(hints) == 0 {
		addHint(customHint)
	}
	if len(hints) == 0 {
		addHint(fmt.Sprintf("Inspect authorization state with 'basecamp project inspect %s'.", id))
	}
	return strings.Join(hints, " ")
}
