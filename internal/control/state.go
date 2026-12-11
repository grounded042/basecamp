// Package control persists project registration and dispatches one authorized job at a time.
package control

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"syscall"
	"time"

	"github.com/grounded042/basecamp/internal/execution"
)

const (
	maxProjects = 64
	maxJobs     = 1024
	maxPending  = 32
	maxState    = execution.StateReserve
)

const (
	Queued      = "queued"
	Checking    = "checking"
	Running     = "running"
	Canceling   = "canceling"
	Succeeded   = "succeeded"
	Failed      = "failed"
	Canceled    = "canceled"
	Interrupted = "interrupted"
)

const (
	ErrCodeInvalidRequest      = "invalid_request"
	ErrCodeProjectNotFound     = "project_not_found"
	ErrCodeJobNotFound         = "job_not_found"
	ErrCodeReviewNotFound      = "review_not_found"
	ErrCodeProjectPaused       = "project_paused"
	ErrCodeProjectExists       = "project_already_registered"
	ErrCodeProjectMustBePaused = "project_must_be_paused"
	ErrCodeProjectHasActiveJob = "project_has_active_jobs"
	ErrCodeProjectLimitReached = "project_limit_reached"
	ErrCodeQueueFull           = "queue_full"
	ErrCodeJobHistoryFull      = "job_history_full"
	ErrCodeJobNotCancelable    = "job_not_cancelable"
	ErrCodeAuthorizationDenied = "authorization_denied"
	ErrCodeProfileUnavailable  = "profile_unavailable"
	ErrCodeStorageError        = "storage_error"
)

const (
	ReasonProjectPaused                 = "project_paused"
	ReasonStandingExecutionDisabled     = "standing_execution_disabled"
	ReasonTartStorageUnavailable        = "tart_storage_unavailable"
	ReasonProfileDirUnsafe              = "profile_dir_unsafe"
	ReasonProfileMissing                = "profile_missing"
	ReasonProfileUnsafe                 = "profile_unsafe"
	ReasonProfileInvalid                = "profile_invalid"
	ReasonProfileModified               = "profile_modified"
	ReasonStandingDirUnsafe             = "standing_dir_unsafe"
	ReasonStandingPolicyMissing         = "standing_policy_missing"
	ReasonStandingPolicyUnsafe          = "standing_policy_unsafe"
	ReasonStandingPolicyInvalid         = "standing_policy_invalid"
	ReasonStandingPolicyModified        = "standing_policy_modified"
	ReasonStandingLedgerUnavailable     = "standing_ledger_unavailable"
	ReasonStandingToolsUnapproved       = "standing_tools_unapproved"
	ReasonStandingAuthorizationExpired  = "standing_authorization_expired"
	ReasonStandingAllowanceExhausted    = "standing_allowance_exhausted"
	ReasonStandingIncludedUsageRequired = "standing_included_usage_required"
	ReasonStandingAttemptLimitInvalid   = "standing_attempt_limit_invalid"
	ReasonStandingLimitsInvalid         = "standing_limits_invalid"
	ReasonStandingModelMissing          = "standing_model_missing"
	ReasonStandingModelInvalid          = "standing_model_invalid"
	ReasonStandingScopeInvalid          = "standing_scope_invalid"
)

// ProfileError is a safe, structured error returned by Runner.Profile when a
// project profile or standing policy is missing, unsafe, modified, or invalid.
type ProfileError struct {
	Reason  string
	Message string
	Hint    string
}

func (e *ProfileError) Error() string {
	return e.Message
}

type Profile struct {
	Pin               string    `json:"-"`
	Mode              string    `json:"mode"`
	Repository        string    `json:"repository,omitempty"`
	RepositoryID      int64     `json:"repository_id,omitempty"`
	TargetBranch      string    `json:"target_branch,omitempty"`
	Model             string    `json:"model,omitempty"`
	StandingPolicy    string    `json:"standing_policy,omitempty"`
	Scope             string    `json:"scope,omitempty"`
	AllowedPaths      []string  `json:"allowed_paths,omitempty"`
	Allowed           bool      `json:"allowed"`
	BlockedReasons    []string  `json:"blocked_reasons,omitempty"`
	ExpiresAt         time.Time `json:"expires_at,omitzero"`
	AttemptsUsed      int       `json:"attempts_used"`
	AttemptLimit      int       `json:"attempt_limit"`
	AttemptsRemaining int       `json:"attempts_remaining"`
	Budget
}

// Budget represents optional owner-configured per-job limits. Nil fields are
// unset (no arbitrary cap). Legacy v1 snapshot fields are retained strictly for
// loading historical state.json records.
type Budget struct {
	MaxInferenceRequests *int `json:"max_inference_requests,omitempty"`
	MaxTaskSeconds       *int `json:"max_task_seconds,omitempty"`

	LegacyInferenceRequests *int `json:"inference_requests_per_job,omitempty"`
	LegacyWorkerSeconds     *int `json:"worker_seconds,omitempty"`
}

type Project struct {
	ID      string    `json:"id"`
	Created time.Time `json:"created_at"`
	Pin     string    `json:"profile_sha256"`
	Paused  bool      `json:"paused"`
}

type ProjectUsage struct {
	JobsTotal               int                           `json:"jobs_total"`
	JobsWithInference       int                           `json:"jobs_with_inference"`
	JobsWithTokenUsage      int                           `json:"jobs_with_token_usage"`
	JobsWithIncompleteUsage int                           `json:"jobs_with_incomplete_usage,omitempty"`
	UsageStatus             execution.UsageStatus         `json:"usage_status"`
	RequestsDispatched      int                           `json:"requests_dispatched"`
	ResponsesCompleted      int                           `json:"responses_completed"`
	ResponsesFailed         int                           `json:"responses_failed"`
	ResponsesInterrupted    int                           `json:"responses_interrupted"`
	Retries                 int                           `json:"retries"`
	InputTokens             *int64                        `json:"input_tokens,omitempty"`
	CachedInputTokens       *int64                        `json:"cached_input_tokens,omitempty"`
	UncachedInputTokens     *int64                        `json:"uncached_input_tokens,omitempty"`
	OutputTokens            *int64                        `json:"output_tokens,omitempty"`
	ReasoningTokens         *int64                        `json:"reasoning_tokens,omitempty"`
	TotalTokens             *int64                        `json:"total_tokens,omitempty"`
	InputCacheHitRate       *float64                      `json:"input_cache_hit_rate,omitempty"`
	PeakContextTokens       *int64                        `json:"peak_context_tokens,omitempty"`
	TotalDurationSeconds    float64                       `json:"total_duration_seconds,omitempty"`
	LatestRateLimits        *execution.ProviderRateLimits `json:"latest_rate_limits,omitempty"`
}

type ProjectView struct {
	Project
	Profile        *Profile      `json:"profile,omitempty"`
	Blocked        string        `json:"blocked,omitempty"`
	BlockedReasons []string      `json:"blocked_reasons,omitempty"`
	Hint           string        `json:"hint,omitempty"`
	Usage          *ProjectUsage `json:"usage,omitempty"`
}

type Event struct {
	Time       time.Time        `json:"time"`
	Message    string           `json:"message"`
	Execution  *execution.Event `json:"execution,omitempty"`
	Progress   bool             `json:"progress,omitempty"`
	Diagnostic bool             `json:"diagnostic,omitempty"`
}

type Review struct {
	Kind         string    `json:"kind"`
	URL          string    `json:"url,omitempty"`
	Acknowledged time.Time `json:"acknowledged_at,omitzero"`
}

type Job struct {
	ID                  string                    `json:"id"`
	Project             string                    `json:"project"`
	Task                string                    `json:"task,omitempty"`
	Status              string                    `json:"status"`
	Standing            bool                      `json:"standing,omitempty"`
	Repository          string                    `json:"repository,omitempty"`
	RepositoryID        int64                     `json:"repository_id,omitempty"`
	TargetBranch        string                    `json:"target_branch,omitempty"`
	PublishBranch       string                    `json:"publish_branch,omitempty"`
	Created             time.Time                 `json:"created_at"`
	Started             time.Time                 `json:"started_at,omitzero"`
	Ended               time.Time                 `json:"ended_at,omitzero"`
	DurationSeconds     *float64                  `json:"duration_seconds,omitempty"`
	Events              []Event                   `json:"events,omitempty"`
	Failure             *execution.Event          `json:"failure,omitempty"`
	AgentSummary        string                    `json:"agent_summary,omitempty"`
	Review              *Review                   `json:"review,omitempty"`
	Budget              Budget                    `json:"budget"`
	InferenceDispatched int                       `json:"inference_dispatched,omitempty"`
	InferenceForwarded  int                       `json:"inference_forwarded,omitempty"`
	Inference           *execution.InferenceUsage `json:"inference,omitempty"`
}

type Runner interface {
	Profile(id, pin string) (Profile, error)
	Run(context.Context, Project, Job, func(string) error) (*Review, error)
}

type CredentialStatus struct {
	SIWC         string `json:"siwc"`
	GitHubAppKey string `json:"github_app_key"`
}

type StorageStatus struct {
	State  string `json:"state"`
	Path   string `json:"path,omitempty"`
	Detail string `json:"detail,omitempty"`
	Hint   string `json:"hint,omitempty"`
}

type Diagnostics struct {
	AllowStanding bool              `json:"allow_standing"`
	SecretsDir    string            `json:"secrets_dir,omitempty"`
	Credentials   *CredentialStatus `json:"credentials,omitempty"`
	TartStorage   *StorageStatus    `json:"tart_storage,omitempty"`
}

type Status struct {
	Service                 string            `json:"service"`
	StateDir                string            `json:"state_dir"`
	AllowStanding           bool              `json:"allow_standing"`
	NewStandingStartsPaused bool              `json:"new_standing_starts_paused"`
	SecretsDir              string            `json:"secrets_dir,omitempty"`
	Credentials             *CredentialStatus `json:"credentials,omitempty"`
	TartStorage             *StorageStatus    `json:"tart_storage,omitempty"`
	Projects                int               `json:"projects"`
	Jobs                    int               `json:"jobs"`
	ActiveJobs              int               `json:"active_jobs"`
	PendingReviews          int               `json:"pending_reviews"`
	StandingReady           bool              `json:"standing_ready"`
	StandingBlockedReasons  []string          `json:"standing_blocked_reasons,omitempty"`
}

type DiagnosticsProvider interface {
	Diagnostics() Diagnostics
}

type snapshot struct {
	Version  int                `json:"version"`
	Projects map[string]Project `json:"projects"`
	Jobs     map[string]Job     `json:"jobs"`
}

func ValidID(id string) bool {
	if len(id) == 0 || len(id) > 40 || id[0] == '-' || id[len(id)-1] == '-' {
		return false
	}
	for _, c := range id {
		if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-') {
			return false
		}
	}
	return true
}

// PrivateDir requires an owner-only directory and rejects a symlink at the path.
func PrivateDir(path string) error {
	info, err := os.Lstat(path)
	if err != nil {
		return err
	}
	if !info.IsDir() || !private(info) || info.Mode().Perm() != 0o700 {
		return errors.New("expected an owner-owned mode-0700 directory")
	}
	return nil
}

func private(info os.FileInfo) bool {
	stat, ok := info.Sys().(*syscall.Stat_t)
	return ok && stat.Uid == uint32(os.Geteuid()) && info.Mode().Perm()&0o077 == 0
}

func openPrivate(path string, flags int) (*os.File, error) {
	f, err := os.OpenFile(path, flags|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0o600)
	if err != nil {
		return nil, err
	}
	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() || !private(info) {
		f.Close()
		return nil, errors.New("expected an owner-only regular file")
	}
	return f, nil
}

func acquire(dir string) (*os.File, error) {
	if os.Geteuid() == 0 || !filepath.IsAbs(dir) || filepath.Clean(dir) != dir {
		return nil, errors.New("control requires an unprivileged owner and a clean absolute state path")
	}
	if err := os.Mkdir(dir, 0o700); err != nil && !errors.Is(err, os.ErrExist) {
		return nil, err
	}
	if err := PrivateDir(dir); err != nil {
		return nil, err
	}
	lock, err := openPrivate(filepath.Join(dir, "control.lock"), os.O_CREATE|os.O_RDWR)
	if err != nil {
		return nil, err
	}
	if err := syscall.Flock(int(lock.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		lock.Close()
		return nil, errors.New("control state is already locked")
	}
	return lock, nil
}

func load(dir string) (snapshot, error) {
	s := snapshot{Version: 1, Projects: make(map[string]Project), Jobs: make(map[string]Job)}
	f, err := openPrivate(filepath.Join(dir, "state.json"), os.O_RDONLY)
	if errors.Is(err, os.ErrNotExist) {
		return s, nil
	}
	if err != nil {
		return s, err
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, maxState+1))
	d := json.NewDecoder(bytes.NewReader(data))
	d.DisallowUnknownFields()
	if err != nil || len(data) > maxState || d.Decode(&s) != nil || d.Decode(new(any)) != io.EOF ||
		s.Version != 1 || s.Projects == nil || s.Jobs == nil || len(s.Projects) > maxProjects || len(s.Jobs) > maxJobs {
		return s, errors.New("invalid control state")
	}
	for id, project := range s.Projects {
		if !ValidID(id) || project.ID != id || project.Pin == "" {
			return s, errors.New("invalid saved project")
		}
	}
	for id, job := range s.Jobs {
		if job.ID != id || s.Projects[job.Project].ID == "" {
			return s, errors.New("invalid saved job")
		}
		if job.PublishBranch != "" && job.PublishBranch != "basecamp/"+job.ID {
			return s, errors.New("invalid saved job publishing branch")
		}
		if len(job.Events) > maxExecutionEvents+4 || (job.Failure != nil &&
			(!job.Failure.Valid() || job.Failure.Outcome != execution.Failed)) ||
			(job.Inference != nil && !job.Inference.Valid()) ||
			(job.DurationSeconds != nil && *job.DurationSeconds < 0) {
			return s, errors.New("invalid saved job evidence")
		}
		for _, event := range job.Events {
			if event.Execution != nil && !event.Execution.Valid() {
				return s, errors.New("invalid saved execution event")
			}
		}
		switch job.Status {
		case Queued, Checking, Running, Canceling, Succeeded, Failed, Canceled, Interrupted:
		default:
			return s, errors.New("invalid saved job status")
		}
	}
	return s, nil
}

func save(dir string, state snapshot) error {
	return writeStateFile(dir, "state.json", func(file *os.File) error {
		return json.NewEncoder(file).Encode(state)
	})
}

func writeStateFile(dir, filename string, write func(*os.File) error) error {
	file, err := os.CreateTemp(dir, ".state-")
	if err != nil {
		return err
	}
	name := file.Name()
	defer os.Remove(name)
	writeErr := write(file)
	if err := errors.Join(writeErr, file.Sync(), file.Close()); err != nil {
		return err
	}
	if err := os.Rename(name, filepath.Join(dir, filename)); err != nil {
		return err
	}
	f, err := os.Open(dir)
	if err != nil {
		return err
	}
	return errors.Join(f.Sync(), f.Close())
}

func recoverJobs(dir string, s snapshot) error {
	changed := false
	for id, j := range s.Jobs {
		if j.Status != Checking && j.Status != Running && j.Status != Canceling {
			continue
		}
		changed = true
		j.Status, j.Ended = Interrupted, time.Now().UTC()
		if !j.Started.IsZero() {
			d := max(0.0, j.Ended.Sub(j.Started).Seconds())
			j.DurationSeconds = &d
		}
		if j.Inference != nil && j.Inference.UsageStatus == execution.UsageComplete &&
			j.Inference.RequestsDispatched > j.Inference.ResponsesCompleted+j.Inference.ResponsesFailed+j.Inference.ResponsesInterrupted {
			inf := j.Inference.Clone()
			inf.UsageStatus = execution.UsagePartial
			j.Inference = inf
		}
		addEvent(&j, "Daemon restarted during execution. Verify attempt ledger, worker cleanup and publishing before resuming.")
		s.Jobs[id] = j
		p := s.Projects[j.Project]
		p.Paused = true
		s.Projects[j.Project] = p
	}
	if changed {
		return save(dir, s)
	}
	return nil
}

func Socket(dir string) string { return filepath.Join(dir, "control.sock") }

func SafeSocket(dir string) error {
	if err := PrivateDir(dir); err != nil {
		return err
	}
	info, err := os.Lstat(Socket(dir))
	if err != nil {
		return err
	}
	if info.Mode().Type() != os.ModeSocket || !private(info) || info.Mode().Perm() != 0o600 {
		return fmt.Errorf("expected an owner-owned mode-0600 control socket")
	}
	return nil
}
