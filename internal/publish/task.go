package publish

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"unicode"

	"github.com/grounded042/basecamp/internal/gitinput"
	"github.com/grounded042/basecamp/internal/secretstore"
)

const (
	TaskRecordVersion   = 1
	maxTaskRecordSize   = 64 << 10
	publishBranchPrefix = "basecamp/"
)

// TaskAssignment holds the immutable publishing destination established by
// trusted Basecamp state before worker execution. Workers cannot control or
// override any field in TaskAssignment.
type TaskAssignment struct {
	TaskID        string `json:"task_id"`
	Repository    string `json:"repository"`
	RepositoryID  int64  `json:"repository_id"`
	TargetBranch  string `json:"target_branch"`
	StartCommit   string `json:"start_commit"`
	PublishBranch string `json:"publish_branch"`
}

// IntentPhase records where an in-flight publish operation was before any
// interruption so reconciliation can verify remote state safely.
type IntentPhase string

const (
	IntentRefWrite IntentPhase = "ref_write"
	IntentDraftPR  IntentPhase = "draft_pr"
)

// PublishIntent records the exact trusted publishing operation before remote
// ref mutations so interrupted runs reconcile against known intent rather than
// blindly retrying or adopting unknown remote commits.
type PublishIntent struct {
	Phase        IntentPhase   `json:"phase"`
	ParentCommit string        `json:"parent_commit"`
	TreeSHA      string        `json:"tree_sha"`
	CommitSHA    string        `json:"commit_sha"`
	PatchSHA256  string        `json:"patch_sha256"`
	UpdateRef    bool          `json:"update_ref"`
	Metadata     draftMetadata `json:"draft_metadata,omitzero"`
}

// TaskRecord is the durable trusted publishing state for a single task.
type TaskRecord struct {
	Version             int            `json:"version"`
	Assignment          TaskAssignment `json:"assignment"`
	LastPublishedCommit string         `json:"last_published_commit,omitempty"`
	PublishedCommits    []string       `json:"published_commits,omitempty"`
	PullRequest         int64          `json:"pull_request,omitempty"`
	PendingIntent       *PublishIntent `json:"pending_intent,omitempty"`
}

// PublishBranchForTask deterministically derives the Basecamp-generated
// task-specific publishing branch for a valid immutable task identifier.
func PublishBranchForTask(taskID string) (string, error) {
	if !jobIDPattern.MatchString(taskID) {
		return "", errors.New("expected a valid immutable task identifier")
	}
	return publishBranchPrefix + taskID, nil
}

// ValidateBranchName checks that a Git branch name is safe for Git refs and
// GitHub REST API path segments.
func ValidateBranchName(name string) error {
	if name == "" || len(name) > 255 || name == "HEAD" || name == "@" {
		return errors.New("invalid Git branch name")
	}
	if strings.HasPrefix(name, "refs/") || strings.HasPrefix(name, "/") || strings.HasSuffix(name, "/") ||
		strings.HasPrefix(name, ".") || strings.HasSuffix(name, ".") || strings.HasPrefix(name, "-") ||
		strings.HasSuffix(name, ".lock") || strings.Contains(name, "..") || strings.Contains(name, "//") ||
		strings.Contains(name, "@{") || strings.Contains(name, "/.") || strings.Contains(name, ".lock/") {
		return errors.New("invalid Git branch name")
	}
	for _, r := range name {
		if r <= 0x20 || r >= 0x7f || unicode.IsControl(r) {
			return errors.New("invalid Git branch name")
		}
		switch r {
		case '~', '^', ':', '?', '*', '[', '\\', '#', '%', '"', '\'', '`':
			return errors.New("invalid Git branch name")
		}
	}
	return nil
}

// NewTaskAssignment constructs and validates an immutable trusted task
// assignment before worker execution.
func NewTaskAssignment(taskID, repository string, repositoryID int64, targetBranch, startCommit string) (TaskAssignment, error) {
	publishBranch, err := PublishBranchForTask(taskID)
	if err != nil {
		return TaskAssignment{}, err
	}
	a := TaskAssignment{
		TaskID:        taskID,
		Repository:    repository,
		RepositoryID:  repositoryID,
		TargetBranch:  targetBranch,
		StartCommit:   startCommit,
		PublishBranch: publishBranch,
	}
	if err := ValidateTaskAssignment(a); err != nil {
		return TaskAssignment{}, err
	}
	return a, nil
}

// ValidateTaskAssignment verifies all invariants on a trusted TaskAssignment.
func ValidateTaskAssignment(a TaskAssignment) error {
	wantBranch, err := PublishBranchForTask(a.TaskID)
	if err != nil {
		return err
	}
	if !repositoryPattern.MatchString(a.Repository) || a.RepositoryID <= 0 {
		return errors.New("task assignment requires a valid GitHub repository name and stable numeric repository ID")
	}
	if err := ValidateBranchName(a.TargetBranch); err != nil {
		return fmt.Errorf("task assignment target branch: %w", err)
	}
	if gitinput.ObjectFormat(a.StartCommit) != "sha1" {
		return errors.New("task assignment requires an exact 40-character SHA-1 starting commit")
	}
	if a.PublishBranch != wantBranch {
		return errors.New("task assignment publishing branch must match the Basecamp-generated task branch")
	}
	if a.TargetBranch == a.PublishBranch {
		return errors.New("task assignment target branch must not equal the Basecamp publishing branch")
	}
	return nil
}

// ValidateTaskRecord verifies all structural and state invariants of a TaskRecord.
func ValidateTaskRecord(rec TaskRecord) error {
	if rec.Version != TaskRecordVersion {
		return errors.New("unsupported task record version")
	}
	if err := ValidateTaskAssignment(rec.Assignment); err != nil {
		return err
	}
	if rec.PullRequest < 0 {
		return errors.New("invalid pull request number in task record")
	}
	if rec.LastPublishedCommit == "" {
		if len(rec.PublishedCommits) != 0 || rec.PullRequest != 0 {
			return errors.New("task record has commit history or pull request without a last published commit")
		}
	} else {
		if gitinput.ObjectFormat(rec.LastPublishedCommit) != "sha1" || rec.LastPublishedCommit == rec.Assignment.StartCommit {
			return errors.New("invalid last published commit in task record")
		}
		if len(rec.PublishedCommits) == 0 {
			return errors.New("invalid published commit chain length in task record")
		}
		if rec.PublishedCommits[len(rec.PublishedCommits)-1] != rec.LastPublishedCommit {
			return errors.New("published commit chain does not end at last published commit")
		}
		seen := make(map[string]struct{}, len(rec.PublishedCommits))
		for _, sha := range rec.PublishedCommits {
			if gitinput.ObjectFormat(sha) != "sha1" || sha == rec.Assignment.StartCommit {
				return errors.New("invalid commit hash in task record history")
			}
			if _, dup := seen[sha]; dup {
				return errors.New("duplicate commit hash in task record history")
			}
			seen[sha] = struct{}{}
		}
	}
	if rec.PendingIntent != nil {
		intent := rec.PendingIntent
		if gitinput.ObjectFormat(intent.ParentCommit) != "sha1" ||
			gitinput.ObjectFormat(intent.TreeSHA) != "sha1" ||
			gitinput.ObjectFormat(intent.CommitSHA) != "sha1" ||
			!isHexSHA256(intent.PatchSHA256) ||
			intent.CommitSHA == intent.ParentCommit ||
			intent.CommitSHA == rec.Assignment.StartCommit {
			return errors.New("invalid pending publishing intent in task record")
		}
		switch intent.Phase {
		case IntentRefWrite:
			if !intent.UpdateRef {
				if rec.LastPublishedCommit != "" || intent.ParentCommit != rec.Assignment.StartCommit {
					return errors.New("initial pending ref-write intent is inconsistent with task record")
				}
			} else {
				if rec.LastPublishedCommit == "" || intent.ParentCommit != rec.LastPublishedCommit {
					return errors.New("subsequent pending ref-write intent is inconsistent with task record")
				}
			}
		case IntentDraftPR:
			chain := rec.PublishedCommits
			if rec.LastPublishedCommit != intent.CommitSHA || intent.UpdateRef != (len(chain) > 1) {
				return errors.New("pending draft-PR intent does not match published history")
			}
			parent := rec.Assignment.StartCommit
			if len(chain) > 1 {
				parent = chain[len(chain)-2]
			}
			if intent.ParentCommit != parent {
				return errors.New("pending draft-PR intent does not match the published commit's parent")
			}
		default:
			return errors.New("unknown pending publishing intent phase")
		}
	}
	return nil
}

// ExpectedParentCommit returns the commit that the next published commit for
// this task must build directly upon.
func (rec TaskRecord) ExpectedParentCommit() string {
	if rec.LastPublishedCommit != "" {
		return rec.LastPublishedCommit
	}
	return rec.Assignment.StartCommit
}

// withConfirmedRef advances the intent after confirming the exact remote ref.
// The same record is sized before the write to reserve room for that evidence.
func (rec TaskRecord) withConfirmedRef() TaskRecord {
	intent := *rec.PendingIntent
	intent.Phase = IntentDraftPR
	rec.LastPublishedCommit = intent.CommitSHA
	rec.PublishedCommits = append(slices.Clone(rec.PublishedCommits), intent.CommitSHA)
	rec.PendingIntent = &intent
	return rec
}

type taskRecordLock struct {
	path string
	dir  string
	base string
	lock *secretstore.FileLock
}

func lockTaskRecord(ctx context.Context, path string) (*taskRecordLock, error) {
	if err := validateTaskRecordParent(path); err != nil {
		return nil, err
	}
	dir := filepath.Dir(path)
	base := filepath.Base(path)
	fl, err := secretstore.AcquireLock(ctx, dir, "."+base+".lock")
	if err != nil {
		return nil, fmt.Errorf("lock trusted task record: %w", err)
	}
	l := &taskRecordLock{
		path: path,
		dir:  dir,
		base: base,
		lock: fl,
	}
	if err := l.cleanupTempFiles(); err != nil {
		_ = l.close()
		return nil, err
	}
	return l, nil
}

func (l *taskRecordLock) close() error {
	if l == nil || l.lock == nil {
		return nil
	}
	return l.lock.Close()
}

func (l *taskRecordLock) cleanupTempFiles() error {
	prefix := "." + l.base + "-"
	const suffix = ".tmp"
	entries, err := os.ReadDir(l.dir)
	if err != nil {
		return err
	}
	removed := false
	for _, entry := range entries {
		name := entry.Name()
		if !strings.HasPrefix(name, prefix) || !strings.HasSuffix(name, suffix) {
			continue
		}
		p := filepath.Join(l.dir, name)
		info, err := os.Lstat(p)
		if err != nil {
			if errors.Is(err, os.ErrNotExist) {
				continue
			}
			return err
		}
		if !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 {
			continue
		}
		if err := os.Remove(p); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
		removed = true
	}
	if removed {
		return l.lock.SyncDir()
	}
	return nil
}

func (l *taskRecordLock) load() (TaskRecord, error) {
	if err := l.lock.Verify(); err != nil {
		return TaskRecord{}, err
	}
	return loadTaskRecordUnlocked(l.path)
}

func (l *taskRecordLock) save(rec TaskRecord) error {
	if err := l.lock.Verify(); err != nil {
		return err
	}
	if err := ValidateTaskRecord(rec); err != nil {
		return err
	}
	existing, err := loadTaskRecordUnlocked(l.path)
	if err != nil {
		return err
	}
	if existing.Assignment != rec.Assignment {
		return errors.New("immutable task assignment cannot be modified")
	}
	// Published commit history is append-only; never allow rewriting prior history.
	if len(rec.PublishedCommits) < len(existing.PublishedCommits) ||
		!slices.Equal(existing.PublishedCommits, rec.PublishedCommits[:len(existing.PublishedCommits)]) {
		return errors.New("published task commit history cannot be rewritten")
	}
	if existing.PullRequest != 0 && rec.PullRequest != existing.PullRequest {
		return errors.New("recorded draft pull request cannot be overwritten")
	}
	if existing.PendingIntent != nil {
		if rec.PendingIntent != nil {
			samePayload := existing.PendingIntent.ParentCommit == rec.PendingIntent.ParentCommit &&
				existing.PendingIntent.TreeSHA == rec.PendingIntent.TreeSHA &&
				existing.PendingIntent.CommitSHA == rec.PendingIntent.CommitSHA &&
				existing.PendingIntent.PatchSHA256 == rec.PendingIntent.PatchSHA256 &&
				existing.PendingIntent.UpdateRef == rec.PendingIntent.UpdateRef &&
				existing.PendingIntent.Metadata == rec.PendingIntent.Metadata
			validPhase := existing.PendingIntent.Phase == rec.PendingIntent.Phase ||
				(existing.PendingIntent.Phase == IntentRefWrite && rec.PendingIntent.Phase == IntentDraftPR)
			if !samePayload || !validPhase {
				return errors.New("pending publishing intent cannot be overwritten with a different operation")
			}
		} else if existing.PendingIntent.Phase == IntentDraftPR && rec.PullRequest == 0 {
			return errors.New("pending draft pull request intent cannot be cleared without recording a pull request")
		}
	}
	data, err := marshalTaskRecord(rec)
	if err != nil {
		return err
	}
	var suffix [8]byte
	if _, err := rand.Read(suffix[:]); err != nil {
		return err
	}
	tmp := filepath.Join(l.dir, "."+l.base+"-"+hex.EncodeToString(suffix[:])+".tmp")
	f, err := os.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_EXCL|syscall.O_NOFOLLOW, 0o600)
	if err != nil {
		return err
	}
	_, writeErr := f.Write(data)
	syncErr := secretstore.SyncFile(f)
	closeErr := f.Close()
	if err := errors.Join(writeErr, syncErr, closeErr); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	if err := os.Rename(tmp, l.path); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	return l.lock.SyncDir()
}

// CreateTaskRecord atomically creates a new immutable task record file in a
// private owner-only directory before worker execution. It refuses to
// overwrite an existing task record.
func CreateTaskRecord(path string, assignment TaskAssignment) (TaskRecord, error) {
	rec := TaskRecord{
		Version:    TaskRecordVersion,
		Assignment: assignment,
	}
	if err := ValidateTaskRecord(rec); err != nil {
		return TaskRecord{}, err
	}
	data, err := marshalTaskRecord(rec)
	if err != nil {
		return TaskRecord{}, err
	}
	lock, err := lockTaskRecord(context.Background(), path)
	if err != nil {
		return TaskRecord{}, err
	}
	defer func() { _ = lock.close() }()
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL|syscall.O_NOFOLLOW, 0o600)
	if err != nil {
		return TaskRecord{}, fmt.Errorf("create trusted task record: %w", err)
	}
	_, writeErr := f.Write(data)
	syncErr := secretstore.SyncFile(f)
	closeErr := f.Close()
	if err := errors.Join(writeErr, syncErr, closeErr); err != nil {
		_ = os.Remove(path)
		return TaskRecord{}, err
	}
	if err := lock.lock.SyncDir(); err != nil {
		return TaskRecord{}, err
	}
	return rec, nil
}

// LoadTaskRecord reads and validates a private trusted task record from disk.
func LoadTaskRecord(path string) (TaskRecord, error) {
	if err := validateTaskRecordParent(path); err != nil {
		return TaskRecord{}, err
	}
	return loadTaskRecordUnlocked(path)
}

func loadTaskRecordUnlocked(path string) (TaskRecord, error) {
	data, err := readRegular(path, maxTaskRecordSize, true)
	if err != nil {
		return TaskRecord{}, errors.New("trusted task record must be an owner-only regular file")
	}
	var rec TaskRecord
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if dec.Decode(&rec) != nil || dec.Decode(new(any)) != io.EOF {
		return TaskRecord{}, errors.New("invalid trusted task record JSON")
	}
	if err := ValidateTaskRecord(rec); err != nil {
		return TaskRecord{}, err
	}
	return rec, nil
}

// SaveTaskRecord atomically updates publishing progress on an existing trusted
// task record under its per-task lock while enforcing that its immutable
// TaskAssignment cannot change.
func SaveTaskRecord(path string, rec TaskRecord) error {
	lock, err := lockTaskRecord(context.Background(), path)
	if err != nil {
		return err
	}
	defer func() { _ = lock.close() }()
	return lock.save(rec)
}

func validateTaskRecordParent(path string) error {
	if os.Geteuid() == 0 {
		return errors.New("trusted task records require an unprivileged host user")
	}
	if !filepath.IsAbs(path) || filepath.Clean(path) != path {
		return errors.New("trusted task record requires a clean absolute path")
	}
	base := filepath.Base(path)
	if base == "" || base == "." || base == ".." || base == "/" || len(base) > 220 {
		return errors.New("trusted task record requires a valid filename")
	}
	dir := filepath.Dir(path)
	info, err := os.Lstat(dir)
	if err != nil {
		return errors.New("trusted task record directory is unavailable")
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok || !info.IsDir() || stat.Uid != uint32(os.Geteuid()) || info.Mode().Perm()&0o077 != 0 {
		return errors.New("trusted task record directory must be an owner-only directory")
	}
	return nil
}

func marshalTaskRecord(rec TaskRecord) ([]byte, error) {
	data, err := json.MarshalIndent(rec, "", "  ")
	if err != nil {
		return nil, err
	}
	if len(data)+1 > maxTaskRecordSize {
		return nil, errors.New("trusted task record exceeds its storage format")
	}
	return append(data, '\n'), nil
}

func isHexSHA256(s string) bool {
	if len(s) != 64 {
		return false
	}
	for _, c := range s {
		if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f') {
			return false
		}
	}
	return true
}
