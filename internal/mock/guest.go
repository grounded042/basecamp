// Package mock implements the deterministic guest-side agent.
package mock

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"

	"github.com/grounded042/basecamp/internal/guestrepo"
	"github.com/grounded042/basecamp/internal/job"
)

const TaskFile = "BASECAMP_TASK.md"

func Run(ctx context.Context, git, workspace string, req job.Request) ([]byte, error) {
	repo, err := guestrepo.Restore(ctx, git, workspace, req.Source)
	if err != nil {
		return nil, err
	}

	// The task is data. The mock creates one new file and never follows a
	// committed symlink or replaces an existing file at that path.
	f, err := os.OpenFile(filepath.Join(workspace, TaskFile), os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return nil, err
	}
	_, writeErr := f.WriteString("# Basecamp mock task\n\n" + req.Task + "\n")
	if err := errors.Join(writeErr, f.Close()); err != nil {
		return nil, err
	}
	blob, err := repo.Git(ctx, 4096, nil, "hash-object", "-w", "--no-filters", "--", TaskFile)
	if err != nil {
		return nil, err
	}
	if _, err := repo.Git(ctx, 4096, nil, "update-index", "--add", "--cacheinfo", "100644,"+strings.TrimSpace(string(blob))+","+TaskFile); err != nil {
		return nil, err
	}
	return repo.Diff(ctx, 1<<20, TaskFile)
}
