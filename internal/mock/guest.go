// Package mock implements the deterministic guest-side agent.
package mock

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/grounded042/basecamp/internal/gitinput"
	"github.com/grounded042/basecamp/internal/job"
)

const TaskFile = "BASECAMP_TASK.md"

func Run(ctx context.Context, git, workspace string, req job.Request) ([]byte, error) {
	if err := os.Mkdir(workspace, 0o700); err != nil {
		return nil, err
	}
	run := func(input []byte, args ...string) ([]byte, error) {
		cmd := gitinput.Command(ctx, git, workspace, append([]string{"-c", "core.hooksPath=/dev/null"}, args...)...)
		if input != nil {
			cmd.Stdin = bytes.NewReader(input)
		}
		out, err := cmd.Output()
		if err != nil {
			return nil, fmt.Errorf("guest Git %s: %w", args[0], err)
		}
		return out, nil
	}
	format := gitinput.ObjectFormat(req.Source.Tree)
	if format == "" {
		return nil, errors.New("invalid guest Git tree")
	}
	if _, err := run(nil, "init", "--quiet", "--template=", "--object-format="+format); err != nil {
		return nil, err
	}
	if _, err := run(req.Source.Pack, "index-pack", "--stdin", "--strict"); err != nil {
		return nil, err
	}
	if _, err := run(nil, "read-tree", "--reset", "-u", req.Source.Tree); err != nil {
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
	blob, err := run(nil, "hash-object", "-w", "--no-filters", "--", TaskFile)
	if err != nil {
		return nil, err
	}
	if _, err := run(nil, "update-index", "--add", "--cacheinfo", "100644,"+strings.TrimSpace(string(blob))+","+TaskFile); err != nil {
		return nil, err
	}
	return run(nil, "diff", "--cached", "--binary", "--no-ext-diff", "--no-textconv", "--no-color", "--no-renames",
		"--src-prefix=a/", "--dst-prefix=b/", req.Source.Tree, "--", TaskFile)
}
