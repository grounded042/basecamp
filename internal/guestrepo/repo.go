// Package guestrepo manages the committed snapshot inside an offline worker.
package guestrepo

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/grounded042/basecamp/internal/gitinput"
	"github.com/grounded042/basecamp/internal/job"
)

type Repo struct {
	GitPath   string
	Workspace string
	Tree      string
}

func Restore(ctx context.Context, git, workspace string, source job.Source) (Repo, error) {
	if err := os.Mkdir(workspace, 0o700); err != nil {
		return Repo{}, err
	}

	repo := Repo{GitPath: git, Workspace: workspace, Tree: source.Tree}
	format := gitinput.ObjectFormat(source.Tree)
	if format == "" {
		return Repo{}, errors.New("invalid guest Git tree")
	}
	if _, err := repo.Git(ctx, 4096, nil, "init", "--quiet", "--template=", "--object-format="+format); err != nil {
		return Repo{}, err
	}
	if err := gitinput.ImportPack(ctx, git, workspace, source); err != nil {
		return Repo{}, err
	}
	if _, err := repo.Git(ctx, 4096, nil, "read-tree", "--reset", "-u", source.Tree); err != nil {
		return Repo{}, err
	}
	// The transfer contains only this tree. Give Git a local HEAD without
	// importing the original commit, its identity, or any parent objects.
	cmd := gitinput.Command(ctx, git, workspace, "-c", "user.name=Basecamp", "-c", "user.email=worker@basecamp.invalid",
		"commit-tree", source.Tree, "-m", "Basecamp source snapshot")
	cmd.Env = append(cmd.Env, "GIT_AUTHOR_DATE=2000-01-01T00:00:00Z", "GIT_COMMITTER_DATE=2000-01-01T00:00:00Z")
	commit, err := cmd.Output()
	if err != nil {
		return Repo{}, fmt.Errorf("create guest Git snapshot commit: %w", err)
	}
	if _, err := repo.Git(ctx, 4096, nil, "update-ref", "--no-deref", "HEAD", strings.TrimSpace(string(commit))); err != nil {
		return Repo{}, err
	}

	return repo, nil
}

func (r Repo) Export(ctx context.Context, out io.Writer) error {
	cmd := gitinput.Command(ctx, r.GitPath, r.Workspace, "-c", "core.hooksPath=/dev/null",
		"diff", "--cached", "--binary", "--no-ext-diff", "--no-textconv", "--no-color",
		"--no-renames", "--src-prefix=a/", "--dst-prefix=b/", r.Tree, "--")
	cmd.Stdout = out
	return cmd.Run()
}

func (r Repo) Git(ctx context.Context, limit int, input []byte, args ...string) ([]byte, error) {
	cmd := gitinput.Command(ctx, r.GitPath, r.Workspace, append([]string{"-c", "core.hooksPath=/dev/null"}, args...)...)
	if input != nil {
		cmd.Stdin = bytes.NewReader(input)
	}
	var out limitedOutput
	out.limit = limit
	cmd.Stdout = &out
	err := cmd.Run()
	if err != nil {
		return nil, fmt.Errorf("guest Git %s: %w", args[0], err)
	}
	return out.buf.Bytes(), nil
}

func (r Repo) Diff(ctx context.Context, limit int, paths ...string) ([]byte, error) {
	args := []string{
		"diff", "--cached", "--binary", "--no-ext-diff", "--no-textconv", "--no-color",
		"--no-renames", "--src-prefix=a/", "--dst-prefix=b/", r.Tree, "--",
	}
	return r.Git(ctx, limit, nil, append(args, paths...)...)
}

type limitedOutput struct {
	buf   bytes.Buffer
	limit int
}

func (w *limitedOutput) Write(p []byte) (int, error) {
	if len(p) > w.limit-w.buf.Len() {
		return 0, errors.New("guest Git output exceeds limit")
	}
	return w.buf.Write(p)
}
