// Package gitinput exports only the objects in a local repository's HEAD tree.
package gitinput

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"os/exec"
	"strings"

	"github.com/grounded042/basecamp/internal/job"
)

// Command uses an explicit environment on both sides of the transfer.
func Command(ctx context.Context, git, dir string, args ...string) *exec.Cmd {
	cmd := exec.CommandContext(ctx, git, args...)
	cmd.Dir = dir
	cmd.Env = []string{
		"LC_ALL=C", "PATH=/usr/bin:/bin",
		"GIT_CONFIG_NOSYSTEM=1", "GIT_CONFIG_GLOBAL=/dev/null",
		"GIT_NO_LAZY_FETCH=1", "GIT_NO_REPLACE_OBJECTS=1",
		"GIT_TERMINAL_PROMPT=0", "GIT_ALLOW_PROTOCOL=",
		"GIT_OPTIONAL_LOCKS=0",
	}
	return cmd
}

func ImportPack(ctx context.Context, git, dir string, source job.Source) error {
	cmd := Command(ctx, git, dir, "index-pack", "--stdin", "--strict")
	in, err := cmd.StdinPipe()
	if err != nil {
		return err
	}
	defer in.Close()
	if err := cmd.Start(); err != nil {
		return err
	}
	stop := context.AfterFunc(ctx, func() { in.Close() })
	defer stop()
	err = source.WritePack(ctx, in)
	in.Close()
	return errors.Join(err, gitError(ctx, "index committed Git objects", cmd.Wait()))
}

func Read(ctx context.Context, git, dir string) (job.Source, error) {
	return readTree(ctx, git, dir, "HEAD")
}

// ReadCommit exports a pinned commit's tree without consulting its working copy.
func ReadCommit(ctx context.Context, git, dir, commit string) (job.Source, error) {
	if ObjectFormat(commit) == "" {
		return job.Source{}, errors.New("expected a full Git commit ID")
	}
	out, err := Command(ctx, git, dir, "rev-parse", "--verify", commit+"^{commit}").Output()
	if err != nil || strings.TrimSpace(string(out)) != commit {
		return job.Source{}, errors.New("expected base commit is unavailable")
	}
	return readTree(ctx, git, dir, commit)
}

func readTree(ctx context.Context, git, dir, revision string) (job.Source, error) {
	var result job.Source
	tree, err := Command(ctx, git, dir, "rev-parse", "--verify", revision+"^{tree}").Output()
	if err != nil {
		return result, gitError(ctx, "resolve local commit tree", err)
	}
	result.Tree = strings.TrimSpace(string(tree))
	if ObjectFormat(result.Tree) == "" {
		return result, errors.New("invalid Git tree object ID")
	}

	result.Stream = func(ctx context.Context, out io.Writer) error {
		return streamTree(ctx, git, dir, result.Tree, out)
	}
	return result, nil
}

// ReadReviewTrees exports the checked-out head plus additional comparison
// trees, without transferring history, refs or Git configuration.
func ReadReviewTrees(ctx context.Context, git, dir, head string, comparisons ...string) (job.Source, []string, error) {
	source, err := ReadCommit(ctx, git, dir, head)
	if err != nil {
		return job.Source{}, nil, err
	}
	trees := make([]string, 0, len(comparisons))
	for _, commit := range comparisons {
		comparison, err := ReadCommit(ctx, git, dir, commit)
		if err != nil {
			return job.Source{}, nil, err
		}
		trees = append(trees, comparison.Tree)
	}
	roots := append([]string{source.Tree}, trees...)
	source.Stream = func(ctx context.Context, out io.Writer) error {
		return streamTrees(ctx, git, dir, out, roots...)
	}
	return source, trees, nil
}

func streamTree(ctx context.Context, git, dir, tree string, out io.Writer) error {
	return streamTrees(ctx, git, dir, out, tree)
}

func streamTrees(ctx context.Context, git, dir string, out io.Writer, trees ...string) error {
	ids, feed := io.Pipe()
	defer ids.Close()
	listed := make(chan error, 1)
	go func() {
		var err error
		for _, tree := range trees {
			if err = writeTreeIDs(ctx, git, dir, tree, feed); err != nil {
				break
			}
		}
		feed.CloseWithError(err)
		listed <- err
	}()
	cmd := Command(ctx, git, dir, "pack-objects", "--stdout", "--threads=1", "--window=0", "--no-reuse-delta")
	cmd.Stdin, cmd.Stdout = ids, out
	packErr := cmd.Run()
	ids.Close()
	return errors.Join(gitError(ctx, "list committed Git objects", <-listed), gitError(ctx, "pack committed source", packErr))
}

func writeTreeIDs(ctx context.Context, git, dir, tree string, out io.Writer) error {
	list := Command(ctx, git, dir, "ls-tree", "-rtz", "--full-tree", "--format=%(objectmode) %(objectname)", tree)
	entries, err := list.StdoutPipe()
	if err != nil {
		return err
	}
	defer entries.Close()
	if err := list.Start(); err != nil {
		return err
	}
	err = listTreeIDs(out, entries, tree)
	if err != nil {
		entries.Close()
	}
	return errors.Join(err, list.Wait())
}

func listTreeIDs(out io.Writer, listing io.Reader, tree string) error {
	if _, err := fmt.Fprintln(out, tree); err != nil {
		return err
	}
	reader := bufio.NewReaderSize(listing, 128)
	for {
		entry, err := reader.ReadSlice(0)
		if err == io.EOF && len(entry) == 0 {
			return nil
		}
		if err != nil {
			return errors.New("invalid Git tree record")
		}
		mode, id, ok := strings.Cut(string(entry[:len(entry)-1]), " ")
		if mode == "160000" {
			return errors.New("Git submodules are outside this workflow")
		}
		if !ok || len(id) != len(tree) || ObjectFormat(id) == "" {
			return errors.New("invalid Git tree entry")
		}
		if _, err := fmt.Fprintln(out, id); err != nil {
			return err
		}
	}
}

func ObjectFormat(id string) string {
	for _, c := range id {
		if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f') {
			return ""
		}
	}
	switch len(id) {
	case 40:
		return "sha1"
	case 64:
		return "sha256"
	default:
		return ""
	}
}

func gitError(ctx context.Context, operation string, err error) error {
	if err == nil {
		return nil
	}
	if ctx.Err() != nil {
		err = ctx.Err()
	}
	return fmt.Errorf("%s: %w", operation, err)
}
