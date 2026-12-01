// Package gitinput exports only the objects in a local repository's HEAD tree.
package gitinput

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os/exec"
	"strings"

	"github.com/grounded042/basecamp/internal/job"
)

const (
	MaxPack = 64 << 20
	maxList = 8 << 20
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

type limitedBuffer struct {
	buf   bytes.Buffer
	limit int
}

func (b *limitedBuffer) Write(p []byte) (int, error) {
	if len(p) > b.limit-b.buf.Len() {
		return 0, errors.New("Git output exceeds transfer limit")
	}
	return b.buf.Write(p)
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

	list := limitedBuffer{limit: maxList}
	cmd := Command(ctx, git, dir, "ls-tree", "-rtz", "--full-tree", "--format=%(objectmode) %(objectname)", result.Tree)
	cmd.Stdout = &list
	if err := cmd.Run(); err != nil {
		return result, gitError(ctx, "list committed Git objects", err)
	}
	var ids strings.Builder
	fmt.Fprintln(&ids, result.Tree)
	for list.buf.Len() != 0 {
		entry, err := list.buf.ReadString(0)
		if err != nil {
			return result, errors.New("unterminated Git tree entry")
		}
		mode, id, ok := strings.Cut(entry[:len(entry)-1], " ")
		if mode == "160000" {
			return result, errors.New("Git submodules are outside this workflow")
		}
		if !ok || ObjectFormat(id) != ObjectFormat(result.Tree) {
			return result, errors.New("invalid Git tree entry")
		}
		fmt.Fprintln(&ids, id)
	}
	// No revision walk. Commits, refs, reflogs, local config and index entries
	// are outside the object list sent to pack-objects.
	cmd = Command(ctx, git, dir, "pack-objects", "--stdout", "--threads=1", "--window=0", "--no-reuse-delta")
	cmd.Stdin = strings.NewReader(ids.String())
	pack := limitedBuffer{limit: MaxPack}
	cmd.Stdout = &pack
	if err := cmd.Run(); err != nil {
		return result, gitError(ctx, "pack committed source", err)
	}
	result.Pack = pack.buf.Bytes()
	return result, nil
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
	if ctx.Err() != nil {
		err = ctx.Err()
	}
	return fmt.Errorf("%s: %w", operation, err)
}
