package mock

import (
	"bytes"
	"context"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/grounded042/basecamp/internal/gitinput"
	"github.com/grounded042/basecamp/internal/job"
)

func TestCommittedSnapshotAndPatch(t *testing.T) {
	for _, format := range []string{"sha1", "sha256"} {
		t.Run(format, func(t *testing.T) {
			ctx := context.Background()
			git := gitBinary(t)
			repo := t.TempDir()
			gitRun(t, git, repo, nil, "init", "--quiet", "--template=", "--object-format="+format)
			write := func(name, content string) {
				t.Helper()
				if err := os.WriteFile(filepath.Join(repo, name), []byte(content), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			commit := func() {
				gitRun(t, git, repo, nil, "add", "--", ".")
				gitRun(t, git, repo, nil, "-c", "user.name=Fixture", "-c", "user.email=fixture@example.invalid", "commit", "--quiet", "-m", "fixture")
			}
			write("readme", "past contents")
			oldBlob := strings.TrimSpace(gitRun(t, git, repo, nil, "hash-object", "readme"))
			commit()
			if err := os.Mkdir(filepath.Join(repo, "sub"), 0o700); err != nil {
				t.Fatal(err)
			}
			write("sub/nested", "nested committed file")
			write("readme", "committed baseline")
			write(".gitattributes", "readme export-ignore\n")
			commit()
			commitID := strings.TrimSpace(gitRun(t, git, repo, nil, "rev-parse", "HEAD"))
			gitRun(t, git, repo, nil, "remote", "add", "origin", "https://fixture.invalid/do-not-copy")
			write("readme", "unstaged change")
			write(TaskFile, "host-only untracked canary")
			source, err := gitinput.Read(ctx, git, filepath.Join(repo, "sub"))
			if err != nil {
				t.Fatal(err)
			}

			task := "literal `command`\nsecond line"
			workspace := filepath.Join(t.TempDir(), "workspace")
			patch, err := Run(ctx, git, workspace, job.Request{Source: source, Task: task})
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Contains(patch, []byte("+literal `command`\n+second line")) {
				t.Fatalf("unexpected patch %q", patch)
			}
			verify := func(dir, path, expected string) {
				t.Helper()
				data, err := os.ReadFile(filepath.Join(dir, path))
				if err != nil || string(data) != expected {
					t.Fatalf("%s: got %q, %v", path, data, err)
				}
			}
			verify(workspace, "readme", "committed baseline")
			verify(workspace, "sub/nested", "nested committed file")
			verify(repo, "readme", "unstaged change")
			verify(repo, TaskFile, "host-only untracked canary")
			if remotes := gitRun(t, git, workspace, nil, "remote"); remotes != "" {
				t.Fatalf("found guest remotes: %q", remotes)
			}
			for _, object := range []string{oldBlob, commitID} {
				if err := gitinput.Command(ctx, git, workspace, "cat-file", "-e", object).Run(); err == nil {
					t.Fatalf("copied unrelated object %s", object)
				}
			}
			// Verify applicability against the committed index in the independent
			// temporary repository. The CLI never invokes git apply.
			gitRun(t, git, repo, patch, "apply", "--cached", "--check", "-")

			if err := os.Remove(filepath.Join(repo, TaskFile)); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink("readme", filepath.Join(repo, TaskFile)); err != nil {
				t.Fatal(err)
			}
			commit()
			source, err = gitinput.Read(ctx, git, repo)
			if err != nil {
				t.Fatal(err)
			}
			workspace = filepath.Join(t.TempDir(), "workspace")
			if _, err := Run(ctx, git, workspace, job.Request{Source: source, Task: task}); err == nil {
				t.Fatal("mock replaced a committed symlink")
			}
			verify(workspace, "readme", "unstaged change")
		})
	}
}

func TestRejectSubmodule(t *testing.T) {
	git := gitBinary(t)
	repo := t.TempDir()
	gitRun(t, git, repo, nil, "init", "--quiet", "--template=")
	gitRun(t, git, repo, nil, "update-index", "--add", "--cacheinfo", "160000,"+strings.Repeat("a", 40)+",submodule")
	gitRun(t, git, repo, nil, "-c", "user.name=Fixture", "-c", "user.email=fixture@example.invalid", "commit", "--quiet", "-m", "fixture")
	source, err := gitinput.Read(t.Context(), git, repo)
	if err != nil {
		t.Fatal(err)
	}
	err = source.WritePack(t.Context(), io.Discard)
	if err == nil || !strings.Contains(err.Error(), "submodules") {
		t.Fatalf("expected submodule rejection, got %v", err)
	}
}

func gitBinary(t *testing.T) string {
	t.Helper()
	git, err := exec.LookPath("git")
	if err != nil {
		t.Fatal(err)
	}
	return git
}

func gitRun(t *testing.T, git, dir string, input []byte, args ...string) string {
	t.Helper()
	cmd := gitinput.Command(context.Background(), git, dir, args...)
	cmd.Stdin = bytes.NewReader(input)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("git %s: %v: %s", args, err, out)
	}
	return string(out)
}
