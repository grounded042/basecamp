package guestrepo

import (
	"bytes"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/grounded042/basecamp/internal/gitinput"
)

func TestRestoreCreatesLocalSnapshotHead(t *testing.T) {
	git, err := exec.LookPath("git")
	if err != nil {
		t.Fatal(err)
	}
	for _, format := range []string{"sha1", "sha256"} {
		t.Run(format, func(t *testing.T) {
			source := t.TempDir()
			workspace := filepath.Join(t.TempDir(), "workspace")
			run := func(dir string, input []byte, args ...string) string {
				t.Helper()
				cmd := gitinput.Command(t.Context(), git, dir, args...)
				cmd.Stdin = bytes.NewReader(input)
				out, err := cmd.CombinedOutput()
				if err != nil {
					t.Fatalf("git %v: %v: %s", args, err, out)
				}
				return strings.TrimSpace(string(out))
			}
			write := func(dir, text string) {
				t.Helper()
				if err := os.WriteFile(filepath.Join(dir, "README"), []byte(text), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			run(source, nil, "init", "--quiet", "--template=", "--object-format="+format)
			run(source, nil, "config", "user.name", "Source author")
			run(source, nil, "config", "user.email", "source@example.invalid")
			run(source, nil, "remote", "add", "origin", "https://example.invalid/repo")
			write(source, "history only\n")
			run(source, nil, "add", "README")
			run(source, nil, "commit", "--quiet", "-m", "earlier commit")
			parent := run(source, nil, "rev-parse", "HEAD")
			oldBlob := run(source, nil, "rev-parse", "HEAD:README")
			write(source, "baseline\n")
			run(source, nil, "add", "README")
			run(source, nil, "commit", "--quiet", "-m", "source commit")
			base := run(source, nil, "rev-parse", "HEAD")
			write(source, "uncommitted source edit\n")
			snapshot, err := gitinput.ReadCommit(t.Context(), git, source, base)
			if err != nil {
				t.Fatal(err)
			}
			repo, err := Restore(t.Context(), git, workspace, snapshot)
			if err != nil {
				t.Fatal(err)
			}

			if tree := run(workspace, nil, "rev-parse", "HEAD^{tree}"); tree != snapshot.Tree {
				t.Fatalf("HEAD tree = %s, want %s", tree, snapshot.Tree)
			}
			if log := run(workspace, nil, "log", "--format=%an <%ae>: %s"); log != "Basecamp <worker@basecamp.invalid>: Basecamp source snapshot" {
				t.Fatalf("unexpected guest history: %q", log)
			}
			for _, oid := range []string{base, parent, oldBlob} {
				cmd := gitinput.Command(t.Context(), git, workspace, "cat-file", "-e", oid)
				if err := cmd.Run(); err == nil {
					t.Fatalf("source object %s was included in the guest", oid)
				}
			}
			if config := run(workspace, nil, "config", "--local", "--list"); strings.Contains(config, "user.") || strings.Contains(config, "remote.") {
				t.Fatalf("source Git config was imported: %q", config)
			}
			if status := run(workspace, nil, "status", "--porcelain"); status != "" {
				t.Fatalf("restored workspace is dirty: %q", status)
			}
			if content := run(workspace, nil, "show", "HEAD:README"); content != "baseline" {
				t.Fatalf("unexpected snapshot content: %q", content)
			}

			write(workspace, "edited\n")
			if diff := run(workspace, nil, "diff"); !strings.Contains(diff, "-baseline\n+edited") {
				t.Fatalf("unexpected working tree diff: %q", diff)
			}
			run(workspace, nil, "add", "README")
			if diff := run(workspace, nil, "diff", "--cached"); !strings.Contains(diff, "-baseline\n+edited") {
				t.Fatalf("unexpected staged diff: %q", diff)
			}
			run(workspace, nil, "-c", "user.name=Worker", "-c", "user.email=worker@example.invalid",
				"commit", "--quiet", "-m", "local work")
			var patch bytes.Buffer
			if err := repo.Export(t.Context(), &patch); err != nil {
				t.Fatal(err)
			}
			if !strings.Contains(patch.String(), "-baseline\n+edited") {
				t.Fatalf("export did not use the original tree: %s", patch.String())
			}
			run(source, patch.Bytes(), "apply", "--cached", "--check", "-")
		})
	}
}
