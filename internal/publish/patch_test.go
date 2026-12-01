package publish

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/grounded042/basecamp/internal/gitinput"
)

const textPatch = "diff --git a/README b/README\n--- a/README\n+++ b/README\n@@ -1 +1 @@\n-old\n+new\n"

func sourceFixture(t *testing.T) (git, repo, commit string) {
	t.Helper()
	git, err := exec.LookPath("git")
	if err != nil {
		t.Fatal(err)
	}
	repo = t.TempDir()
	run := func(args ...string) string {
		t.Helper()
		out, err := gitinput.Command(context.Background(), git, repo, args...).Output()
		if err != nil {
			t.Fatalf("fixture Git %s: %v", args[0], err)
		}
		return strings.TrimSpace(string(out))
	}
	run("init", "--quiet", "--template=", "--object-format=sha1")
	if err := os.WriteFile(filepath.Join(repo, "README"), []byte("old\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	run("add", "README")
	run("-c", "user.name=Fixture", "-c", "user.email=fixture@example.invalid", "-c", "commit.gpgsign=false",
		"commit", "-qm", "base")
	commit = run("rev-parse", "HEAD")
	if err := os.WriteFile(filepath.Join(repo, "README"), []byte("a different local HEAD\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	run("add", "README")
	run("-c", "user.name=Fixture", "-c", "user.email=fixture@example.invalid", "-c", "commit.gpgsign=false",
		"commit", "-qm", "local work")
	if err := os.WriteFile(filepath.Join(repo, "README"), []byte("personal edit\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	return git, repo, commit
}

func patchDigest(patch string) string {
	sum := sha256.Sum256([]byte(patch))
	return hex.EncodeToString(sum[:])
}

func TestPreparePatch(t *testing.T) {
	git, source, base := sourceFixture(t)
	index, err := os.ReadFile(filepath.Join(source, ".git", "index"))
	if err != nil {
		t.Fatal(err)
	}
	head, err := gitinput.Command(context.Background(), git, source, "rev-parse", "HEAD").Output()
	if err != nil || strings.TrimSpace(string(head)) == base {
		t.Fatal("fixture needs a different personal HEAD")
	}
	scratch := t.TempDir()
	t.Setenv("TMPDIR", scratch)
	for _, tc := range []struct {
		name, patch, digest string
		ok                  bool
	}{
		{"exact patch", textPatch, patchDigest(textPatch), true},
		{"wrong digest", textPatch, patchDigest("other"), false},
		{"wrong base context", strings.Replace(textPatch, "-old", "-other", 1), "", false},
		{"workflow", strings.ReplaceAll(textPatch, "README", ".GitHub/Workflows/ci.yml"), "", false},
		{"new workflow", "diff --git a/.github/workflows/test.yml b/.github/workflows/test.yml\nnew file mode 100644\n--- /dev/null\n+++ b/.github/workflows/test.yml\n@@ -0,0 +1 @@\n+payload\n", "", false},
		{"symlink", "diff --git a/link b/link\nnew file mode 120000\n--- /dev/null\n+++ b/link\n@@ -0,0 +1 @@\n+/private/etc/passwd\n", "", false},
		{"binary", "diff --git a/README b/README\nGIT binary patch\nliteral 1\n", "", false},
		{"parent path", strings.ReplaceAll(textPatch, "README", "../README"), "", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			digest := tc.digest
			if digest == "" {
				digest = patchDigest(tc.patch)
			}
			prepared, err := preparePatch(context.Background(), git, source, base, []byte(tc.patch), digest)
			if (err == nil) != tc.ok {
				t.Fatalf("prepare returned %v", err)
			}
			if tc.ok && (len(prepared.entries) != 1 || prepared.entries[0].Path != "README" ||
				prepared.entries[0].Content == nil || *prepared.entries[0].Content != "new\n" ||
				prepared.baseTree == prepared.resultTree) {
				t.Fatal("prepared patch did not match the reviewed file change")
			}
			personal, err := os.ReadFile(filepath.Join(source, "README"))
			if err != nil || string(personal) != "personal edit\n" {
				t.Fatal("personal working tree changed")
			}
			after, err := os.ReadFile(filepath.Join(source, ".git", "index"))
			if err != nil || string(after) != string(index) {
				t.Fatal("personal Git index changed")
			}
			currentHead, err := gitinput.Command(context.Background(), git, source, "rev-parse", "HEAD").Output()
			if err != nil || string(currentHead) != string(head) {
				t.Fatal("personal Git HEAD changed")
			}
			remaining, err := os.ReadDir(scratch)
			if err != nil || len(remaining) != 0 {
				t.Fatal("disposable Git repository remains")
			}
		})
	}
}

func TestPatchIsNeverMaterializedOrExecuted(t *testing.T) {
	git, source, base := sourceFixture(t)
	marker := filepath.Join(t.TempDir(), "unexpected-execution")
	body := "#!/bin/sh\n/usr/bin/touch '" + marker + "'\n"
	patch := "diff --git a/launch.sh b/launch.sh\nnew file mode 100755\n--- /dev/null\n+++ b/launch.sh\n@@ -0,0 +1,2 @@\n+" +
		strings.TrimSuffix(strings.ReplaceAll(body, "\n", "\n+"), "+")
	prepared, err := preparePatch(context.Background(), git, source, base, []byte(patch), patchDigest(patch))
	if err != nil {
		t.Fatal(err)
	}
	if len(prepared.entries) != 1 || prepared.entries[0].Content == nil || *prepared.entries[0].Content != body {
		t.Fatal("script was not preserved as ordinary patch data")
	}
	for _, name := range []string{marker, filepath.Join(source, "launch.sh")} {
		if _, err := os.Stat(name); !os.IsNotExist(err) {
			t.Fatal("the patch materialized a file or executed generated code")
		}
	}
}
