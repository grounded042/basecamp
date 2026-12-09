package publish

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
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
			prepared, err := preparePatch(context.Background(), git, source, base, strings.NewReader(tc.patch), digest, nil)
			defer prepared.close()
			if (err == nil) != tc.ok {
				t.Fatalf("prepare returned %v", err)
			}
			if tc.ok && (prepared.baseTree == prepared.resultTree ||
				treeContainsText(t, prepared, "README") != "new\n") {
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
	prepared, err := preparePatch(context.Background(), git, source, base, strings.NewReader(patch), patchDigest(patch), nil)
	defer prepared.close()
	if err != nil {
		t.Fatal(err)
	}
	if treeContainsText(t, prepared, "launch.sh") != body {
		t.Fatal("script was not preserved as ordinary patch data")
	}
	for _, name := range []string{marker, filepath.Join(source, "launch.sh")} {
		if _, err := os.Stat(name); !os.IsNotExist(err) {
			t.Fatal("the patch materialized a file or executed generated code")
		}
	}
}

func TestLargePatchProducesValidatedTreeUpload(t *testing.T) {
	git, source, base := sourceFixture(t)
	// A single line exceeds both the old 1 MiB patch and 8 MiB content ceilings.
	line := strings.Repeat("quote=\" slash=\\ κ ", 600000)
	patch := "diff --git a/large.txt b/large.txt\nnew file mode 100644\n--- /dev/null\n+++ b/large.txt\n@@ -0,0 +1 @@\n+" + line + "\n"
	prepared, err := preparePatch(t.Context(), git, source, base, strings.NewReader(patch), patchDigest(patch), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer prepared.close()
	if treeContainsText(t, prepared, "large.txt") != line+"\n" {
		t.Fatal("streamed tree request altered large UTF-8 blob")
	}
}

func treeContainsText(t *testing.T, prepared preparedPatch, path string) string {
	t.Helper()
	var body struct {
		Tree []struct {
			Path, Content string
		} `json:"tree"`
	}
	if err := json.NewDecoder(prepared.tree).Decode(&body); err != nil {
		t.Fatal(err)
	}
	if len(body.Tree) != 1 || body.Tree[0].Path != path {
		t.Fatalf("expected one change at %s", path)
	}
	return body.Tree[0].Content
}

func TestResolveStandingScope(t *testing.T) {
	for _, tc := range []struct {
		name      string
		scope     string
		paths     []string
		wantScope string
		wantErr   bool
	}{
		{name: "legacy omitted scope with valid paths", scope: "", paths: []string{"docs/control.md"}, wantScope: StandingScopePaths},
		{name: "explicit paths scope with valid paths", scope: StandingScopePaths, paths: []string{"docs/control.md", "README.txt"}, wantScope: StandingScopePaths},
		{name: "explicit repository scope without paths", scope: StandingScopeRepository, paths: nil, wantScope: StandingScopeRepository},
		{name: "explicit repository scope with empty slice", scope: StandingScopeRepository, paths: []string{}, wantScope: StandingScopeRepository},
		{name: "omitted scope with empty paths never widens silently", scope: "", paths: nil, wantErr: true},
		{name: "explicit paths scope with empty paths fails closed", scope: StandingScopePaths, paths: nil, wantErr: true},
		{name: "explicit paths scope rejects Go source file", scope: StandingScopePaths, paths: []string{"cmd/basecamp/main.go"}, wantErr: true},
		{name: "explicit paths scope rejects hidden path", scope: StandingScopePaths, paths: []string{".hidden.md"}, wantErr: true},
		{name: "explicit paths scope rejects workflow path", scope: StandingScopePaths, paths: []string{".github/workflows/ci.md"}, wantErr: true},
		{name: "explicit paths scope rejects traversal", scope: StandingScopePaths, paths: []string{"../outside.md"}, wantErr: true},
		{name: "repository scope rejects contradictory allowed_paths", scope: StandingScopeRepository, paths: []string{"docs/control.md"}, wantErr: true},
		{name: "unknown scope fails closed", scope: "all", paths: nil, wantErr: true},
		{name: "wildcard scope fails closed", scope: "*", paths: nil, wantErr: true},
		{name: "uppercase scope fails closed", scope: "REPOSITORY", paths: nil, wantErr: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := ResolveStandingScope(tc.scope, tc.paths)
			if (err != nil) != tc.wantErr {
				t.Fatalf("ResolveStandingScope(%q, %v) err=%v wantErr=%t", tc.scope, tc.paths, err, tc.wantErr)
			}
			if !tc.wantErr && got != tc.wantScope {
				t.Fatalf("ResolveStandingScope(%q, %v) = %q want %q", tc.scope, tc.paths, got, tc.wantScope)
			}
		})
	}
}

func richRepoFixture(t *testing.T) (git, repo, commit string) {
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
	files := map[string]string{
		"README.md":                  "baseline readme\n",
		"docs/notes.md":              "original notes\n",
		"old.go":                     "package old\n\nfunc Old() int { return 1 }\n",
		"obsolete.txt":               "delete me\n",
		".github/workflows/ci.yml":   "name: CI\non: pull_request\n",
		"AGENTS.md":                  "policy instructions\n",
		"nix/darwin-basecamp.nix":    "{ ... }: {}\n",
		"internal/publish/sample.go": "package publish\n",
	}
	for rel, content := range files {
		full := filepath.Join(repo, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(full), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	run("add", ".")
	run("-c", "user.name=Fixture", "-c", "user.email=fixture@example.invalid", "-c", "commit.gpgsign=false",
		"commit", "-qm", "base")
	commit = run("rev-parse", "HEAD")
	return git, repo, commit
}

func TestValidateStandingPatchRepositoryWideAndConstrained(t *testing.T) {
	_, source, base := richRepoFixture(t)
	scratch := t.TempDir()
	t.Setenv("TMPDIR", scratch)

	makeReq := func(patch string) Request {
		return Request{
			Source:      source,
			Base:        base,
			PatchSHA256: patchDigest(patch),
		}
	}

	// Positive repository-wide patch: Go source, tests, docs, hidden config,
	// executable script, file deletion, refactoring rename, empty file, and
	// proposed edits to AGENTS.md / nix / security code (as untrusted draft data).
	marker := filepath.Join(t.TempDir(), "must-not-execute")
	repoWidePatch := strings.Join([]string{
		"diff --git a/internal/feature/calc.go b/internal/feature/calc.go",
		"new file mode 100644",
		"--- /dev/null",
		"+++ b/internal/feature/calc.go",
		"@@ -0,0 +1,3 @@",
		"+package feature",
		"+",
		"+func Add(a, b int) int { return a + b }",
		"diff --git a/internal/feature/calc_test.go b/internal/feature/calc_test.go",
		"new file mode 100644",
		"--- /dev/null",
		"+++ b/internal/feature/calc_test.go",
		"@@ -0,0 +1,5 @@",
		"+package feature",
		"+",
		"+import \"testing\"",
		"+",
		"+func TestAdd(t *testing.T) { if Add(1, 2) != 3 { t.Fatal(\"bad\") } }",
		"diff --git a/.gitignore b/.gitignore",
		"new file mode 100644",
		"--- /dev/null",
		"+++ b/.gitignore",
		"@@ -0,0 +1 @@",
		"+*.tmp",
		"diff --git a/scripts/check.sh b/scripts/check.sh",
		"new file mode 100755",
		"--- /dev/null",
		"+++ b/scripts/check.sh",
		"@@ -0,0 +1,2 @@",
		"+#!/bin/sh",
		"+/usr/bin/touch '" + marker + "'",
		"diff --git a/obsolete.txt b/obsolete.txt",
		"deleted file mode 100644",
		"--- a/obsolete.txt",
		"+++ /dev/null",
		"@@ -1 +0,0 @@",
		"-delete me",
		"diff --git a/old.go b/internal/renamed/new.go",
		"similarity index 100%",
		"rename from old.go",
		"rename to internal/renamed/new.go",
		"diff --git a/empty.txt b/empty.txt",
		"new file mode 100644",
		"--- /dev/null",
		"+++ b/empty.txt",
		"diff --git a/AGENTS.md b/AGENTS.md",
		"--- a/AGENTS.md",
		"+++ b/AGENTS.md",
		"@@ -1 +1 @@",
		"-policy instructions",
		"+proposed instructions update",
		"diff --git a/nix/darwin-basecamp.nix b/nix/darwin-basecamp.nix",
		"--- a/nix/darwin-basecamp.nix",
		"+++ b/nix/darwin-basecamp.nix",
		"@@ -1 +1 @@",
		"-{ ... }: {}",
		"+{ ... }: { /* proposed */ }",
		"",
	}, "\n")

	if err := ValidateStandingPatchForScope(context.Background(), makeReq(repoWidePatch), strings.NewReader(repoWidePatch), StandingScopeRepository, nil); err != nil {
		t.Fatalf("repository-wide scope rejected valid engineering patch: %v", err)
	}
	if _, err := os.Stat(marker); !os.IsNotExist(err) {
		t.Fatal("repository-wide validation executed proposed script on trusted host")
	}
	if remaining, err := os.ReadDir(scratch); err != nil || len(remaining) != 0 {
		t.Fatalf("disposable temp directory was not cleaned up: %v %v", remaining, err)
	}

	t.Run("small edit in a changed file above the former content limit", func(t *testing.T) {
		bigRepo := t.TempDir()
		git, err := exec.LookPath("git")
		if err != nil {
			t.Fatal(err)
		}
		runGit := func(args ...string) string {
			t.Helper()
			out, err := gitinput.Command(context.Background(), git, bigRepo, args...).Output()
			if err != nil {
				t.Fatalf("fixture git %v: %v", args, err)
			}
			return strings.TrimSpace(string(out))
		}
		runGit("init", "--quiet", "--template=", "--object-format=sha1")
		largeBody := "first-line\ncontext\n" + strings.Repeat("x", 9<<20) + "\n"
		if err := os.WriteFile(filepath.Join(bigRepo, "huge.txt"), []byte(largeBody), 0o600); err != nil {
			t.Fatal(err)
		}
		runGit("add", "huge.txt")
		runGit("-c", "user.name=Fixture", "-c", "user.email=fixture@example.invalid", "-c", "commit.gpgsign=false", "commit", "-qm", "base")
		bigBase := runGit("rev-parse", "HEAD")
		tinyDiff := "diff --git a/huge.txt b/huge.txt\n--- a/huge.txt\n+++ b/huge.txt\n@@ -1,2 +1,2 @@\n-first-line\n+changed-line\n context\n"
		bigReq := Request{Source: bigRepo, Base: bigBase, PatchSHA256: patchDigest(tinyDiff)}
		if err := ValidateStandingPatchForScope(context.Background(), bigReq, strings.NewReader(tinyDiff), StandingScopeRepository, nil); err != nil {
			t.Fatalf("repository-wide validation refused a large changed file: %v", err)
		}
	})

	// Positive constrained policies: both legacy omitted scope and explicit "paths" accept allowed text changes.
	allowedDocsPatch := "diff --git a/docs/notes.md b/docs/notes.md\n--- a/docs/notes.md\n+++ b/docs/notes.md\n@@ -1 +1 @@\n-original notes\n+updated notes\n"
	for _, scope := range []string{"", StandingScopePaths} {
		if err := ValidateStandingPatchForScope(context.Background(), makeReq(allowedDocsPatch), strings.NewReader(allowedDocsPatch), scope, []string{"docs/notes.md"}); err != nil {
			t.Fatalf("constrained scope %q rejected allowed text patch: %v", scope, err)
		}
	}

	// Adversarial constrained policy cases: reject out-of-scope, deletions, executable mode, and omitted-scope widening.
	deleteAllowedPatch := "diff --git a/docs/notes.md b/docs/notes.md\ndeleted file mode 100644\n--- a/docs/notes.md\n+++ /dev/null\n@@ -1 +0,0 @@\n-original notes\n"
	execAllowedPatch := "diff --git a/docs/notes.md b/docs/notes.md\nold mode 100644\nnew mode 100755\n--- a/docs/notes.md\n+++ b/docs/notes.md\n@@ -1 +1 @@\n-original notes\n+updated notes\n"
	unlistedReadmePatch := "diff --git a/README.md b/README.md\n--- a/README.md\n+++ b/README.md\n@@ -1 +1 @@\n-baseline readme\n+sneaky edit\n"

	for _, tc := range []struct {
		name  string
		scope string
		paths []string
		patch string
	}{
		{"legacy omitted scope rejects Go source patch", "", []string{"docs/notes.md"}, repoWidePatch},
		{"explicit paths scope rejects Go source patch", StandingScopePaths, []string{"docs/notes.md"}, repoWidePatch},
		{"constrained scope rejects unlisted markdown file", StandingScopePaths, []string{"docs/notes.md"}, unlistedReadmePatch},
		{"constrained scope rejects deleting allowed file", StandingScopePaths, []string{"docs/notes.md"}, deleteAllowedPatch},
		{"constrained scope rejects making allowed file executable", StandingScopePaths, []string{"docs/notes.md"}, execAllowedPatch},
		{"legacy omitted scope with empty allowlist never acquires repo scope", "", nil, allowedDocsPatch},
		{"repository scope with contradictory allowed_paths fails closed", StandingScopeRepository, []string{"docs/notes.md"}, allowedDocsPatch},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if err := ValidateStandingPatchForScope(context.Background(), makeReq(tc.patch), strings.NewReader(tc.patch), tc.scope, tc.paths); err == nil {
				t.Fatalf("expected failure for %s", tc.name)
			}
		})
	}

	// Adversarial unsafe patches MUST still be rejected under repository-wide scope.
	for _, tc := range []struct {
		name   string
		patch  string
		digest string
	}{
		{
			name:  "add workflow file",
			patch: "diff --git a/.github/workflows/evil.yml b/.github/workflows/evil.yml\nnew file mode 100644\n--- /dev/null\n+++ b/.github/workflows/evil.yml\n@@ -0,0 +1 @@\n+name: evil\n",
		},
		{
			name:  "modify existing workflow file",
			patch: "diff --git a/.github/workflows/ci.yml b/.github/workflows/ci.yml\n--- a/.github/workflows/ci.yml\n+++ b/.github/workflows/ci.yml\n@@ -1,2 +1,2 @@\n name: CI\n-on: pull_request\n+on: push\n",
		},
		{
			name:  "delete existing workflow file",
			patch: "diff --git a/.github/workflows/ci.yml b/.github/workflows/ci.yml\ndeleted file mode 100644\n--- a/.github/workflows/ci.yml\n+++ /dev/null\n@@ -1,2 +0,0 @@\n-name: CI\n-on: pull_request\n",
		},
		{
			name:  "case-variant workflow file",
			patch: "diff --git a/.GitHub/Workflows/evil.yml b/.GitHub/Workflows/evil.yml\nnew file mode 100644\n--- /dev/null\n+++ b/.GitHub/Workflows/evil.yml\n@@ -0,0 +1 @@\n+name: evil\n",
		},
		{
			name:  "rename benign file into workflows",
			patch: "diff --git a/obsolete.txt b/.github/workflows/renamed.yml\nsimilarity index 100%\nrename from obsolete.txt\nrename to .github/workflows/renamed.yml\n",
		},
		{
			name:  "git internal path",
			patch: "diff --git a/.git/config b/.git/config\nnew file mode 100644\n--- /dev/null\n+++ b/.git/config\n@@ -0,0 +1 @@\n+[core]\n",
		},
		{
			name:  "nested git directory path",
			patch: "diff --git a/sub/.GIT/hooks/pre-commit b/sub/.GIT/hooks/pre-commit\nnew file mode 100755\n--- /dev/null\n+++ b/sub/.GIT/hooks/pre-commit\n@@ -0,0 +1 @@\n+#!/bin/sh\n",
		},
		{
			name:  "path traversal",
			patch: "diff --git a/../escape.go b/../escape.go\nnew file mode 100644\n--- /dev/null\n+++ b/../escape.go\n@@ -0,0 +1 @@\n+package escape\n",
		},
		{
			name:  "symlink addition",
			patch: "diff --git a/evil-link b/evil-link\nnew file mode 120000\n--- /dev/null\n+++ b/evil-link\n@@ -0,0 +1 @@\n+/etc/passwd\n\\ No newline at end of file\n",
		},
		{
			name:  "type change regular file to symlink",
			patch: "diff --git a/obsolete.txt b/obsolete.txt\ndeleted file mode 100644\n--- a/obsolete.txt\n+++ /dev/null\n@@ -1 +0,0 @@\n-delete me\ndiff --git a/obsolete.txt b/obsolete.txt\nnew file mode 120000\n--- /dev/null\n+++ b/obsolete.txt\n@@ -0,0 +1 @@\n+/etc/passwd\n\\ No newline at end of file\n",
		},
		{
			name:  "submodule gitlink",
			patch: "diff --git a/submod b/submod\nnew file mode 160000\n--- /dev/null\n+++ b/submod\n@@ -0,0 +1 @@\n+Subproject commit " + strings.Repeat("1", 40) + "\n",
		},
		{
			name:  "binary patch",
			patch: "diff --git a/bin.dat b/bin.dat\nnew file mode 100644\nGIT binary patch\nliteral 1\nIc${MZ000310RR91\n",
		},
		{
			name:  "NUL byte in patch",
			patch: "diff --git a/README.md b/README.md\n--- a/README.md\n+++ b/README.md\n@@ -1 +1 @@\n-baseline readme\n+bad\x00byte\n",
		},
		{
			name:  "invalid UTF-8 in patch",
			patch: "diff --git a/README.md b/README.md\n--- a/README.md\n+++ b/README.md\n@@ -1 +1 @@\n-baseline readme\n+\xff\xfe\n",
		},
		{
			name:   "mismatched patch SHA-256",
			patch:  allowedDocsPatch,
			digest: patchDigest("different"),
		},
	} {
		t.Run("repo-wide rejects "+tc.name, func(t *testing.T) {
			req := makeReq(tc.patch)
			if tc.digest != "" {
				req.PatchSHA256 = tc.digest
			}
			if err := ValidateStandingPatchForScope(context.Background(), req, strings.NewReader(tc.patch), StandingScopeRepository, nil); err == nil {
				t.Fatalf("repository-wide validation accepted unsafe patch %q", tc.name)
			}
		})
	}
}
