package gitinput

import (
	"fmt"
	"io"
	"math/rand"
	"os"
	"os/exec"
	"strings"
	"testing"
)

func TestStreamPackAndLargeTreeListing(t *testing.T) {
	git, err := exec.LookPath("git")
	if err != nil {
		t.Fatal(err)
	}
	source := t.TempDir()
	run := func(in io.Reader, dir string, args ...string) string {
		t.Helper()
		cmd := Command(t.Context(), git, dir, args...)
		cmd.Stdin = in
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("git %s: %v: %s", args[0], err, out)
		}
		return strings.TrimSpace(string(out))
	}
	run(nil, source, "init", "--bare", "--quiet", "--template=", "--object-format=sha1")
	data := rand.New(rand.NewSource(42))
	blob := run(io.LimitReader(data, 65<<20), source, "hash-object", "-w", "--stdin")
	small := run(strings.NewReader("text\n"), source, "hash-object", "-w", "--stdin")
	var listing strings.Builder
	for i := range 180000 {
		fmt.Fprintf(&listing, "100644 blob %s\tfile-%06d\n", small, i)
	}
	fmt.Fprintf(&listing, "100644 blob %s\tlarge-object\n", blob)
	tree := run(strings.NewReader(listing.String()), source, "mktree")
	commit := run(nil, source, "-c", "user.name=Fixture", "-c", "user.email=fixture@example.invalid",
		"commit-tree", tree, "-m", "large source snapshot")
	snapshot, err := ReadCommit(t.Context(), git, source, commit)
	if err != nil {
		t.Fatal(err)
	}
	received, err := os.CreateTemp(t.TempDir(), "pack-")
	if err != nil {
		t.Fatal(err)
	}
	defer received.Close()
	if err := snapshot.WritePack(t.Context(), received); err != nil {
		t.Fatal(err)
	}
	info, err := received.Stat()
	if err != nil || info.Size() <= 64<<20 {
		t.Fatalf("discarded large committed pack: %v", err)
	}
	if _, err := received.Seek(0, io.SeekStart); err != nil {
		t.Fatal(err)
	}
	target := t.TempDir()
	run(nil, target, "init", "--bare", "--quiet", "--template=", "--object-format=sha1")
	run(received, target, "index-pack", "--stdin", "--strict")
	if got := run(nil, target, "cat-file", "-t", tree); got != "tree" {
		t.Fatalf("received tree = %q", got)
	}
}

func TestReviewTreePackExcludesCommitHistory(t *testing.T) {
	git, err := exec.LookPath("git")
	if err != nil {
		t.Fatal(err)
	}
	run := func(input io.Reader, dir string, args ...string) string {
		t.Helper()
		cmd := Command(t.Context(), git, dir, args...)
		cmd.Stdin = input
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("git %s: %v: %s", args[0], err, out)
		}
		return strings.TrimSpace(string(out))
	}
	src, dst := t.TempDir(), t.TempDir()
	for _, dir := range []string{src, dst} {
		run(nil, dir, "init", "--bare", "--quiet", "--template=", "--object-format=sha1")
	}
	commit := func(contents string) (string, string) {
		blob := run(strings.NewReader(contents+"\n"), src, "hash-object", "-w", "--stdin")
		tree := run(strings.NewReader("100644 blob "+blob+"\tfile.txt\n"), src, "mktree")
		return run(nil, src, "-c", "user.name=Fixture", "-c", "user.email=fixture@example.invalid",
			"commit-tree", tree, "-m", contents), tree
	}
	head, headTree := commit("head")
	base, baseTree := commit("base")
	source, trees, err := ReadReviewTrees(t.Context(), git, src, head, base, base)
	if err != nil || source.Tree != headTree || len(trees) != 2 || trees[0] != baseTree || trees[1] != baseTree {
		t.Fatalf("review trees = %v, %v, %v", source.Tree, trees, err)
	}
	if err := ImportPack(t.Context(), git, dst, source); err != nil {
		t.Fatal(err)
	}
	if diff := run(nil, dst, "diff", "--no-ext-diff", "--no-textconv", baseTree, headTree); !strings.Contains(diff, "\n-base\n+head") {
		t.Fatalf("comparison unavailable: %s", diff)
	}
	if err := Command(t.Context(), git, dst, "cat-file", "-e", head).Run(); err == nil {
		t.Fatal("review pack unexpectedly transferred commit objects")
	}
}
