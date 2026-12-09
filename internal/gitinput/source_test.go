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
