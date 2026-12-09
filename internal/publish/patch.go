package publish

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"slices"
	"strings"
	"syscall"
	"unicode"
	"unicode/utf8"

	"github.com/grounded042/basecamp/internal/diskio"
	"github.com/grounded042/basecamp/internal/execution"
	"github.com/grounded042/basecamp/internal/gitinput"
)

const maxTreeContent = 8 << 20

func readRegular(name string, limit int, private bool) ([]byte, error) {
	f, err := os.OpenFile(name, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Size() > int64(limit) {
		return nil, errors.New("file does not meet size, type, or access requirements")
	}
	if private {
		stat, ok := info.Sys().(*syscall.Stat_t)
		if !ok || stat.Uid != uint32(os.Geteuid()) || info.Mode().Perm()&0o077 != 0 {
			return nil, errors.New("file does not meet size, type, or access requirements")
		}
	}
	data, err := io.ReadAll(io.LimitReader(f, int64(limit)+1))
	if err != nil || len(data) > limit {
		return nil, errors.New("file exceeded the read limit or could not be read")
	}
	return data, nil
}

// The tree API accepts an inline UTF-8 blob or an explicit null SHA for a deletion.
type treeEntry struct {
	Path    string  `json:"path"`
	Mode    string  `json:"mode"`
	Type    string  `json:"type"`
	Content *string `json:"content,omitempty"`
}

func (e treeEntry) apiEntry() map[string]any {
	entry := map[string]any{"path": e.Path, "mode": e.Mode, "type": e.Type}
	if e.Content == nil {
		entry["sha"] = nil
	} else {
		entry["content"] = *e.Content
	}
	return entry
}

type preparedPatch struct {
	baseTree, resultTree string
	entries              []treeEntry
}

const (
	// StandingScopePaths restricts standing publication to explicit relative text paths.
	StandingScopePaths = "paths"
	// StandingScopeRepository permits repository-wide draft-PR proposals for ordinary
	// source, test, documentation, configuration, addition, deletion, and refactoring
	// changes while preserving structural patch validation, safe path checks, bounded
	// artifact sizes, and rejection of unsafe or unsupported Git objects and workflows.
	StandingScopeRepository = "repository"
)

// ValidateStandingPaths restricts constrained standing publication to explicit
// relative non-hidden text paths.
func ValidateStandingPaths(paths []string) error {
	if len(paths) == 0 || len(paths) > 10 {
		return errors.New("standing publication requires 1–10 explicit relative text paths")
	}
	for _, name := range paths {
		if !allowedPath(name) || (path.Ext(name) != ".md" && path.Ext(name) != ".txt") {
			return errors.New("standing publication requires explicit Markdown or text paths")
		}
		for _, part := range strings.Split(name, "/") {
			if strings.HasPrefix(part, ".") {
				return errors.New("standing publication cannot change hidden repository paths")
			}
		}
	}
	return nil
}

// ResolveStandingScope validates a standing policy's scope and explicit allowlist
// and returns the effective normalized scope ("paths" or "repository").
//
// Omitted scope ("") always resolves to StandingScopePaths and requires valid
// allowed_paths so existing policies never silently acquire repository-wide scope.
func ResolveStandingScope(scope string, paths []string) (string, error) {
	switch scope {
	case "", StandingScopePaths:
		if err := ValidateStandingPaths(paths); err != nil {
			return "", err
		}
		return StandingScopePaths, nil
	case StandingScopeRepository:
		if len(paths) > 0 {
			return "", errors.New("repository-wide standing scope cannot be combined with allowed_paths")
		}
		return StandingScopeRepository, nil
	default:
		return "", fmt.Errorf("unsupported standing scope %q (expected %q or %q)", scope, StandingScopePaths, StandingScopeRepository)
	}
}

func ValidateStandingPatch(ctx context.Context, r Request, patch []byte, paths []string) error {
	return ValidateStandingPatchForScope(ctx, r, patch, StandingScopePaths, paths)
}

func ValidateStandingPatchForScope(ctx context.Context, r Request, patch []byte, scope string, paths []string) error {
	effectiveScope, err := ResolveStandingScope(scope, paths)
	if err != nil {
		return err
	}
	prepared, err := preparePatch(ctx, "/usr/bin/git", r.Source, r.Base, patch, r.PatchSHA256)
	if err != nil {
		return err
	}
	if effectiveScope == StandingScopeRepository {
		return nil
	}
	for _, entry := range prepared.entries {
		if !slices.Contains(paths, entry.Path) || entry.Mode != "100644" || entry.Content == nil {
			return errors.New("patch exceeds the approved standing publication scope")
		}
	}
	return nil
}

func preparePatch(ctx context.Context, git, source, base string, patch []byte, digest string) (_ preparedPatch, err error) {
	if len(patch) == 0 || len(patch) > diskio.MaxPatch || !utf8.Valid(patch) || bytes.ContainsRune(patch, 0) ||
		bytes.Contains(patch, []byte("\nGIT binary patch")) || bytes.HasPrefix(patch, []byte("GIT binary patch")) {
		return preparedPatch{}, errors.New("expected a nonempty, bounded UTF-8 text patch")
	}
	sum := sha256.Sum256(patch)
	if hex.EncodeToString(sum[:]) != digest {
		return preparedPatch{}, errors.New("patch does not match the reviewed SHA-256")
	}
	if gitinput.ObjectFormat(base) != "sha1" {
		return preparedPatch{}, errors.New("expected base must be a full GitHub SHA-1 commit ID")
	}
	tree, err := gitinput.ReadCommit(ctx, git, source, base)
	if err != nil {
		return preparedPatch{}, err
	}
	dir, err := os.MkdirTemp("", "basecamp-publish-")
	if err != nil {
		return preparedPatch{}, err
	}
	defer func() { err = errors.Join(err, os.RemoveAll(dir)) }()

	// Use only repository objects and an index. No working files, filters, or
	// repo-provided configuration are carried into this disposable checkout.
	run := func(input io.Reader, limit int, args ...string) ([]byte, error) {
		cmd := gitinput.Command(ctx, git, dir, append([]string{
			"-c", "core.hooksPath=/dev/null",
			"-c", "core.fsmonitor=false",
			"-c", "core.protectHFS=true",
			"-c", "core.protectNTFS=true",
		}, args...)...)
		cmd.Stdin = input
		out := boundedOutput{remaining: limit}
		var stderr execution.Stderr
		cmd.Stdout = &out
		cmd.Stderr = &stderr
		if err := cmd.Run(); err != nil {
			if ctx.Err() != nil {
				return nil, context.Cause(ctx)
			}
			execution.Detail(ctx, "Patch Git "+args[0], stderr.String())
			return nil, fmt.Errorf("disposable Git %s: %w", args[0], err)
		}
		return out.buffer.Bytes(), nil
	}
	if _, err := run(nil, 4096, "init", "--quiet", "--template=", "--object-format=sha1"); err != nil {
		return preparedPatch{}, err
	}
	if _, err := run(bytes.NewReader(tree.Pack), 4096, "index-pack", "--stdin", "--strict"); err != nil {
		return preparedPatch{}, err
	}
	if _, err := run(nil, 4096, "read-tree", "--reset", tree.Tree); err != nil {
		return preparedPatch{}, err
	}
	if _, err := run(bytes.NewReader(patch), 4096, "apply", "--cached", "--whitespace=nowarn", "-"); err != nil {
		return preparedPatch{}, err
	}
	out, err := run(nil, 4096, "write-tree")
	if err != nil {
		return preparedPatch{}, err
	}
	result := preparedPatch{baseTree: tree.Tree, resultTree: strings.TrimSpace(string(out))}
	if gitinput.ObjectFormat(result.resultTree) != "sha1" || result.resultTree == result.baseTree {
		return preparedPatch{}, errors.New("patch produced no valid tree change")
	}
	raw, err := run(nil, diskio.MaxPatch, "diff-tree", "--raw", "-r", "-z", "--no-abbrev", "--no-renames",
		"--no-ext-diff", "--no-textconv", result.baseTree, result.resultTree, "--")
	if err != nil {
		return preparedPatch{}, err
	}
	remaining := maxTreeContent
	for len(raw) > 0 {
		record, rest, ok := bytes.Cut(raw, []byte{0})
		name, next, nameOK := bytes.Cut(rest, []byte{0})
		raw = next
		fields := strings.Fields(string(record))
		if !ok || !nameOK || len(fields) != 5 || !allowedPath(string(name)) {
			return preparedPatch{}, errors.New("patch changes a restricted or invalid path")
		}
		oldMode, newMode := strings.TrimPrefix(fields[0], ":"), fields[1]
		if (oldMode != "000000" && !regularBlob(oldMode)) || (newMode != "000000" && !regularBlob(newMode)) {
			return preparedPatch{}, errors.New("patch changes a non-regular Git entry")
		}
		entry := treeEntry{Path: string(name), Mode: newMode, Type: "blob"}
		switch fields[4] {
		case "D":
			entry.Mode = oldMode
		case "A", "M":
			if gitinput.ObjectFormat(fields[3]) != "sha1" || !regularBlob(newMode) {
				return preparedPatch{}, errors.New("invalid changed Git blob")
			}
			data, err := run(nil, remaining, "cat-file", "blob", fields[3])
			if err != nil {
				return preparedPatch{}, err
			}
			if !utf8.Valid(data) || bytes.ContainsRune(data, 0) {
				return preparedPatch{}, errors.New("changed file is not UTF-8 text")
			}
			content := string(data)
			entry.Content = &content
			remaining -= len(data)
		default:
			return preparedPatch{}, errors.New("unsupported Git tree change")
		}
		result.entries = append(result.entries, entry)
	}
	if len(result.entries) == 0 {
		return preparedPatch{}, errors.New("patch produced no publishable changes")
	}
	return result, nil
}

func regularBlob(mode string) bool {
	return mode == "100644" || mode == "100755"
}

func allowedPath(name string) bool {
	if name == "" || name == "." || path.IsAbs(name) || path.Clean(name) != name ||
		!utf8.ValidString(name) || strings.ContainsRune(name, '\\') || strings.IndexFunc(name, unicode.IsControl) >= 0 {
		return false
	}
	folded := strings.ToLower(name)
	if folded == ".github/workflows" || strings.HasPrefix(folded, ".github/workflows/") {
		return false
	}
	for _, component := range strings.Split(folded, "/") {
		if component == ".." || component == ".git" {
			return false
		}
	}
	return true
}

type boundedOutput struct {
	buffer    bytes.Buffer
	remaining int
}

func (b *boundedOutput) Write(data []byte) (int, error) {
	if len(data) > b.remaining {
		return 0, errors.New("output exceeds publishing limit")
	}
	b.remaining -= len(data)
	return b.buffer.Write(data)
}
