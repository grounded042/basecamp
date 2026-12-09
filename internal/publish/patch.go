package publish

import (
	"bufio"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path"
	"slices"
	"strings"
	"syscall"
	"unicode"
	"unicode/utf8"

	"github.com/grounded042/basecamp/internal/execution"
	"github.com/grounded042/basecamp/internal/gitinput"
)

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

type treeEntry struct {
	Path string
	Mode string
	Blob string // empty SHA represents deletion
}

type preparedPatch struct {
	baseTree, resultTree string
	tree                 *os.File
}

func (p preparedPatch) close() {
	if p.tree != nil {
		_ = p.tree.Close()
	}
}

const (
	// StandingScopePaths restricts standing publication to explicit relative text paths.
	StandingScopePaths = "paths"
	// StandingScopeRepository permits repository-wide draft-PR proposals for ordinary
	// source, test, documentation, configuration, addition, deletion, and refactoring
	// changes while preserving structural patch validation, safe path checks,
	// and rejection of unsafe or unsupported Git objects and workflows.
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

func ValidateStandingPatch(ctx context.Context, r Request, patch io.Reader, paths []string) error {
	return ValidateStandingPatchForScope(ctx, r, patch, StandingScopePaths, paths)
}

func ValidateStandingPatchForScope(ctx context.Context, r Request, patch io.Reader, scope string, paths []string) error {
	effectiveScope, err := ResolveStandingScope(scope, paths)
	if err != nil {
		return err
	}
	prepared, err := preparePatch(ctx, "/usr/bin/git", r.Source, r.Base, patch, r.PatchSHA256, func(entry treeEntry) error {
		if effectiveScope == StandingScopePaths &&
			(!slices.Contains(paths, entry.Path) || entry.Mode != "100644" || entry.Blob == "") {
			return errors.New("patch exceeds the approved standing publication scope")
		}
		return nil
	})
	prepared.close()
	return err
}

func OpenPatch(path string) (*os.File, error) {
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Size() == 0 {
		f.Close()
		return nil, errors.New("expected a nonempty regular patch file")
	}
	return f, nil
}

func preparePatch(ctx context.Context, git, source, base string, patch io.Reader, digest string, authorize func(treeEntry) error) (_ preparedPatch, err error) {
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
	file, err := os.CreateTemp(dir, "patch-")
	if err != nil {
		return preparedPatch{}, err
	}
	defer file.Close()
	if err := stagePatch(ctx, file, patch, digest); err != nil {
		return preparedPatch{}, err
	}

	// Use only repository objects and an index. No working files, filters,
	// hooks or repo-provided config are carried into this checkout.
	command := func(args ...string) *exec.Cmd {
		cmd := gitinput.Command(ctx, git, dir, append([]string{
			"-c", "core.hooksPath=/dev/null", "-c", "core.fsmonitor=false",
			"-c", "core.protectHFS=true", "-c", "core.protectNTFS=true",
		}, args...)...)
		cmd.Stderr = execution.DiagnosticWriter(ctx, "Patch Git "+args[0])
		return cmd
	}
	if err := runPatchCommand(command("init", "--quiet", "--template=", "--object-format=sha1"), nil, nil); err != nil {
		return preparedPatch{}, err
	}
	if err := gitinput.ImportPack(ctx, git, dir, tree); err != nil {
		return preparedPatch{}, err
	}
	if err := runPatchCommand(command("read-tree", "--reset", tree.Tree), nil, nil); err != nil {
		return preparedPatch{}, err
	}
	if err := runPatchCommand(command("apply", "--cached", "--whitespace=nowarn", "-"), file, nil); err != nil {
		return preparedPatch{}, err
	}
	var oid strings.Builder
	if err := runPatchCommand(command("write-tree"), nil, &oid); err != nil {
		return preparedPatch{}, err
	}
	result := preparedPatch{baseTree: tree.Tree, resultTree: strings.TrimSpace(oid.String())}
	if gitinput.ObjectFormat(result.resultTree) != "sha1" || result.resultTree == result.baseTree {
		return preparedPatch{}, errors.New("patch produced no valid tree change")
	}

	raw, err := os.CreateTemp(dir, "changes-")
	if err != nil {
		return preparedPatch{}, err
	}
	defer raw.Close()
	diff := command("diff-tree", "--raw", "-r", "-z", "--no-abbrev", "--no-renames", "--no-ext-diff",
		"--no-textconv", result.baseTree, result.resultTree, "--")
	if err := runPatchCommand(diff, nil, execution.WorkFile{File: raw}); err != nil {
		return preparedPatch{}, err
	}
	if _, err := raw.Seek(0, io.SeekStart); err != nil {
		return preparedPatch{}, err
	}
	var out io.Writer = io.Discard
	if authorize == nil {
		body, openErr := os.CreateTemp(dir, "tree-")
		if openErr != nil {
			return preparedPatch{}, openErr
		}
		result.tree = body
		out = execution.WorkFile{File: body}
		defer func() {
			if err != nil {
				body.Close()
			}
		}()
	}
	if _, err := fmt.Fprintf(out, `{"base_tree":%q,"tree":[`, result.baseTree); err != nil {
		return preparedPatch{}, err
	}
	reader := bufio.NewReader(raw)
	wroteEntry := false
	for {
		entry, err := nextTreeEntry(reader)
		if err == io.EOF {
			break
		}
		if err != nil {
			return preparedPatch{}, err
		}
		if authorize != nil {
			if err := authorize(entry); err != nil {
				return preparedPatch{}, err
			}
		}
		if wroteEntry {
			if _, err := io.WriteString(out, ","); err != nil {
				return preparedPatch{}, err
			}
		}
		if err := writeTreeEntry(out, command, entry); err != nil {
			return preparedPatch{}, err
		}
		wroteEntry = true
	}
	if !wroteEntry {
		return preparedPatch{}, errors.New("patch produced no publishable changes")
	}
	if _, err := io.WriteString(out, "]}"); err != nil {
		return preparedPatch{}, err
	}
	if result.tree != nil {
		if _, err := result.tree.Seek(0, io.SeekStart); err != nil {
			return preparedPatch{}, err
		}
	}
	return result, nil
}

func runPatchCommand(cmd *exec.Cmd, in io.Reader, out io.Writer) error {
	defer cmd.Stderr.(io.Closer).Close()
	cmd.Stdin, cmd.Stdout = in, out
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("disposable Git: %w", err)
	}
	return nil
}

func stagePatch(ctx context.Context, file *os.File, patch io.Reader, digest string) error {
	hash := sha256.New()
	reader := bufio.NewReader(io.TeeReader(patch, io.MultiWriter(execution.WorkFile{File: file}, hash)))
	if _, err := reader.Peek(1); err != nil {
		return errors.Join(errors.New("expected a nonempty Git text patch"), err)
	}
	lineStart := true
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		if lineStart {
			marker, _ := reader.Peek(len("GIT binary patch"))
			if string(marker) == "GIT binary patch" {
				return errors.New("binary patches are outside this workflow")
			}
		}
		r, n, err := reader.ReadRune()
		if err == io.EOF {
			break
		}
		if err != nil {
			return err
		}
		if r == 0 || r == utf8.RuneError && n == 1 {
			return errors.New("expected a UTF-8 text patch")
		}
		lineStart = r == '\n'
	}
	if hex.EncodeToString(hash.Sum(nil)) != digest {
		return errors.New("patch does not match the reviewed SHA-256")
	}
	_, err := file.Seek(0, io.SeekStart)
	return err
}

func nextTreeEntry(r *bufio.Reader) (treeEntry, error) {
	record, err := r.ReadString(0)
	if err == io.EOF && len(record) == 0 {
		return treeEntry{}, io.EOF
	}
	name, nameErr := r.ReadString(0)
	fields := strings.Fields(strings.TrimSuffix(record, "\x00"))
	name = strings.TrimSuffix(name, "\x00")
	if err != nil || nameErr != nil || len(fields) != 5 || !allowedPath(name) {
		return treeEntry{}, errors.New("patch changes a restricted or invalid path")
	}
	oldMode, newMode := strings.TrimPrefix(fields[0], ":"), fields[1]
	if (oldMode != "000000" && !regularBlob(oldMode)) || (newMode != "000000" && !regularBlob(newMode)) {
		return treeEntry{}, errors.New("patch changes a non-regular Git entry")
	}
	switch fields[4] {
	case "D":
		return treeEntry{Path: name, Mode: oldMode}, nil
	case "A", "M":
		if gitinput.ObjectFormat(fields[3]) == "sha1" && regularBlob(newMode) {
			return treeEntry{Path: name, Mode: newMode, Blob: fields[3]}, nil
		}
	}
	return treeEntry{}, errors.New("unsupported Git tree change")
}

func writeTreeEntry(out io.Writer, command func(...string) *exec.Cmd, entry treeEntry) error {
	name, err := json.Marshal(entry.Path)
	if err != nil {
		return err
	}
	if _, err := fmt.Fprintf(out, `{"path":%s,"mode":%q,"type":"blob",`, name, entry.Mode); err != nil {
		return err
	}
	if entry.Blob == "" {
		_, err := io.WriteString(out, `"sha":null}`)
		return err
	}
	if _, err := io.WriteString(out, `"content":"`); err != nil {
		return err
	}
	cmd := command("cat-file", "blob", entry.Blob)
	defer cmd.Stderr.(io.Closer).Close()
	blob, err := cmd.StdoutPipe()
	if err != nil {
		return err
	}
	defer blob.Close()
	if err := cmd.Start(); err != nil {
		return err
	}
	err = writeJSONText(out, blob)
	blob.Close()
	if err := errors.Join(err, cmd.Wait()); err != nil {
		return err
	}
	_, err = io.WriteString(out, `"}`)
	return err
}

func writeJSONText(out io.Writer, in io.Reader) error {
	r := bufio.NewReader(in)
	data := make([]byte, 0, 32<<10)
	flush := func() error {
		encoded, err := json.Marshal(string(data))
		if err != nil {
			return err
		}
		_, err = out.Write(encoded[1 : len(encoded)-1])
		data = data[:0]
		return err
	}
	for {
		char, n, err := r.ReadRune()
		if err == io.EOF {
			return flush()
		}
		if err != nil {
			return err
		}
		if char == 0 || char == utf8.RuneError && n == 1 {
			return errors.New("changed file is not UTF-8 text")
		}
		data = utf8.AppendRune(data, char)
		if len(data) >= cap(data)-utf8.UTFMax {
			if err := flush(); err != nil {
				return err
			}
		}
	}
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
