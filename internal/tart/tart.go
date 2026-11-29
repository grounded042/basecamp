// Package tart supplies the disposable offline worker and its mock-agent adapter.
package tart

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"time"

	"github.com/grounded042/basecamp/internal/job"
)

const (
	Version = "2.37.0"
	vmName  = "basecamp-job"
)

type Provisioner struct {
	Tart   string
	Image  string
	SHA256 string
}

type worker struct {
	tart string
	dir  string
}

func (p Provisioner) Provision(ctx context.Context) (job.Worker, error) {
	if runtime.GOOS != "darwin" || runtime.GOARCH != "arm64" || os.Geteuid() == 0 {
		return nil, errors.New("Tart jobs require an unprivileged Apple Silicon macOS host")
	}
	digest, err := hex.DecodeString(p.SHA256)
	if err != nil || len(digest) != sha256.Size {
		return nil, errors.New("provide the job image's reviewed SHA-256")
	}
	info, err := os.Stat(p.Image)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() || info.Size() != 40<<30 {
		return nil, errors.New("job image must be a regular 40 GiB raw disk")
	}
	temp := os.TempDir()
	// Tart's control socket must fit Darwin's 104-byte sockaddr_un path.
	// The standard macOS per-user TMPDIR can exceed this after adding Tart's
	// directory layout. MkdirTemp appends at most ten decimal digits.
	control := filepath.Join(temp, "basecamp-job-4294967295", "tart", "vms", vmName, "control.sock")
	if !filepath.IsAbs(temp) || strings.Contains(temp, ":") || len(control) >= 104 {
		temp = "/tmp"
	}
	dir, err := os.MkdirTemp(temp, "basecamp-job-")
	if err != nil {
		return nil, err
	}
	w := &worker{tart: p.Tart, dir: dir}
	if err := w.prepare(ctx, p.Image, strings.ToLower(p.SHA256)); err != nil {
		return w, err
	}
	return w, nil
}

func (w *worker) prepare(ctx context.Context, image, digest string) error {
	bin := filepath.Join(w.dir, "bin")
	if err := os.Mkdir(bin, 0o700); err != nil {
		return err
	}
	self, err := os.Executable()
	if err != nil {
		return err
	}
	// Tart uses its own socketpair attachment and locates the sink through
	// this private PATH. No other executable (including sudo) is on it.
	if err := os.Symlink(self, filepath.Join(bin, "softnet")); err != nil {
		return err
	}
	version, err := w.command(ctx, "--version").Output()
	if err != nil {
		return fmt.Errorf("check Tart version: %w", err)
	}
	if strings.TrimSpace(string(version)) != Version {
		return fmt.Errorf("offline attachment requires reviewed Tart %s", Version)
	}
	if err := w.checked(ctx, "create", "--linux", "--disk-format", "raw", "--disk-size", "40", vmName); err != nil {
		return err
	}
	if err := w.checked(ctx, "set", "--cpu", "4", "--memory", "4096", "--disk", image, vmName); err != nil {
		return err
	}
	path := filepath.Join(w.dir, "tart", "vms", vmName, "disk.img")
	copyInfo, err := os.Lstat(path)
	if err != nil {
		return err
	}
	sourceInfo, err := os.Stat(image)
	if err != nil {
		return err
	}
	if !copyInfo.Mode().IsRegular() || copyInfo.Size() != sourceInfo.Size() || os.SameFile(sourceInfo, copyInfo) {
		return errors.New("Tart root disk is not a separate regular file")
	}
	if err := verify(ctx, path, digest); err != nil {
		return err
	}
	return os.Chmod(path, 0o600)
}

func (w *worker) Destroy(ctx context.Context) error {
	dir := filepath.Join(w.dir, "tart", "vms", vmName)
	if _, err := os.Lstat(dir); err == nil {
		// The foreground VM command has exited. If its VM is still marked
		// running, try an explicit stop in this private inventory.
		if err := w.checked(ctx, "delete", vmName); err != nil {
			stopErr := w.checked(ctx, "stop", "--timeout", "10", vmName)
			if retryErr := w.checked(ctx, "delete", vmName); retryErr != nil {
				return fmt.Errorf("%w (private Tart home: %s)", errors.Join(err, stopErr, retryErr), filepath.Join(w.dir, "tart"))
			}
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if _, err := os.Lstat(dir); !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("Tart VM still present at %s", dir)
	}
	return os.RemoveAll(w.dir)
}

func (w *worker) command(ctx context.Context, args ...string) *exec.Cmd {
	cmd := exec.CommandContext(ctx, w.tart, args...)
	cmd.Dir = w.dir
	cmd.WaitDelay = 5 * time.Second
	cmd.Env = []string{
		"HOME=" + w.dir,
		"TART_HOME=" + filepath.Join(w.dir, "tart"),
		"TMPDIR=" + w.dir,
		"PATH=" + filepath.Join(w.dir, "bin"),
		"LC_ALL=C",
	}
	return cmd
}

func (w *worker) checked(ctx context.Context, args ...string) error {
	return run(ctx, w.command(ctx, args...))
}

func run(ctx context.Context, cmd *exec.Cmd) error {
	diag := tailBuffer{max: 4096}
	cmd.Stdout, cmd.Stderr = &diag, &diag
	if err := cmd.Run(); err != nil {
		if ctx.Err() != nil {
			err = ctx.Err()
		}
		return fmt.Errorf("Tart %s: %w (%q)", cmd.Args[1], err, strings.TrimSpace(string(diag.data)))
	}
	return nil
}

type tailBuffer struct {
	data []byte
	max  int
}

func (b *tailBuffer) Write(p []byte) (int, error) {
	b.data = append(b.data, p...)
	if len(b.data) > b.max {
		b.data = append(b.data[:0], b.data[len(b.data)-b.max:]...)
	}
	return len(p), nil
}

func verify(ctx context.Context, path, digest string) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	h := sha256.New()
	buf := make([]byte, 1<<20)
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		n, err := f.Read(buf)
		h.Write(buf[:n])
		if err == io.EOF {
			break
		}
		if err != nil {
			return err
		}
	}
	if hex.EncodeToString(h.Sum(nil)) != digest {
		return errors.New("copied job image SHA-256 differs from reviewed digest")
	}
	return nil
}

// bootOffline runs the copy until the guest powers off or the context ends.
func (w *worker) bootOffline(ctx context.Context, input, result string) error {
	return run(ctx, w.bootCommand(ctx, input, result))
}

func (w *worker) bootCommand(ctx context.Context, input, result string) *exec.Cmd {
	cmd := w.command(ctx, "run", "--no-graphics", "--no-audio", "--no-clipboard",
		"--no-pointer", "--no-keyboard", "--net-softnet",
		"--disk="+input+":ro", "--disk="+result, "--", vmName)
	// Cancel the whole private process group, including Tart's packet sink,
	// before the job runner deletes this VM. No fallback attachment is tried.
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	cmd.Cancel = func() error {
		err := syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
		if errors.Is(err, syscall.ESRCH) {
			return os.ErrProcessDone
		}
		return err
	}
	return cmd
}
