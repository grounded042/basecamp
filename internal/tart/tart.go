// Package tart supplies the disposable offline worker and its mock-agent adapter.
package tart

import (
	"context"
	"crypto/rand"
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

	"github.com/grounded042/basecamp/internal/execution"
	"github.com/grounded042/basecamp/internal/job"
)

const (
	Version = "2.40.1"
	vmName  = "basecamp-job"
)

type Provisioner struct {
	Tart            string
	Image           string
	SHA256          string
	DeploymentImage bool // caller verified the immutable, root-controlled image
}

type worker struct {
	tart string
	dir  string

	storage     *os.Root
	storageName string
	storageInfo os.FileInfo
}

func (p Provisioner) Provision(ctx context.Context) (job.Worker, error) {
	if runtime.GOOS != "darwin" || runtime.GOARCH != "arm64" || os.Geteuid() == 0 {
		return nil, errors.New("Tart jobs require an unprivileged Apple Silicon macOS host")
	}
	digest, err := hex.DecodeString(p.SHA256)
	if !p.DeploymentImage && (err != nil || len(digest) != sha256.Size) {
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
	if err := w.attachStorage(ctx); err != nil {
		return w, err
	}
	if err := w.prepare(ctx, p.Image, strings.ToLower(p.SHA256)); err != nil {
		return w, err
	}
	return w, nil
}

func (w *worker) attachStorage(ctx context.Context) error {
	cfg, err := storageFromEnv()
	if err != nil || cfg == nil {
		return storageNotice(ctx, "", err)
	}
	root, warning, err := cfg.open()
	if err != nil {
		return storageNotice(ctx, "", err)
	}
	if err := w.useStorage(root); err != nil {
		root.Close()
		return storageNotice(ctx, "", err)
	}
	return storageNotice(ctx, warning, nil)
}

func (w *worker) useStorage(root *os.Root) error {
	var nonce [8]byte
	rand.Read(nonce[:])
	name := "job-" + hex.EncodeToString(nonce[:])
	if err := root.Mkdir(name, 0o700); err != nil {
		return err
	}
	info, err := root.Lstat(name)
	if err != nil {
		return errors.Join(err, root.RemoveAll(name))
	}
	w.storage, w.storageName, w.storageInfo = root, name, info
	return nil
}

func (w *worker) tartHome() string {
	if w.storage != nil {
		return filepath.Join(w.storage.Name(), w.storageName)
	}
	return filepath.Join(w.dir, "tart")
}

func (w *worker) vmPath(name string) string {
	return filepath.Join(w.tartHome(), "vms", vmName, name)
}

func (w *worker) checkStorage() error {
	if w.storage == nil {
		return nil
	}
	// The open root pins the volume. Refuse a missing or replaced inventory
	// before Tart can resolve its absolute path and create directories there.
	info, err := os.Lstat(w.tartHome())
	if err != nil || !os.SameFile(info, w.storageInfo) {
		return fmt.Errorf("external Tart inventory is unavailable or changed at %s", w.tartHome())
	}
	return nil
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
	cmd, err := w.command(ctx, "--version")
	if err != nil {
		return err
	}
	version, err := cmd.Output()
	if err != nil {
		var exit *exec.ExitError
		if errors.As(err, &exit) {
			execution.Detail(ctx, "Tart version stderr", string(exit.Stderr))
		}
		return fmt.Errorf("check Tart version: %w", err)
	}
	if strings.TrimSpace(string(version)) != Version {
		execution.Detail(ctx, "Tart version", string(version))
		return fmt.Errorf("offline attachment requires reviewed Tart %s", Version)
	}
	create, stopCreate := context.WithTimeout(ctx, 45*time.Second)
	err = w.checked(create, "create", "--linux", "--disk-format", "raw", "--disk-size", "40", vmName)
	stopCreate()
	if err != nil {
		return err
	}
	if err := w.checked(ctx, "set", "--cpu", "4", "--memory", "4096", "--disk", image, vmName); err != nil {
		return err
	}
	path := w.vmPath("disk.img")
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
	if digest != "" {
		if err := verify(ctx, path, digest); err != nil {
			return err
		}
	}
	return os.Chmod(path, 0o600)
}

func (w *worker) Destroy(ctx context.Context) error {
	if w.storage != nil {
		defer w.storage.Close()
	}
	if err := w.checkStorage(); err != nil {
		return err
	}
	dir := w.vmPath("")
	if _, err := os.Lstat(dir); err == nil {
		// The foreground VM command has exited. If its VM is still marked
		// running, try an explicit stop in this private inventory.
		if err := w.checked(ctx, "delete", vmName); err != nil {
			stopErr := w.checked(ctx, "stop", "--timeout", "10", vmName)
			if retryErr := w.checked(ctx, "delete", vmName); retryErr != nil {
				return fmt.Errorf("%w (private Tart home: %s)", errors.Join(err, stopErr, retryErr), w.tartHome())
			}
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if _, err := os.Lstat(dir); !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("Tart VM still present at %s", dir)
	}
	if w.storage != nil {
		if err := w.storage.RemoveAll(w.storageName); err != nil {
			return fmt.Errorf("remove private Tart home %s: %w", w.tartHome(), err)
		}
	}
	return os.RemoveAll(w.dir)
}

func (w *worker) command(ctx context.Context, args ...string) (*exec.Cmd, error) {
	if err := w.checkStorage(); err != nil {
		return nil, err
	}
	cmd := exec.CommandContext(ctx, w.tart, args...)
	cmd.Dir = w.dir
	if w.storage != nil {
		cmd.Dir = w.tartHome()
	}
	cmd.WaitDelay = 5 * time.Second
	cmd.Env = []string{
		"HOME=" + w.dir,
		"TART_HOME=" + w.tartHome(),
		"TMPDIR=" + w.dir,
		"PATH=" + filepath.Join(w.dir, "bin"),
		"LC_ALL=C",
	}
	return cmd, nil
}

func (w *worker) checked(ctx context.Context, args ...string) error {
	cmd, err := w.command(ctx, args...)
	if err != nil {
		return err
	}
	return run(ctx, cmd)
}

func run(ctx context.Context, cmd *exec.Cmd) error {
	source := "Tart " + cmd.Args[1]
	diag := execution.DiagnosticWriter(ctx, source)
	defer diag.Close()
	cmd.Stdout, cmd.Stderr = diag, diag
	err := cmd.Run()
	if err != nil {
		execution.Detail(ctx, source, err.Error())
		return fmt.Errorf("%s: %w", source, errors.Join(err, context.Cause(ctx)))
	}
	return nil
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
	cmd, err := w.bootCommand(ctx, input, result)
	if err != nil {
		return err
	}
	return run(ctx, cmd)
}

func (w *worker) bootCommand(ctx context.Context, input, result string) (*exec.Cmd, error) {
	args := []string{"run", "--no-graphics", "--no-audio", "--no-clipboard",
		"--no-pointer", "--no-keyboard", "--net-softnet",
		"--disk=" + input + ":ro"}
	if result != "" {
		args = append(args, "--disk="+result)
	}
	cmd, err := w.command(ctx, append(args, "--", vmName)...)
	if err != nil {
		return nil, err
	}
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
	return cmd, nil
}
