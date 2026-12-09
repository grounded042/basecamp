package tart

import (
	"context"
	"errors"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"syscall"

	"github.com/grounded042/basecamp/internal/secretstore"
)

const (
	volumeUUIDEnv = "BASECAMP_TART_VOLUME_UUID"
	warnFreeEnv   = "BASECAMP_TART_WARN_FREE_GB"
	minFreeEnv    = "BASECAMP_TART_MIN_FREE_GB"
	gb            = 1_000_000_000
)

var uuidPattern = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)

type storageConfig struct {
	home, uuid    string
	warnGB, minGB uint64
}

func storageFromEnv() (*storageConfig, error) {
	home := os.Getenv("TART_HOME")
	uuid := strings.ToLower(os.Getenv(volumeUUIDEnv))
	warn, min := os.Getenv(warnFreeEnv), os.Getenv(minFreeEnv)
	if home == "" && uuid == "" && warn == "" && min == "" {
		return nil, nil
	}
	if filepath.Clean(home) != home || filepath.Base(home) != "tart" ||
		filepath.Dir(filepath.Dir(home)) != "/Volumes" || strings.ContainsAny(home, ":\r\n") {
		return nil, errors.New("external TART_HOME must be /Volumes/<volume>/tart")
	}
	if !uuidPattern.MatchString(uuid) || uuid == "00000000-0000-0000-0000-000000000000" {
		return nil, errors.New("external Tart storage requires a valid APFS Volume UUID")
	}
	if len(filepath.Join(home, "job-0000000000000000", "vms", vmName, "control.sock")) >= 104 {
		return nil, errors.New("external TART_HOME is too long for the Tart control socket")
	}
	warnGB, warnErr := parseFreeGB(warn, 150)
	minGB, minErr := parseFreeGB(min, 100)
	if warnErr != nil || minErr != nil || minGB > warnGB {
		return nil, errors.New("external Tart storage requires positive free-space thresholds with minimum <= warning")
	}
	return &storageConfig{home: home, uuid: uuid, warnGB: warnGB, minGB: minGB}, nil
}

func parseFreeGB(value string, fallback uint64) (uint64, error) {
	if value == "" {
		return fallback, nil
	}
	n, err := strconv.ParseUint(value, 10, 64)
	if err != nil || n == 0 || n > math.MaxUint64/gb {
		return 0, errors.New("invalid free-space threshold")
	}
	return n, nil
}

type storageNoticeKey struct{}

// WithStorageNotice records trusted storage diagnostics in the daemon job log.
// Standalone commands report warnings on stderr and return failures to callers.
func WithStorageNotice(ctx context.Context, notice func(string) error) context.Context {
	return context.WithValue(ctx, storageNoticeKey{}, notice)
}

func storageNotice(ctx context.Context, warning string, err error) error {
	if notify, _ := ctx.Value(storageNoticeKey{}).(func(string) error); notify != nil {
		if err != nil {
			return errors.Join(err, notify(err.Error()))
		}
		if warning != "" {
			return notify(warning)
		}
	}
	if warning != "" {
		_, writeErr := fmt.Fprintln(os.Stderr, warning)
		return writeErr
	}
	return err
}

// CheckStorage refuses unavailable external storage before standing admission.
// Provision checks again immediately before creating its private job inventory.
func CheckStorage(ctx context.Context) error {
	_, _, err := InspectStorage()
	return storageNotice(ctx, "", err)
}

// InspectStorage runs the read-only admission check in the caller's security
// context. An empty home and nil error indicate temporary job storage.
func InspectStorage() (home, warning string, err error) {
	cfg, err := storageFromEnv()
	if err != nil || cfg == nil {
		return "", "", err
	}
	root, warning, err := cfg.open()
	if err != nil {
		return cfg.home, "", err
	}
	return cfg.home, warning, root.Close()
}

func (c storageConfig) open() (*os.Root, string, error) {
	info, err := os.Lstat(c.home)
	if err != nil {
		return nil, "", fmt.Errorf("inspect external TART_HOME: %w", err)
	}
	if !info.IsDir() {
		return nil, "", errors.New("external TART_HOME must be a real directory")
	}
	mount := filepath.Dir(c.home)
	for _, parent := range []string{filepath.Dir(mount), mount} {
		info, err := os.Lstat(parent)
		if err != nil {
			return nil, "", fmt.Errorf("inspect external Tart mount path: %w", err)
		}
		stat, ok := info.Sys().(*syscall.Stat_t)
		if !ok || !info.IsDir() || stat.Uid != 0 || info.Mode().Perm()&0o022 != 0 || secretstore.CheckNoACLPath(parent) != nil {
			return nil, "", fmt.Errorf("external Tart mount path %s must be a root-owned directory without group/other write access or ACLs", parent)
		}
	}
	root, err := os.OpenRoot(c.home)
	if err != nil {
		return nil, "", err
	}
	warning, err := c.inspect(root, info)
	if err != nil {
		root.Close()
		return nil, "", err
	}
	return root, warning, nil
}

func (c storageConfig) inspect(root *os.Root, expected os.FileInfo) (string, error) {
	f, err := root.Open(".")
	if err != nil {
		return "", err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return "", err
	}
	if !os.SameFile(info, expected) {
		return "", errors.New("external TART_HOME changed during validation")
	}
	if err := checkStorageOwner(info); err != nil {
		return "", err
	}
	if err := secretstore.CheckNoACLFD(f.Fd()); err != nil {
		return "", errors.New("external TART_HOME must have no extended ACLs")
	}
	mount, uuid, free, err := readVolume(f)
	if err != nil {
		return "", fmt.Errorf("inspect external Tart volume: %w", err)
	}
	return c.checkVolume(mount, uuid, free)
}

func checkStorageOwner(info os.FileInfo) error {
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok || !info.IsDir() || int(stat.Uid) != os.Geteuid() || int(stat.Gid) != os.Getegid() ||
		info.Mode()&secretstore.PermMask != 0o700 {
		return errors.New("external TART_HOME must be owned by the service UID/GID with mode 0700")
	}
	return nil
}

func (c storageConfig) checkVolume(mount, uuid string, free uint64) (string, error) {
	if mount != filepath.Dir(c.home) {
		return "", fmt.Errorf("external Tart volume is not mounted at %s", filepath.Dir(c.home))
	}
	if !strings.EqualFold(uuid, c.uuid) {
		return "", fmt.Errorf("external Tart Volume UUID does not match configuration at %s", mount)
	}
	if free < c.minGB*gb {
		return "", fmt.Errorf("external Tart volume has %.1f GB available, below the %d GB minimum", float64(free)/gb, c.minGB)
	}
	if free < c.warnGB*gb {
		return fmt.Sprintf("External Tart volume has %.1f GB available, below the %d GB warning threshold.", float64(free)/gb, c.warnGB), nil
	}
	return "", nil
}
