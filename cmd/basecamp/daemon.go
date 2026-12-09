package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"syscall"

	"github.com/grounded042/basecamp/internal/secretstore"
)

type daemonConfig struct {
	AccountID     int               `json:"accountId"`
	AllowStanding bool              `json:"allowStanding"`
	Tools         daemonToolPins    `json:"tools"`
	Storage       map[string]string `json:"storage"`
}

type daemonToolPins struct {
	Tart      string `json:"tart"`
	Codex     string `json:"codex"`
	Publisher string `json:"publisher"`
	Image     string `json:"image"`
}

func parseDaemonConfig(r io.Reader) (daemonConfig, error) {
	var cfg daemonConfig
	const maxConfig = 16 << 10
	data, err := io.ReadAll(io.LimitReader(r, maxConfig+1))
	if err != nil || len(data) > maxConfig {
		return cfg, errors.New("cannot read bounded daemon configuration")
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if dec.Decode(&cfg) != nil || dec.Decode(new(any)) != io.EOF || cfg.AccountID < 502 || cfg.AccountID > 59999 {
		return cfg, errors.New("invalid daemon configuration")
	}
	if cfg.AllowStanding {
		for _, path := range []string{cfg.Tools.Tart, cfg.Tools.Codex, cfg.Tools.Publisher, cfg.Tools.Image} {
			if !filepath.IsAbs(path) || filepath.Clean(path) != path {
				return cfg, errors.New("standing execution requires absolute deployment paths for Tart, Codex, publisher and worker image")
			}
		}
	}
	for name := range cfg.Storage {
		switch name {
		case "TART_HOME", "BASECAMP_TART_VOLUME_UUID", "BASECAMP_TART_WARN_FREE_GB", "BASECAMP_TART_MIN_FREE_GB":
		default:
			return cfg, errors.New("unexpected daemon storage setting")
		}
	}
	return cfg, nil
}

func loadDaemonConfig(path string) (daemonConfig, error) {
	if err := checkRootPath(path, false); err != nil {
		return daemonConfig{}, fmt.Errorf("daemon configuration: %w", err)
	}
	file, err := os.Open(path)
	if err != nil {
		return daemonConfig{}, err
	}
	cfg, err := parseDaemonConfig(file)
	if err := errors.Join(err, file.Close()); err != nil {
		return daemonConfig{}, err
	}
	groups, err := os.Getgroups()
	if err != nil {
		return daemonConfig{}, err
	}
	ids := [4]int{os.Getuid(), os.Geteuid(), os.Getgid(), os.Getegid()}
	return cfg, checkDaemonIdentity(cfg.AccountID, ids, groups)
}

// ids contains the real and effective UID, then the real and effective GID.
func checkDaemonIdentity(id int, ids [4]int, groups []int) error {
	if id < 502 || id > 59999 || ids != [4]int{id, id, id, id} ||
		slices.Contains(groups, 0) || slices.Contains(groups, 80) { // macOS wheel and admin
		return errors.New("signed daemon requires its dedicated non-admin UID and GID")
	}
	return nil
}

func (pins daemonToolPins) check() error {
	for _, executable := range []string{pins.Tart, pins.Codex, pins.Publisher} {
		if err := checkRootPath(executable, true); err != nil {
			return err
		}
	}
	return checkRootPath(pins.Image, false)
}

// Apply only after checking the root-controlled deployment. Keep the parsed
// grant and its digest intact so reload and rollback never rewrite approval.
func (pins daemonToolPins) apply(p standingPolicy) standingPolicy {
	p.Tart, p.Codex, p.Publisher, p.Image = pins.Tart, pins.Codex, pins.Publisher, pins.Image
	p.PublisherSHA256, p.ImageSHA256 = "", ""
	p.deployedTools = true
	return p
}

// The deployed account must be unable to replace a pinned tool or the config
// through any parent directory. Nix's root-owned sticky store allows the build
// group to create entries but protects existing root-owned outputs.
func checkRootPath(path string, executable bool) error {
	if !filepath.IsAbs(path) || filepath.Clean(path) != path || path == "/" {
		return errors.New("expected a clean absolute path")
	}
	for name := path; name != "/"; name = filepath.Dir(name) {
		info, err := os.Lstat(name)
		if err != nil {
			return err
		}
		st, ok := info.Sys().(*syscall.Stat_t)
		mode := info.Mode()
		safeStore := name == "/nix/store" && mode&os.ModeSticky != 0 && mode.Perm()&0o002 == 0
		if !ok || st.Uid != 0 || (mode.Perm()&0o022 != 0 && !safeStore) ||
			secretstore.CheckNoACLPath(name) != nil {
			return fmt.Errorf("unsafe root-owned path at %s", name)
		}
		if name == path {
			if !mode.IsRegular() || executable && (mode.Perm()&0o111 == 0 || mode&(os.ModeSetuid|os.ModeSetgid) != 0) {
				return fmt.Errorf("unexpected file type or permissions at %s", name)
			}
		} else if !mode.IsDir() {
			return fmt.Errorf("expected a real directory at %s", name)
		}
	}
	return nil
}
