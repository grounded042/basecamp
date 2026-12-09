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
	paths := []string{cfg.Tools.Tart}
	for _, path := range []string{cfg.Tools.Codex, cfg.Tools.Publisher} {
		if path != "" {
			paths = append(paths, path)
		}
	}
	for _, path := range paths {
		if !filepath.IsAbs(path) || filepath.Clean(path) != path {
			return cfg, errors.New("daemon tools require absolute pinned paths")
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

// ids contains the real and effective UID, then the real and effective GID.
func checkDaemonIdentity(id int, ids [4]int, groups []int) error {
	if id < 502 || id > 59999 || ids != [4]int{id, id, id, id} ||
		slices.Contains(groups, 0) || slices.Contains(groups, 80) { // macOS wheel and admin
		return errors.New("signed daemon requires its dedicated non-admin UID and GID")
	}
	return nil
}

func (pins daemonToolPins) checkPolicy(p standingPolicy) error {
	switch {
	case p.Tart != pins.Tart:
		return errors.New("standing Tart path differs from the deployment pin")
	case pins.Codex != "" && p.Codex != pins.Codex:
		return errors.New("standing Codex path differs from the deployment pin")
	case pins.Publisher != "" && p.Publisher != pins.Publisher:
		return errors.New("standing publisher path differs from the deployment pin")
	default:
		return nil
	}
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
