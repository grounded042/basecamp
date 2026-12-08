// Command fda-probe exercises the offline Tart worker on a disposable Mac.
// Its lab inputs are fixed at link time so a caller cannot repurpose the
// signed executable by changing its arguments, environment, or PATH.
package main

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/grounded042/basecamp/internal/gitinput"
	"github.com/grounded042/basecamp/internal/job"
	"github.com/grounded042/basecamp/internal/tart"
)

// probeConfig is base64-encoded JSON supplied with go build -ldflags -X.
var probeConfig string

type config struct {
	UID, GID                           int
	Home, TmpDir, TartHome, VolumeUUID string
	Git, Repo, Tart, Image, SHA256     string
	Task                               string
}

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, time.Now().UTC().Format(time.RFC3339), "Basecamp storage probe:", err)
		os.Exit(1)
	}
}

func run() error {
	raw, err := base64.StdEncoding.DecodeString(probeConfig)
	if err != nil {
		return err
	}
	var cfg config
	if err := json.Unmarshal(raw, &cfg); err != nil {
		return errors.New("build the probe with a fixed lab configuration")
	}
	if cfg.UID <= 0 || cfg.GID <= 0 || os.Getuid() != cfg.UID || os.Geteuid() != cfg.UID || os.Getgid() != cfg.GID || os.Getegid() != cfg.GID {
		return errors.New("probe requires its dedicated lab UID/GID")
	}
	os.Clearenv()
	if filepath.Base(os.Args[0]) == "softnet" {
		return tart.RunPacketSink(os.Args[1:])
	}
	if len(os.Args) != 1 || cfg.Task == "" || strings.ContainsAny(cfg.Task, "\r\n") || cfg.VolumeUUID == "" {
		return errors.New("probe requires a fixed task and volume UUID and accepts no command arguments")
	}
	for _, path := range []string{cfg.Home, cfg.TmpDir, cfg.TartHome, cfg.Git, cfg.Repo, cfg.Tart, cfg.Image} {
		if !filepath.IsAbs(path) || filepath.Clean(path) != path {
			return errors.New("probe paths must be clean and absolute")
		}
	}
	for name, value := range map[string]string{
		"HOME": cfg.Home, "TMPDIR": cfg.TmpDir, "TART_HOME": cfg.TartHome, "BASECAMP_TART_VOLUME_UUID": cfg.VolumeUUID,
	} {
		if err := os.Setenv(name, value); err != nil {
			return err
		}
	}
	syscall.Umask(0o077)
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if err := tart.CheckStorage(ctx); err != nil {
		return err
	}
	if err := checkReadWrite(cfg.TartHome, cfg.Task); err != nil {
		return fmt.Errorf("external inventory read/write: %w", err)
	}
	fmt.Printf("%s %s: external inventory read/write passed under UID/GID %d:%d parent PID %d\n",
		time.Now().UTC().Format(time.RFC3339), cfg.Task, os.Geteuid(), os.Getegid(), os.Getppid())
	readCtx, cancel := context.WithTimeout(ctx, 60*time.Second)
	source, err := gitinput.Read(readCtx, cfg.Git, cfg.Repo)
	cancel()
	if err != nil {
		return err
	}
	patch, err := job.Run(ctx, tart.Provisioner{Tart: cfg.Tart, Image: cfg.Image, SHA256: cfg.SHA256},
		tart.MockAgent{}, job.Request{Source: source, Task: cfg.Task})
	if err != nil {
		return err
	}
	if !bytes.Contains(patch, []byte("\n+"+cfg.Task+"\n")) {
		return errors.New("offline mock did not return the expected fixture change")
	}
	checkCtx, cancel := context.WithTimeout(ctx, 60*time.Second)
	defer cancel()
	check := gitinput.Command(checkCtx, cfg.Git, cfg.Repo, "apply", "--cached", "--check", "-")
	check.Stdin = bytes.NewReader(patch)
	if err := check.Run(); err != nil {
		return fmt.Errorf("check synthetic patch: %w", err)
	}
	fmt.Printf("%s %s: offline Tart job and cleanup passed under UID/GID %d:%d parent PID %d\n",
		time.Now().UTC().Format(time.RFC3339), cfg.Task, os.Geteuid(), os.Getegid(), os.Getppid())
	return nil
}

func checkReadWrite(dir, marker string) (err error) {
	f, err := os.CreateTemp(dir, ".fda-probe-")
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, os.Remove(f.Name())) }()
	_, writeErr := f.WriteString(marker)
	if err := errors.Join(writeErr, f.Sync(), f.Close()); err != nil {
		return err
	}
	read, err := os.ReadFile(f.Name())
	if err == nil && string(read) != marker {
		return errors.New("unexpected marker content")
	}
	return err
}
