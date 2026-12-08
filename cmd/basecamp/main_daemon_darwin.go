//go:build basecampdaemon && arm64

package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"

	"github.com/grounded042/basecamp/internal/control"
	"github.com/grounded042/basecamp/internal/tart"
)

const (
	daemonExecutable = "/Library/Basecamp/BasecampDaemon.app/Contents/MacOS/basecamp-daemon"
	daemonConfigPath = "/Library/Basecamp/daemon.json"
	daemonHome       = "/private/var/db/basecamp"
)

func main() {
	if err := runDaemon(os.Args); err != nil {
		fmt.Fprintln(os.Stderr, "basecamp-daemon:", err)
		os.Exit(1)
	}
}

func runDaemon(args []string) error {
	packetSink := filepath.Base(args[0]) == "softnet"
	if !packetSink && len(args) != 1 {
		return errors.New("the signed daemon accepts no command arguments")
	}
	os.Clearenv()
	self, err := os.Executable()
	if err != nil {
		return err
	}
	self, err = filepath.EvalSymlinks(self)
	if err != nil || self != daemonExecutable {
		return errors.New("the signed daemon must run from its installed bundle")
	}
	if err := checkRootPath(self, true); err != nil {
		return fmt.Errorf("daemon executable: %w", err)
	}
	if err := checkRootPath(daemonConfigPath, false); err != nil {
		return fmt.Errorf("daemon configuration: %w", err)
	}
	file, err := os.Open(daemonConfigPath)
	if err != nil {
		return err
	}
	cfg, err := parseDaemonConfig(file)
	if err := errors.Join(err, file.Close()); err != nil {
		return err
	}
	groups, err := os.Getgroups()
	if err != nil {
		return err
	}
	ids := [4]int{os.Getuid(), os.Geteuid(), os.Getgid(), os.Getegid()}
	if err := checkDaemonIdentity(cfg.AccountID, ids, groups); err != nil {
		return err
	}
	if packetSink {
		return tart.RunPacketSink(args[1:])
	}
	if err := os.Setenv("HOME", daemonHome); err != nil {
		return err
	}
	if err := os.Setenv("PATH", "/usr/bin:/bin:/usr/sbin:/sbin"); err != nil {
		return err
	}
	for name, value := range cfg.Storage {
		if err := os.Setenv(name, value); err != nil {
			return err
		}
	}
	syscall.Umask(0o077)
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	state := filepath.Join(daemonHome, "control")
	return control.Serve(ctx, state, projectRunner{
		dir:           filepath.Join(state, "profiles"),
		secretsDir:    filepath.Join(daemonHome, "secrets"),
		allowStanding: cfg.AllowStanding,
		toolPins:      &cfg.Tools,
	})
}
