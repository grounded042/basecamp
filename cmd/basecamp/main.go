package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"syscall"
	"time"

	"github.com/grounded042/basecamp/internal/codex"
	"github.com/grounded042/basecamp/internal/diskio"
	"github.com/grounded042/basecamp/internal/gitinput"
	"github.com/grounded042/basecamp/internal/job"
	"github.com/grounded042/basecamp/internal/tart"
)

func main() {
	if filepath.Base(os.Args[0]) == "softnet" {
		if err := tart.RunPacketSink(os.Args[1:]); err != nil {
			os.Exit(1)
		}
		return
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if err := run(ctx, os.Args[1:]); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return
		}
		fmt.Fprintln(os.Stderr, "basecamp:", err)
		os.Exit(1)
	}
}

func run(ctx context.Context, args []string) error {
	if len(args) == 0 || args[0] != "run" {
		return errors.New("usage: basecamp run -repo PATH -task TEXT -image RAW -image-sha256 HEX -out NEW_PATCH [-agent mock|codex-synthetic] [-timeout 5m]")
	}
	flags := flag.NewFlagSet("basecamp run", flag.ContinueOnError)
	repo := flags.String("repo", "", "local Git repository")
	task := flags.String("task", "", "task text")
	agentName := flags.String("agent", "mock", "agent (mock or codex-synthetic)")
	image := flags.String("image", "", "reviewed offline job image")
	digest := flags.String("image-sha256", "", "reviewed SHA-256 of the job image")
	out := flags.String("out", "", "new patch file")
	timeout := flags.Duration("timeout", 5*time.Minute, "job deadline")
	if err := flags.Parse(args[1:]); err != nil {
		return err
	}
	if flags.NArg() != 0 || *repo == "" || *image == "" || *digest == "" || *out == "" || *timeout <= 0 {
		return errors.New("a repository, task, image, image digest, and new output file are required (see basecamp run -help)")
	}
	if err := diskio.ValidateTask(*task); err != nil {
		return err
	}
	if _, err := os.Lstat(*out); err == nil {
		return errors.New("output file already exists")
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	disk, err := filepath.Abs(*image)
	if err != nil {
		return err
	}
	tartBin, err := localExecutable("tart")
	if err != nil {
		return err
	}
	git, err := localExecutable("git")
	if err != nil {
		return err
	}
	var agent job.Agent = tart.MockAgent{}
	switch *agentName {
	case "mock":
	case "codex-synthetic":
		binary, err := localExecutable("codex")
		if err != nil {
			return err
		}
		agent = codex.Agent{Binary: binary}
	default:
		return errors.New("agent must be mock or codex-synthetic")
	}
	ctx, cancel := context.WithTimeout(ctx, *timeout)
	defer cancel()
	source, err := gitinput.Read(ctx, git, *repo)
	if err != nil {
		return err
	}
	patch, err := job.Run(ctx, tart.Provisioner{Tart: tartBin, Image: disk, SHA256: *digest}, agent, job.Request{Source: source, Task: *task})
	if err != nil {
		return err
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	f, err := os.OpenFile(*out, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	_, writeErr := f.Write(patch)
	if err := errors.Join(writeErr, f.Close()); err != nil {
		return errors.Join(err, os.Remove(*out))
	}
	fmt.Printf("Worker destroyed. Unapplied patch written to %q.\n", *out)
	return nil
}

func localExecutable(name string) (string, error) {
	path, err := exec.LookPath(name)
	if err != nil {
		return "", err
	}
	return filepath.Abs(path)
}
