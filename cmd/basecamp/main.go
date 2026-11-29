package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"net"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"syscall"
	"time"

	"github.com/grounded042/basecamp/internal/diskio"
	"github.com/grounded042/basecamp/internal/gitinput"
	"github.com/grounded042/basecamp/internal/job"
	"github.com/grounded042/basecamp/internal/tart"
)

func main() {
	if filepath.Base(os.Args[0]) == "softnet" {
		if err := discardPackets(os.Args[1:]); err != nil {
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
		return errors.New("usage: basecamp run -repo PATH -task TEXT -image RAW -image-sha256 HEX -out NEW_PATCH [-timeout 5m]")
	}
	flags := flag.NewFlagSet("basecamp run", flag.ContinueOnError)
	repo := flags.String("repo", "", "local Git repository")
	task := flags.String("task", "", "mock task text")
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
	ctx, cancel := context.WithTimeout(ctx, *timeout)
	defer cancel()
	source, err := gitinput.Read(ctx, git, *repo)
	if err != nil {
		return err
	}
	patch, err := job.Run(ctx, tart.Provisioner{Tart: tartBin, Image: disk, SHA256: *digest}, tart.MockAgent{}, job.Request{Source: source, Task: *task})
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

func discardPackets(args []string) error {
	if len(args) != 4 || args[0] != "--vm-fd" || args[1] != "0" || args[2] != "--vm-mac-address" {
		return errors.New("invalid discard attachment arguments")
	}
	mac, err := net.ParseMAC(args[3])
	if err != nil || len(mac) != 6 {
		return errors.New("invalid discard attachment MAC")
	}
	domain, err := syscall.Getsockname(int(os.Stdin.Fd()))
	if _, ok := domain.(*syscall.SockaddrUnix); err != nil || !ok {
		return errors.New("discard attachment requires a Unix socket")
	}
	socketType, err := syscall.GetsockoptInt(int(os.Stdin.Fd()), syscall.SOL_SOCKET, syscall.SO_TYPE)
	if err != nil || socketType != syscall.SOCK_DGRAM {
		return errors.New("discard attachment requires a datagram socket")
	}
	// Also exit if the Tart parent dies independently of the controller.
	parent := os.Getppid()
	if parent <= 1 {
		return errors.New("discard attachment has no parent")
	}
	go func() {
		for {
			time.Sleep(time.Second)
			if os.Getppid() != parent {
				os.Exit(0)
			}
		}
	}()
	buf := make([]byte, 64<<10)
	for {
		// No packets are returned or forwarded and no other sockets are opened.
		if _, err := os.Stdin.Read(buf); err != nil {
			return err
		}
	}
}
