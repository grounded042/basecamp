//go:build !basecampdaemon

package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"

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
