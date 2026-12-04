package main

import (
	"context"
	"fmt"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	relay "github.com/grounded042/basecamp/experiments/outpost-terminal-relay"
)

func main() {
	if len(os.Args) != 2 || !filepath.IsAbs(os.Args[1]) || !strings.HasPrefix(filepath.Base(os.Args[1]), "outpost-relay.") {
		fmt.Fprintln(os.Stderr, "usage: relay /tmp/outpost-relay.TRIAL")
		os.Exit(2)
	}
	signalCtx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	ctx, cancel := context.WithTimeout(signalCtx, 5*time.Minute)
	defer cancel()
	if err := relay.ServeFixture(ctx, os.Args[1]); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
