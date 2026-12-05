package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"github.com/grounded042/basecamp/internal/control"
)

func controlFlags(name string) (*flag.FlagSet, *string) {
	home, _ := os.UserHomeDir()
	flags := flag.NewFlagSet("basecamp "+name, flag.ContinueOnError)
	return flags, flags.String("state", filepath.Join(home, ".basecamp"), "absolute private daemon state directory")
}

func runControlServer(ctx context.Context, args []string) error {
	flags, dir := controlFlags("serve")
	standing := flags.Bool("allow-standing", false, "allow jobs with a registered standing policy")
	secrets := flags.String("secrets", "", "optional absolute private secrets root directory for read-only status diagnostics")
	if err := flags.Parse(args); err != nil {
		return err
	}
	if flags.NArg() != 0 {
		return errors.New("usage: basecamp serve [-state DIR] [-secrets DIR] [-allow-standing]")
	}
	if *secrets != "" && (!filepath.IsAbs(*secrets) || filepath.Clean(*secrets) != *secrets) {
		return errors.New("expected a clean absolute secrets path")
	}
	return control.Serve(ctx, *dir, projectRunner{
		dir:           filepath.Join(*dir, "profiles"),
		secretsDir:    *secrets,
		allowStanding: *standing,
	})
}

func runControlClient(ctx context.Context, kind string, args []string) error {
	flags, dir := controlFlags(kind)
	if err := flags.Parse(args); err != nil {
		return err
	}
	if !filepath.IsAbs(*dir) || filepath.Clean(*dir) != *dir {
		return errors.New("expected a clean absolute control state path")
	}
	method, path, input, watch, err := controlRoute(kind, flags.Args())
	if err != nil {
		return err
	}
	if watch {
		return watchJob(ctx, *dir, path)
	}
	raw, err := control.Request(ctx, *dir, method, path, input)
	if err != nil {
		return err
	}
	var formatted bytes.Buffer
	if err := json.Indent(&formatted, raw, "", "  "); err != nil {
		return err
	}
	_, err = formatted.WriteTo(os.Stdout)
	return err
}

func controlRoute(kind string, args []string) (method, path string, body any, watch bool, err error) {
	usage := errors.New("use status, project list|register|inspect|pause|resume|jobs|reviews, job submit|inspect|logs|watch|cancel|ack, or reviews. Put -state before the subcommand")
	if kind == "status" && len(args) == 0 {
		return "GET", "/status", nil, false, nil
	}
	if kind == "reviews" && len(args) == 0 {
		return "GET", "/reviews", nil, false, nil
	}
	if kind == "project" && len(args) == 1 && args[0] == "list" {
		return "GET", "/projects", nil, false, nil
	}
	if len(args) < 2 || !control.ValidID(args[1]) {
		return "", "", nil, false, usage
	}
	project := "/projects/" + args[1]
	if kind == "project" && len(args) == 2 {
		switch action := args[0]; action {
		case "register":
			return "POST", "/projects", map[string]string{"id": args[1]}, false, nil
		case "inspect":
			return "GET", project, nil, false, nil
		case "pause", "resume":
			return "POST", project + "/" + action, nil, false, nil
		case "jobs", "reviews":
			return "GET", project + "/" + action, nil, false, nil
		}
	}
	if kind != "job" || len(args) != 3 {
		return "", "", nil, false, usage
	}
	if args[0] == "submit" {
		return "POST", project + "/jobs", map[string]string{"task": args[2]}, false, nil
	}
	if !hexDigest(args[2], 24) {
		return "", "", nil, false, errors.New("expected the full job ID")
	}
	job := project + "/jobs/" + args[2]
	switch action := args[0]; action {
	case "inspect", "watch":
		return "GET", job, nil, action == "watch", nil
	case "logs":
		return "GET", job + "/logs", nil, false, nil
	case "cancel", "ack":
		return "POST", job + "/" + action, nil, false, nil
	}
	return "", "", nil, false, usage
}

func watchJob(ctx context.Context, dir, path string) error {
	ticker := time.NewTicker(500 * time.Millisecond)
	defer ticker.Stop()
	seen := 0
	for {
		raw, err := control.Request(ctx, dir, "GET", path, nil)
		if err != nil {
			return err
		}
		var j control.Job
		if err := json.Unmarshal(raw, &j); err != nil {
			return err
		}
		for ; seen < len(j.Events); seen++ {
			e := j.Events[seen]
			fmt.Printf("%s %s\n", e.Time.Format(time.RFC3339), e.Message)
		}
		switch j.Status {
		case control.Queued, control.Checking, control.Running, control.Canceling:
		default:
			if j.Review != nil && j.Review.URL != "" {
				fmt.Println(j.Review.URL)
			}
			if j.Status == control.Succeeded {
				return nil
			}
			return fmt.Errorf("job ended with status %s", j.Status)
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-ticker.C:
		}
	}
}
