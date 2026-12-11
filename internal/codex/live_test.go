package codex

import (
	"bytes"
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/grounded042/basecamp/internal/execution"
	"github.com/grounded042/basecamp/internal/gitinput"
	"github.com/grounded042/basecamp/internal/job"
	"github.com/grounded042/basecamp/internal/tart"
)

func TestMain(m *testing.M) {
	if filepath.Base(os.Args[0]) == "softnet" {
		if err := tart.RunPacketSink(os.Args[1:]); err != nil {
			os.Exit(1)
		}
		os.Exit(0)
	}
	os.Exit(m.Run())
}

func TestLiveTart(t *testing.T) {
	image, sum := os.Getenv("BASECAMP_CODEX_IMAGE"), os.Getenv("BASECAMP_CODEX_SHA256")
	if image == "" || sum == "" {
		t.Skip("set BASECAMP_CODEX_IMAGE and BASECAMP_CODEX_SHA256 to the reviewed image")
	}
	tartBin := executable(t, "tart")
	codexBin := executable(t, "codex")
	git := executable(t, "git")
	scratch, err := os.MkdirTemp("/private/tmp", "bc-live-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if checkPrivateState(t, scratch) {
			if err := os.RemoveAll(scratch); err != nil {
				t.Error(err)
			}
		}
	})
	t.Setenv("TMPDIR", scratch)
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Minute)
	defer cancel()
	provisioner := tart.Provisioner{Tart: tartBin, Image: image, SHA256: sum}

	for _, name := range []string{"success", "failure", "disconnect", "timeout", "cancellation"} {
		t.Run(name, func(t *testing.T) {
			jobCtx, stop := context.WithTimeout(ctx, 5*time.Minute)
			defer stop()
			var summary string
			jobCtx = execution.WithAgentSummary(jobCtx, func(text string) { summary = text })
			path := filepath.Join(scratch, name)
			if err := os.Mkdir(path, 0o700); err != nil {
				t.Fatal(err)
			}
			commit := "synthetic baseline\n"
			dirty := "uncommitted host canary\n"
			untracked := "untracked host canary\n"
			hostOnly := filepath.Join(path, "untracked.txt")
			outputFile := filepath.Join(path, "basecamp-command.txt")
			writeFile := func(path, contents string) {
				t.Helper()
				if err := os.WriteFile(path, []byte(contents), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			gitRun := func(stdin []byte, args ...string) {
				t.Helper()
				cmd := gitinput.Command(ctx, git, path, args...)
				cmd.Stdin = bytes.NewReader(stdin)
				if out, err := cmd.CombinedOutput(); err != nil {
					t.Fatalf("fixture Git %s: %v (%s)", args[0], err, out)
				}
			}
			gitRun(nil, "init", "--quiet", "--template=")
			tracked := filepath.Join(path, "README.md")
			writeFile(tracked, commit)
			if name == "failure" {
				writeFile(outputFile, "committed conflict\n")
			}
			gitRun(nil, "add", "--", ".")
			gitRun(nil, "-c", "user.name=Fixture", "-c", "user.email=fixture@example.invalid", "commit", "--quiet", "-m", "fixture")
			writeFile(tracked, dirty)
			writeFile(hostOnly, untracked)
			source, err := gitinput.Read(jobCtx, git, path)
			if err != nil {
				t.Fatal(err)
			}
			request := job.Request{Task: "Run the synthetic Codex fixture.", Source: source}

			var started atomic.Bool
			agent := Agent{Binary: codexBin, onFirstInference: func(_ context.Context, _ func()) { started.Store(true) }}
			var wantErr error
			switch name {
			case "disconnect":
				wantErr = ErrDisconnect
				agent.onFirstInference = func(_ context.Context, disconnect func()) {
					started.Store(true)
					disconnect()
				}
			case "timeout":
				wantErr = context.DeadlineExceeded
				agent.turnTimeout = 4 * time.Second
				agent.onFirstInference = func(requestCtx context.Context, _ func()) {
					started.Store(true)
					// Keep the model request active until the app-server
					// interrupts it or closes its private HTTP connection.
					<-requestCtx.Done()
				}
			case "cancellation":
				wantErr = context.Canceled
				agent.onFirstInference = func(_ context.Context, _ func()) {
					started.Store(true)
					stop()
				}
			}
			patch, err := job.Run(jobCtx, provisioner, agent, request)
			checkPrivateState(t, scratch)
			for file, want := range map[string]string{tracked: dirty, hostOnly: untracked} {
				if contents, err := os.ReadFile(file); err != nil || string(contents) != want {
					t.Error("host repository canary changed")
				}
			}
			if name == "failure" {
				if contents, err := os.ReadFile(outputFile); err != nil || string(contents) != "committed conflict\n" {
					t.Error("committed host conflict changed")
				}
			} else if _, err := os.Lstat(outputFile); !errors.Is(err, os.ErrNotExist) {
				t.Error("unexpected command output in host repository")
			}
			if _, err := os.Lstat(filepath.Join(path, "basecamp-patch.txt")); !errors.Is(err, os.ErrNotExist) {
				t.Error("unexpected patch output in host repository")
			}
			if !started.Load() {
				t.Fatalf("job failed before the first authenticated inference request: %v", err)
			}
			if name == "failure" {
				if err == nil || !strings.Contains(err.Error(), "synthetic fixture did not verify guest command (COLLISION)") || patch != nil {
					t.Fatalf("guest failure returned patch=%t and error %v", patch != nil, err)
				}
				return
			}
			if wantErr != nil {
				if !errors.Is(err, wantErr) || patch != nil {
					t.Fatalf("%s returned patch=%t and error %v", name, patch != nil, err)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if summary != "Synthetic job completed." {
				t.Fatal("native app-server did not report the synthetic final response")
			}
			for _, marker := range []string{"+BASECAMP_GUEST_SHELL_OK", "+BASECAMP_GUEST_PATCH_OK"} {
				if !strings.Contains(string(patch), marker) {
					t.Fatal("patch is missing expected guest output")
				}
			}
			gitRun(patch, "apply", "--cached", "--check", "-")
		})
	}
}

func checkPrivateState(t *testing.T, scratch string) bool {
	t.Helper()
	for _, prefix := range []string{"basecamp-job-*", "basecamp-codex-*"} {
		left, err := filepath.Glob(filepath.Join(scratch, prefix))
		if err != nil || len(left) != 0 {
			t.Errorf("private state remains: %v %v", left, err)
			return false
		}
	}
	return true
}

func executable(t *testing.T, name string) string {
	t.Helper()
	path, err := exec.LookPath(name)
	if err != nil {
		t.Fatal(err)
	}
	abs, err := filepath.Abs(path)
	if err != nil {
		t.Fatal(err)
	}
	return abs
}
