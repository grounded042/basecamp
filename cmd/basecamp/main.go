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
	"github.com/grounded042/basecamp/internal/publish"
	"github.com/grounded042/basecamp/internal/siwc"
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
	if len(args) > 0 {
		switch args[0] {
		case "publish":
			return runPublish(ctx, args[1:])
		case "app-key":
			return runAppKey(ctx, args[1:])
		case "unattended":
			return runUnattended(ctx, args[1:])
		case "subscription":
			return runSubscription(ctx, args[1:])
		case "research":
			return runResearch(ctx, args[1:])
		case "serve":
			return runControlServer(ctx, args[1:])
		case "standing":
			return runStanding(ctx, args[1:])
		case "project", "job", "reviews", "status":
			return runControlClient(ctx, args[0], args[1:])
		}
	}
	if len(args) == 0 || (args[0] != "run" && args[0] != "draft-pr") {
		return errors.New("usage: basecamp {serve|status|project|job|reviews|standing|run|publish|app-key|draft-pr|unattended|subscription|research} -help")
	}
	flags := flag.NewFlagSet("basecamp "+args[0], flag.ContinueOnError)
	var draft *draftOptions
	var repo, out string
	if args[0] == "draft-pr" {
		draft = &draftOptions{}
		addPublishFlags(flags, &draft.request)
		flags.StringVar(&draft.taskRecordPath, "task-record", "", "optional absolute path for the trusted task record JSON created before worker execution")
		flags.StringVar(&draft.publisher, "publisher", "", "absolute path to the reviewed Basecamp publisher")
		flags.StringVar(&draft.publisherDigest, "publisher-sha256", "", "reviewed SHA-256 of the publisher executable")
	} else {
		flags.StringVar(&repo, "repo", "", "local Git repository")
		flags.StringVar(&out, "out", "", "new patch file")
	}
	task := flags.String("task", "", "task text")
	agentName := flags.String("agent", "mock", "agent (mock, codex-synthetic, or codex-subscription preview)")
	codexBin := flags.String("codex-bin", "", "absolute path to the reviewed Codex native executable for subscription mode")
	modelFlag := flags.String("model", "", "approved subscription model identifier for codex-subscription mode (defaults to "+siwc.DefaultModel+")")
	included := flags.Bool("confirm-included-usage", false, "attest that the supervised ChatGPT trial has included allowance and automatic purchases are off")
	image := flags.String("image", "", "reviewed offline job image")
	digest := flags.String("image-sha256", "", "reviewed SHA-256 of the job image")
	timeout := flags.Duration("timeout", 0, "optional task duration limit applied after worker provisioning (unset by default)")
	maxInference := flags.Int("max-inference-requests", 0, "optional inference request limit for codex-subscription (unset by default)")
	if err := flags.Parse(args[1:]); err != nil {
		return err
	}
	if flags.NArg() != 0 || *image == "" || *digest == "" || *timeout < 0 || *maxInference < 0 {
		return errors.New("expected a job image, its reviewed digest, and non-negative optional limits")
	}
	if err := diskio.ValidateTask(*task); err != nil {
		return err
	}
	var selectedModel string
	if *agentName == "codex-subscription" {
		selectedModel = *modelFlag
		if selectedModel == "" {
			selectedModel = siwc.DefaultModel
		}
		if err := siwc.ValidateModelSlug(selectedModel); err != nil {
			return err
		}
		if !filepath.IsAbs(*codexBin) || !*included {
			return errors.New("codex-subscription requires -codex-bin, -confirm-included-usage, and a private stdin token pipe")
		}
	} else if *codexBin != "" || *included || *modelFlag != "" || *maxInference != 0 {
		return errors.New("subscription authentication and inference options require -agent codex-subscription")
	}
	if draft != nil {
		if err := draft.validate(ctx); err != nil {
			return err
		}
	} else {
		if repo == "" || out == "" {
			return errors.New("expected a local repository and a new output file (see basecamp run -help)")
		}
		if _, err := os.Lstat(out); err == nil {
			return errors.New("output file already exists")
		} else if !errors.Is(err, os.ErrNotExist) {
			return err
		}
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
	case "codex-subscription":
		if !localTokenInput(os.Stdin) {
			return errors.New("subscription requires the app-issued access token on a private stdin pipe or Unix socket")
		}
		agent, err = codex.NewSubscriptionWithOptions(*codexBin, selectedModel, os.Stdin, codex.SubscriptionOptions{
			Audit:       os.Stderr,
			MaxRequests: *maxInference,
		})
		if err != nil {
			return err
		}
	default:
		return errors.New("agent must be mock, codex-synthetic, or codex-subscription")
	}
	readCtx, cancelRead := context.WithTimeout(ctx, 60*time.Second)
	var source job.Source
	if draft != nil {
		source, err = gitinput.ReadCommit(readCtx, git, draft.request.Source, draft.request.Base)
	} else {
		source, err = gitinput.Read(readCtx, git, repo)
	}
	cancelRead()
	if err != nil {
		return err
	}
	var terminal *os.File
	if draft != nil {
		// Establish the immutable trusted task record before worker execution.
		if draft.taskRecordPath == "" {
			taskDir, err := os.MkdirTemp("", "basecamp-task-")
			if err != nil {
				return err
			}
			draft.taskRecordPath = filepath.Join(taskDir, "task.json")
			defer func() {
				if rec, loadErr := publish.LoadTaskRecord(draft.taskRecordPath); loadErr == nil && rec.PendingIntent != nil {
					fmt.Fprintf(os.Stderr, "Publishing was interrupted; reconcile using task record %q.\n", draft.taskRecordPath)
					return
				}
				_ = os.RemoveAll(taskDir)
			}()
		}
		if _, err := publish.CreateTaskRecord(draft.taskRecordPath, draft.assignment); err != nil {
			return err
		}
		terminal, err = os.OpenFile("/dev/tty", os.O_RDWR, 0)
		if err != nil {
			return errors.New("draft-pr requires an interactive approval terminal")
		}
		defer terminal.Close()
	}
	patch, err := job.RunWithOptions(ctx, tart.Provisioner{Tart: tartBin, Image: disk, SHA256: *digest}, agent,
		job.Request{Source: source, Task: *task}, job.Options{TaskTimeout: *timeout})
	if err != nil {
		return err
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if draft != nil {
		return draft.reviewAndPublish(ctx, terminal, patch)
	}
	if err := writePatch(out, patch); err != nil {
		return err
	}
	fmt.Printf("Worker destroyed. Unapplied patch written to %q.\n", out)
	return nil
}

func writePatch(path string, patch []byte) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	_, writeErr := f.Write(patch)
	if err := errors.Join(writeErr, f.Close()); err != nil {
		return errors.Join(err, os.Remove(path))
	}
	return nil
}

func localTokenInput(input *os.File) bool {
	info, err := input.Stat()
	if err != nil {
		return false
	}
	if info.Mode()&os.ModeNamedPipe != 0 {
		return true
	}
	if info.Mode()&os.ModeSocket == 0 {
		return false
	}
	// A parent process may supply stdin over a Unix socketpair on macOS and
	// close its end after writing, before Basecamp inspects stdin.
	address, err := syscall.Getsockname(int(input.Fd()))
	_, unix := address.(*syscall.SockaddrUnix)
	return err == nil && unix
}

func localExecutable(name string) (string, error) {
	path, err := exec.LookPath(name)
	if err != nil {
		return "", err
	}
	return filepath.Abs(path)
}
