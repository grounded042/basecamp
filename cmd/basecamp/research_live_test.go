package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/grounded042/basecamp/internal/egress"
	"github.com/grounded042/basecamp/internal/research"
)

func TestLivePublicResearch(t *testing.T) {
	image, digest := os.Getenv("BASECAMP_RESEARCH_IMAGE"), os.Getenv("BASECAMP_RESEARCH_SHA256")
	tartBin, cli, proxy := os.Getenv("BASECAMP_TART"), os.Getenv("BASECAMP_RESEARCH_CLI"), os.Getenv("BASECAMP_SMOKESCREEN")
	if image == "" || digest == "" || tartBin == "" || cli == "" || proxy == "" {
		t.Skip("set the reviewed research image, digest, Tart, Basecamp and Nix Smokescreen executables")
	}
	plan := research.Plan{
		Documents: []string{"https://go.dev/", "https://go.dev/doc/modules/managing-dependencies"},
		Repositories: []string{
			"https://github.com/octocat/Hello-World.git", "https://github.com/octocat/Spoon-Knife.git",
		},
	}
	for _, name := range []string{"budget", "broker-loss", "success"} {
		t.Run(name, func(t *testing.T) {
			scratch, err := os.MkdirTemp("/private/tmp", "bc-live-")
			if err != nil {
				t.Fatal(err)
			}
			defer func() {
				if t.Failed() {
					t.Logf("private trial logs in %s", scratch)
					return
				}
				if err := os.RemoveAll(scratch); err != nil {
					t.Error(err)
				}
			}()
			limits := egress.Limits{Connections: 2, Bytes: 4 << 20, BytesPerSec: 32 << 10}
			if name == "budget" {
				limits.Bytes = 1024
			}
			if name == "broker-loss" {
				limits.BytesPerSec = 1024
			}
			policy := researchPolicy{Scope: "public-research", AllowedHosts: []string{"github.com", "go.dev"}, Limits: limits, Plan: plan}
			policyJSON, err := json.Marshal(policy)
			if err != nil {
				t.Fatal(err)
			}
			policyPath, auditPath := filepath.Join(scratch, "policy.json"), filepath.Join(scratch, "audit.jsonl")
			if err := os.WriteFile(policyPath, policyJSON, 0o600); err != nil {
				t.Fatal(err)
			}
			ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute+50*time.Second)
			defer cancel()
			cmd := exec.CommandContext(ctx, cli, "research", "-policy", policyPath, "-audit", auditPath, "-image", image,
				"-image-sha256", digest, "-smokescreen", proxy, "-timeout", "3m")
			cmd.Env = []string{"PATH=" + filepath.Dir(tartBin) + ":/usr/bin:/bin", "TMPDIR=" + scratch, "HOME=" + scratch}
			var stdout, stderr bytes.Buffer
			cmd.Stdout, cmd.Stderr = &stdout, &stderr
			if err := cmd.Start(); err != nil {
				t.Fatal(err)
			}
			var stopErr error
			if name == "broker-loss" {
				stopErr = stopResearchBroker(ctx, cmd.Process.Pid, auditPath)
				if stopErr != nil {
					_ = cmd.Process.Signal(syscall.SIGTERM)
				}
			}
			jobErr := cmd.Wait()
			events, err := readResearchAudit(auditPath, false)
			if err != nil {
				t.Fatal(err)
			}
			if info, err := os.Stat(auditPath); err != nil || info.Mode().Perm() != 0o600 {
				t.Fatal("research audit is missing or not private")
			}
			if dirs, err := filepath.Glob(filepath.Join(scratch, "basecamp-job-*")); err != nil || len(dirs) != 0 {
				t.Fatal("disposable Tart inventory remains")
			}
			if events.brokerDir == "" {
				t.Fatal("broker startup is missing from the audit")
			}
			if _, err := os.Stat(events.brokerDir); !errors.Is(err, os.ErrNotExist) {
				t.Fatal("private broker directory remains")
			}
			if stopErr != nil {
				t.Fatalf("broker loss could not be induced: %v", stopErr)
			}
			if name != "success" {
				if jobErr == nil || stdout.Len() != 0 || !events.failed || !events.finished.IsZero() {
					t.Fatal("fault did not suppress the result and record failure")
				}
				want := egress.ErrBudget.Error()
				if name == "broker-loss" {
					want = "Smokescreen exited during research"
				} else if !events.budget || events.charged > limits.Bytes {
					t.Fatal("audit did not record exhaustion of the configured budget")
				}
				if !strings.Contains(stderr.String(), want) || !events.allowed["go.dev.:443"] {
					t.Fatalf("expected %s after a permitted CONNECT: %v (%s)", want, jobErr, stderr.String())
				}
				return
			}
			if jobErr != nil {
				t.Fatalf("public research failed: %v (%s)", jobErr, stderr.String())
			}
			var report []research.Result
			if err := json.Unmarshal(stdout.Bytes(), &report); err != nil || checkResearchReport(plan, report) != nil {
				t.Fatal("public worker returned an invalid report")
			}
			var documentBytes int64
			for _, entry := range report[:len(plan.Documents)] {
				documentBytes += entry.Bytes
			}
			elapsed := events.finished.Sub(events.firstTunnel)
			if events.failed || events.firstTunnel.IsZero() || events.finished.IsZero() || events.charged < documentBytes ||
				events.charged > limits.Bytes || elapsed < time.Duration(events.charged)*time.Second/time.Duration(limits.BytesPerSec) ||
				len(events.allowed) != 2 || !events.allowed["go.dev.:443"] || !events.allowed["github.com.:443"] {
				t.Fatal("audit did not match the destinations, byte and rate limits, or outcome")
			}
			t.Logf("public research report %s", bytes.TrimSpace(stdout.Bytes()))
			t.Logf("audit recorded %d bytes against a %d-byte budget at %d bytes/s", events.charged, limits.Bytes, limits.BytesPerSec)
		})
	}
}

func stopResearchBroker(ctx context.Context, parent int, auditPath string) error {
	ready, cancel := context.WithTimeout(ctx, 2*time.Minute+30*time.Second)
	defer cancel()
	ticker := time.NewTicker(50 * time.Millisecond)
	defer ticker.Stop()
	for {
		events, err := readResearchAudit(auditPath, true)
		if err == nil && events.allowed["go.dev.:443"] {
			data, err := exec.CommandContext(ready, "/usr/bin/pgrep", "-P", strconv.Itoa(parent), "-x", "smokescreen").Output()
			pid, parseErr := strconv.Atoi(strings.TrimSpace(string(data)))
			if err != nil || parseErr != nil || pid <= 1 {
				return errors.New("cannot identify exactly one Smokescreen child of the test job")
			}
			return syscall.Kill(pid, syscall.SIGKILL)
		}
		select {
		case <-ready.Done():
			return ready.Err()
		case <-ticker.C:
		}
	}
}

type researchAudit struct {
	allowed               map[string]bool
	brokerDir             string
	charged               int64
	firstTunnel, finished time.Time
	failed, budget        bool
}

func readResearchAudit(path string, running bool) (researchAudit, error) {
	audit := researchAudit{allowed: make(map[string]bool)}
	f, err := os.Open(path)
	if err != nil {
		return audit, err
	}
	defer f.Close()
	scanner := bufio.NewScanner(f)
	for scanner.Scan() {
		var event struct {
			Message string    `json:"msg"`
			Target  string    `json:"requested_host"`
			Allowed bool      `json:"allow"`
			Time    time.Time `json:"time"`
			Charged int64     `json:"charged_bytes"`
		}
		if err := json.Unmarshal(scanner.Bytes(), &event); err != nil {
			if running {
				continue // The loss test also reads while the process is still writing.
			}
			return audit, err
		}
		switch event.Message {
		case "CONNECT admitted for address check":
			if audit.firstTunnel.IsZero() {
				audit.firstTunnel = event.Time
			}
		case "CANONICAL-PROXY-DECISION":
			if event.Allowed {
				audit.allowed[event.Target] = true
			}
		case "traffic budget exhausted":
			audit.budget = true
		case "public research failed":
			audit.failed, audit.charged = true, event.Charged
		case "public research completed":
			audit.finished, audit.charged = event.Time, event.Charged
		default:
			if config, ok := strings.CutPrefix(event.Message, "Loading egress ACL from /private/tmp/bc-proxy-"); ok && strings.HasSuffix(config, "/proxy.yaml") {
				audit.brokerDir = filepath.Dir("/private/tmp/bc-proxy-" + config)
			}
		}
	}
	return audit, scanner.Err()
}
