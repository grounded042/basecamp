package main

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/grounded042/basecamp/internal/egress"
	"github.com/grounded042/basecamp/internal/job"
	"github.com/grounded042/basecamp/internal/research"
	"github.com/grounded042/basecamp/internal/tart"
)

type researchPolicy struct {
	Scope         string        `json:"scope"`
	AllowedHosts  []string      `json:"allowed_hosts"`
	PrivateRoutes []string      `json:"private_routes"`
	Limits        egress.Limits `json:"limits"`
	Plan          research.Plan `json:"plan"`
}

func runResearch(ctx context.Context, args []string) error {
	flags := flag.NewFlagSet("basecamp research", flag.ContinueOnError)
	path := flags.String("policy", "", "owner-private public research policy")
	auditPath := flags.String("audit", "", "new private audit log path")
	image := flags.String("image", "", "reviewed research image")
	digest := flags.String("image-sha256", "", "reviewed research image SHA-256")
	executable := flags.String("smokescreen", "", "absolute path to the pinned Nix Smokescreen executable")
	timeout := flags.Duration("timeout", 2*time.Minute, "maximum job duration (at most 3m)")
	if err := flags.Parse(args); err != nil {
		return err
	}
	if flags.NArg() != 0 || !filepath.IsAbs(*path) || !filepath.IsAbs(*auditPath) || !filepath.IsAbs(*image) ||
		!filepath.IsAbs(*executable) || *timeout <= 0 || *timeout > 3*time.Minute || !hexDigest(*digest, 64) {
		return errors.New("research requires absolute policy, audit, image and Smokescreen paths, the reviewed image digest, and a bounded timeout")
	}
	policy, hosts, err := readResearchPolicy(*path)
	if err != nil {
		return err
	}
	tartBin, err := localExecutable("tart")
	if err != nil {
		return err
	}
	storeBinary, err := filepath.EvalSymlinks(*executable)
	if err != nil || !strings.HasPrefix(storeBinary, "/nix/store/") || filepath.Base(storeBinary) != "smokescreen" {
		return errors.New("research requires the pinned Smokescreen binary from the Nix store")
	}
	audit, err := os.OpenFile(*auditPath, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	defer audit.Close()
	log := slog.New(slog.NewJSONHandler(audit, nil))
	dir, err := os.MkdirTemp("/private/tmp", "bc-proxy-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(dir)
	ctx, stop := context.WithTimeout(ctx, *timeout)
	defer stop()
	log.Info("public research started", "timeout", timeout.String(), "byte_limit", policy.Limits.Bytes,
		"bytes_per_second", policy.Limits.BytesPerSec, "connections", policy.Limits.Connections)
	broker, err := egress.Start(ctx, storeBinary, dir, hosts, policy.PrivateRoutes, policy.Limits, audit)
	if err != nil {
		log.Error("broker startup failed")
		return err
	}
	defer broker.Close()
	jobCtx, cancel := context.WithCancelCause(ctx)
	defer cancel(nil)
	go func() {
		select {
		case <-broker.Done:
			cancel(errors.New("Smokescreen exited during research"))
		case <-jobCtx.Done():
		}
	}()
	gate := &egress.Gate{Hostnames: hosts, Limits: policy.Limits, Socket: broker.Socket, Audit: log}
	results, err := job.Run(jobCtx, tart.Provisioner{Tart: tartBin, Image: *image, SHA256: *digest},
		tart.Research{Plan: policy.Plan, Connections: policy.Limits.Connections, Tunnel: gate.Serve}, job.Request{})
	select {
	case <-broker.Done:
		err = errors.Join(err, errors.New("Smokescreen exited during research"))
	default:
	}
	var report []research.Result
	err = errors.Join(err, context.Cause(jobCtx))
	if err == nil {
		err = research.Read(bytes.NewReader(results), &report)
		if err == nil {
			err = checkResearchReport(policy.Plan, report)
		}
	}
	if err != nil {
		log.Error("public research failed", "charged_bytes", gate.Bytes())
		return errors.Join(err, audit.Sync())
	}
	log.Info("public research completed", "charged_bytes", gate.Bytes(), "documents", len(policy.Plan.Documents),
		"repositories", len(policy.Plan.Repositories))
	if err := audit.Sync(); err != nil {
		return err
	}
	return json.NewEncoder(os.Stdout).Encode(report)
}

func readResearchPolicy(path string) (researchPolicy, map[string]bool, error) {
	var policy researchPolicy
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return policy, nil, err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return policy, nil, err
	}
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok || int(st.Uid) != os.Geteuid() || !info.Mode().IsRegular() || info.Mode().Perm() != 0o600 || info.Size() > 16<<10 {
		return policy, nil, errors.New("research policy must be an owner-owned mode-0600 regular file of at most 16 KiB")
	}
	decoder := json.NewDecoder(io.LimitReader(f, (16<<10)+1))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&policy); err != nil || decoder.Decode(new(json.RawMessage)) != io.EOF {
		return policy, nil, errors.New("invalid research policy")
	}
	if policy.Scope != "public-research" || !policy.Limits.Valid() || len(policy.AllowedHosts) == 0 ||
		len(policy.AllowedHosts) > 16 || len(policy.PrivateRoutes) > 32 {
		return policy, nil, errors.New("research policy requires public-research scope and finite egress limits")
	}
	hosts := make(map[string]bool)
	for _, host := range policy.AllowedHosts {
		if !research.Host(host) || hosts[host] {
			return policy, nil, errors.New("research requires distinct exact destination hostnames")
		}
		hosts[host] = true
	}
	return policy, hosts, policy.Plan.Validate(hosts)
}

func checkResearchReport(plan research.Plan, report []research.Result) error {
	if len(report) != len(plan.Documents)+len(plan.Repositories) {
		return errors.New("incomplete research report")
	}
	for i, entry := range report {
		if i < len(plan.Documents) && entry.Kind == "document" && entry.Commit == "" && hexDigest(entry.SHA256, 64) && entry.Bytes > 0 && entry.Bytes <= 1<<20 {
			continue
		}
		if i >= len(plan.Documents) && entry.Kind == "repository" && entry.SHA256 == "" && entry.Bytes == 0 &&
			(hexDigest(entry.Commit, 40) || hexDigest(entry.Commit, 64)) {
			continue
		}
		return fmt.Errorf("invalid research report entry %d", i+1)
	}
	return nil
}

func hexDigest(s string, n int) bool {
	_, err := hex.DecodeString(s)
	return len(s) == n && err == nil && s == strings.ToLower(s)
}
