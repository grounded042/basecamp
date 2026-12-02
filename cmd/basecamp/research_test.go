package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/grounded042/basecamp/internal/egress"
	"github.com/grounded042/basecamp/internal/job"
	"github.com/grounded042/basecamp/internal/research"
	"github.com/grounded042/basecamp/internal/tart"
)

func TestReadResearchPolicy(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "policy")
	policy := researchPolicy{
		Scope: "public-research", AllowedHosts: []string{"docs.example", "git.example"},
		Limits: egress.Limits{Connections: 2, Bytes: 1 << 20, BytesPerSec: 1 << 20},
		Plan: research.Plan{
			Documents: []string{"https://docs.example/guide"}, Repositories: []string{"https://git.example/public.git"},
		},
	}
	test := func(p researchPolicy, allowed bool) {
		t.Helper()
		data, err := json.Marshal(p)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, data, 0o600); err != nil {
			t.Fatal(err)
		}
		_, _, err = readResearchPolicy(path)
		if (err == nil) != allowed {
			t.Fatalf("unexpected policy outcome: %v", err)
		}
	}
	test(policy, true)
	for _, doc := range []string{
		"file:///private/input", "https://unapproved.example/guide", "https://docs.example:443/guide",
		"https://owner:fake@docs.example/guide", "https://docs.example/guide?token=fake", "https://docs.example/guide#fragment",
	} {
		p := policy
		p.Plan.Documents = []string{doc}
		test(p, false)
	}
	unsafe := policy
	unsafe.AllowedHosts = append(unsafe.AllowedHosts, "*.example")
	test(unsafe, false)
	unsafe = policy
	unsafe.Scope = "private-code"
	test(unsafe, false)
	unsafe = policy
	unsafe.Limits.Connections = 0
	test(unsafe, false)
	test(policy, true)
	link := filepath.Join(dir, "link")
	if err := os.Symlink(path, link); err != nil {
		t.Fatal(err)
	}
	if _, _, err := readResearchPolicy(link); err == nil {
		t.Fatal("accepted a symlink policy")
	}
	if err := os.Chmod(path, 0o644); err != nil {
		t.Fatal(err)
	}
	if _, _, err := readResearchPolicy(path); err == nil {
		t.Fatal("accepted an exposed policy")
	}
}

func TestLiveResearchTransport(t *testing.T) {
	image, digest, tartBin := os.Getenv("BASECAMP_RESEARCH_IMAGE"), os.Getenv("BASECAMP_RESEARCH_SHA256"), os.Getenv("BASECAMP_TART")
	if image == "" || digest == "" || tartBin == "" {
		t.Skip("set the reviewed research image, SHA-256, and Tart executable")
	}
	provisioner := tart.Provisioner{Tart: tartBin, Image: image, SHA256: digest}
	pl := research.Plan{Documents: []string{"https://research.invalid/guide"}, Repositories: []string{"https://research.invalid/repo.git"}}
	for _, name := range []string{"denied", "relay-loss"} {
		t.Run(name, func(t *testing.T) {
			scratch, err := os.MkdirTemp("/private/tmp", "bc-test-")
			if err != nil {
				t.Fatal(err)
			}
			t.Setenv("TMPDIR", scratch)
			t.Cleanup(func() { _ = os.Remove(scratch) })
			ctx, cancel := context.WithTimeout(context.Background(), 110*time.Second)
			defer cancel()
			var sawConnect atomic.Bool
			lost := errors.New("synthetic proxy loss")
			report, err := job.Run(ctx, provisioner, tart.Research{Plan: pl, Connections: 2, Tunnel: func(_ context.Context, conn net.Conn) error {
				_ = conn.SetDeadline(time.Now().Add(3 * time.Second))
				var prefix [len("CONNECT research.invalid:443 ")]byte
				if _, err := io.ReadFull(conn, prefix[:]); err != nil {
					return err
				}
				if string(prefix[:]) != "CONNECT research.invalid:443 " {
					return errors.New("unexpected worker proxy request")
				}
				sawConnect.Store(true)
				if name == "relay-loss" {
					return lost
				}
				if err := rejectOfflineOperation(scratch); err != nil {
					return err
				}
				_, err := io.WriteString(conn, "HTTP/1.1 407 Denied\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
				return err
			}}, job.Request{})
			if !sawConnect.Load() {
				t.Fatalf("worker did not reach the synthetic broker through vsock: %v", err)
			}
			if name == "relay-loss" && (!errors.Is(err, lost) || report != nil) {
				t.Fatalf("relay loss returned report=%t, error=%v", report != nil, err)
			}
			if name == "denied" && err != nil {
				t.Fatalf("denial or vsock isolation check failed: %v", err)
			}
			var result []research.Result
			if research.Read(bytes.NewReader(report), &result) == nil {
				t.Fatal("failed request returned a complete report")
			}
			if entries, err := os.ReadDir(scratch); err != nil || len(entries) != 0 {
				t.Fatalf("private worker state remains: %v %v", entries, err)
			}
		})
	}
}

func rejectOfflineOperation(scratch string) error {
	workers, err := filepath.Glob(filepath.Join(scratch, "basecamp-job-*"))
	if err != nil || len(workers) != 1 {
		return errors.New("could not identify the private Tart directory")
	}
	info, err := os.Stat(workers[0])
	if err != nil || info.Mode().Perm() != 0o700 {
		return errors.New("Tart control socket is outside a mode-0700 directory")
	}
	path := filepath.Join(workers[0], "tart", "vms", "basecamp-job", "control.sock")
	conn, err := net.DialTimeout("unix", path, time.Second)
	if err != nil {
		return err
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(3 * time.Second))
	if _, err := conn.Write([]byte{'W'}); err != nil {
		return err
	}
	// Tart waits for both sides of its streams to finish. Close the request
	// side so the guest's close can propagate to the reader.
	if err := conn.(*net.UnixConn).CloseWrite(); err != nil {
		return err
	}
	var reply [1]byte
	n, err := conn.Read(reply[:])
	if n != 0 || !errors.Is(err, io.EOF) && !errors.Is(err, syscall.ECONNRESET) {
		return fmt.Errorf("research vsock rejection returned %d bytes and error %v", n, err)
	}
	return nil
}

func TestCheckResearchReport(t *testing.T) {
	plan := research.Plan{Documents: []string{"doc"}, Repositories: []string{"repo"}}
	results := []research.Result{
		{Kind: "document", Bytes: 180, SHA256: strings.Repeat("a", 64)},
		{Kind: "repository", Commit: strings.Repeat("a", 40)},
	}
	if err := checkResearchReport(plan, results); err != nil {
		t.Fatal(err)
	}
	if err := checkResearchReport(plan, results[:1]); err == nil {
		t.Fatal("accepted an incomplete worker report")
	}
	results[1].Commit = "arbitrary worker text"
	if err := checkResearchReport(plan, results); err == nil {
		t.Fatal("accepted untrusted worker text as a commit")
	}
}
