// basecamp-research runs the public-only retrieval job in a disposable VM.
package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/grounded042/basecamp/internal/research"
	"github.com/grounded042/basecamp/internal/vsock"
)

func main() {
	if len(os.Args) != 3 || os.Geteuid() == 0 {
		os.Exit(1)
	}
	if err := run(os.Args[1], os.Args[2]); err != nil {
		fmt.Fprintln(os.Stderr, "research worker:", err)
		os.Exit(1)
	}
}

func run(curl, git string) error {
	ifaces, err := os.ReadDir("/sys/class/net")
	if err != nil || len(ifaces) != 1 || ifaces[0].Name() != "lo" {
		return errors.New("research worker requires loopback only")
	}
	if _, err := os.Stat("/sys/bus/virtio/drivers/virtio_net"); !errors.Is(err, os.ErrNotExist) {
		return errors.New("research worker network driver must be disabled")
	}
	if err := checkDirectPaths(); err != nil {
		return err
	}
	f, err := os.Open("/dev/vdb")
	if err != nil {
		return err
	}
	var plan research.Plan
	err = research.Read(f, &plan)
	f.Close()
	if err != nil {
		return err
	}
	hostnames := make(map[string]bool)
	for _, raw := range append(append([]string{}, plan.Documents...), plan.Repositories...) {
		if u, err := url.Parse(raw); err == nil {
			hostnames[u.Host] = true
		}
	}
	if err := plan.Validate(hostnames); err != nil {
		return err
	}
	loopback, err := net.Listen("tcp4", research.ProxyAddr)
	if err != nil {
		return err
	}
	defer loopback.Close()
	control, err := vsock.Listen()
	if err != nil {
		return err
	}
	defer control.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 150*time.Second)
	defer cancel()
	go func() {
		if err := serve(ctx, control, loopback); err != nil {
			cancel()
		}
	}()
	scratch, err := os.MkdirTemp("/var/lib/basecamp-job", "public-")
	if err != nil {
		return err
	}
	cmd := func(binary string, args ...string) *exec.Cmd {
		c := exec.CommandContext(ctx, binary, args...)
		c.Dir = scratch
		c.Env = []string{"HOME=" + scratch, "PATH=/run/current-system/sw/bin:/usr/bin:/bin", "LC_ALL=C", "HTTPS_PROXY=http://" + research.ProxyAddr,
			"GIT_CONFIG_NOSYSTEM=1", "GIT_CONFIG_GLOBAL=/dev/null", "GIT_TERMINAL_PROMPT=0", "GIT_ALLOW_PROTOCOL=https"}
		return c
	}
	var results []research.Result
	for i, doc := range plan.Documents {
		name := fmt.Sprintf("document-%d", i)
		status, err := cmd(curl, "-q", "--fail", "--silent", "--connect-timeout", "10", "--max-time", "30", "--max-filesize", "1048576",
			"--proto", "=https", "--write-out", "%{response_code}", "--output", name, "--", doc).Output()
		if err != nil {
			return fmt.Errorf("retrieve document %d: %w", i+1, err)
		}
		if string(status) != "200" {
			return fmt.Errorf("document %d did not return HTTP 200", i+1)
		}
		file, err := os.Open(filepath.Join(scratch, name))
		if err != nil {
			return err
		}
		digest := sha256.New()
		n, err := io.Copy(digest, io.LimitReader(file, (1<<20)+1))
		file.Close()
		if err != nil || n == 0 || n > 1<<20 {
			return errors.New("invalid downloaded document size")
		}
		results = append(results, research.Result{Kind: "document", SHA256: hex.EncodeToString(digest.Sum(nil)), Bytes: n})
	}
	for i, repo := range plan.Repositories {
		name := fmt.Sprintf("repo-%d.git", i)
		if err := cmd(git, "-c", "http.followRedirects=false", "-c", "credential.helper=", "clone", "--bare", "--depth=1", "--no-tags", "--", repo, name).Run(); err != nil {
			return fmt.Errorf("clone repository %d: %w", i+1, err)
		}
		out, err := cmd(git, "--git-dir="+name, "rev-parse", "--verify", "HEAD^{commit}").Output()
		if err != nil {
			return fmt.Errorf("verify repository %d: %w", i+1, err)
		}
		results = append(results, research.Result{Kind: "repository", Commit: strings.TrimSpace(string(out))})
	}
	result, err := os.OpenFile("/dev/vdc", os.O_WRONLY, 0)
	if err != nil {
		return err
	}
	defer result.Close()
	if err := research.Write(result, results); err != nil {
		return err
	}
	return result.Sync()
}

func checkDirectPaths() error {
	// Attempt direct TCP sockets before starting the loopback relay. A timeout
	// or a connection refused by a server is insufficient isolation evidence.
	for _, address := range []string{"1.1.1.1:443", "[2606:4700:4700::1111]:443", "100.100.100.100:443"} {
		conn, err := (&net.Dialer{Timeout: 2 * time.Second}).Dial("tcp", address)
		if err == nil {
			conn.Close()
			return errors.New("research worker reached a direct network destination")
		}
		if !errors.Is(err, syscall.ENETUNREACH) && !errors.Is(err, syscall.EAFNOSUPPORT) &&
			!errors.Is(err, syscall.EPERM) && !errors.Is(err, syscall.EACCES) {
			return fmt.Errorf("direct network probe inconclusive: %w", err)
		}
	}
	return nil
}

func serve(ctx context.Context, listener *os.File, local net.Listener) error {
	for {
		host, err := vsock.AcceptHost(listener)
		if errors.Is(err, vsock.ErrNonHost) {
			continue
		}
		if err != nil {
			return err
		}
		go func() {
			defer host.Close()
			defer context.AfterFunc(ctx, func() { host.Close() })()
			_ = host.SetReadDeadline(time.Now().Add(time.Second))
			var operation [1]byte
			if _, err := io.ReadFull(host, operation[:]); err != nil || operation[0] != research.ProxyOp {
				return
			}
			_ = host.SetReadDeadline(time.Time{})
			client, err := local.Accept()
			if err != nil {
				return
			}
			defer client.Close()
			if _, err := host.Write([]byte{research.Paired}); err != nil {
				return
			}
			done := make(chan struct{})
			go func() {
				_, _ = io.Copy(host, client)
				// vsock does not expose a CloseWrite through os.File. A client
				// that closes its stream releases the host pairing.
				host.Close()
				close(done)
			}()
			_, _ = io.Copy(client, host)
			client.Close()
			<-done
		}()
	}
}
