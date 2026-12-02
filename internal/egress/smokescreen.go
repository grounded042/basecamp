package egress

import (
	"bufio"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"time"

	"github.com/grounded042/basecamp/internal/research"
)

const executableSHA256 = "75e99993e084f91c2011dc09a38217226dbd8ff8c3b6b7931639cc972da1e6a9"

var nonPublic = []string{
	"0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16", "172.16.0.0/12",
	"192.0.0.0/24", "192.0.2.0/24", "192.88.99.0/24", "192.168.0.0/16", "198.18.0.0/15",
	"198.51.100.0/24", "203.0.113.0/24", "224.0.0.0/4", "240.0.0.0/4", "::/0",
}

type Broker struct {
	Socket string
	Done   <-chan struct{}
	stop   context.CancelFunc
}

func (b *Broker) Close() { b.stop(); <-b.Done }

func Start(ctx context.Context, executable, dir string, hosts map[string]bool, denied []string, limits Limits, audit *os.File) (*Broker, error) {
	return start(ctx, executable, dir, hosts, denied, limits, audit, "")
}

func start(ctx context.Context, executable, dir string, hosts map[string]bool, denied []string, limits Limits, audit *os.File, resolver string) (*Broker, error) {
	if runtime.GOOS != "darwin" || runtime.GOARCH != "arm64" || !filepath.IsAbs(executable) || !limits.Valid() || len(hosts) == 0 {
		return nil, errors.New("Smokescreen requires the reviewed Apple Silicon executable and a bounded policy")
	}
	for host, allowed := range hosts {
		if !allowed || !research.Host(host) || host == "basecamp-denied.invalid" {
			return nil, errors.New("invalid research egress hostname")
		}
	}
	file, err := os.Open(executable)
	if err != nil {
		return nil, err
	}
	digest := sha256.New()
	_, readErr := io.Copy(digest, io.LimitReader(file, 32<<20))
	if errors.Join(readErr, file.Close()) != nil || hex.EncodeToString(digest.Sum(nil)) != executableSHA256 {
		return nil, errors.New("Smokescreen executable differs from the pinned ARM64 release")
	}

	aclPath := filepath.Join(dir, "proxy.yaml")
	if err := os.WriteFile(aclPath, []byte(acl(hosts)), 0o600); err != nil {
		return nil, err
	}
	configPath := filepath.Join(dir, "smokescreen.yaml")
	// The inherited private socket identifies this one job. The default ACL
	// remains enforcing for every request on it.
	if err := os.WriteFile(configPath, []byte("allow_missing_role: true\n"), 0o600); err != nil {
		return nil, err
	}
	proxy, err := unixListen(filepath.Join(dir, "proxy.sock"))
	if err != nil {
		return nil, err
	}
	defer proxy.Close()
	proxy.SetUnlinkOnClose(false)
	fd, err := proxy.File()
	if err != nil {
		return nil, err
	}
	defer fd.Close()
	ack, err := unixListen(filepath.Join(dir, "ack.sock"))
	if err != nil {
		return nil, err
	}
	defer ack.Close()

	args := []string{"--config-file", configPath, "--egress-acl-file", aclPath, "--timeout", "5s", "--max-concurrent-connect-tunnels", strconv.Itoa(limits.Connections),
		"--max-concurrent-requests", strconv.Itoa(limits.Connections), "--max-request-rate", "12"}
	for _, prefix := range nonPublic {
		args = append(args, "--deny-range", prefix)
	}
	for _, prefix := range denied {
		p, err := netip.ParsePrefix(prefix)
		if err != nil || p != p.Masked() {
			return nil, errors.New("private_routes must contain canonical CIDRs")
		}
		args = append(args, "--deny-range", p.String())
	}
	// Smokescreen also snapshots its own addresses. Fail here if the host
	// cannot enumerate those addresses for the explicit rules.
	addrs, err := net.InterfaceAddrs()
	if err != nil || len(addrs) == 0 {
		return nil, errors.New("cannot establish proxy host interface addresses")
	}
	for _, addr := range addrs {
		if ip, _, err := net.ParseCIDR(addr.String()); err == nil && ip.To4() != nil {
			args = append(args, "--deny-address", ip.String())
		}
	}
	if resolver != "" {
		args = append(args, "--resolver-address", resolver)
	}
	policy := sandbox(executable, dir, resolver)
	procCtx, stop := context.WithCancel(ctx)
	cmd := exec.CommandContext(procCtx, "/usr/bin/sandbox-exec", append([]string{"-p", policy, executable}, args...)...)
	cmd.Dir = dir
	cmd.Env = []string{"HOME=" + dir, "TMPDIR=" + dir, "GODEBUG=netdns=go",
		"EINHORN_MASTER_PID=" + strconv.Itoa(os.Getpid()), "EINHORN_FD_COUNT=1", "EINHORN_FD_0=3", "EINHORN_SOCK_PATH=" + ack.Addr().String()}
	cmd.ExtraFiles = []*os.File{fd}
	// Structured decisions go to stderr. The CLI emits a plain-text
	// metrics-disabled notice on stdout, separate from the job audit.
	cmd.Stderr = audit
	if err := cmd.Start(); err != nil {
		stop()
		return nil, err
	}
	done := make(chan struct{})
	b := &Broker{Socket: proxy.Addr().String(), Done: done, stop: stop}
	go func() {
		_ = cmd.Wait()
		close(done)
	}()
	if err := b.ready(ctx, ack); err != nil {
		b.Close()
		return nil, err
	}
	return b, nil
}

func unixListen(path string) (*net.UnixListener, error) {
	return net.ListenUnix("unix", &net.UnixAddr{Name: path, Net: "unix"})
}

func (b *Broker) ready(ctx context.Context, ack *net.UnixListener) error {
	until := time.Now().Add(5 * time.Second)
	_ = ack.SetDeadline(until)
	stop := context.AfterFunc(ctx, func() { ack.Close() })
	defer stop()
	stopWait := make(chan struct{})
	defer close(stopWait)
	go func() {
		select {
		case <-b.Done:
			ack.Close()
		case <-stopWait:
		}
	}()
	conn, err := ack.AcceptUnix()
	if err != nil {
		return errors.New("Smokescreen did not acknowledge its private listener")
	}
	_ = conn.SetReadDeadline(until)
	line, err := bufio.NewReaderSize(io.LimitReader(conn, 512), 512).ReadString('\n')
	conn.Close()
	if err != nil || !strings.HasPrefix(line, "command: worker:ack%0Apid: ") {
		return errors.New("invalid Smokescreen listener acknowledgement")
	}
	probe, err := (&net.Dialer{Deadline: until}).DialContext(ctx, "unix", b.Socket)
	if err != nil {
		return errors.New("Smokescreen private listener is unavailable")
	}
	defer probe.Close()
	_ = probe.SetDeadline(until)
	if _, err := io.WriteString(probe, "CONNECT basecamp-denied.invalid:443 HTTP/1.1\r\nHost: basecamp-denied.invalid:443\r\n\r\n"); err != nil {
		return err
	}
	reply, err := http.ReadResponse(bufio.NewReader(io.LimitReader(probe, 4096)), nil)
	if err != nil || reply.StatusCode != http.StatusProxyAuthRequired {
		return errors.New("Smokescreen failed its default-deny startup check")
	}
	return nil
}

func sandbox(binary, dir, resolver string) string {
	q := strconv.Quote
	if resolver == "" {
		resolver = "*:53"
	} else {
		resolver = strings.Replace(resolver, "127.0.0.1:", "localhost:", 1)
	}
	return fmt.Sprintf(`(version 1)(allow default)
(deny file-read*)(deny file-write*)(deny process-exec)(deny network*)(deny mach-lookup)(deny mach-register)
(allow file-read* (literal %s) (subpath %s) (subpath "/System/Library") (subpath "/usr/lib")
 (subpath "/System/Cryptexes/OS/System/Library/dyld") (subpath "/System/Volumes/Preboot/Cryptexes/OS/System/Library/dyld")
 (literal "/") (literal "/dev/null") (literal "/dev/urandom") (literal "/etc")
 (literal "/private/etc/resolv.conf") (literal "/private/var/run/resolv.conf")
 (literal "/private/etc/services") (literal "/private/etc/hosts"))
(allow file-write* (literal "/dev/null"))
(allow file-read-metadata (literal "/nix") (literal "/nix/store") (literal %s) (literal "/private") (literal "/private/tmp"))
(allow process-exec (literal %s))
(allow network-outbound (remote unix-socket (literal %s)) (remote ip "*:443") (remote ip %s))`,
		q(binary), q(dir), q(filepath.Dir(filepath.Dir(binary))), q(binary), q(filepath.Join(dir, "ack.sock")), q(resolver))
}
