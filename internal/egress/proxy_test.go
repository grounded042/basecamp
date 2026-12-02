package egress

import (
	"bufio"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

var testLimits = Limits{Connections: 2, Bytes: 1 << 20, BytesPerSec: 1 << 20}

func TestCONNECTAdmission(t *testing.T) {
	path := filepath.Join(t.TempDir(), "proxy.sock")
	// Darwin limits absolute Unix paths, including go test's temporary prefix.
	if len(path) >= 104 {
		path = filepath.Join(shortDir(t), "proxy.sock")
	}
	listener, err := unixListen(path)
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	forwarded := make(chan string, 1)
	go func() {
		conn, err := listener.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		reader := bufio.NewReader(conn)
		var request strings.Builder
		for {
			line, err := reader.ReadString('\n')
			if err != nil || line == "\r\n" {
				break
			}
			request.WriteString(line)
		}
		forwarded <- request.String()
		_, _ = io.WriteString(conn, "HTTP/1.1 200 Connection Established\r\n\r\n")
	}()
	g := Gate{Hostnames: map[string]bool{"approved.test": true}, Socket: path, Limits: testLimits, Audit: slog.New(slog.DiscardHandler)}
	for _, input := range []string{
		"GET https://approved.test/ HTTP/1.1\r\nHost: approved.test\r\n\r\n",
		"CONNECT unknown.test:443 HTTP/1.1\r\nHost: unknown.test:443\r\n\r\n",
		"CONNECT approved.test:80 HTTP/1.1\r\nHost: approved.test:80\r\n\r\n",
		"CONNECT [::1]:443 HTTP/1.1\r\nHost: [::1]:443\r\n\r\n",
		"CONNECT 127.0.0.1:443 HTTP/1.1\r\nHost: 127.0.0.1:443\r\n\r\n",
		"CONNECT approved.test:443 HTTP/1.1\r\nHost: approved.test:443\r\nContent-Length: 1\r\n\r\n",
	} {
		status, err := exchange(t, &g, input)
		if status != 407 || err != nil {
			t.Fatalf("forbidden request returned %d %v", status, err)
		}
	}
	select {
	case <-forwarded:
		t.Fatal("rejected request reached the broker")
	default:
	}
	status, err := exchange(t, &g, "CONNECT approved.test:443 HTTP/1.1\r\nHost: approved.test:443\r\nProxy-Authorization: synthetic-secret\r\nX-Upstream-Https-Proxy: unrelated.test:443\r\n\r\n")
	if status != 200 || err != nil || <-forwarded != "CONNECT approved.test.:443 HTTP/1.1\r\nHost: approved.test.:443\r\n" || g.Bytes() == 0 {
		t.Fatalf("canonical request failed: status=%d error=%v bytes=%d", status, err, g.Bytes())
	}
	listener.Close()
	status, err = exchange(t, &g, connect("approved.test"))
	if status != 0 || err == nil {
		t.Fatal("lost broker did not close the admitted connection")
	}
}

func TestAggregateTrafficLimits(t *testing.T) {
	g := Gate{Limits: Limits{Bytes: 4096, BytesPerSec: 1024}}
	ctx, cancel := context.WithTimeout(context.Background(), 25*time.Millisecond)
	defer cancel()
	if err := g.charge(ctx, 1024); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("rate limit was bypassed: %v", err)
	}
	var exhausted atomic.Int32
	var workers sync.WaitGroup
	for range 4 {
		workers.Go(func() {
			if errors.Is(g.charge(ctx, 1024), ErrBudget) {
				exhausted.Add(1)
			}
		})
	}
	workers.Wait()
	if g.Bytes() != 4096 || exhausted.Load() != 1 {
		t.Fatal("parallel streams did not share one traffic limit")
	}
}

func TestPinnedSmokescreen(t *testing.T) {
	bin := os.Getenv("BASECAMP_SMOKESCREEN")
	if bin == "" {
		t.Skip("set BASECAMP_SMOKESCREEN to the pinned Nix executable")
	}
	dir := shortDir(t)
	audit, err := os.Create(filepath.Join(dir, "audit"))
	if err != nil {
		t.Fatal(err)
	}
	defer audit.Close()
	resolver, setAddress, lookups := fixtureDNS(t)
	hosts := map[string]bool{"rebind.test": true}
	ctx, stop := context.WithTimeout(context.Background(), 30*time.Second)
	defer stop()
	broker, err := start(ctx, bin, dir, hosts, []string{"11.0.0.0/8"}, testLimits, audit, resolver)
	if err != nil {
		t.Fatalf("%v (%s)", err, decision(audit.Name()))
	}
	defer broker.Close()
	g := Gate{Hostnames: hosts, Socket: broker.Socket, Limits: testLimits, Audit: slog.New(slog.DiscardHandler)}
	if status, err := exchange(t, &g, connect("unapproved.test")); status != 407 || err != nil || lookups.Load() != 0 {
		t.Fatalf("unapproved name should be rejected without DNS: %d %v (%d lookups)", status, err, lookups.Load())
	}
	if raw := os.Getenv("BASECAMP_PUBLIC_CANARY_IP"); raw != "" {
		ip := netip.MustParseAddr(raw)
		conn, err := (&net.Dialer{Timeout: 5 * time.Second}).DialContext(ctx, "tcp4", net.JoinHostPort(raw, "443"))
		if err != nil {
			t.Fatalf("positive public canary is unreachable outside the proxy: %v", err)
		}
		conn.Close()
		setAddress(ip)
		if status, err := exchange(t, &g, connect("rebind.test")); status != 200 || err != nil {
			t.Fatalf("public canary: status=%d error=%v (%s)", status, err, decision(audit.Name()))
		}
	} else {
		t.Log("public-to-private rebinding positive control requires BASECAMP_PUBLIC_CANARY_IP")
	}
	for _, target := range []string{"127.0.0.1", "10.12.0.5", "100.100.100.100", "169.254.169.254", "11.1.1.1", "::1", "fd7a:115c:a1e0::1", "2606:4700:4700::1111"} {
		setAddress(netip.MustParseAddr(target))
		count := lookups.Load()
		if status, err := exchange(t, &g, connect("rebind.test")); status != 407 || err != nil || lookups.Load() == count {
			t.Fatalf("proxy failed address-denial fixture for %s: status=%d error=%v (%s)", target, status, err, decision(audit.Name()))
		}
	}
	if raw := os.Getenv("BASECAMP_PUBLIC_CANARY_IP"); raw != "" {
		setAddress(netip.MustParseAddr(raw))
		var active []net.Conn
		defer func() {
			for _, stream := range active {
				stream.Close()
			}
		}()
		for i := range testLimits.Connections + 1 {
			stream, status := openTunnel(t, broker.Socket)
			active = append(active, stream)
			if i < testLimits.Connections && status != 200 || i == testLimits.Connections && status != 429 {
				t.Fatalf("connection limit control %d returned %d", i+1, status)
			}
		}
		broker.Close()
		var data [1]byte
		_ = active[0].SetReadDeadline(time.Now().Add(time.Second))
		if _, err := active[0].Read(data[:]); !errors.Is(err, io.EOF) {
			t.Fatalf("broker termination left an established tunnel available: %v", err)
		}
	}
	broker.Close()
	if status, err := exchange(t, &g, connect("rebind.test")); status != 0 || err == nil {
		t.Fatal("dead pinned proxy exposed another listener")
	}
}

func openTunnel(t *testing.T, path string) (net.Conn, int) {
	t.Helper()
	stream, err := net.DialTimeout("unix", path, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	_ = stream.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := io.WriteString(stream, connect("rebind.test")); err != nil {
		stream.Close()
		t.Fatal(err)
	}
	resp, err := http.ReadResponse(bufio.NewReader(stream), &http.Request{Method: http.MethodConnect})
	if err != nil {
		stream.Close()
		t.Fatal(err)
	}
	return stream, resp.StatusCode
}

func TestBrokerSandboxReads(t *testing.T) {
	if os.Getenv("BASECAMP_SMOKESCREEN") == "" {
		t.Skip("set BASECAMP_SMOKESCREEN to exercise the broker sandbox")
	}
	working := shortDir(t)
	inside := filepath.Join(working, "fixture")
	outside := filepath.Join(shortDir(t), "synthetic-host-credential")
	for _, path := range []string{inside, outside} {
		if err := os.WriteFile(path, []byte("fixture"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	read := func(path string) ([]byte, error) {
		return exec.Command("/usr/bin/sandbox-exec", "-p", sandbox("/bin/cat", working, ""), "/bin/cat", path).Output()
	}
	if output, err := read(inside); err != nil || string(output) != "fixture" {
		t.Fatalf("sandbox read positive control failed: %v", err)
	}
	if output, err := read(outside); err == nil || len(output) != 0 {
		t.Fatal("sandbox allowed a read of the synthetic host credential")
	}
}

func TestPinnedSmokescreenSystemDNS(t *testing.T) {
	bin, host := os.Getenv("BASECAMP_SMOKESCREEN"), os.Getenv("BASECAMP_PUBLIC_CANARY_HOST")
	if bin == "" || host == "" {
		t.Skip("set the pinned Smokescreen and a public HTTPS canary hostname")
	}
	dir := shortDir(t)
	audit, err := os.Create(filepath.Join(dir, "audit"))
	if err != nil {
		t.Fatal(err)
	}
	defer audit.Close()
	hosts := map[string]bool{host: true}
	ctx, stop := context.WithTimeout(context.Background(), 15*time.Second)
	defer stop()
	broker, err := Start(ctx, bin, dir, hosts, nil, testLimits, audit)
	if err != nil {
		t.Fatalf("%v (%s)", err, decision(audit.Name()))
	}
	defer broker.Close()
	g := Gate{Hostnames: hosts, Socket: broker.Socket, Limits: testLimits, Audit: slog.New(slog.DiscardHandler)}
	if status, err := exchange(t, &g, connect(host)); status != 200 || err != nil {
		t.Fatalf("system DNS canary: status=%d error=%v (%s)", status, err, decision(audit.Name()))
	}
}

func decision(path string) string {
	data, _ := os.ReadFile(path)
	var result string
	for line := range strings.SplitSeq(string(data), "\n") {
		var entry struct {
			Reason string `json:"decision_reason"`
			Msg    string `json:"msg"`
			Level  string `json:"level"`
		}
		if json.Unmarshal([]byte(line), &entry) != nil {
			if strings.HasPrefix(line, "sandbox-exec:") {
				result = line
			}
			continue
		}
		if entry.Reason != "" {
			result = entry.Reason
		} else if entry.Level == "fatal" {
			result = entry.Msg
		}
	}
	return result
}

func exchange(t *testing.T, gate *Gate, request string) (int, error) {
	t.Helper()
	client, guest := net.Pipe()
	defer client.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 7*time.Second)
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- gate.Serve(ctx, guest) }()
	_ = client.SetDeadline(time.Now().Add(7 * time.Second))
	_, _ = io.WriteString(client, request)
	status := 0
	if response, err := http.ReadResponse(bufio.NewReader(client), nil); err == nil {
		status = response.StatusCode
	}
	client.Close()
	return status, <-done
}

func connect(host string) string {
	return fmt.Sprintf("CONNECT %s:443 HTTP/1.1\r\nHost: %s:443\r\n\r\n", host, host)
}

func shortDir(t *testing.T) string {
	t.Helper()
	dir, err := os.MkdirTemp("/tmp", "bc-proxy-test-")
	if err != nil {
		t.Fatal(err)
	}
	// macOS policy matches the physical path.
	physical, err := filepath.EvalSymlinks(dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	return physical
}

func fixtureDNS(t *testing.T) (string, func(netip.Addr), *atomic.Int32) {
	t.Helper()
	conn, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	var address atomic.Pointer[netip.Addr]
	var queries atomic.Int32
	done := make(chan struct{})
	t.Cleanup(func() { conn.Close(); <-done })
	go func() {
		defer close(done)
		var packet [512]byte
		for {
			n, peer, err := conn.ReadFrom(packet[:])
			if err != nil {
				return
			}
			if n < 17 {
				continue
			}
			end := 12
			for end < n && packet[end] != 0 {
				end += int(packet[end]) + 1
			}
			if end+5 > n {
				continue
			}
			queries.Add(1)
			reply := append([]byte(nil), packet[:end+5]...)
			reply[2], reply[3] = 0x81, 0x80
			clear(reply[6:12])
			typ := binary.BigEndian.Uint16(packet[end+1 : end+3])
			ip := address.Load()
			if ip != nil && (typ == 1 && ip.Is4() || typ == 28 && ip.Is6()) {
				wire := ip.AsSlice()
				reply[7] = 1
				reply = append(reply, 0xc0, 12, 0, byte(typ), 0, 1, 0, 0, 0, 0, 0, byte(len(wire)))
				reply = append(reply, wire...)
			}
			_, _ = conn.WriteTo(reply, peer)
		}
	}()
	return conn.LocalAddr().String(), func(ip netip.Addr) { address.Store(&ip) }, &queries
}
