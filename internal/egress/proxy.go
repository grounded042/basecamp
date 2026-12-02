// Package egress bounds one job's streams to a separately pinned Smokescreen.
package egress

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/grounded042/basecamp/internal/research"
)

type Limits struct {
	Connections int   `json:"connections"`
	Bytes       int64 `json:"bytes"`
	BytesPerSec int64 `json:"bytes_per_second"`
}

func (l Limits) Valid() bool {
	return l.Connections >= 1 && l.Connections <= 4 && l.Bytes >= 1024 && l.Bytes <= 64<<20 &&
		l.BytesPerSec >= 1024 && l.BytesPerSec <= 4<<20
}

type Gate struct {
	Hostnames map[string]bool
	Socket    string
	Audit     *slog.Logger
	Limits    Limits
	mu        sync.Mutex
	spent     int64
	next      time.Time
}

var ErrBudget = errors.New("research traffic budget exhausted")

// Serve accepts one CONNECT and sends Smokescreen a canonical request with no
// worker-supplied headers. Smokescreen owns DNS, address checks and the dial.
func (g *Gate) Serve(ctx context.Context, guest net.Conn) error {
	defer guest.Close()
	defer context.AfterFunc(ctx, func() { guest.Close() })()
	if err := guest.SetReadDeadline(time.Now().Add(3 * time.Second)); err != nil {
		return err
	}
	// Replay every byte buffered beyond the headers, including early TLS.
	limited := &io.LimitedReader{R: guest, N: 8192}
	input := bufio.NewReader(limited)
	request, err := http.ReadRequest(input)
	if err != nil || request.Method != http.MethodConnect || request.RequestURI != request.Host ||
		request.ContentLength != 0 || len(request.TransferEncoding) != 0 {
		g.reject(guest)
		return nil
	}
	host, port, err := net.SplitHostPort(request.RequestURI)
	if err != nil || port != "443" || !research.Host(host) || !g.Hostnames[host] {
		g.reject(guest)
		return nil
	}
	if err := guest.SetReadDeadline(time.Time{}); err != nil {
		return err
	}
	limited.N = 1 << 60
	proxy, err := (&net.Dialer{Timeout: time.Second}).DialContext(ctx, "unix", g.Socket)
	if err != nil {
		return errors.New("private Smokescreen socket unavailable")
	}
	defer proxy.Close()
	defer context.AfterFunc(ctx, func() { proxy.Close() })()
	// The root dot prevents DNS search domains from changing the authority.
	if _, err := fmt.Fprintf(proxy, "CONNECT %s.:443 HTTP/1.1\r\nHost: %s.:443\r\n\r\n", host, host); err != nil {
		return errors.New("write to Smokescreen failed")
	}
	g.Audit.Info("CONNECT admitted for address check", "host", host)
	first := make(chan error, 1)
	go func() {
		err := g.copy(ctx, proxy, input)
		if errors.Is(err, io.EOF) {
			_ = proxy.(*net.UnixConn).CloseWrite()
		} else {
			proxy.Close()
		}
		first <- err
	}()
	reply := g.copy(ctx, guest, proxy)
	guest.Close()
	proxy.Close()
	requestErr := <-first
	if errors.Is(reply, ErrBudget) || errors.Is(requestErr, ErrBudget) {
		g.Audit.Info("traffic budget exhausted", "host", host, "limit", g.Limits.Bytes)
		return ErrBudget
	}
	return nil
}

func (g *Gate) reject(guest net.Conn) {
	g.Audit.Info("CONNECT rejected by job policy")
	_ = guest.SetWriteDeadline(time.Now().Add(time.Second))
	_, _ = io.WriteString(guest, "HTTP/1.1 407 Blocked by Basecamp\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
}

func (g *Gate) copy(ctx context.Context, out io.Writer, in io.Reader) error {
	var buffer [16 << 10]byte
	for {
		n, err := in.Read(buffer[:])
		if n != 0 {
			if err := g.charge(ctx, n); err != nil {
				return err
			}
			if _, err := out.Write(buffer[:n]); err != nil {
				return err
			}
		}
		if err != nil {
			return err
		}
	}
}

func (g *Gate) charge(ctx context.Context, n int) error {
	g.mu.Lock()
	if int64(n) > g.Limits.Bytes-g.spent {
		g.mu.Unlock()
		return ErrBudget
	}
	g.spent += int64(n)
	now := time.Now()
	if g.next.Before(now) {
		g.next = now
	}
	g.next = g.next.Add(time.Duration(n) * time.Second / time.Duration(g.Limits.BytesPerSec))
	delay := g.next.Sub(now)
	g.mu.Unlock()
	timer := time.NewTimer(delay)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return nil
	}
}

func (g *Gate) Bytes() int64 {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.spent
}

func acl(hostnames map[string]bool) string {
	var config strings.Builder
	config.WriteString("version: v1\nservices: []\ndefault:\n  project: basecamp-research\n  action: enforce\n  allowed_domains:\n")
	hosts := make([]string, 0, len(hostnames))
	for host := range hostnames {
		hosts = append(hosts, host)
	}
	sort.Strings(hosts)
	for _, host := range hosts {
		fmt.Fprintf(&config, "    - %q\n", host)
	}
	return config.String()
}
