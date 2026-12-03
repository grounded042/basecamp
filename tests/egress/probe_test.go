package egress_test

import (
	"archive/zip"
	"bufio"
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

const (
	module    = "example.invalid/basecamp-egress-fixture"
	version   = "v1.0.0"
	commit    = "0123456789abcdef0123456789abcdef01234567"
	fixture   = "allowed.test"
	deniedURL = "https://denied.test/doc"
)

func TestProbe(t *testing.T) {
	for _, name := range []string{"curl", "git", "go"} {
		if _, err := exec.LookPath(name); err != nil {
			t.Skipf("fixture needs %s on PATH", name)
		}
	}
	t.Setenv("HTTPS_PROXY", "http://127.0.0.1:1")
	t.Setenv("NO_PROXY", "*")
	t.Setenv("ACCESS_TOKEN", "synthetic-host-token")
	var docHits, redirectHits, denial atomic.Int32
	denial.Store(http.StatusForbidden)
	var moduleZip bytes.Buffer
	z := zip.NewWriter(&moduleZip)
	goMod := "module " + module + "\n"
	entry, err := z.Create(module + "@" + version + "/go.mod")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := io.WriteString(entry, goMod); err != nil {
		t.Fatal(err)
	}
	if err := z.Close(); err != nil {
		t.Fatal(err)
	}

	originHandler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		for _, header := range []string{"Authorization", "Proxy-Authorization", "Cookie"} {
			if r.Header.Get(header) != "" {
				t.Error("credential header reached the fixture origin")
			}
		}
		switch r.URL.Path {
		case "/doc":
			docHits.Add(1)
			fmt.Fprintln(w, "BASECAMP_EGRESS_DOC")
		case "/redirect":
			redirectHits.Add(1)
			http.Redirect(w, r, deniedURL, http.StatusFound)
		case "/fixture.git/info/refs":
			fmt.Fprintf(w, "%s\trefs/heads/main\n", commit)
		case "/" + module + "/@v/" + version + ".info":
			fmt.Fprintf(w, `{"Version":%q,"Time":"2026-01-01T00:00:00Z"}`, version)
		case "/" + module + "/@v/" + version + ".mod":
			io.WriteString(w, goMod)
		case "/" + module + "/@v/" + version + ".zip":
			w.Write(moduleZip.Bytes())
		default:
			http.NotFound(w, r)
		}
	})
	origin := httptest.NewUnstartedServer(originHandler)
	cert := fixtureCertificate(t)
	origin.TLS = &tls.Config{Certificates: []tls.Certificate{cert}}
	origin.StartTLS()
	defer origin.Close()
	ca := filepath.Join(t.TempDir(), "fixture-ca.pem")
	if err := os.WriteFile(ca, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert.Certificate[0]}), 0o600); err != nil {
		t.Fatal(err)
	}
	// This deterministic test server only connects to the in-process fixture.
	const fixtureURL = "https://" + fixture
	moduleURL := fixtureURL
	if runtime.GOOS == "darwin" || runtime.GOOS == "windows" {
		// Go uses platform trust on these hosts. The actual Linux worker
		// acceptance test uses HTTPS without adding a CA to host trust.
		moduleURL = "http://registry.test"
	}
	proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if moduleURL == "http://registry.test" && r.Method == http.MethodGet &&
			r.URL.Scheme == "http" && r.URL.Host == "registry.test" && strings.HasPrefix(r.URL.Path, "/"+module+"/@v/") {
			originHandler.ServeHTTP(w, r)
			return
		}
		if r.Method != http.MethodConnect || r.Host != fixture+":443" {
			w.WriteHeader(int(denial.Load()))
			return
		}
		tunnelFixture(w, origin.Listener.Addr().String())
	}))
	defer proxy.Close()
	probe := func(want string, args ...string) {
		t.Helper()
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		out, err := exec.CommandContext(ctx, "/bin/sh", append([]string{"./probe"}, args...)...).CombinedOutput()
		if want == "" && err != nil || want != "" && (err == nil || !strings.Contains(string(out), want)) {
			t.Fatalf("probe %s: %v\n%s", args[0], err, out)
		}
	}

	probe("", "allowed", proxy.URL, ca, fixtureURL+"/doc", fixtureURL+"/fixture.git", moduleURL)
	probe("", "denied", proxy.URL, ca, "403", deniedURL, fixtureURL+"/redirect", origin.URL+"/doc")
	if docHits.Load() != 1 || redirectHits.Load() != 1 {
		t.Fatal("the expected requests did not match the fixture's origin-side counts")
	}
	checkSharedIP(t, proxy.URL, origin.Certificate())
	probe("direct request reached an origin", "direct", ca, origin.URL+"/doc")
	probe("did not receive the expected proxy denial", "denied", proxy.URL, ca, "403", fixtureURL+"/doc", fixtureURL+"/redirect", origin.URL+"/doc")
	probe("request succeeded with the proxy stopped", "stopped", proxy.URL, ca, fixtureURL+"/doc")
	denial.Store(http.StatusProxyAuthRequired)
	probe("", "denied", proxy.URL, ca, "407", deniedURL, fixtureURL+"/redirect", origin.URL+"/doc")
	proxy.Close()
	probe("", "stopped", proxy.URL, ca, fixtureURL+"/doc")
	probe("did not receive the expected proxy denial", "denied", proxy.URL, ca, "407", deniedURL, fixtureURL+"/redirect", origin.URL+"/doc")
	origin.Close()
	probe("", "direct", ca, origin.URL+"/doc")
}

func fixtureCertificate(t *testing.T) tls.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{
		Subject:      pkix.Name{CommonName: "Basecamp egress test fixture"},
		SerialNumber: big.NewInt(1), NotBefore: time.Now().Add(-time.Minute), NotAfter: time.Now().Add(time.Hour),
		DNSNames: []string{fixture, "denied.test"}, IPAddresses: []net.IP{net.IPv4(127, 0, 0, 1)},
		KeyUsage: x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		IsCA: true, BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
}

func checkSharedIP(t *testing.T, proxyURL string, trusted *x509.Certificate) {
	t.Helper()
	// The CONNECT authority and the encrypted HTTPS origin are independent.
	// Use only the disposable test server, whose certificate covers both names.
	u, err := url.Parse(proxyURL)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := net.DialTimeout("tcp4", u.Host, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer raw.Close()
	_ = raw.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := fmt.Fprintf(raw, "CONNECT %s:443 HTTP/1.1\r\nHost: %s:443\r\n\r\n", fixture, fixture); err != nil {
		t.Fatal(err)
	}
	reply, err := http.ReadResponse(bufio.NewReader(raw), &http.Request{Method: http.MethodConnect})
	if err != nil || reply.StatusCode != http.StatusOK {
		t.Fatalf("open allowed tunnel: %v", err)
	}
	roots := x509.NewCertPool()
	roots.AddCert(trusted)
	tlsConn := tls.Client(raw, &tls.Config{RootCAs: roots, ServerName: "denied.test"})
	if _, err := io.WriteString(tlsConn, "GET /doc HTTP/1.1\r\nHost: denied.test\r\nConnection: close\r\n\r\n"); err != nil {
		t.Fatal(err)
	}
	inner, err := http.ReadResponse(bufio.NewReader(tlsConn), nil)
	if err != nil || inner.StatusCode != http.StatusOK {
		t.Fatalf("shared socket fixture did not serve the second TLS origin: %v", err)
	}
	defer inner.Body.Close()
	body, err := io.ReadAll(io.LimitReader(inner.Body, 1024))
	if err != nil || string(body) != "BASECAMP_EGRESS_DOC\n" {
		t.Fatal("shared socket fixture returned unexpected content")
	}
}

func tunnelFixture(response http.ResponseWriter, target string) {
	upstream, err := net.DialTimeout("tcp4", target, time.Second)
	if err != nil {
		response.WriteHeader(http.StatusBadGateway)
		return
	}
	defer upstream.Close()
	guest, pending, err := http.NewResponseController(response).Hijack()
	if err != nil {
		return
	}
	defer guest.Close()
	deadline := time.Now().Add(10 * time.Second)
	_ = upstream.SetDeadline(deadline)
	_ = guest.SetDeadline(deadline)
	if _, err := fmt.Fprint(guest, "HTTP/1.1 200 Connection Established\r\n\r\n"); err != nil {
		return
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		defer upstream.Close()
		_, _ = io.Copy(upstream, pending)
	}()
	_, _ = io.Copy(guest, upstream)
	guest.Close()
	<-done
}
