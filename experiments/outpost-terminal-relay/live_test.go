package relay

import (
	"bytes"
	"context"
	"encoding/binary"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"
)

func TestLiveRelay(t *testing.T) {
	if os.Getenv("OUTPOST_RELAY_LIVE") != "1" {
		t.Skip("requires the live fixture launcher")
	}
	root, socket, session, block, rex := openFixture(t)
	read := func(name string) string {
		t.Helper()
		contents, err := os.ReadFile(filepath.Join(root, name))
		if err != nil {
			t.Fatal(err)
		}
		return strings.TrimSpace(string(contents))
	}
	url := "http://127.0.0.1:" + read("relay-port")
	token := "Bearer " + read("relay-token")
	transport := &http.Transport{DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
		conn, err := (&net.Dialer{}).DialContext(ctx, network, addr)
		if err == nil {
			err = conn.(*net.TCPConn).SetReadBuffer(4096)
			if err != nil {
				conn.Close()
			}
		}
		return conn, err
	}}
	t.Cleanup(transport.CloseIdleConnections)
	client := &http.Client{Transport: transport, Timeout: 24 * time.Second}
	request := func(method, path, auth, lease string, data []byte, status int) *http.Response {
		t.Helper()
		req, err := http.NewRequest(method, url+path, bytes.NewReader(data))
		if err != nil {
			t.Fatal(err)
		}
		if auth != "" {
			req.Header.Set("Authorization", auth)
		}
		if lease != "" {
			req.Header.Set("X-Outpost-Attachment", lease)
		}
		r, err := client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		if r.StatusCode != status {
			r.Body.Close()
			t.Fatalf("%s %s: got HTTP %d, want %d", method, path, r.StatusCode, status)
		}
		if status != 200 {
			r.Body.Close()
		}
		return r
	}

	request("GET", conversationPath, "", "", nil, 401)
	request("GET", conversationPath, "Bearer wrong", "", nil, 401)
	request("GET", "/v1/conversations/unrelated/terminal", token, "", nil, 404)
	request("GET", conversationPath+"?session_id=other", token, "", nil, 404)
	request("POST", "/api/control", token, "", nil, 404)
	request("POST", conversationPath+"/terminate", token, "", nil, 404)
	request("DELETE", conversationPath, token, "", nil, 405)

	view := request("GET", conversationPath, token, "", nil, 200)
	defer view.Body.Close()
	lease := view.Header.Get("X-Outpost-Attachment")
	if len(lease) != 32 {
		t.Fatal("missing relay attachment ID")
	}
	request("GET", conversationPath, token, "", nil, 409)
	request("POST", conversationPath+"/input", token, "", []byte("x"), 409)
	request("POST", conversationPath+"/input", token, lease, bytes.Repeat([]byte{'x'}, maxInput+1), 413)
	request("POST", conversationPath+"/input", token, lease, []byte{0xff}, 400)
	request("POST", conversationPath+"/resize", token, lease, (grid{241, 24}).appendTo(nil), 400)

	checkInitial := func(view *http.Response, expected grid) {
		t.Helper()
		f, err := readRelayFrame(view.Body)
		if err != nil || f.kind != frameSnapshot || len(f.body) < 14 ||
			!bytes.Equal(f.body[:4], expected.appendTo(nil)) || !bytes.HasPrefix(f.body[4:], []byte("GHOSTSNP\x01\x00")) {
			t.Fatalf("expected snapshot for %v: %v", expected, err)
		}
	}
	checkInitial(view, grid{80, 24})
	resize := func(g grid) { request("POST", conversationPath+"/resize", token, lease, g.appendTo(nil), 204) }
	input := func(s string) { request("POST", conversationPath+"/input", token, lease, []byte(s), 204) }
	readSize := func(want string, expectedGrid *grid) {
		t.Helper()
		var live []byte
		gridSeen := expectedGrid == nil
		for len(live) < maxSnapshot {
			f, err := readRelayFrame(view.Body)
			if err != nil {
				t.Fatal(err)
			}
			if f.kind == frameGrid {
				if expectedGrid == nil || !bytes.Equal(f.body, expectedGrid.appendTo(nil)) {
					t.Fatalf("unexpected grid frame %x", f.body)
				}
				gridSeen = true
			} else if f.kind == frameOutput {
				live = append(live, f.body...)
				if bytes.Contains(live, []byte("input=73\r\n")) {
					if !gridSeen || !bytes.Contains(live, []byte(want+"\r\n")) {
						t.Fatalf("unexpected fixture size reply: %q", live)
					}
					return
				}
			}
		}
		t.Fatal("missing fixture size")
	}
	first := grid{74, 22}
	resize(first)
	input("s")
	readSize("SIZE 74x22", &first)
	initialCapture := rex("capture")
	pid := regexp.MustCompile(`FIXTURE pid=[0-9]+`).Find(initialCapture)
	if len(pid) == 0 || !bytes.Contains(initialCapture, []byte("HISTORY 01")) {
		t.Fatal("Rex CLI missed the fixture")
	}

	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
	witness, initial, err := attachRex(ctx, target{socket, session, block})
	cancel()
	if err != nil {
		t.Fatal(err)
	}
	defer witness.close()
	if err := witness.data.conn.SetReadDeadline(time.Now().Add(12 * time.Second)); err != nil {
		t.Fatal(err)
	}
	if !bytes.HasPrefix(initial.body, first.appendTo(nil)) {
		t.Fatal("Rex witness missed the Outpost grid")
	}
	ctx, cancel = context.WithTimeout(context.Background(), 16*time.Second)
	defer cancel()
	claim := func(method, mode string) {
		t.Helper()
		args := map[string]any{"session_id": session, "block_ids": []string{block}}
		if mode != "" {
			args["mode"] = mode
		}
		if _, err := witness.call(ctx, "session."+method, args); err != nil {
			t.Fatal(err)
		}
	}

	other := grid{64, 20}
	if _, err := witness.command(ctx, "resize", map[string]int{"columns": 64, "rows": 20}); err != nil {
		t.Fatal(err)
	}
	rex("send", "s")
	readSize("SIZE 74x22", nil)
	claim("own_block", "take")
	rex("send", "s")
	readSize("SIZE 64x20", &other)
	next := grid{70, 21}
	resize(next)
	input("s")
	readSize("SIZE 64x20", nil)
	claim("disown_block", "")
	input("s")
	readSize("SIZE 70x21", &next)
	claim("own_block", "request")
	t.Log("Rex and Outpost saw the same fixture; the live stream reported the owner’s grid after each handoff")

	view.Body.Close()
	// Drain the witness frames through the Outpost-owned resize and verify
	// that the witness then inherits its earlier PTY size on disconnect.
	waitForGrid := func(expected grid) {
		t.Helper()
		for {
			f, err := witness.stream.next()
			if err != nil {
				t.Fatal(err)
			}
			if f.kind == frameGrid && bytes.Equal(f.body, expected.appendTo(nil)) {
				return
			}
		}
	}
	waitForGrid(next)
	waitForGrid(other)
	rex("send", "x")
	waitForCapture(t, func() []byte { return rex("capture") }, pid, []byte("input=78"))

	fresh := request("GET", conversationPath, token, "", nil, 200)
	defer fresh.Body.Close()
	checkInitial(fresh, other)
	newLease := fresh.Header.Get("X-Outpost-Attachment")
	if newLease == lease {
		t.Fatal("attachment ID reused")
	}
	request("POST", conversationPath+"/input", token, lease, []byte("x"), 409)
	request("POST", conversationPath+"/input", token, newLease, []byte("z"), 204)
	waitForCapture(t, func() []byte { return rex("capture") }, pid, []byte("input=7a"))
	t.Log("Rex CLI reached the same PTY while Outpost was detached and after a fresh snapshot")

	// Stop draining Outpost. Rex should complete a bounded 4 MiB burst while
	// the relay drops the slow viewer.
	rex("send", "b")
	waitForCapture(t, func() []byte { return rex("capture") }, pid, []byte("BURST DONE"))
	rex("send", "s")
	waitForCapture(t, func() []byte { return rex("capture") }, pid, []byte("input=62\nSIZE 64x20"))
	if n, err := io.Copy(io.Discard, io.LimitReader(fresh.Body, 4<<20)); (err != nil && err != io.ErrUnexpectedEOF) || n >= 4<<20 {
		t.Fatalf("slow viewer was not dropped during the burst: %d bytes: %v", n, err)
	}
	t.Log("A non-reading Outpost viewer was dropped; the same PTY completed the burst and accepted Rex input")
}

func waitForCapture(t *testing.T, capture func() []byte, markers ...[]byte) {
	t.Helper()
	until := time.Now().Add(4 * time.Second)
	for time.Now().Before(until) {
		text := capture()
		all := true
		for _, marker := range markers {
			all = all && bytes.Contains(text, marker)
		}
		if all {
			return
		}
		time.Sleep(25 * time.Millisecond)
	}
	t.Fatalf("official Rex capture lacked %q", markers)
}

func readRelayFrame(r io.Reader) (frame, error) {
	var header [5]byte
	if _, err := io.ReadFull(r, header[:]); err != nil {
		return frame{}, err
	}
	size := binary.BigEndian.Uint32(header[1:])
	if size > maxSnapshot+4 {
		return frame{}, io.ErrShortBuffer
	}
	payload := make([]byte, size)
	_, err := io.ReadFull(r, payload)
	return frame{header[0], payload}, err
}

func TestSlowViewerQueue(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	const limit = queueDepth + 1
	read := 0
	view := &attachment{ctx: ctx, cancel: cancel, rex: &rexTerminal{stream: newTerminalStream(42, func() ([]byte, error) {
		read++
		if read > limit {
			t.Fatal("a saturated viewer kept reading")
		}
		return []byte("output"), nil
	})}}
	out := make(chan frame, queueDepth)
	pump(view, out)
	if ctx.Err() == nil || read != limit || len(out) != queueDepth {
		t.Fatal("slow viewer was not canceled at its queue limit")
	}
}
