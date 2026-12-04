package relay

import (
	"bytes"
	"encoding/binary"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// TestRexSnapshot records one complete, credential-free attachment from the
// disposable fixture. The viewer receives only the snapshot and PTY output.
func TestRexSnapshot(t *testing.T) {
	if os.Getenv("OUTPOST_RELAY_SNAPSHOT") != "1" {
		t.Skip("set OUTPOST_RELAY_SNAPSHOT=1 for the renderer trial")
	}
	root, socket, session, block, rex := openFixture(t)
	send := func(text string) { rex("send", text) }

	// Wait for the fixture's size reply. It only reads input after writing
	// its initial screen and history.
	startup, _, pending := attachFixture(t, socket, session, block)
	send("s")
	live := readThrough(t, startup, pending, []byte("input=73\r\n"))
	if !bytes.Contains(live, []byte("SIZE 80x24\r\n")) {
		t.Fatal("expected canonical fixture grid 80x24")
	}
	if err := startup.Close(); err != nil {
		t.Fatal(err)
	}

	data, snapshot, pending := attachFixture(t, socket, session, block)
	send("12")
	first, second := []byte("input=31\r\n"), []byte("input=32\r\n")
	live = readThrough(t, data, pending, second)
	if bytes.Count(live, first) != 1 || bytes.Count(live, second) != 1 ||
		bytes.Index(live, first) >= bytes.Index(live, second) {
		t.Fatal("expected one event for each input, in order")
	}
	if err := data.Close(); err != nil {
		t.Fatal(err)
	}

	// Output x with no data attachment. A temporary witness observes the
	// alternate-screen start and the first half of CUP before the next cut.
	send("x")
	witness, _, pending := attachFixture(t, socket, session, block)
	send("ap")
	prefix := []byte("\x1b[6;")
	cut := readThrough(t, witness, pending, prefix)
	if !bytes.Contains(cut, []byte("ALT SCREEN")) || !bytes.HasSuffix(cut, prefix) {
		t.Fatal("expected alternate screen followed by the incomplete CUP")
	}
	if err := witness.Close(); err != nil {
		t.Fatal(err)
	}

	alternate, alternateSnapshot, pending := attachFixture(t, socket, session, block)
	send("f")
	continuation := readThrough(t, alternate, pending, []byte("input=66\r\n"))
	if !bytes.HasPrefix(continuation, []byte("11HSPLIT-CURSOR")) {
		t.Fatal("expected the continuation bytes immediately after the snapshot")
	}
	send("?")
	queryEnd := []byte("input=3f\r\n")
	query := readThrough(t, alternate, nil, queryEnd)
	end := bytes.Index(query, queryEnd) + len(queryEnd)
	reply := readThrough(t, alternate, query[end:], []byte("input=52\r\n"))
	query = query[:end]
	if !bytes.Contains(query, []byte("\x1b[6n")) {
		t.Fatal("expected the fixture's cursor position query")
	}
	var replyBytes []string
	for _, match := range regexp.MustCompile(`input=([0-9a-f]{2})\r\n`).FindAllSubmatch(reply, -1) {
		replyBytes = append(replyBytes, string(match[1]))
	}
	if strings.Join(replyBytes, "") != "1b5b383b3152" {
		t.Fatalf("expected Rex to answer once with CSI 8;1 R, got %v", replyBytes)
	}
	send("qs")
	mainAgain := readThrough(t, alternate, reply, []byte("input=73\r\n"))
	if !bytes.Contains(mainAgain, []byte("\x1b[?1049l")) || !bytes.Contains(mainAgain, []byte("SIZE 80x24\r\n")) {
		t.Fatal("expected a return to the canonical main screen")
	}

	export := filepath.Join(root, "renderer")
	if err := os.Mkdir(export, 0o700); err != nil {
		t.Fatal(err)
	}
	for name, payload := range map[string][]byte{
		"main.snp": snapshot, "main.live": live, "alternate.snp": alternateSnapshot,
		"continuation.live": continuation, "query.live": query, "return.live": mainAgain,
	} {
		if filepath.Ext(name) == ".snp" {
			if len(payload) < 10 {
				t.Fatal("truncated snapshot envelope")
			}
			t.Logf("%s: version %d, %d bytes", name, binary.LittleEndian.Uint16(payload[8:10]), len(payload))
		}
		if err := os.WriteFile(filepath.Join(export, name), payload, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	t.Logf("renderer input: %s", export)
}
