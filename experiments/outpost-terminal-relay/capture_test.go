package relay

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"testing"
	"time"
)

// TestRexCapture uses only the single fixture created by the runbook.
func TestRexCapture(t *testing.T) {
	_, socket, session, block, rex := openFixture(t)
	capture := func() []byte { return rex("capture", "--format=vt") }
	send := func(text string) { rex("send", text) }

	awaitCapture := func(marker string) []byte {
		t.Helper()
		deadline := time.Now().Add(2 * time.Second)
		for time.Now().Before(deadline) {
			if output := capture(); bytes.Contains(output, []byte(marker)) {
				return output
			}
			time.Sleep(20 * time.Millisecond)
		}
		t.Fatalf("capture never showed %q", marker)
		return nil
	}
	initial := awaitCapture("READY")
	pid := regexp.MustCompile(`FIXTURE pid=[0-9]+`).Find(initial)
	if len(pid) == 0 || !bytes.Contains(initial, []byte("HISTORY 01")) ||
		!bytes.Contains(initial, []byte("HISTORY 40")) || !bytes.Contains(initial, []byte("\x1b[38;5;2m")) {
		t.Fatal("capture lacked the fixture identity, history or green SGR")
	}
	for _, marker := range []string{"input=61", "input=71", "input=67", "input=64"} {
		if bytes.Contains(initial, []byte(marker)) {
			t.Fatal("run each test against a fresh fixture")
		}
	}

	send("a")
	alternate := awaitCapture("ALT SCREEN")
	for _, marker := range []string{"HISTORY 01", "\x1b[?1049h", "\x1b[?1h", "\x1b[?25l"} {
		if bytes.Contains(alternate, []byte(marker)) {
			t.Fatal("unexpected alternate capture, re-evaluate state fidelity")
		}
	}
	send("q")
	if restored := awaitCapture("input=71"); !bytes.Contains(restored, pid) {
		t.Fatal("main screen or fixture identity did not return")
	}
	t.Log("official CLI: styled main history present; alternate capture omitted main history and alternate-screen entry")

	t.Run("capture-before-attach-loses-output", func(t *testing.T) {
		before := capture()
		send("g")
		awaitCapture("input=67")
		data, _, live := attachFixture(t, socket, session, block)
		send("12")
		first, second := []byte("input=31\r\n"), []byte("input=32\r\n")
		live = readThrough(t, data, live, second)
		if bytes.Contains(before, []byte("input=67")) || bytes.Contains(live, []byte("input=67")) ||
			bytes.Count(live, first) != 1 || bytes.Count(live, second) != 1 ||
			bytes.Index(live, first) >= bytes.Index(live, second) {
			t.Fatal("unexpected capture or live ordering")
		}
		t.Log("g is absent from both the earlier VT capture and post-snapshot data; 1 then 2 are live")
	})

	t.Run("attach-before-capture-overlaps-output", func(t *testing.T) {
		data, _, live := attachFixture(t, socket, session, block)
		send("d")
		live = readThrough(t, data, live, []byte("input=64\r\n"))
		after := awaitCapture("input=64")
		event := regexp.MustCompile(`EVENT [0-9]+ pid=[0-9]+ input=64`).Find(live)
		if len(event) == 0 || !bytes.Contains(after, event) || !bytes.Contains(after, pid) {
			t.Fatal("expected the same d event in capture and live output on the original process")
		}
		t.Log("the same d event was in both live output and the later VT capture after reopening the stream")
	})
}

func openFixture(t *testing.T) (root, socket, session, block string, rex func(string, ...string) []byte) {
	t.Helper()
	root = os.Getenv("OUTPOST_RELAY_TRIAL")
	if root == "" {
		t.Skip("run the disposable Rex fixture first")
	}
	if !filepath.IsAbs(root) || !regexp.MustCompile(`^outpost-relay\.[A-Za-z0-9]+$`).MatchString(filepath.Base(root)) {
		t.Fatal("expected a disposable outpost-relay directory")
	}
	ids, err := os.ReadFile(filepath.Join(root, "fixture.json"))
	if err != nil {
		t.Fatal(err)
	}
	var resources struct {
		Session string `json:"session_id"`
		Windows []struct {
			Blocks []string `json:"block_ids"`
		} `json:"initial_windows"`
	}
	if err := json.Unmarshal(ids, &resources); err != nil || resources.Session == "" ||
		len(resources.Windows) != 1 || len(resources.Windows[0].Blocks) != 1 || resources.Windows[0].Blocks[0] == "" {
		t.Fatal("expected one fixture session, window and block")
	}

	socket = filepath.Join(root, "rex.sock")
	session, block = resources.Session, resources.Windows[0].Blocks[0]
	cli := os.Getenv("OUTPOST_RELAY_REX")
	if !filepath.IsAbs(cli) {
		t.Fatal("set OUTPOST_RELAY_REX to the absolute path of the official CLI")
	}
	target := []string{"-s", session, "-b", block}
	rex = func(command string, args ...string) []byte {
		t.Helper()
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		options := append([]string{"--autostart=false", "--timeout", "2s", "-S", socket, command}, target...)
		cmd := exec.CommandContext(ctx, cli, append(options, args...)...)
		cmd.Env = []string{
			"PATH=/usr/bin:/bin", "REX_HOME=" + filepath.Join(root, "rex-home"),
			"REX_RUNTIME_DIR=" + filepath.Join(root, "runtime"),
		}
		out, err := cmd.Output()
		if err != nil {
			t.Fatalf("official Rex %s failed: %v", command, err)
		}
		return out
	}
	return root, socket, session, block, rex
}

func attachFixture(t *testing.T, socket, session, block string) (*rexSocket, []byte, []byte) {
	t.Helper()
	c := dialProbe(t, socket, "/api/control", "rex.control.v1")
	c.send(t, 1, []byte(`{"type":"hello","api_revision":31,"api_min_revision":31}`))
	var greeting struct {
		Type     string `json:"type"`
		Revision int    `json:"api_revision"`
	}
	if err := json.Unmarshal(c.receive(t, 1), &greeting); err != nil ||
		greeting.Type != "welcome" || greeting.Revision != 31 {
		t.Fatal("expected control WELCOME for revision 31")
	}
	c.call(t, "attach", "session.attach", map[string]string{"session_id": session})
	reply := c.call(t, "ticket", "data.connect", map[string]string{
		"session_id": session, "block_id": block,
		"data_ref_id": "terminal", "subprotocol": terminalProtocol,
	})
	var grant struct{ Ticket string }
	if err := json.Unmarshal(reply, &grant); err != nil {
		t.Fatal("invalid ticket response")
	}
	ticket, err := base64.RawURLEncoding.DecodeString(grant.Ticket)
	if err != nil || len(ticket) != 16 {
		t.Fatal("invalid ticket format")
	}
	data := dialProbe(t, socket, "/api/data", terminalProtocol)
	data.send(t, 2, append([]byte{1}, ticket...))
	welcome := data.receive(t, 2)
	if len(welcome) != 32 || welcome[0] != 0x81 {
		t.Fatal("expected data WELCOME")
	}
	nonce := binary.LittleEndian.Uint64(welcome[24:])
	prefix := []byte(fmt.Sprintf("\x1b_rex1;%d;", nonce))
	// Rex documents its first size APC immediately after the snapshot. Identify
	// that message in this fixture without interpreting the snapshot payload.
	raw := readThrough(t, data, nil, prefix)
	start := bytes.Index(raw, prefix)
	if nonce == 0 || !bytes.HasPrefix(raw[:start], []byte("GHOSTSNP")) {
		t.Fatal("expected an initial GHOSTSNP snapshot")
	}
	end := bytes.Index(raw[start:], []byte("\x1b\\"))
	for end < 0 {
		raw = appendStream(t, data, raw)
		end = bytes.Index(raw[start:], []byte("\x1b\\"))
	}
	var message struct{ Type string }
	if err := json.Unmarshal(raw[start+len(prefix):start+end], &message); err != nil || message.Type != "resize" {
		t.Fatal("expected an initial resize APC")
	}
	return data, raw[:start], raw[start+end+2:]
}

func appendStream(t *testing.T, data *rexSocket, raw []byte) []byte {
	t.Helper()
	chunk := data.receive(t, 2)
	if len(raw)+len(chunk) > 256<<10 {
		t.Fatal("fixture stream exceeded the probe's 256 KiB budget")
	}
	return append(raw, chunk...)
}

func readThrough(t *testing.T, data *rexSocket, raw, marker []byte) []byte {
	t.Helper()
	for !bytes.Contains(raw, marker) {
		raw = appendStream(t, data, raw)
	}
	return raw
}
