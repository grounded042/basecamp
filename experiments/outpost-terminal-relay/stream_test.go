package relay

import (
	"bytes"
	"io"
	"strings"
	"testing"
)

func TestTerminalStreamFraming(t *testing.T) {
	const snapshot = "GHOSTSNP\x01\x00fixture"
	const marker = "\x1b_rex1;42;"
	const end = "\x1b\\"
	raw := snapshot + marker + `{"type":"resize","cols":80,"rows":24,"owner":"private"}` + end +
		"before\x1b_rex1;99;lookalike" + end + marker + `{"type":"resize","cols":67,"rows":20}` + end +
		marker + `{"type":"theme"}` + end + "after"
	for _, chunkSize := range []int{1, 7, len(raw)} {
		remaining := raw
		s := newTerminalStream(42, func() ([]byte, error) {
			if len(remaining) == 0 {
				return nil, io.EOF
			}
			n := min(chunkSize, len(remaining))
			chunk := []byte(remaining[:n])
			remaining = remaining[n:]
			return chunk, nil
		})
		first, err := s.initial()
		if err != nil || first.kind != frameSnapshot ||
			!bytes.Equal(first.body, append((grid{80, 24}).appendTo(nil), snapshot...)) {
			t.Fatalf("unexpected initial frame for chunk size %d: %v", chunkSize, err)
		}
		var got strings.Builder
		for {
			next, err := s.next()
			if err == io.EOF {
				break
			}
			if err != nil {
				t.Fatal(err)
			}
			switch next.kind {
			case frameOutput:
				got.Write(next.body)
			case frameGrid:
				if !bytes.Equal(next.body, (grid{67, 20}).appendTo(nil)) {
					t.Fatal("wrong canonical grid")
				}
				got.WriteString("<resize>")
			default:
				t.Fatal("unexpected frame")
			}
		}
		if got.String() != "before\x1b_rex1;99;lookalike"+end+"<resize>after" {
			t.Fatalf("wrong output or ordering for chunk size %d: %q", chunkSize, got.String())
		}
	}
}

func TestTerminalStreamBounds(t *testing.T) {
	s := newTerminalStream(42, func() ([]byte, error) { return bytes.Repeat([]byte{'x'}, maxOutput), nil })
	if _, err := s.initial(); err == nil {
		t.Fatal("unbounded snapshot")
	}
	s.pending = append(append([]byte{}, s.marker...), bytes.Repeat([]byte{'x'}, maxAPC+2)...)
	if _, err := s.next(); err == nil {
		t.Fatal("unbounded control message")
	}
}
