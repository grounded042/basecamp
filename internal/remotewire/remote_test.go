package remotewire

import (
	"bytes"
	"context"
	"io"
	"os"
	"strings"
	"testing"

	"github.com/grounded042/basecamp/internal/job"
)

func TestStreamPatchAndRequireCompletion(t *testing.T) {
	const line = "+worker exported a text line\n"
	var encoded bytes.Buffer
	frame := PatchWriter{&encoded}
	want := strings.Repeat(line, 100000)
	if _, err := io.Copy(frame, strings.NewReader(want)); err != nil {
		t.Fatal(err)
	}
	if err := ReadPatch(io.Discard, bytes.NewReader(encoded.Bytes())); err == nil {
		t.Fatal("accepted a patch without a completion frame")
	}
	if err := frame.Complete(); err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	if err := ReadPatch(&out, &encoded); err != nil || out.String() != want {
		t.Fatalf("large worker patch did not round-trip: %v", err)
	}
}

func TestRequestStreamsLargePackFromDisk(t *testing.T) {
	f, err := os.CreateTemp(t.TempDir(), "request-")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	const size = 65 << 20
	req := job.Request{Task: "Inspect the source", Source: job.Source{
		Tree: strings.Repeat("a", 40), Stream: func(_ context.Context, out io.Writer) error {
			data := make([]byte, 64<<10)
			for i := 0; i < size; i += len(data) {
				if _, err := out.Write(data); err != nil {
					return err
				}
			}
			return nil
		},
	}}
	if err := WriteRequest(t.Context(), f, req, [32]byte{}); err != nil {
		t.Fatal(err)
	}
	if _, err := f.Seek(0, io.SeekStart); err != nil {
		t.Fatal(err)
	}
	got, _, err := ReadRequest(f)
	if err != nil {
		t.Fatal(err)
	}
	counter := &countWriter{}
	if err := got.Source.WritePack(t.Context(), counter); err != nil || counter.bytes != size {
		t.Fatalf("source round trip read %d bytes: %v", counter.bytes, err)
	}
}

type countWriter struct{ bytes int }

func (w *countWriter) Write(p []byte) (int, error) {
	w.bytes += len(p)
	return len(p), nil
}
