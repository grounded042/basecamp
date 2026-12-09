package diskio

import (
	"bytes"
	"os"
	"reflect"
	"strings"
	"testing"

	"github.com/grounded042/basecamp/internal/job"
)

func TestExecutorDiagnosticDoesNotChangePatchRecord(t *testing.T) {
	file, err := os.CreateTemp(t.TempDir(), "result-")
	if err != nil {
		t.Fatal(err)
	}
	defer file.Close()
	patch := []byte("diff --git a/file b/file\n")
	if err := WriteResult(file, patch, 0); err != nil {
		t.Fatal(err)
	}
	if got := ReadDiagnostic(file); got != "" {
		t.Fatal("absent diagnostic read as data")
	}
	const want = "executor exited with status 2"
	if err := WriteDiagnostic(file, want); err != nil {
		t.Fatal(err)
	}
	if got := ReadDiagnostic(file); got != want {
		t.Fatalf("diagnostic = %q", got)
	}
	if _, err := file.Seek(0, 0); err != nil {
		t.Fatal(err)
	}
	if got, err := ReadResult(file); err != nil || !bytes.Equal(got, patch) {
		t.Fatalf("patch after diagnostic = %q, %v", got, err)
	}
}

func TestRequestRoundTrip(t *testing.T) {
	request := job.Request{Source: job.Source{Tree: strings.Repeat("a", 40), Pack: []byte("PACK\x00")}, Task: "first line\nsecond \"line\""}
	var buf bytes.Buffer
	if err := WriteRequest(&buf, request); err != nil {
		t.Fatal(err)
	}
	if buf.Len()%sectorSize != 0 {
		t.Fatal("request is not sector aligned")
	}
	got, err := ReadRequest(&buf)
	if err != nil || !reflect.DeepEqual(got, request) {
		t.Fatalf("got %#v, %v", got, err)
	}
	for _, task := range []string{" \n", "nul\x00", "\xff", strings.Repeat("a", MaxTask+1)} {
		request.Task = task
		if err := WriteRequest(&buf, request); err == nil {
			t.Fatal("accepted invalid task")
		}
	}
	if _, err := ReadRequest(bytes.NewReader(makeHeader("BASEIN01", 40, 1, 1<<30))); err == nil {
		t.Fatal("accepted oversized input")
	}
}

func TestResultValidation(t *testing.T) {
	var record bytes.Buffer
	patch := []byte("diff --git a/file b/file\n")
	if err := WriteResult(&record, patch, 0); err != nil {
		t.Fatal(err)
	}
	got, err := ReadResult(bytes.NewReader(record.Bytes()))
	if err != nil || !bytes.Equal(got, patch) {
		t.Fatalf("got %q, %v", got, err)
	}
	corrupt := bytes.Clone(record.Bytes())
	corrupt[len(corrupt)-1] = 0
	for name, input := range map[string][]byte{
		"empty disk":       make([]byte, ResultSize),
		"oversized patch":  makeHeader("BASEOUT1", 0, MaxPatch+1),
		"truncated patch":  record.Bytes()[:record.Len()-1],
		"partial write":    corrupt,
		"worker failure":   makeHeader("BASEOUT1", 4, 0),
		"unknown version":  makeHeader("BASEOUT2", 4, 0),
		"inconsistent job": makeHeader("BASEOUT1", 4, 12),
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := ReadResult(bytes.NewReader(input)); err == nil {
				t.Fatal("invalid record accepted")
			}
		})
	}
}
