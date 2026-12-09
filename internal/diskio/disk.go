// Package diskio frames the only bytes accepted from the worker's result disk.
// The host never mounts that disk or interprets a guest-controlled filesystem.
package diskio

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"strings"
	"unicode/utf8"

	"github.com/grounded042/basecamp/internal/gitinput"
	"github.com/grounded042/basecamp/internal/job"
)

const (
	MaxTask     = 16 << 10
	MaxPatch    = 1 << 20
	sectorSize  = 512
	headerBytes = 24
	ResultSize  = sectorSize + MaxPatch
	// The optional executor diagnostic occupies fixed space after the patch.
	DiagnosticSize = 16 << 10
)

func WriteDiagnostic(w io.WriterAt, text string) error {
	data := make([]byte, DiagnosticSize)
	// Leave a zero terminator in the fixed record.
	if len(text) >= len(data) {
		text = text[:len(data)-1]
	}
	copy(data, text)
	_, err := w.WriteAt(data, ResultSize)
	return err
}

func ReadDiagnostic(r io.ReaderAt) string {
	data := make([]byte, DiagnosticSize)
	if _, err := r.ReadAt(data, ResultSize); err != nil {
		return "" // Older result disks have no diagnostic record.
	}
	text, _, _ := bytes.Cut(data, []byte{0})
	return string(text)
}

func ValidateTask(task string) error {
	if len(task) > MaxTask || !utf8.ValidString(task) || strings.TrimSpace(task) == "" || strings.ContainsRune(task, 0) {
		return errors.New("task must be nonempty UTF-8 text without NUL and at most 16 KiB")
	}
	return nil
}

// The fixed header holds eight magic bytes and up to four little-endian
// uint32 values. Disk images end on a sector boundary.
func WriteRequest(w io.Writer, req job.Request) error {
	if err := ValidateTask(req.Task); err != nil {
		return err
	}
	if gitinput.ObjectFormat(req.Source.Tree) == "" || len(req.Source.Pack) == 0 || len(req.Source.Pack) > gitinput.MaxPack {
		return errors.New("invalid request source")
	}
	header := makeHeader("BASEIN01", len(req.Source.Tree), len(req.Task), len(req.Source.Pack))
	if _, err := w.Write(header); err != nil {
		return err
	}
	if _, err := io.WriteString(w, req.Source.Tree+req.Task); err != nil {
		return err
	}
	if _, err := w.Write(req.Source.Pack); err != nil {
		return err
	}
	size := headerBytes + len(req.Source.Tree) + len(req.Task) + len(req.Source.Pack)
	_, err := w.Write(make([]byte, (sectorSize-size%sectorSize)%sectorSize))
	return err
}

func ReadRequest(r io.Reader) (job.Request, error) {
	h, err := readHeader(r, "BASEIN01")
	if err != nil {
		return job.Request{}, err
	}
	treeLen, taskLen, packLen := field(h, 0), field(h, 1), field(h, 2)
	if (treeLen != 40 && treeLen != 64) || taskLen > MaxTask || packLen == 0 || packLen > gitinput.MaxPack || field(h, 3) != 0 {
		return job.Request{}, errors.New("invalid request lengths")
	}
	text := make([]byte, int(treeLen+taskLen))
	if _, err := io.ReadFull(r, text); err != nil {
		return job.Request{}, err
	}
	tree, task := string(text[:treeLen]), string(text[treeLen:])
	if gitinput.ObjectFormat(tree) == "" {
		return job.Request{}, errors.New("invalid request Git tree")
	}
	if err := ValidateTask(task); err != nil {
		return job.Request{}, err
	}
	pack := make([]byte, int(packLen))
	_, err = io.ReadFull(r, pack)
	return job.Request{Source: job.Source{Tree: tree, Pack: pack}, Task: task}, err
}

func WriteResult(w io.Writer, patch []byte, status int) error {
	if len(patch) > MaxPatch || status < 0 || status > 255 || (status == 0) != (len(patch) > 0) {
		return errors.New("invalid patch result")
	}
	if _, err := w.Write(makeHeader("BASEOUT1", status, len(patch))); err != nil {
		return err
	}
	if status != 0 {
		return nil
	}
	digest := sha256.Sum256(patch)
	if _, err := w.Write(digest[:]); err != nil {
		return err
	}
	_, err := w.Write(patch)
	return err
}

func ReadResult(r io.Reader) ([]byte, error) {
	h, err := readHeader(r, "BASEOUT1")
	if err != nil {
		return nil, err
	}
	status, size := field(h, 0), field(h, 1)
	if status > 255 || size > MaxPatch || (status == 0) != (size > 0) || field(h, 2) != 0 || field(h, 3) != 0 {
		return nil, errors.New("invalid patch result header")
	}
	if status != 0 {
		return nil, fmt.Errorf("worker reported failure (stage %d)", status)
	}
	var expected [sha256.Size]byte
	if _, err := io.ReadFull(r, expected[:]); err != nil {
		return nil, err
	}
	patch := make([]byte, int(size))
	if _, err := io.ReadFull(r, patch); err != nil {
		return nil, err
	}
	if sha256.Sum256(patch) != expected {
		return nil, errors.New("patch result checksum mismatch")
	}
	if !bytes.HasPrefix(patch, []byte("diff --git ")) {
		return nil, errors.New("worker result has no Git diff header")
	}
	return patch, nil
}

func makeHeader(magic string, fields ...int) []byte {
	header := make([]byte, headerBytes)
	copy(header, magic)
	for i, value := range fields {
		binary.LittleEndian.PutUint32(header[8+4*i:], uint32(value))
	}
	return header
}

func readHeader(r io.Reader, magic string) ([]byte, error) {
	var header [headerBytes]byte
	if _, err := io.ReadFull(r, header[:]); err != nil {
		return nil, err
	}
	if string(header[:8]) != magic {
		return nil, errors.New("missing disk record")
	}
	return header[:], nil
}

func field(header []byte, index int) uint32 {
	return binary.LittleEndian.Uint32(header[8+4*index:])
}
