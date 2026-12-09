// Package diskio frames the only bytes accepted from the worker's result disk.
// The host never mounts that disk or interprets a guest-controlled filesystem.
package diskio

import (
	"bytes"
	"context"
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
)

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
	if gitinput.ObjectFormat(req.Source.Tree) == "" || len(req.Source.Pack) == 0 || uint64(len(req.Source.Pack)) > uint64(^uint32(0)) {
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

// WriteSource stages the header and streams Git's pack into a read-only
// block device. Backfill its size so index-pack receives just the pack.
func WriteSource(ctx context.Context, disk io.WriteSeeker, req job.Request, legacy bool) error {
	if err := ValidateTask(req.Task); err != nil {
		return err
	}
	if gitinput.ObjectFormat(req.Source.Tree) == "" {
		return errors.New("invalid request source")
	}
	start, err := disk.Seek(0, io.SeekCurrent)
	if err != nil {
		return err
	}
	magic := "BASEIN02"
	if legacy {
		magic = "BASEIN01"
	}
	if _, err := disk.Write(makeHeader(magic, len(req.Source.Tree), len(req.Task))); err != nil {
		return err
	}
	if _, err := io.WriteString(disk, req.Source.Tree+req.Task); err != nil {
		return err
	}
	if err := req.Source.WritePack(ctx, disk); err != nil {
		return err
	}
	end, err := disk.Seek(0, io.SeekCurrent)
	if err != nil {
		return err
	}
	if _, err := disk.Write(make([]byte, (sectorSize-end%sectorSize)%sectorSize)); err != nil {
		return err
	}
	packSize := end - start - int64(headerBytes+len(req.Source.Tree)+len(req.Task))
	if packSize <= 0 || (legacy && uint64(packSize) > uint64(^uint32(0))) {
		return errors.New("invalid source pack size for request disk format")
	}
	if _, err := disk.Seek(start, io.SeekStart); err != nil {
		return err
	}
	_, err = disk.Write(makeHeader(magic, len(req.Source.Tree), len(req.Task), int(uint32(packSize)), int(packSize>>32)))
	return err
}

func ReadRequest(r io.Reader) (job.Request, error) {
	h, err := readHeader(r, "BASEIN01", "BASEIN02")
	if err != nil {
		return job.Request{}, err
	}
	treeLen, taskLen := field(h, 0), field(h, 1)
	legacy := string(h[:8]) == "BASEIN01"
	packLen := int64(uint64(field(h, 2)) | uint64(field(h, 3))<<32)
	if (treeLen != 40 && treeLen != 64) || taskLen > MaxTask || packLen <= 0 || (legacy && field(h, 3) != 0) {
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
	return job.Request{Source: job.SourceFromReader(tree, &io.LimitedReader{R: r, N: packLen}), Task: task}, nil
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

func readHeader(r io.Reader, magic ...string) ([]byte, error) {
	var header [headerBytes]byte
	if _, err := io.ReadFull(r, header[:]); err != nil {
		return nil, err
	}
	for _, allowed := range magic {
		if string(header[:8]) == allowed {
			return header[:], nil
		}
	}
	return nil, errors.New("missing disk record")
}

func field(header []byte, index int) uint32 {
	return binary.LittleEndian.Uint32(header[8+4*index:])
}
