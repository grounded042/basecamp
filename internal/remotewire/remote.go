// Package remotewire defines the fixed messages on the offline worker's
// host-initiated control channel and its read-only request disk.
package remotewire

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"io"

	"github.com/grounded042/basecamp/internal/diskio"
	"github.com/grounded042/basecamp/internal/job"
)

const (
	Workspace = "/var/lib/basecamp-job/workspace"
	Ready     = 'R'
	Stream    = 'W'
	Finish    = 'E'
	Logs      = 'L'
	OK        = '1'
)

func WriteRequest(ctx context.Context, w io.WriteSeeker, req job.Request, verifier [sha256.Size]byte) error {
	var header [512]byte
	copy(header[:8], "BCREMOT2")
	copy(header[8:], verifier[:])
	if _, err := w.Write(header[:]); err != nil {
		return err
	}
	return diskio.WriteSource(ctx, w, req, false)
}

func ReadRequest(r io.Reader) (job.Request, [sha256.Size]byte, error) {
	var header [512]byte
	var verifier [sha256.Size]byte
	if _, err := io.ReadFull(r, header[:]); err != nil {
		return job.Request{}, verifier, err
	}
	if string(header[:8]) != "BCREMOT2" {
		return job.Request{}, verifier, errors.New("missing remote worker request")
	}
	copy(verifier[:], header[8:])
	req, err := diskio.ReadRequest(r)
	return req, verifier, err
}

// Patch frames bound individual reads and distinguish a successful export
// from a broken connection. There is no cumulative frame or patch limit.
const maxFrame = 64 << 10

type PatchWriter struct{ io.Writer }

func (w PatchWriter) Write(p []byte) (int, error) {
	written := 0
	for len(p) != 0 {
		size := min(maxFrame, len(p))
		if err := binary.Write(w.Writer, binary.LittleEndian, uint32(size)); err != nil {
			return written, err
		}
		n, err := w.Writer.Write(p[:size])
		written += n
		if err != nil {
			return written, err
		}
		if n != size {
			return written, io.ErrShortWrite
		}
		p = p[size:]
	}
	return written, nil
}

func (w PatchWriter) Complete() error {
	return binary.Write(w.Writer, binary.LittleEndian, uint32(0))
}

func ReadPatch(out io.Writer, in io.Reader) error {
	buffer := make([]byte, maxFrame)
	var header [4]byte
	haveData := false
	for {
		if _, err := io.ReadFull(in, header[:]); err != nil {
			return errors.Join(errors.New("incomplete worker patch stream"), err)
		}
		size := binary.LittleEndian.Uint32(header[:])
		if size == 0 && haveData {
			return nil
		}
		if size == 0 || size > uint32(len(buffer)) {
			return errors.New("empty patch or invalid worker patch frame")
		}
		data := buffer[:size]
		if _, err := io.ReadFull(in, data); err != nil {
			return err
		}
		n, err := out.Write(data)
		if err != nil {
			return err
		}
		if n != len(data) {
			return io.ErrShortWrite
		}
		haveData = true
	}
}
