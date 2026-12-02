// Package research describes the only inputs and outputs of a public research worker.
package research

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"errors"
	"io"
	"net/netip"
	"net/url"
	"strings"
)

const (
	DiskSize  = 16 << 10
	ProxyAddr = "127.0.0.1:43192"
	ProxyOp   = 'P'
	Paired    = '1'
)

type Plan struct {
	Documents    []string `json:"documents"`
	Repositories []string `json:"repositories"`
}

type Result struct {
	Kind   string `json:"kind"`
	SHA256 string `json:"sha256,omitempty"`
	Bytes  int64  `json:"bytes,omitempty"`
	Commit string `json:"commit,omitempty"`
}

func Host(name string) bool {
	if len(name) > 253 || !strings.Contains(name, ".") || name != strings.ToLower(name) {
		return false
	}
	labels := strings.Split(name, ".")
	for _, label := range labels {
		if len(label) == 0 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for _, c := range label {
			if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-') {
				return false
			}
		}
	}
	// Require an alphabetic first TLD character to rule out alternate IPv4
	// spellings without depending on system resolver parsing.
	_, ipErr := netip.ParseAddr(name)
	tld := labels[len(labels)-1][0]
	return ipErr != nil && tld >= 'a' && tld <= 'z'
}

func (p Plan) Validate(allowed map[string]bool) error {
	if len(p.Documents) == 0 || len(p.Repositories) == 0 || len(p.Documents)+len(p.Repositories) > 8 {
		return errors.New("research requires documents and repositories, at most eight URLs total")
	}
	for _, urls := range [][]string{p.Documents, p.Repositories} {
		for _, raw := range urls {
			u, err := url.Parse(raw)
			if err != nil || len(raw) > 1024 || u.Scheme != "https" || !Host(u.Host) || u.User != nil ||
				u.RawQuery != "" || u.ForceQuery || strings.Contains(raw, "#") || !allowed[u.Host] {
				return errors.New("research URLs must be anonymous HTTPS on an approved hostname, without query or fragment")
			}
		}
	}
	return nil
}

func Write(w io.Writer, value any) error {
	data, err := json.Marshal(value)
	if err != nil || len(data) > DiskSize-8 {
		return errors.New("research record exceeds disk limit")
	}
	var disk [DiskSize]byte
	copy(disk[:4], "BCR1")
	binary.LittleEndian.PutUint32(disk[4:8], uint32(len(data)))
	copy(disk[8:], data)
	_, err = w.Write(disk[:])
	return err
}

func Read(r io.Reader, value any) error {
	var disk [DiskSize]byte
	if _, err := io.ReadFull(r, disk[:]); err != nil {
		return err
	}
	n := binary.LittleEndian.Uint32(disk[4:8])
	if string(disk[:4]) != "BCR1" || n == 0 || n > DiskSize-8 {
		return errors.New("invalid research disk record")
	}
	decoder := json.NewDecoder(bytes.NewReader(disk[8 : 8+n]))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(value); err != nil || decoder.Decode(new(json.RawMessage)) != io.EOF {
		return errors.New("invalid research record contents")
	}
	return nil
}
