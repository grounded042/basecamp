// Package siwc keeps the renewable grant in the Mac's Keychain and delegates
// OAuth and identity verification to the pinned SIWC DevKit.
package siwc

import (
	"bufio"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"syscall"
	"time"
)

const maxRecord = 64 << 10

var (
	ErrSessionMissing             = errors.New("no standing subscription session is enrolled")
	ErrRotationStorage            = errors.New("could not persist subscription rotation")
	ErrRevokedAfterStorageFailure = errors.New("OpenAI confirmed revocation after Keychain rejected the session")
	ErrSessionInvalid             = errors.New("subscription session is invalid or expiring")
	ErrRenewalNotReady            = errors.New("subscription renewal is not yet eligible")
	ErrRenewalFailed              = errors.New("subscription renewal failed; check authorization and enrollment")
	ErrEligibility                = errors.New("could not verify subscription model eligibility")
)

const enrollmentProbe = `{"basecamp_keychain_preflight":true}`

type Config struct {
	Node         string `json:"node"`
	Helper       string `json:"helper"`
	HelperSHA256 string `json:"helper_sha256"`
	DevKit       string `json:"devkit"`
	Registration string `json:"registration"`
	Keychain     string `json:"-"`
}

type sessionStore interface {
	read() ([]byte, error)
	write([]byte) error
	remove() error
	close() error
}

func (c Config) Action(ctx context.Context, action string) (_ string, err error) {
	if action != "enroll" && action != "access" && action != "revoke" {
		return "", errors.New("unknown standing SIWC operation")
	}
	for _, name := range []string{c.Node, c.Helper, c.DevKit, c.Registration, c.Keychain} {
		if !filepath.IsAbs(name) {
			return "", errors.New("standing SIWC requires absolute paths to the reviewed host tools and registration")
		}
	}
	// Running the exact bytes through stdin would share the private record's
	// channel. Keep the reviewed script in the owner's trusted tools directory.
	helper, err := readBounded(c.Helper)
	if err != nil {
		return "", err
	}
	digest := sha256.Sum256(helper)
	if hex.EncodeToString(digest[:]) != c.HelperSHA256 {
		return "", errors.New("standing SIWC helper differs from the reviewed SHA-256")
	}
	registration, err := readBounded(c.Registration)
	if err != nil || !json.Valid(registration) {
		return "", errors.New("could not read the verified Basecamp SIWC registration")
	}
	if info, err := os.Lstat(c.Keychain); err != nil || !info.Mode().IsRegular() || info.Mode().Perm()&0o077 != 0 {
		return "", errors.New("standing SIWC requires a dedicated owner-only Keychain")
	}
	store, err := openStore(c.Keychain)
	if err != nil {
		return "", err
	}
	defer func() { err = errors.Join(err, store.close()) }()
	record, err := store.read()
	if err != nil {
		return "", err
	}
	if action == "enroll" {
		if len(record) != 0 && string(record) != enrollmentProbe {
			return "", errors.New("a subscription session is already enrolled; revoke it before replacement")
		}
		// Prove this exact binary can use the item before asking OpenAI to issue a grant.
		if err := store.write([]byte(enrollmentProbe)); err != nil {
			return "", errors.Join(errors.New("subscription Keychain write preflight failed"), err)
		}
		probe, probeErr := store.read()
		if string(probe) != enrollmentProbe {
			probeErr = errors.Join(probeErr, errors.New("subscription Keychain readback preflight failed"))
		}
		if err := errors.Join(probeErr, store.remove()); err != nil {
			return "", err
		}
		record = nil
	} else if len(record) == 0 || string(record) == enrollmentProbe {
		return "", ErrSessionMissing
	}
	input, err := json.Marshal(struct {
		Registration json.RawMessage `json:"registration"`
		Record       json.RawMessage `json:"record"`
	}{registration, record})
	if err != nil {
		return "", errors.New("invalid Keychain subscription record")
	}
	limit := time.Minute
	if action == "enroll" {
		limit = 5 * time.Minute
	}
	ctx, cancel := context.WithTimeout(ctx, limit)
	defer cancel()
	cmd := exec.CommandContext(ctx, c.Node, c.Helper, c.DevKit, action)
	cmd.Dir = "/"
	cmd.Env = []string{"PATH=/usr/bin:/bin", "LC_ALL=C"}
	// Neither SDK errors nor stdout records may reach logs or the terminal.
	cmd.WaitDelay = 2 * time.Second
	stdin, err := cmd.StdinPipe()
	if err != nil {
		return "", err
	}
	defer stdin.Close()
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return "", err
	}
	if err := cmd.Start(); err != nil {
		return "", errors.New("could not launch the reviewed SIWC helper")
	}
	stopClose := context.AfterFunc(ctx, func() {
		_ = stdin.Close()
		_ = stdout.Close()
	})
	defer stopClose()
	if _, err := stdin.Write(append(input, '\n')); err != nil {
		_ = stdin.Close()
		_ = stdout.Close()
		_ = cmd.Wait()
		return "", errors.New("could not send the private SIWC helper input")
	}
	rejected := false
	access, outputErr := readSessionOutput(stdout, action, func(record []byte) error {
		storeErr := store.write(record)
		ack := "stored\n"
		if storeErr != nil {
			ack = "rejected\n"
			rejected = true
		}
		_, ackErr := io.WriteString(stdin, ack)
		if storeErr != nil {
			return errors.Join(ErrRotationStorage, storeErr, ackErr)
		}
		return ackErr
	})
	_ = stdin.Close()
	// Let the helper revoke rejected credentials before its bounded exit.
	_ = stdout.Close()
	if err := cmd.Wait(); err != nil || outputErr != nil {
		var exit *exec.ExitError
		safeErr := errors.New("standing SIWC operation failed; check enrollment or disconnect Basecamp in ChatGPT Settings")
		if errors.As(err, &exit) {
			switch exit.ExitCode() {
			case 2:
				if rejected {
					safeErr = ErrRevokedAfterStorageFailure
				}
			case 3, 6:
				safeErr = ErrSessionInvalid
			case 4:
				safeErr = ErrRenewalNotReady
			case 5:
				safeErr = ErrRenewalFailed
			case 7:
				safeErr = ErrEligibility
			}
		}
		return "", errors.Join(safeErr, outputErr, ctx.Err())
	}
	if action == "revoke" {
		return "", store.remove()
	}
	return access, nil
}

func readSessionOutput(r io.Reader, action string, save func([]byte) error) (string, error) {
	lines := bufio.NewScanner(r)
	lines.Buffer(make([]byte, 4096), maxRecord)
	access, saved := "", 0
	for lines.Scan() {
		var msg struct {
			Record json.RawMessage `json:"record"`
			Access string          `json:"access"`
		}
		if json.Unmarshal(lines.Bytes(), &msg) != nil || access != "" ||
			(action == "revoke" || (len(msg.Record) == 0) == (msg.Access == "")) {
			return "", errors.New("invalid SIWC helper reply")
		}
		if len(msg.Record) != 0 {
			saved++
			if saved > 2 || msg.Record[0] != '{' {
				return "", errors.New("invalid SIWC rotation record")
			}
			if err := save(msg.Record); err != nil {
				return "", err
			}
		} else if action == "access" {
			access = msg.Access
		} else {
			return "", errors.New("unexpected subscription access token during enrollment")
		}
	}
	if lines.Err() != nil || (action == "enroll" && saved != 1) || (action == "access" && access == "") {
		return "", errors.New("incomplete SIWC helper reply")
	}
	return access, nil
}

func readBounded(name string) ([]byte, error) {
	file, err := os.OpenFile(name, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, errors.New("could not open the standing SIWC host inputs")
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Size() > maxRecord {
		return nil, errors.New("invalid standing SIWC host input")
	}
	data, err := io.ReadAll(io.LimitReader(file, maxRecord+1))
	if err != nil || len(data) > maxRecord {
		return nil, errors.New("invalid standing SIWC host input")
	}
	return data, nil
}
