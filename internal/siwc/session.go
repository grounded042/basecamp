// Package siwc persists the renewable SIWC grant in an owner-only file store
// beneath the private Basecamp service directory and delegates OAuth and
// identity verification to the pinned SIWC DevKit.
package siwc

import (
	"bufio"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"syscall"
	"time"
)

const maxRecord = 64 << 10

var (
	ErrSessionMissing             = errors.New("no standing subscription session is enrolled")
	ErrRotationStorage            = errors.New("could not persist subscription rotation")
	ErrRevokedAfterStorageFailure = errors.New("OpenAI confirmed revocation after credential storage rejected the session")
	ErrSessionInvalid             = errors.New("subscription session is invalid or expiring")
	ErrRenewalNotReady            = errors.New("subscription renewal is not yet eligible")
	ErrRenewalFailed              = errors.New("subscription renewal failed; check authorization and enrollment")
	ErrEligibility                = errors.New("could not verify subscription model eligibility")
)

const (
	enrollmentProbe              = `{"basecamp_store_preflight":true}`
	invalidatedRevokedRecord     = "{\"status\":\"reauth_required\",\"revocation_confirmed\":true}\n"
	invalidatedUnconfirmedRecord = "{\"status\":\"reauth_required\",\"revocation_confirmed\":false}\n"
)

var (
	hostIDPattern   = regexp.MustCompile(`^urn:uuid:[0-9a-fA-F]{8}(?:-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}$`)
	clientIDPattern = regexp.MustCompile(`^oaiapp_[a-zA-Z0-9_-]{1,193}$`)
)

type Config struct {
	Node         string                              `json:"node"`
	Helper       string                              `json:"helper"`
	HelperSHA256 string                              `json:"helper_sha256"`
	DevKit       string                              `json:"devkit"`
	Registration string                              `json:"registration"`
	StoreDir     string                              `json:"store_dir,omitempty"`
	Authorize    func(context.Context, string) error `json:"-"`

	hooks *storeHooks
}

type registrationRecord struct {
	HostID   string `json:"hostId"`
	ClientID string `json:"clientId"`
	Subject  string `json:"subject"`
}

type sessionStore interface {
	read() ([]byte, error)
	write([]byte) error
	remove() error
	invalidate(revocationConfirmed bool) error
	close() error
}

func (c Config) Action(ctx context.Context, action string) (_ string, err error) {
	if action != "enroll" && action != "access" && action != "revoke" {
		return "", errors.New("unknown standing SIWC operation")
	}
	if action == "enroll" && c.Authorize == nil {
		return "", errors.New("standing SIWC enrollment requires an owner browser authorization handoff")
	}
	for _, name := range []string{c.Node, c.Helper, c.DevKit, c.Registration, c.StoreDir} {
		if !filepath.IsAbs(name) || filepath.Clean(name) != name || strings.ContainsRune(name, 0) {
			return "", errors.New("standing SIWC requires clean absolute paths to the reviewed host tools, registration, and store directory")
		}
	}
	owner, err := currentOwner()
	if err != nil {
		return "", err
	}
	if c.hooks != nil && c.hooks.owner != nil {
		owner = *c.hooks.owner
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
	registration, reg, err := readRegistration(c.Registration, owner)
	if err != nil {
		return "", err
	}
	store, err := openStore(ctx, c.StoreDir, action == "enroll", c.hooks)
	if err != nil {
		return "", err
	}
	defer func() { err = errors.Join(err, store.close()) }()

	record, err := store.read()
	if err != nil {
		return "", err
	}
	invalidated, revocationConfirmed := isInvalidatedRecord(record)
	switch action {
	case "enroll":
		if len(record) != 0 && string(record) != enrollmentProbe && !(invalidated && revocationConfirmed) {
			if invalidated {
				return "", errors.New("previous subscription session could not be confirmed revoked; disconnect Basecamp in ChatGPT Settings and revoke local state before re-enrolling")
			}
			return "", errors.New("a subscription session is already enrolled; revoke it before replacement")
		}
		// Prove atomic write, readback, and removal work before requesting a grant.
		if err := store.write([]byte(enrollmentProbe)); err != nil {
			return "", errors.Join(errors.New("subscription credential store write preflight failed"), err)
		}
		probe, probeErr := store.read()
		if string(probe) != enrollmentProbe {
			probeErr = errors.Join(probeErr, errors.New("subscription credential store readback preflight failed"))
		}
		if err := errors.Join(probeErr, store.remove()); err != nil {
			return "", err
		}
		record = nil
	case "access":
		if len(record) == 0 || string(record) == enrollmentProbe {
			return "", ErrSessionMissing
		}
		if invalidated {
			return "", ErrRenewalFailed
		}
	case "revoke":
		if len(record) == 0 || string(record) == enrollmentProbe {
			return "", ErrSessionMissing
		}
		if invalidated {
			if err := store.remove(); err != nil {
				return "", err
			}
			if !revocationConfirmed {
				return "", errors.New("cleared local invalidated session, but remote revocation was never confirmed; verify Basecamp is disconnected in ChatGPT Settings")
			}
			return "", nil
		}
	}

	input, err := json.Marshal(struct {
		Registration json.RawMessage `json:"registration"`
		Record       json.RawMessage `json:"record"`
	}{registration, record})
	if err != nil {
		return "", errors.New("invalid stored subscription record")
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
	onAuth := func(rawURL string) error {
		if err := validateAuthorizeURL(rawURL, reg); err != nil {
			_, _ = io.WriteString(stdin, "aborted\n")
			return err
		}
		if err := c.Authorize(ctx, rawURL); err != nil {
			_, _ = io.WriteString(stdin, "aborted\n")
			return errors.New("owner browser authorization handoff failed")
		}
		_, ackErr := io.WriteString(stdin, "opened\n")
		return ackErr
	}
	onSave := func(next []byte) error {
		storeErr := validateSessionRecord(next, reg)
		if storeErr == nil {
			storeErr = store.write(next)
		}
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
	}
	access, outputErr := readSessionOutput(stdout, action, onAuth, onSave)
	_ = stdin.Close()
	// Let the helper revoke rejected credentials before its bounded exit.
	_ = stdout.Close()
	waitErr := cmd.Wait()
	if waitErr != nil || outputErr != nil {
		var exit *exec.ExitError
		exitCode := -1
		if errors.As(waitErr, &exit) {
			exitCode = exit.ExitCode()
		}
		safeErr := errors.New("standing SIWC operation failed; check enrollment or disconnect Basecamp in ChatGPT Settings")
		switch exitCode {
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
		case 8:
			safeErr = ErrRenewalFailed
		}
		var cleanupErr error
		if action == "access" {
			if rejected {
				// Fail closed after a rotation storage failure so invalidated
				// pre-rotation or revoked checkpoint credentials are never reused.
				if exitCode == 2 {
					cleanupErr = store.remove()
				} else {
					cleanupErr = store.invalidate(false)
				}
			} else if exitCode == 8 {
				// Provider permanently rejected/revoked the refresh token or identity.
				cleanupErr = store.invalidate(true)
			}
		}
		return "", errors.Join(safeErr, outputErr, cleanupErr, ctx.Err())
	}
	if action == "revoke" {
		return "", store.remove()
	}
	return access, nil
}

func readSessionOutput(r io.Reader, action string, authorize func(string) error, save func([]byte) error) (string, error) {
	lines := bufio.NewScanner(r)
	lines.Buffer(make([]byte, 4096), maxRecord)
	access, saved, authorized := "", 0, 0
	for lines.Scan() {
		var msg struct {
			AuthorizeURL string          `json:"authorizeUrl"`
			Record       json.RawMessage `json:"record"`
			Access       string          `json:"access"`
		}
		if json.Unmarshal(lines.Bytes(), &msg) != nil || access != "" {
			return "", errors.New("invalid SIWC helper reply")
		}
		fields := 0
		if msg.AuthorizeURL != "" {
			fields++
		}
		if len(msg.Record) != 0 {
			fields++
		}
		if msg.Access != "" {
			fields++
		}
		if action == "revoke" || fields != 1 {
			return "", errors.New("invalid SIWC helper reply")
		}
		switch {
		case msg.AuthorizeURL != "":
			if action != "enroll" || authorized > 0 || saved > 0 || authorize == nil {
				return "", errors.New("unexpected browser authorization request")
			}
			authorized++
			if err := authorize(msg.AuthorizeURL); err != nil {
				return "", err
			}
		case len(msg.Record) != 0:
			saved++
			if saved > 2 || msg.Record[0] != '{' {
				return "", errors.New("invalid SIWC rotation record")
			}
			if err := save(msg.Record); err != nil {
				return "", err
			}
		case msg.Access != "":
			if action != "access" {
				return "", errors.New("unexpected subscription access token during enrollment")
			}
			access = msg.Access
		}
	}
	if lines.Err() != nil || (action == "enroll" && saved != 1) || (action == "access" && access == "") {
		return "", errors.New("incomplete SIWC helper reply")
	}
	return access, nil
}

func isInvalidatedRecord(data []byte) (bool, bool) {
	if len(data) == 0 {
		return false, false
	}
	var meta struct {
		Status              string `json:"status"`
		RevocationConfirmed bool   `json:"revocation_confirmed"`
	}
	if json.Unmarshal(data, &meta) != nil {
		return false, false
	}
	return meta.Status == "reauth_required", meta.RevocationConfirmed
}

func validateSessionRecord(data []byte, reg registrationRecord) error {
	if len(data) == 0 || len(data) > maxRecord || data[0] != '{' || !json.Valid(data) {
		return errors.New("invalid SIWC session record")
	}
	var rec struct {
		ClientID string `json:"clientId"`
		Subject  string `json:"subject"`
		Status   string `json:"status"`
	}
	if json.Unmarshal(data, &rec) != nil ||
		rec.ClientID != reg.ClientID || rec.Subject != reg.Subject || rec.Status != "connected" {
		return errors.New("SIWC session record failed registration identity verification")
	}
	return nil
}

func validateAuthorizeURL(raw string, reg registrationRecord) error {
	if len(raw) == 0 || len(raw) > 4096 {
		return errors.New("invalid SIWC authorization URL")
	}
	for _, r := range raw {
		if r < 0x20 || r == 0x7f {
			return errors.New("invalid SIWC authorization URL")
		}
	}
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "https" || u.Host != "auth.openai.com" || u.User != nil || u.Fragment != "" {
		return errors.New("SIWC authorization URL must target https://auth.openai.com")
	}
	q := u.Query()
	if q.Get("response_type") != "code" ||
		q.Get("client_id") != reg.ClientID ||
		q.Get("ext_agent_host_id") != reg.HostID ||
		q.Get("code_challenge_method") != "S256" ||
		q.Get("code_challenge") == "" ||
		q.Get("state") == "" ||
		q.Get("nonce") == "" {
		return errors.New("SIWC authorization URL failed OAuth parameter validation")
	}
	redir, err := url.Parse(q.Get("redirect_uri"))
	if err != nil || redir.Scheme != "http" || redir.Hostname() != "127.0.0.1" ||
		redir.Path != "/auth/callback" || redir.RawQuery != "" || redir.Fragment != "" || redir.User != nil {
		return errors.New("SIWC authorization URL must use a loopback /auth/callback redirect")
	}
	port, err := strconv.Atoi(redir.Port())
	if err != nil || port < 1 || port > 65535 {
		return errors.New("SIWC authorization URL redirect port is invalid")
	}
	return nil
}

func readRegistration(name string, owner ownerID) ([]byte, registrationRecord, error) {
	var reg registrationRecord
	if name == "/nix/store" || strings.HasPrefix(name, "/nix/store/") {
		return nil, reg, errors.New("SIWC registration may not live in /nix/store")
	}
	file, err := os.OpenFile(name, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, reg, errors.New("could not open the verified Basecamp SIWC registration")
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil || checkOwnerAndMode(info, owner, false, storeFilePerm) != nil || info.Size() <= 0 || info.Size() > maxRecord {
		return nil, reg, errors.New("SIWC registration must be an owner-only mode-0600 regular file")
	}
	if linfo, err := os.Lstat(name); err != nil || !os.SameFile(linfo, info) {
		return nil, reg, errors.New("SIWC registration changed during read")
	}
	data, err := io.ReadAll(io.LimitReader(file, maxRecord+1))
	if err != nil || len(data) == 0 || len(data) > maxRecord || json.Unmarshal(data, &reg) != nil {
		return nil, reg, errors.New("could not read the verified Basecamp SIWC registration")
	}
	if !hostIDPattern.MatchString(reg.HostID) || !clientIDPattern.MatchString(reg.ClientID) || reg.Subject == "" {
		return nil, reg, errors.New("SIWC registration is incomplete or invalid")
	}
	return data, reg, nil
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
