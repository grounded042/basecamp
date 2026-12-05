// Package siwc implements OpenAI's Sign in with ChatGPT OAuth/OIDC protocol
// natively in Go and persists renewable grants in an owner-only file store
// beneath the private Basecamp service directory.
package siwc

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"syscall"
	"time"
)

const maxRecord = 64 << 10

const (
	enrollmentProbe = `{"basecamp_store_preflight":true}`

	reasonRevocationConfirmed   = "revocation_confirmed"
	reasonRevocationUnconfirmed = "revocation_unconfirmed"
	reasonCredentialRejected    = "credential_rejected"
)

var (
	ErrSessionMissing             = errors.New("no standing subscription session is enrolled")
	ErrRotationStorage            = errors.New("could not persist subscription rotation")
	ErrRevokedAfterStorageFailure = errors.New("OpenAI confirmed revocation after credential storage rejected the session")
	ErrSessionInvalid             = errors.New("subscription session is invalid or expiring")
	ErrRenewalNotReady            = errors.New("subscription renewal is not yet eligible")
	ErrRenewalFailed              = errors.New("subscription renewal failed; check authorization and enrollment")
	ErrEligibility                = errors.New("could not verify subscription model eligibility")
)

var (
	hostIDPattern   = regexp.MustCompile(`^urn:uuid:[0-9a-fA-F]{8}(?:-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}$`)
	clientIDPattern = regexp.MustCompile(`^oaiapp_[a-zA-Z0-9_-]{1,193}$`)
)

type Config struct {
	Registration string                              `json:"registration"`
	StoreDir     string                              `json:"store_dir,omitempty"`
	Authorize    func(context.Context, string) error `json:"-"`

	client *Client
	hooks  *storeHooks
}

type sessionStore interface {
	read() ([]byte, error)
	write([]byte) error
	remove() error
	failClosed(reason string, revocationConfirmed bool) error
	removeOrFailClosed(revocationConfirmed bool) error
	close() error
}

func (c Config) effectiveClient() *Client {
	if c.client != nil {
		return c.client
	}
	if synth := syntheticClientFromEnv(); synth != nil {
		return synth
	}
	return NewClient()
}

func (c Config) Action(ctx context.Context, action string) (_ string, err error) {
	if action != "enroll" && action != "access" && action != "revoke" {
		return "", errors.New("unknown standing SIWC operation")
	}
	if action == "enroll" && c.Authorize == nil {
		return "", errors.New("standing SIWC enrollment requires an owner browser authorization handoff")
	}
	for _, name := range []string{c.Registration, c.StoreDir} {
		if !filepath.IsAbs(name) || filepath.Clean(name) != name || strings.ContainsRune(name, 0) {
			return "", errors.New("standing SIWC requires clean absolute paths to the registration and store directory")
		}
	}
	owner, err := currentOwner()
	if err != nil {
		return "", err
	}
	if c.hooks != nil && c.hooks.owner != nil {
		owner = *c.hooks.owner
	}
	reg, err := readRegistration(c.Registration, owner)
	if err != nil {
		return "", err
	}

	store, err := openStore(ctx, c.StoreDir, action == "enroll", action == "revoke", c.hooks)
	if err != nil {
		return "", err
	}
	defer func() { err = errors.Join(err, store.close()) }()

	rawRecord, err := store.read()
	if err != nil {
		if action == "revoke" {
			// Allow revoke to clean up a truncated/corrupted local credential file
			// and clear any quarantine latch while warning remote revocation is unconfirmed.
			if rmErr := store.remove(); rmErr != nil {
				return "", errors.Join(err, rmErr)
			}
			return "", errors.New("cleared unreadable local session file, but remote revocation could not be confirmed; verify Basecamp is disconnected in ChatGPT Settings")
		}
		return "", err
	}

	client := c.effectiveClient()

	switch action {
	case "enroll":
		return "", c.actionEnroll(ctx, client, store, reg, rawRecord)
	case "access":
		return c.actionAccess(ctx, client, store, reg, rawRecord)
	case "revoke":
		return "", c.actionRevoke(ctx, client, store, reg, rawRecord)
	default:
		return "", errors.New("unknown standing SIWC operation")
	}
}

func (c Config) actionEnroll(ctx context.Context, client *Client, store sessionStore, reg RegistrationRecord, rawRecord []byte) error {
	invalidated, revConfirmed, reason := inspectInvalidatedRecord(rawRecord)
	if len(rawRecord) != 0 && string(rawRecord) != enrollmentProbe {
		allowReenroll := invalidated && (revConfirmed || reason == reasonCredentialRejected)
		if !allowReenroll {
			if invalidated {
				return errors.New("previous subscription session could not be confirmed revoked; disconnect Basecamp in ChatGPT Settings and revoke local state before re-enrolling")
			}
			return errors.New("a subscription session is already enrolled; revoke it before replacement")
		}
	}

	// Prove atomic write, readback, and removal work before opening the browser.
	if err := store.write([]byte(enrollmentProbe)); err != nil {
		return errors.Join(errors.New("subscription credential store write preflight failed"), err)
	}
	probe, probeErr := store.read()
	if string(probe) != enrollmentProbe {
		probeErr = errors.Join(probeErr, errors.New("subscription credential store readback preflight failed"))
	}
	if err := errors.Join(probeErr, store.remove()); err != nil {
		return err
	}

	enrollCtx, cancel := context.WithTimeout(ctx, 5*time.Minute)
	defer cancel()

	issued, err := client.Authorize(enrollCtx, AuthorizeOptions{
		AppName:         DefaultAppName,
		HostID:          reg.HostID,
		SavedClientID:   reg.ClientID,
		ExpectedSubject: reg.Subject,
		OpenBrowser:     c.Authorize,
	})
	if err != nil {
		return errors.Join(errors.New("standing SIWC enrollment failed; check authorization or disconnect Basecamp in ChatGPT Settings"), err)
	}

	if !usableSession(issued, reg) {
		return c.revokeRejectedEnroll(client, store, issued, errors.New("SIWC session record failed registration identity or scope verification"))
	}
	encoded, err := encodeSessionRecord(issued, reg)
	if err != nil {
		return c.revokeRejectedEnroll(client, store, issued, err)
	}
	if err := store.write(encoded); err != nil {
		return c.revokeRejectedEnroll(client, store, issued, err)
	}
	return nil
}

func (c Config) revokeRejectedEnroll(client *Client, store sessionStore, issued *SessionRecord, cause error) error {
	revokeCtx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	if revErr := client.Revoke(revokeCtx, issued); revErr == nil {
		cleanupErr := store.removeOrFailClosed(true)
		return errors.Join(ErrRotationStorage, ErrRevokedAfterStorageFailure, cause, cleanupErr)
	}
	cleanupErr := store.failClosed(reasonRevocationUnconfirmed, false)
	return errors.Join(ErrRotationStorage, cause, cleanupErr)
}

func (c Config) actionAccess(ctx context.Context, client *Client, store sessionStore, reg RegistrationRecord, rawRecord []byte) (string, error) {
	if len(rawRecord) == 0 || string(rawRecord) == enrollmentProbe {
		return "", ErrSessionMissing
	}
	if invalidated, _, _ := inspectInvalidatedRecord(rawRecord); invalidated {
		return "", ErrRenewalFailed
	}

	var rec SessionRecord
	if err := json.Unmarshal(rawRecord, &rec); err != nil || !usableSession(&rec, reg) {
		return "", ErrSessionInvalid
	}

	accessCtx, cancel := context.WithTimeout(ctx, time.Minute)
	defer cancel()

	nowMs := client.currentTime().UnixMilli()
	minLifeMs := minimumAccessLifetime.Milliseconds()

	needsRefresh := rec.PendingRefresh != nil ||
		rec.Credentials.AccessToken == "" ||
		rec.Credentials.ExpiresAt <= nowMs+minLifeMs ||
		(rec.RejectedAccessSHA256 != "" && sha256Hex(rec.Credentials.AccessToken) == rec.RejectedAccessSHA256)

	if needsRefresh {
		var checkpointStorageErr error
		var checkpointRecord *SessionRecord
		persistCheckpoint := func(pending *PendingRefresh) error {
			cp := rec
			cp.PendingRefresh = pending
			checkpointRecord = &cp
			encoded, err := encodeSessionRecord(&cp, reg)
			if err != nil {
				checkpointStorageErr = err
				return err
			}
			if err := store.write(encoded); err != nil {
				checkpointStorageErr = err
				return err
			}
			return nil
		}

		next, err := client.Refresh(accessCtx, &rec, persistCheckpoint)
		if err != nil {
			if checkpointStorageErr != nil {
				return "", c.handleRotationStorageFailure(client, store, checkpointRecord, checkpointStorageErr)
			}
			if errors.Is(err, ErrRenewalNotReady) {
				return "", ErrRenewalNotReady
			}
			if isPermanentRefreshError(err) {
				// Provider explicitly rejected the refresh token (e.g. invalid_grant,
				// refresh_token_reused). Record credential_rejected with
				// revocation_confirmed=false to distinguish rejection from HTTP 200 /revoke.
				cleanupErr := store.failClosed(reasonCredentialRejected, false)
				return "", errors.Join(ErrRenewalFailed, cleanupErr)
			}
			if isIdentityOrTokenFailure(err) {
				// Identity or response check failed (possibly after a refresh token was
				// issued). Attempt explicit revocation on the newest refresh token so
				// we know honestly whether the remote session was revoked.
				target := &rec
				if checkpointRecord != nil {
					target = checkpointRecord
				}
				revokeCtx, revokeCancel := context.WithTimeout(context.Background(), 20*time.Second)
				revErr := client.Revoke(revokeCtx, target)
				revokeCancel()
				var cleanupErr error
				if revErr == nil {
					cleanupErr = store.failClosed(reasonRevocationConfirmed, true)
				} else {
					cleanupErr = store.failClosed(reasonRevocationUnconfirmed, false)
				}
				return "", errors.Join(ErrRenewalFailed, cleanupErr)
			}
			// Transient error (e.g. JWKS 503, network outage, cancellation): preserve
			// session.json (including any durable PendingRefresh checkpoint).
			return "", errors.Join(ErrRenewalFailed, ctx.Err())
		}

		if !usableSession(next, reg) || next.PendingRefresh != nil {
			revokeCtx, revokeCancel := context.WithTimeout(context.Background(), 20*time.Second)
			revErr := client.Revoke(revokeCtx, next)
			revokeCancel()
			var cleanupErr error
			if revErr == nil {
				cleanupErr = store.failClosed(reasonRevocationConfirmed, true)
			} else {
				cleanupErr = store.failClosed(reasonRevocationUnconfirmed, false)
			}
			return "", errors.Join(ErrRenewalFailed, cleanupErr)
		}

		encoded, err := encodeSessionRecord(next, reg)
		if err != nil {
			return "", c.handleRotationStorageFailure(client, store, next, err)
		}
		if err := store.write(encoded); err != nil {
			return "", c.handleRotationStorageFailure(client, store, next, err)
		}
		rec = *next
	}

	nowMs = client.currentTime().UnixMilli()
	accessToken := rec.Credentials.AccessToken
	if accessToken == "" || rec.Credentials.ExpiresAt <= nowMs+minLifeMs {
		return "", ErrSessionInvalid
	}
	if rec.RejectedAccessSHA256 != "" && sha256Hex(accessToken) == rec.RejectedAccessSHA256 {
		// Prevent repeated use of a previously rejected access token even if
		// re-issued by a misbehaving server.
		return "", ErrSessionInvalid
	}

	models, err := client.ListModels(accessCtx, accessToken)
	if err != nil {
		if isAccessCredentialRejection(err) {
			// Strip the rejected access token and persist its SHA-256 digest so it
			// can never be reused on subsequent calls, without falsely claiming
			// confirmed remote OAuth revocation.
			stripped := rec
			credsCopy := *rec.Credentials
			credsCopy.AccessToken = ""
			credsCopy.ExpiresAt = 0
			stripped.Credentials = &credsCopy
			stripped.RejectedAccessSHA256 = sha256Hex(accessToken)
			var cleanupErr error
			encoded, encErr := encodeSessionRecord(&stripped, reg)
			if encErr != nil {
				cleanupErr = store.failClosed(reasonCredentialRejected, false)
			} else if writeErr := store.write(encoded); writeErr != nil {
				cleanupErr = errors.Join(writeErr, store.failClosed(reasonCredentialRejected, false))
			}
			return "", errors.Join(ErrSessionInvalid, cleanupErr)
		}
		return "", errors.Join(ErrEligibility, ctx.Err())
	}
	if !slices.ContainsFunc(models, func(m Model) bool { return m.Slug == DefaultModel }) {
		return "", ErrEligibility
	}
	return accessToken, nil
}

func (c Config) handleRotationStorageFailure(client *Client, store sessionStore, rejected *SessionRecord, storageErr error) error {
	revokeCtx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	if revErr := client.Revoke(revokeCtx, rejected); revErr == nil {
		cleanupErr := store.removeOrFailClosed(true)
		return errors.Join(ErrRotationStorage, ErrRevokedAfterStorageFailure, storageErr, cleanupErr)
	}
	cleanupErr := store.failClosed(reasonRevocationUnconfirmed, false)
	return errors.Join(ErrRotationStorage, storageErr, cleanupErr)
}

func (c Config) actionRevoke(ctx context.Context, client *Client, store sessionStore, reg RegistrationRecord, rawRecord []byte) error {
	if len(rawRecord) == 0 || string(rawRecord) == enrollmentProbe {
		return ErrSessionMissing
	}
	if invalidated, revConfirmed, reason := inspectInvalidatedRecord(rawRecord); invalidated {
		if err := store.remove(); err != nil {
			return err
		}
		if revConfirmed {
			return nil
		}
		if reason == reasonCredentialRejected {
			return errors.New("cleared local session rejected by OpenAI, but remote revocation was not explicitly confirmed; verify Basecamp in ChatGPT Settings if needed")
		}
		return errors.New("cleared local invalidated session, but remote revocation was never confirmed; verify Basecamp is disconnected in ChatGPT Settings")
	}

	var rec SessionRecord
	if err := json.Unmarshal(rawRecord, &rec); err != nil || !usableSession(&rec, reg) {
		return ErrSessionInvalid
	}

	revokeCtx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	if err := client.Revoke(revokeCtx, &rec); err != nil {
		// Per OpenAI SIWC guidance, clear local tokens even when remote revocation
		// cannot be confirmed, recording revocation_confirmed=false and warning the operator.
		cleanupErr := store.failClosed(reasonRevocationUnconfirmed, false)
		return errors.Join(ErrRevocationFailed, errors.New("cleared local credentials, but remote revocation could not be confirmed; disconnect Basecamp in ChatGPT Settings"), cleanupErr)
	}
	return store.removeOrFailClosed(true)
}

func inspectInvalidatedRecord(data []byte) (invalidated bool, revocationConfirmed bool, reason string) {
	if len(data) == 0 {
		return false, false, ""
	}
	var meta struct {
		Status              string `json:"status"`
		RevocationConfirmed bool   `json:"revocation_confirmed"`
		Reason              string `json:"reason"`
	}
	if json.Unmarshal(data, &meta) != nil {
		return false, false, ""
	}
	return meta.Status == "reauth_required", meta.RevocationConfirmed, meta.Reason
}

func encodeSessionRecord(rec *SessionRecord, reg RegistrationRecord) ([]byte, error) {
	if rec == nil || rec.ClientID != reg.ClientID || rec.Subject != reg.Subject || rec.Status != "connected" {
		return nil, errors.New("SIWC session record failed registration identity verification")
	}
	data, err := json.Marshal(rec)
	if err != nil {
		return nil, errors.New("invalid SIWC session record")
	}
	data = append(data, '\n')
	if len(data) == 0 || len(data) > maxRecord || data[0] != '{' || !json.Valid(data) {
		return nil, errors.New("invalid SIWC session record")
	}
	return data, nil
}

func readRegistration(name string, owner ownerID) (RegistrationRecord, error) {
	var reg RegistrationRecord
	if name == "/nix/store" || strings.HasPrefix(name, "/nix/store/") {
		return reg, errors.New("SIWC registration may not live in /nix/store")
	}
	file, err := os.OpenFile(name, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return reg, errors.New("could not open the verified Basecamp SIWC registration")
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil || checkOwnerAndMode(info, owner, false, storeFilePerm) != nil || info.Size() <= 0 || info.Size() > maxRecord {
		return reg, errors.New("SIWC registration must be an owner-only mode-0600 regular file")
	}
	if err := checkNoACLFD(file.Fd()); err != nil {
		return reg, err
	}
	if linfo, err := os.Lstat(name); err != nil || !os.SameFile(linfo, info) {
		return reg, errors.New("SIWC registration changed during read")
	}
	data, err := io.ReadAll(io.LimitReader(file, maxRecord+1))
	if err != nil || len(data) == 0 || len(data) > maxRecord || json.Unmarshal(data, &reg) != nil {
		return reg, errors.New("could not read the verified Basecamp SIWC registration")
	}
	if !hostIDPattern.MatchString(reg.HostID) || !clientIDPattern.MatchString(reg.ClientID) || reg.Subject == "" {
		return reg, errors.New("SIWC registration is incomplete or invalid")
	}
	return reg, nil
}
