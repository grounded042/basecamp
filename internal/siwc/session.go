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

	reasonRevocationConfirmed     = "revocation_confirmed"
	reasonRevocationUnconfirmed   = "revocation_unconfirmed"
	reasonCredentialRejected      = "credential_rejected"
	reasonRefreshInterrupted      = "refresh_interrupted"
	reasonRefreshOutcomeUncertain = "refresh_outcome_uncertain"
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

	store, err := openStore(ctx, c.StoreDir, action == "enroll", c.hooks)
	if err != nil {
		return "", err
	}
	defer func() { err = errors.Join(err, store.close()) }()

	rawRecord, err := store.read()
	if err != nil {
		if action == "revoke" {
			// Allow revoke to clean up a truncated/corrupted local credential file
			// while warning that remote revocation could not be confirmed.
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
	if len(rawRecord) != 0 && string(rawRecord) != enrollmentProbe {
		var existing SessionRecord
		if json.Unmarshal(rawRecord, &existing) == nil {
			switch existing.Status {
			case StatusReauthRequired:
				allowReenroll := existing.RevocationConfirmed || existing.Reason == reasonCredentialRejected
				if !allowReenroll {
					return errors.New("previous subscription session could not be confirmed revoked; disconnect Basecamp in ChatGPT Settings and revoke local state before re-enrolling")
				}
			case StatusRefreshInProgress:
				return errors.New("previous subscription refresh was interrupted with an unconfirmed remote state; disconnect Basecamp in ChatGPT Settings and revoke local state before re-enrolling")
			default:
				return errors.New("a subscription session is already enrolled; revoke it before replacement")
			}
		} else {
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
		if errors.Is(err, ErrRevocationConfirmed) {
			return errors.Join(errors.New("standing SIWC enrollment failed after receiving credentials; OpenAI confirmed remote revocation"), err)
		}
		if errors.Is(err, ErrRevocationUnconfirmed) {
			cleanupErr := store.failClosed(reasonRevocationUnconfirmed, false)
			return errors.Join(errors.New("standing SIWC enrollment failed and remote revocation could not be confirmed; disconnect Basecamp in ChatGPT Settings and revoke local state"), err, cleanupErr)
		}
		return errors.Join(errors.New("standing SIWC enrollment failed; check authorization or disconnect Basecamp in ChatGPT Settings"), err)
	}

	// Ownership of issued credentials has transferred to actionEnroll; retain
	// cleanup responsibility until durable persistence succeeds.
	if err := ctx.Err(); err != nil {
		return c.revokeRejectedEnroll(client, store, issued, err, false)
	}
	if !usableConnectedSession(issued, reg) {
		return c.revokeRejectedEnroll(client, store, issued, errors.New("SIWC session record failed registration identity or scope verification"), false)
	}
	encoded, err := encodeSessionRecord(issued, reg)
	if err != nil {
		return c.revokeRejectedEnroll(client, store, issued, err, true)
	}
	if err := store.write(encoded); err != nil {
		return c.revokeRejectedEnroll(client, store, issued, err, true)
	}
	return nil
}

func (c Config) revokeRejectedEnroll(client *Client, store sessionStore, issued *SessionRecord, cause error, isStorageFailure bool) error {
	revokeCtx, cancel := context.WithTimeout(context.Background(), cleanupRevokeTimeout)
	defer cancel()
	if revErr := client.Revoke(revokeCtx, issued); revErr == nil {
		cleanupErr := store.removeOrFailClosed(true)
		if isStorageFailure {
			return errors.Join(ErrRotationStorage, ErrRevokedAfterStorageFailure, ErrRevocationConfirmed, cause, cleanupErr)
		}
		return errors.Join(ErrRevocationConfirmed, cause, cleanupErr)
	}
	cleanupErr := store.failClosed(reasonRevocationUnconfirmed, false)
	if isStorageFailure {
		return errors.Join(ErrRotationStorage, ErrRevocationUnconfirmed, ErrRevocationFailed, cause, cleanupErr)
	}
	return errors.Join(ErrRevocationUnconfirmed, ErrRevocationFailed, cause, cleanupErr)
}

func (c Config) actionAccess(ctx context.Context, client *Client, store sessionStore, reg RegistrationRecord, rawRecord []byte) (string, error) {
	if len(rawRecord) == 0 || string(rawRecord) == enrollmentProbe {
		return "", ErrSessionMissing
	}

	var rec SessionRecord
	if err := json.Unmarshal(rawRecord, &rec); err != nil {
		return "", ErrSessionInvalid
	}

	accessCtx, cancel := context.WithTimeout(ctx, time.Minute)
	defer cancel()

	switch rec.Status {
	case StatusReauthRequired:
		return "", ErrRenewalFailed

	case StatusRefreshInProgress:
		// A previous process recorded refresh intent and did not durably record
		// a replacement. Never blindly retry a potentially consumed refresh token.
		cleanupErr := store.failClosed(reasonRefreshInterrupted, false)
		return "", errors.Join(ErrRenewalFailed, cleanupErr)

	case StatusConnected:
		if !usableConnectedSession(&rec, reg) {
			return "", ErrSessionInvalid
		}
		nowMs := client.currentTime().UnixMilli()
		minLifeMs := minimumAccessLifetime.Milliseconds()
		needsRefresh := rec.Credentials.AccessToken == "" ||
			rec.Credentials.ExpiresAt <= nowMs+minLifeMs ||
			(rec.RejectedAccessSHA256 != "" && sha256Hex(rec.Credentials.AccessToken) == rec.RejectedAccessSHA256)
		if needsRefresh {
			nextRec, err := c.beginRefresh(accessCtx, client, store, reg, &rec)
			if err != nil {
				return "", err
			}
			rec = *nextRec
		}

	case StatusReplacementPendingVerification:
		// Fall through to verify and promote the durably checkpointed replacement.

	default:
		return "", ErrSessionInvalid
	}

	if rec.Status == StatusReplacementPendingVerification {
		promoted, err := c.verifyAndPromoteReplacement(accessCtx, client, store, reg, &rec)
		if err != nil {
			return "", err
		}
		rec = *promoted
	}

	nowMs := client.currentTime().UnixMilli()
	minLifeMs := minimumAccessLifetime.Milliseconds()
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

// beginRefresh executes steps 1-4 of a durable refresh transaction:
//  1. Validate preconditions and OIDC discovery before mutating disk state.
//  2. Persist tokenless refresh_in_progress intent before dispatching. If this
//     write fails, do not dispatch.
//  3. Dispatch the refresh_token request.
//  4. Durably checkpoint every valid replacement (with or without an ID token)
//     as replacement_pending_verification before subsequent verification.
func (c Config) beginRefresh(ctx context.Context, client *Client, store sessionStore, reg RegistrationRecord, prev *SessionRecord) (*SessionRecord, error) {
	doc, err := client.PrepareRefresh(ctx, prev)
	if err != nil {
		if errors.Is(err, ErrRenewalNotReady) {
			return nil, ErrRenewalNotReady
		}
		if isPermanentRefreshError(err) {
			cleanupErr := store.failClosed(reasonCredentialRejected, false)
			return nil, errors.Join(ErrRenewalFailed, cleanupErr)
		}
		return nil, errors.Join(ErrRenewalFailed, ctx.Err())
	}

	intentRec := SessionRecord{
		Version:              1,
		ClientID:             prev.ClientID,
		Subject:              prev.Subject,
		Status:               StatusRefreshInProgress,
		Scopes:               append([]string(nil), prev.Scopes...),
		SavedAt:              prev.SavedAt,
		RefreshStartedAt:     client.currentTime().UTC().Format(time.RFC3339Nano),
		Identity:             prev.Identity,
		ProfileIDToken:       prev.ProfileIDToken,
		RejectedAccessSHA256: prev.RejectedAccessSHA256,
	}
	intentBytes, err := encodeSessionRecord(&intentRec, reg)
	if err != nil {
		return nil, errors.Join(ErrRotationStorage, err)
	}
	if err := store.write(intentBytes); err != nil {
		// Intent persistence failed before dispatch: leave the unconsumed
		// connected record untouched and never contact the provider.
		return nil, errors.Join(ErrRotationStorage, err)
	}

	pending, err := client.ExchangeRefresh(ctx, doc, prev)
	if err != nil {
		if isPermanentRefreshError(err) {
			// Provider explicitly rejected the refresh token (e.g. invalid_grant,
			// refresh_token_reused). Record credential_rejected with
			// revocation_confirmed=false to distinguish rejection from HTTP 200 /revoke.
			cleanupErr := store.failClosed(reasonCredentialRejected, false)
			return nil, errors.Join(ErrRenewalFailed, cleanupErr)
		}
		if errors.Is(err, ErrRevocationConfirmed) {
			cleanupErr := store.failClosed(reasonRevocationConfirmed, true)
			return nil, errors.Join(ErrRenewalFailed, ErrRevocationConfirmed, cleanupErr)
		}
		if errors.Is(err, ErrRevocationUnconfirmed) {
			cleanupErr := store.failClosed(reasonRevocationUnconfirmed, false)
			return nil, errors.Join(ErrRenewalFailed, ErrRevocationUnconfirmed, ErrRevocationFailed, cleanupErr)
		}
		// Lost response, network error, timeout, cancellation, or ambiguous HTTP
		// status after dispatch: outcome is uncertain and no replacement exists.
		// Require reauthorization; even if writing reauth_required fails,
		// session.json is already tokenless refresh_in_progress on disk.
		cleanupErr := store.failClosed(reasonRefreshOutcomeUncertain, false)
		return nil, errors.Join(ErrRenewalFailed, ctx.Err(), cleanupErr)
	}

	pendingRec := SessionRecord{
		Version:              1,
		ClientID:             prev.ClientID,
		Subject:              prev.Subject,
		Status:               StatusReplacementPendingVerification,
		Scopes:               append([]string(nil), prev.Scopes...),
		SavedAt:              prev.SavedAt,
		RefreshStartedAt:     intentRec.RefreshStartedAt,
		Identity:             prev.Identity,
		ProfileIDToken:       prev.ProfileIDToken,
		PendingRefresh:       pending,
		RejectedAccessSHA256: prev.RejectedAccessSHA256,
	}
	pendingBytes, err := encodeSessionRecord(&pendingRec, reg)
	if err != nil {
		return nil, c.handleRotationStorageFailure(client, store, &pendingRec, err)
	}
	if err := store.write(pendingBytes); err != nil {
		return nil, c.handleRotationStorageFailure(client, store, &pendingRec, err)
	}
	return &pendingRec, nil
}

func (c Config) verifyAndPromoteReplacement(ctx context.Context, client *Client, store sessionStore, reg RegistrationRecord, rec *SessionRecord) (*SessionRecord, error) {
	if rec.ClientID != reg.ClientID || rec.Subject != reg.Subject {
		return nil, c.revokeRejectedReplacement(client, store, rec)
	}

	next, err := client.VerifyPendingRefresh(ctx, rec)
	if err != nil {
		if isIdentityOrTokenFailure(err) {
			return nil, c.revokeRejectedReplacement(client, store, rec)
		}
		// Transient JWKS outage or cancellation: keep replacement_pending_verification
		// durably on disk so a subsequent call or fresh process recovers without
		// re-sending any refresh token.
		return nil, errors.Join(ErrRenewalFailed, ctx.Err())
	}

	if !usableConnectedSession(next, reg) {
		return nil, c.revokeRejectedReplacement(client, store, next)
	}

	encoded, err := encodeSessionRecord(next, reg)
	if err != nil {
		return nil, errors.Join(ErrRotationStorage, err)
	}
	if err := store.write(encoded); err != nil {
		// The replacement is already durably persisted and unrevoked in
		// replacement_pending_verification; leave it intact for recovery and
		// refuse to release an access token until promotion succeeds.
		return nil, errors.Join(ErrRotationStorage, err)
	}
	return next, nil
}

func (c Config) revokeRejectedReplacement(client *Client, store sessionStore, target *SessionRecord) error {
	revokeCtx, revokeCancel := context.WithTimeout(context.Background(), cleanupRevokeTimeout)
	revErr := client.Revoke(revokeCtx, target)
	revokeCancel()
	if revErr == nil {
		cleanupErr := store.failClosed(reasonRevocationConfirmed, true)
		return errors.Join(ErrRenewalFailed, ErrRevocationConfirmed, cleanupErr)
	}
	cleanupErr := store.failClosed(reasonRevocationUnconfirmed, false)
	return errors.Join(ErrRenewalFailed, ErrRevocationUnconfirmed, ErrRevocationFailed, cleanupErr)
}

func (c Config) handleRotationStorageFailure(client *Client, store sessionStore, rejected *SessionRecord, storageErr error) error {
	revokeCtx, cancel := context.WithTimeout(context.Background(), cleanupRevokeTimeout)
	defer cancel()
	if revErr := client.Revoke(revokeCtx, rejected); revErr == nil {
		cleanupErr := store.removeOrFailClosed(true)
		return errors.Join(ErrRotationStorage, ErrRevokedAfterStorageFailure, ErrRevocationConfirmed, storageErr, cleanupErr)
	}
	cleanupErr := store.failClosed(reasonRevocationUnconfirmed, false)
	return errors.Join(ErrRotationStorage, ErrRevocationUnconfirmed, ErrRevocationFailed, storageErr, cleanupErr)
}

func (c Config) actionRevoke(ctx context.Context, client *Client, store sessionStore, reg RegistrationRecord, rawRecord []byte) error {
	if len(rawRecord) == 0 || string(rawRecord) == enrollmentProbe {
		return ErrSessionMissing
	}

	var rec SessionRecord
	if err := json.Unmarshal(rawRecord, &rec); err != nil {
		return ErrSessionInvalid
	}

	switch rec.Status {
	case StatusReauthRequired:
		if err := store.remove(); err != nil {
			return err
		}
		if rec.RevocationConfirmed {
			return nil
		}
		if rec.Reason == reasonCredentialRejected {
			return errors.New("cleared local session rejected by OpenAI, but remote revocation was not explicitly confirmed; verify Basecamp in ChatGPT Settings if needed")
		}
		return errors.New("cleared local invalidated session, but remote revocation was never confirmed; verify Basecamp is disconnected in ChatGPT Settings")

	case StatusRefreshInProgress:
		if err := store.remove(); err != nil {
			return err
		}
		return errors.New("cleared local interrupted refresh state, but remote revocation could not be confirmed; verify Basecamp is disconnected in ChatGPT Settings")

	case StatusConnected:
		if !usableConnectedSession(&rec, reg) {
			return ErrSessionInvalid
		}

	case StatusReplacementPendingVerification:
		if rec.ClientID != reg.ClientID || rec.Subject != reg.Subject ||
			rec.PendingRefresh == nil || rec.PendingRefresh.Credentials.RefreshToken == "" {
			return ErrSessionInvalid
		}

	default:
		return ErrSessionInvalid
	}

	revokeCtx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	if err := client.Revoke(revokeCtx, &rec); err != nil {
		// Per OpenAI SIWC guidance, clear local tokens even when remote revocation
		// cannot be confirmed, recording revocation_confirmed=false and warning the operator.
		cleanupErr := store.failClosed(reasonRevocationUnconfirmed, false)
		return errors.Join(ErrRevocationFailed, ErrRevocationUnconfirmed, cleanupErr)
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
	return meta.Status == StatusReauthRequired, meta.RevocationConfirmed, meta.Reason
}

func encodeSessionRecord(rec *SessionRecord, reg RegistrationRecord) ([]byte, error) {
	if rec == nil {
		return nil, errors.New("invalid SIWC session record")
	}
	switch rec.Status {
	case StatusConnected:
		if !usableConnectedSession(rec, reg) {
			return nil, errors.New("SIWC session record failed registration identity verification")
		}
	case StatusRefreshInProgress:
		if rec.ClientID != reg.ClientID || rec.Subject != reg.Subject || rec.Credentials != nil || rec.PendingRefresh != nil {
			return nil, errors.New("invalid SIWC refresh_in_progress record")
		}
	case StatusReplacementPendingVerification:
		if rec.ClientID != reg.ClientID || rec.Subject != reg.Subject || rec.Credentials != nil ||
			rec.PendingRefresh == nil || rec.PendingRefresh.Credentials.RefreshToken == "" || rec.PendingRefresh.Credentials.AccessToken == "" {
			return nil, errors.New("invalid SIWC replacement_pending_verification record")
		}
	case StatusReauthRequired:
		if rec.Credentials != nil || rec.PendingRefresh != nil {
			return nil, errors.New("invalid SIWC reauth_required record")
		}
	default:
		return nil, errors.New("unknown SIWC session status")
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
