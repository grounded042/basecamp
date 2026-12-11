// Package siwc implements OpenAI's Sign in with ChatGPT OAuth/OIDC protocol
// natively in Go and persists renewable grants in an owner-only file store
// beneath the private Basecamp service directory.
package siwc

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"syscall"
	"time"

	"github.com/grounded042/basecamp/internal/secretstore"
)

const maxRecord = 64 << 10

const (
	enrollmentProbe = `{"basecamp_store_preflight":true}`

	reasonRevocationConfirmed     = "revocation_confirmed"
	reasonRevocationUnconfirmed   = "revocation_unconfirmed"
	reasonRevocationInterrupted   = "revocation_interrupted"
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
	ErrModelNotAvailable          = errors.New("approved subscription model is not listed in the account model catalog")
	ErrModelCatalogHTTP           = errors.New("OpenAI model catalog request failed")
	ErrModelCatalogMalformed      = errors.New("OpenAI returned a malformed model catalog")
	ErrModelCatalogNetwork        = errors.New("network failure while querying OpenAI model catalog")
)

const (
	ModelCatalogKindMissingModel = "missing_model"
	ModelCatalogKindHTTPFailure  = "http_failure"
	ModelCatalogKindMalformed    = "malformed_catalog"
	ModelCatalogKindNetwork      = "network_failure"

	ModelCatalogReasonOversizedResponse  = "oversized_response"
	ModelCatalogReasonInvalidJSON        = "invalid_json"
	ModelCatalogReasonMissingModelsArray = "missing_models_array"
	ModelCatalogReasonInvalidFieldType   = "invalid_field_type"
	ModelCatalogReasonInvalidSlug        = "invalid_slug"
	ModelCatalogReasonInvalidDisplayName = "invalid_display_name"
)

// ModelCatalogError carries safe, credential-free classification metadata for
// GET /v1/models and approved-model eligibility failures.
type ModelCatalogError struct {
	Kind              string
	Reason            string
	Model             string
	Status            int
	Code              string
	RequestID         string
	ResponseBytes     int64
	HasResponseBytes  bool
	ResponseTruncated bool
	ListedCount       int
	Cause             error
}

func (e *ModelCatalogError) Error() string {
	var b strings.Builder
	switch e.Kind {
	case ModelCatalogKindMissingModel:
		if e.Model != "" {
			fmt.Fprintf(&b, "approved subscription model %q is not listed in the account model catalog (%d listed)", e.Model, e.ListedCount)
		} else {
			fmt.Fprintf(&b, "approved subscription model is not listed in the account model catalog (%d listed)", e.ListedCount)
		}
	case ModelCatalogKindHTTPFailure:
		fmt.Fprintf(&b, "OpenAI model catalog request failed with HTTP %d", e.Status)
		if e.Code != "" {
			fmt.Fprintf(&b, " (code %s)", e.Code)
		}
	case ModelCatalogKindMalformed:
		b.WriteString("OpenAI returned a malformed model catalog")
		var details []string
		if e.Status > 0 {
			details = append(details, fmt.Sprintf("HTTP %d", e.Status))
		}
		if e.Reason != "" {
			details = append(details, e.Reason)
		}
		if e.HasResponseBytes {
			if e.ResponseTruncated {
				details = append(details, fmt.Sprintf(">%d bytes", e.ResponseBytes))
			} else {
				details = append(details, fmt.Sprintf("%d bytes", e.ResponseBytes))
			}
		}
		if len(details) > 0 {
			fmt.Fprintf(&b, " (%s)", strings.Join(details, ", "))
		}
	case ModelCatalogKindNetwork:
		b.WriteString("network failure while querying OpenAI model catalog")
	default:
		b.WriteString("could not verify subscription model catalog")
	}
	if e.RequestID != "" {
		fmt.Fprintf(&b, " [request_id=%s]", e.RequestID)
	}
	return b.String()
}

func (e *ModelCatalogError) Unwrap() error { return e.Cause }

func classifyModelCatalogError(err error, model string) *ModelCatalogError {
	var pe *ProtocolError
	if errors.As(err, &pe) {
		switch {
		case pe.Code == "invalid_model_catalog":
			return &ModelCatalogError{
				Kind:              ModelCatalogKindMalformed,
				Reason:            pe.Reason,
				Model:             model,
				Status:            pe.Status,
				Code:              pe.Code,
				RequestID:         pe.RequestID,
				ResponseBytes:     pe.ResponseBytes,
				HasResponseBytes:  pe.HasResponseBytes,
				ResponseTruncated: pe.ResponseTruncated,
				Cause:             ErrModelCatalogMalformed,
			}
		case pe.Status > 0:
			return &ModelCatalogError{
				Kind:      ModelCatalogKindHTTPFailure,
				Model:     model,
				Status:    pe.Status,
				Code:      pe.Code,
				RequestID: pe.RequestID,
				Cause:     ErrModelCatalogHTTP,
			}
		}
	}
	return &ModelCatalogError{
		Kind:  ModelCatalogKindNetwork,
		Model: model,
		Code:  "network_error",
		Cause: ErrModelCatalogNetwork,
	}
}

var (
	hostIDPattern   = regexp.MustCompile(`^urn:uuid:[0-9a-fA-F]{8}(?:-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}$`)
	clientIDPattern = regexp.MustCompile(`^oaiapp_[a-zA-Z0-9_-]{1,193}$`)
)

type Config struct {
	Registration string                              `json:"registration"`
	StoreDir     string                              `json:"store_dir,omitempty"`
	Model        string                              `json:"model,omitempty"`
	Authorize    func(context.Context, string) error `json:"-"`

	client *Client
	hooks  *storeHooks
}

func (c Config) effectiveModel() (string, error) {
	model := c.Model
	if model == "" {
		model = DefaultModel
	}
	if err := ValidateModelSlug(model); err != nil {
		return "", err
	}
	return model, nil
}

type sessionStore interface {
	read() ([]byte, error)
	write([]byte) error
	remove() error
	writeMarker(reason string, revocationConfirmed bool) error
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

// ListModels fetches the account's listed SIWC model catalog using the existing
// enrolled session and the same durable credential lifecycle as Action("access"),
// without returning or exposing any credentials.
func (c Config) ListModels(ctx context.Context) (_ []Model, err error) {
	reg, store, rawRecord, err := c.openSession(ctx, false, false)
	if err != nil {
		return nil, err
	}
	defer func() { err = errors.Join(err, store.close()) }()

	client := c.effectiveClient()
	_, models, err := c.fetchModelsWithSession(ctx, client, store, reg, rawRecord, "")
	if err != nil {
		return nil, err
	}
	return models, nil
}

// CheckLocalSession checks for a connected, renewable record for this
// registration. It does not contact the provider, check model entitlement,
// or change any credential state.
func (c Config) CheckLocalSession() error {
	if !filepath.IsAbs(c.Registration) || filepath.Clean(c.Registration) != c.Registration {
		return errors.New("expected a clean absolute SIWC registration path")
	}
	owner, err := secretstore.CurrentOwner()
	if err != nil {
		return err
	}
	reg, err := readRegistration(c.Registration, ownerID{uid: owner.UID, gid: owner.GID})
	if err != nil {
		return err
	}
	data, err := secretstore.ReadSnapshot(c.StoreDir, sessionFileName, maxRecord, owner)
	if errors.Is(err, os.ErrNotExist) {
		return ErrSessionMissing
	}
	if err != nil {
		return ErrSessionInvalid
	}
	var rec SessionRecord
	if json.Unmarshal(data, &rec) != nil || !usableConnectedSession(&rec, reg) {
		return ErrSessionInvalid
	}
	return nil
}

func (c Config) openSession(ctx context.Context, createStore, allowCorruptRead bool) (RegistrationRecord, sessionStore, []byte, error) {
	for _, name := range []string{c.Registration, c.StoreDir} {
		if !filepath.IsAbs(name) || filepath.Clean(name) != name || strings.ContainsRune(name, 0) {
			return RegistrationRecord{}, nil, nil, errors.New("standing SIWC requires clean absolute paths to the registration and store directory")
		}
	}
	owner, err := currentOwner()
	if err != nil {
		return RegistrationRecord{}, nil, nil, err
	}
	if c.hooks != nil && c.hooks.owner != nil {
		owner = *c.hooks.owner
	}
	reg, err := readRegistration(c.Registration, owner)
	if err != nil {
		return RegistrationRecord{}, nil, nil, err
	}

	store, err := openStore(ctx, c.StoreDir, createStore, c.hooks)
	if err != nil {
		return RegistrationRecord{}, nil, nil, err
	}

	rawRecord, err := store.read()
	if err != nil {
		if allowCorruptRead {
			// Allow revoke to clean up a truncated/corrupted local credential file
			// while warning that remote revocation could not be confirmed.
			rmErr := store.remove()
			closeErr := store.close()
			if rmErr != nil {
				return RegistrationRecord{}, nil, nil, errors.Join(err, rmErr, closeErr)
			}
			return RegistrationRecord{}, nil, nil, errors.Join(ErrRevocationUnconfirmed, errors.New("cleared unreadable local session file, but remote revocation could not be confirmed; verify Basecamp is disconnected in ChatGPT Settings"), closeErr)
		}
		return RegistrationRecord{}, nil, nil, errors.Join(err, store.close())
	}
	return reg, store, rawRecord, nil
}

func (c Config) Action(ctx context.Context, action string) (_ string, err error) {
	if action != "enroll" && action != "access" && action != "revoke" {
		return "", errors.New("unknown standing SIWC operation")
	}
	if action == "enroll" && c.Authorize == nil {
		return "", errors.New("standing SIWC enrollment requires an owner browser authorization handoff")
	}
	var approvedModel string
	if action == "access" {
		approvedModel, err = c.effectiveModel()
		if err != nil {
			return "", errors.Join(ErrEligibility, err)
		}
	}
	reg, store, rawRecord, err := c.openSession(ctx, action == "enroll", action == "revoke")
	if err != nil {
		return "", err
	}
	defer func() { err = errors.Join(err, store.close()) }()

	client := c.effectiveClient()

	switch action {
	case "enroll":
		return "", c.actionEnroll(ctx, client, store, reg, rawRecord)
	case "access":
		accessToken, _, err := c.fetchModelsWithSession(ctx, client, store, reg, rawRecord, approvedModel)
		return accessToken, err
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
			case StatusRevocationInProgress:
				return errors.New("previous subscription revocation was interrupted with an unconfirmed remote state; disconnect Basecamp in ChatGPT Settings and revoke local state before re-enrolling")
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

func (c Config) fetchModelsWithSession(ctx context.Context, client *Client, store sessionStore, reg RegistrationRecord, rawRecord []byte, requireModel string) (string, []Model, error) {
	if len(rawRecord) == 0 || string(rawRecord) == enrollmentProbe {
		return "", nil, ErrSessionMissing
	}

	var rec SessionRecord
	if err := json.Unmarshal(rawRecord, &rec); err != nil {
		return "", nil, ErrSessionInvalid
	}

	accessCtx, cancel := context.WithTimeout(ctx, time.Minute)
	defer cancel()

	switch rec.Status {
	case StatusReauthRequired:
		return "", nil, ErrRenewalFailed

	case StatusRefreshInProgress:
		// A previous process recorded refresh intent and did not durably record
		// a replacement. Never blindly retry a potentially consumed refresh token.
		cleanupErr := store.writeMarker(reasonRefreshInterrupted, false)
		return "", nil, errors.Join(ErrRenewalFailed, cleanupErr)

	case StatusRevocationInProgress:
		// A previous process durably invalidated local credentials for explicit
		// revocation and terminated before recording the outcome. Never reuse
		// credentials or claim remote revocation.
		cleanupErr := store.writeMarker(reasonRevocationInterrupted, false)
		return "", nil, errors.Join(ErrRenewalFailed, cleanupErr)

	case StatusAccessCheckInProgress:
		// A previous process durably stripped the access token and recorded its
		// SHA-256 digest before calling /v1/models and either terminated or
		// suffered post-rejection storage failures. Never reuse the checked
		// access token; recover cleanly through a durable refresh transaction.
		if !usableAccessCheckSession(&rec, reg) {
			return "", nil, ErrSessionInvalid
		}
		nextRec, err := c.beginRefresh(accessCtx, client, store, reg, &rec)
		if err != nil {
			return "", nil, err
		}
		rec = *nextRec

	case StatusConnected:
		if !usableConnectedSession(&rec, reg) {
			return "", nil, ErrSessionInvalid
		}
		nowMs := client.currentTime().UnixMilli()
		minLifeMs := minimumAccessLifetime.Milliseconds()
		needsRefresh := rec.Credentials.AccessToken == "" ||
			rec.Credentials.ExpiresAt <= nowMs+minLifeMs ||
			(rec.RejectedAccessSHA256 != "" && sha256Hex(rec.Credentials.AccessToken) == rec.RejectedAccessSHA256)
		if needsRefresh {
			nextRec, err := c.beginRefresh(accessCtx, client, store, reg, &rec)
			if err != nil {
				return "", nil, err
			}
			rec = *nextRec
		}

	case StatusReplacementPendingVerification:
		// Fall through to verify and promote the durably checkpointed replacement.

	default:
		return "", nil, ErrSessionInvalid
	}

	if rec.Status == StatusReplacementPendingVerification {
		promoted, err := c.verifyReplacement(accessCtx, client, store, reg, &rec)
		if err != nil {
			return "", nil, err
		}
		nowMs := client.currentTime().UnixMilli()
		minLifeMs := minimumAccessLifetime.Milliseconds()
		accessToken := promoted.Credentials.AccessToken
		accessReusedRejected := promoted.RejectedAccessSHA256 != "" && sha256Hex(accessToken) == promoted.RejectedAccessSHA256
		if accessToken == "" || promoted.Credentials.ExpiresAt <= nowMs+minLifeMs || accessReusedRejected {
			// Persist the verified refresh token (clearing PendingRefresh and
			// stripping any re-issued rejected access token) without calling /v1/models.
			toPersist := *promoted
			if accessReusedRejected {
				credsCopy := *promoted.Credentials
				credsCopy.AccessToken = ""
				credsCopy.ExpiresAt = 0
				toPersist.Credentials = &credsCopy
			}
			encoded, encErr := encodeSessionRecord(&toPersist, reg)
			if encErr != nil {
				return "", nil, errors.Join(ErrRotationStorage, encErr)
			}
			if writeErr := store.write(encoded); writeErr != nil {
				return "", nil, errors.Join(ErrRotationStorage, writeErr)
			}
			return "", nil, ErrSessionInvalid
		}
		rec = *promoted
	}

	nowMs := client.currentTime().UnixMilli()
	minLifeMs := minimumAccessLifetime.Milliseconds()
	accessToken := rec.Credentials.AccessToken
	if accessToken == "" || rec.Credentials.ExpiresAt <= nowMs+minLifeMs {
		return "", nil, ErrSessionInvalid
	}
	if rec.RejectedAccessSHA256 != "" && sha256Hex(accessToken) == rec.RejectedAccessSHA256 {
		// Prevent repeated use of a previously rejected access token even if
		// re-issued by a misbehaving server.
		return "", nil, ErrSessionInvalid
	}

	// Establish durable safety state BEFORE calling /v1/models: strip the
	// access token and record its SHA-256 digest on disk while preserving the
	// refresh token so that neither process termination nor simultaneous
	// post-401 storage failures can leave a rejected access token reusable.
	credsStripped := *rec.Credentials
	credsStripped.AccessToken = ""
	credsStripped.ExpiresAt = 0
	checkingRec := SessionRecord{
		Version:              1,
		ClientID:             rec.ClientID,
		Subject:              rec.Subject,
		Status:               StatusAccessCheckInProgress,
		Scopes:               append([]string(nil), rec.Scopes...),
		SavedAt:              rec.SavedAt,
		Identity:             rec.Identity,
		ProfileIDToken:       rec.ProfileIDToken,
		Credentials:          &credsStripped,
		RejectedAccessSHA256: sha256Hex(accessToken),
	}
	checkingBytes, err := encodeSessionRecord(&checkingRec, reg)
	if err != nil {
		return "", nil, errors.Join(ErrRotationStorage, err)
	}
	if err := store.write(checkingBytes); err != nil {
		// Safety state could not be persisted before /v1/models: stop without
		// dispatching the request (leaving any replacement_pending_verification
		// checkpoint or connected record intact and unrevoked).
		return "", nil, errors.Join(ErrRotationStorage, err)
	}

	models, err := client.ListModels(accessCtx, accessToken)
	if err != nil {
		if isAccessCredentialRejection(err) {
			// Persist the stripped connected record (with rejectedAccessSha256),
			// falling back to failClosed(credential_rejected, false). Even if
			// persistence, invalidation, and removal all fail simultaneously,
			// session.json already holds access_check_in_progress with no access
			// token and rejectedAccessSha256 recorded.
			stripped := checkingRec
			stripped.Status = StatusConnected
			var cleanupErr error
			encoded, encErr := encodeSessionRecord(&stripped, reg)
			if encErr != nil {
				cleanupErr = store.failClosed(reasonCredentialRejected, false)
			} else if writeErr := store.write(encoded); writeErr != nil {
				cleanupErr = errors.Join(writeErr, store.failClosed(reasonCredentialRejected, false))
			}
			return "", nil, errors.Join(ErrSessionInvalid, cleanupErr)
		}
		// Only restore the checked access token when the provider returned a
		// definitive non-rejection HTTP status (e.g. 5xx, 429, or 200 catalog
		// error). For ambiguous network/cancellation errors, leave
		// access_check_in_progress on disk so the next call refreshes cleanly.
		var pe *ProtocolError
		if errors.As(err, &pe) && pe.Status >= 200 && pe.Status != http.StatusUnauthorized {
			if restoredBytes, encErr := encodeSessionRecord(&rec, reg); encErr == nil {
				_ = store.write(restoredBytes)
			}
		}
		catalogErr := classifyModelCatalogError(err, requireModel)
		if requireModel != "" {
			return "", nil, errors.Join(ErrEligibility, catalogErr, ctx.Err())
		}
		return "", nil, errors.Join(catalogErr, ctx.Err())
	}
	if requireModel != "" && !slices.ContainsFunc(models, func(m Model) bool { return m.Slug == requireModel }) {
		if restoredBytes, encErr := encodeSessionRecord(&rec, reg); encErr == nil {
			_ = store.write(restoredBytes)
		}
		missingErr := &ModelCatalogError{
			Kind:        ModelCatalogKindMissingModel,
			Model:       requireModel,
			Status:      http.StatusOK,
			ListedCount: len(models),
			Cause:       ErrModelNotAvailable,
		}
		return "", nil, errors.Join(ErrEligibility, missingErr)
	}
	connectedBytes, err := encodeSessionRecord(&rec, reg)
	if err != nil {
		return "", nil, errors.Join(ErrRotationStorage, err)
	}
	if err := store.write(connectedBytes); err != nil {
		// Refuse to release the access token until connected state is durably
		// restored; access_check_in_progress remains on disk with the refresh
		// token intact for clean recovery without reauthorization.
		return "", nil, errors.Join(ErrRotationStorage, err)
	}
	if requireModel == "" {
		return "", models, nil
	}
	return accessToken, models, nil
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
			cleanupErr := store.writeMarker(reasonCredentialRejected, false)
			return nil, errors.Join(ErrRenewalFailed, cleanupErr)
		}
		if errors.Is(err, ErrRevocationConfirmed) {
			cleanupErr := store.writeMarker(reasonRevocationConfirmed, true)
			return nil, errors.Join(ErrRenewalFailed, ErrRevocationConfirmed, cleanupErr)
		}
		if errors.Is(err, ErrRevocationUnconfirmed) {
			cleanupErr := store.writeMarker(reasonRevocationUnconfirmed, false)
			return nil, errors.Join(ErrRenewalFailed, ErrRevocationUnconfirmed, ErrRevocationFailed, cleanupErr)
		}
		// Lost response, network error, timeout, cancellation, or ambiguous HTTP
		// status after dispatch: outcome is uncertain and no replacement exists.
		// Require reauthorization; even if writing reauth_required fails,
		// session.json is already tokenless refresh_in_progress on disk.
		cleanupErr := store.writeMarker(reasonRefreshOutcomeUncertain, false)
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

func (c Config) verifyReplacement(ctx context.Context, client *Client, store sessionStore, reg RegistrationRecord, rec *SessionRecord) (*SessionRecord, error) {
	if rec.ClientID != reg.ClientID || rec.Subject != reg.Subject {
		return nil, c.revokeRejectedReplacement(client, store, reg, rec)
	}

	next, err := client.VerifyPendingRefresh(ctx, rec)
	if err != nil {
		if isIdentityOrTokenFailure(err) {
			return nil, c.revokeRejectedReplacement(client, store, reg, rec)
		}
		// Transient JWKS outage or cancellation: keep replacement_pending_verification
		// durably on disk so a subsequent call or fresh process recovers without
		// re-sending any refresh token.
		return nil, errors.Join(ErrRenewalFailed, ctx.Err())
	}

	if !usableConnectedSession(next, reg) {
		return nil, c.revokeRejectedReplacement(client, store, reg, next)
	}
	return next, nil
}

func (c Config) revokeRejectedReplacement(client *Client, store sessionStore, reg RegistrationRecord, target *SessionRecord) error {
	// Durably invalidate the rejected local checkpoint before dispatching
	// bounded remote revocation cleanup.
	revIntent := SessionRecord{
		Version:             1,
		ClientID:            reg.ClientID,
		Subject:             reg.Subject,
		Status:              StatusRevocationInProgress,
		RevocationStartedAt: client.currentTime().UTC().Format(time.RFC3339Nano),
	}
	var preErr error
	if encoded, encErr := encodeSessionRecord(&revIntent, reg); encErr == nil {
		if writeErr := store.write(encoded); writeErr != nil {
			preErr = errors.Join(writeErr, store.failClosed(reasonRevocationUnconfirmed, false))
		}
	} else {
		preErr = store.failClosed(reasonRevocationUnconfirmed, false)
	}

	revokeCtx, revokeCancel := context.WithTimeout(context.Background(), cleanupRevokeTimeout)
	revErr := client.Revoke(revokeCtx, target)
	revokeCancel()
	if revErr == nil {
		cleanupErr := store.writeMarker(reasonRevocationConfirmed, true)
		return errors.Join(ErrRenewalFailed, ErrRevocationConfirmed, preErr, cleanupErr)
	}
	cleanupErr := store.writeMarker(reasonRevocationUnconfirmed, false)
	return errors.Join(ErrRenewalFailed, ErrRevocationUnconfirmed, ErrRevocationFailed, preErr, cleanupErr)
}

func (c Config) handleRotationStorageFailure(client *Client, store sessionStore, rejected *SessionRecord, storageErr error) error {
	revokeCtx, cancel := context.WithTimeout(context.Background(), cleanupRevokeTimeout)
	defer cancel()
	if revErr := client.Revoke(revokeCtx, rejected); revErr == nil {
		cleanupErr := store.removeOrFailClosed(true)
		return errors.Join(ErrRotationStorage, ErrRevokedAfterStorageFailure, ErrRevocationConfirmed, storageErr, cleanupErr)
	}
	cleanupErr := store.writeMarker(reasonRevocationUnconfirmed, false)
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
			return errors.Join(ErrRevocationUnconfirmed, errors.New("cleared local session rejected by OpenAI, but remote revocation was not explicitly confirmed; verify Basecamp in ChatGPT Settings if needed"))
		}
		return errors.Join(ErrRevocationUnconfirmed, errors.New("cleared local invalidated session, but remote revocation was never confirmed; verify Basecamp is disconnected in ChatGPT Settings"))

	case StatusRefreshInProgress:
		if err := store.remove(); err != nil {
			return err
		}
		return errors.Join(ErrRevocationUnconfirmed, errors.New("cleared local interrupted refresh state, but remote revocation could not be confirmed; verify Basecamp is disconnected in ChatGPT Settings"))

	case StatusRevocationInProgress:
		if err := store.remove(); err != nil {
			return err
		}
		return errors.Join(ErrRevocationUnconfirmed, errors.New("cleared local interrupted revocation state, but remote revocation could not be confirmed; verify Basecamp is disconnected in ChatGPT Settings"))

	case StatusConnected:
		if !usableConnectedSession(&rec, reg) {
			return ErrSessionInvalid
		}

	case StatusAccessCheckInProgress:
		if !usableAccessCheckSession(&rec, reg) {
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

	// Establish durable local invalidation BEFORE dispatching remote revocation.
	// If durable local invalidation cannot be persisted, stop and report the
	// failure without dispatching the revocation request.
	revIntent := SessionRecord{
		Version:             1,
		ClientID:            rec.ClientID,
		Subject:             rec.Subject,
		Status:              StatusRevocationInProgress,
		RevocationStartedAt: client.currentTime().UTC().Format(time.RFC3339Nano),
	}
	revIntentBytes, err := encodeSessionRecord(&revIntent, reg)
	if err != nil {
		return errors.Join(ErrRotationStorage, err)
	}
	if err := store.write(revIntentBytes); err != nil {
		return errors.Join(ErrRotationStorage, err)
	}

	revokeCtx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	if err := client.Revoke(revokeCtx, &rec); err != nil {
		// Local credentials are already durably unavailable on disk
		// (tokenless revocation_in_progress). Record revocation_unconfirmed
		// without removing the marker on write failure, and never claim
		// confirmed remote revocation.
		cleanupErr := store.writeMarker(reasonRevocationUnconfirmed, false)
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
	case StatusAccessCheckInProgress:
		if !usableAccessCheckSession(rec, reg) {
			return nil, errors.New("invalid SIWC access_check_in_progress record")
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
	case StatusRevocationInProgress:
		if rec.ClientID != reg.ClientID || rec.Subject != reg.Subject ||
			rec.Credentials != nil || rec.PendingRefresh != nil || rec.RevocationConfirmed {
			return nil, errors.New("invalid SIWC revocation_in_progress record")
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
