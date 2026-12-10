// Package execution defines the bounded evidence shared by the standing
// runner, its trusted publisher child, and the control state.
package execution

import (
	"context"
	"errors"
	"fmt"
)

type (
	Stage   string
	Outcome string
	Reason  string
)

const (
	Policy              Stage = "policy"
	Subscription        Stage = "subscription_preflight"
	SubscriptionRenewal Stage = "subscription_renewal"
	PublishingPreflight Stage = "publishing_preflight"
	Admission           Stage = "attempt_admission"
	Provision           Stage = "worker_provision"
	Executor            Stage = "executor_readiness"
	Turn                Stage = "agent_turn"
	Provider            Stage = "provider"
	Export              Stage = "patch_export"
	WorkerCleanup       Stage = "worker_cleanup"
	AgentCleanup        Stage = "agent_cleanup"
	Patch               Stage = "patch_validation"
	DraftCleanup        Stage = "draft_cleanup"
	PublisherPatch      Stage = "publisher_patch_validation"
	Publisher           Stage = "publisher"
	AppSigning          Stage = "app_signing"
	AppScope            Stage = "app_scope"
	legacyProtection    Stage = "repository_protection"
	Base                Stage = "repository_base"
	Commit              Stage = "github_commit"
	Branch              Stage = "github_branch"
	Draft               Stage = "github_draft"
	TokenCleanup        Stage = "installation_token_cleanup"
	SIWCRevocation      Stage = "siwc_revocation"
)

const (
	Started     Outcome = "started"
	Passed      Outcome = "passed"
	Failed      Outcome = "failed"
	Dispatched  Outcome = "dispatch_admitted"
	Forwarded   Outcome = "stream_forwarded"
	Recoverable Outcome = "recoverable_interruption"
)

const (
	PolicyUnavailable         Reason = "check_pinned_policy_and_source"
	AllowanceExhausted        Reason = "standing_allowance_exhausted"
	SessionUnavailable        Reason = "check_subscription_enrollment_and_store_access"
	legacySessionUnavailable  Reason = "check_subscription_enrollment_and_keychain_access"
	SessionMissing            Reason = "subscription_item_missing"
	SessionStorage            Reason = "subscription_rotation_could_not_be_saved"
	RenewalNotReady           Reason = "wait_for_subscription_renewal_eligibility"
	RenewalFailed             Reason = "check_subscription_renewal_or_reenroll"
	EligibilityFailed         Reason = "check_access_to_the_approved_subscription_model"
	ModelCatalogHTTPFailed    Reason = "subscription_model_catalog_http_error"
	ModelCatalogMalformed     Reason = "subscription_model_catalog_malformed"
	ModelCatalogNetworkFailed Reason = "subscription_model_catalog_network_error"
	SessionInvalid            Reason = "subscription_access_token_invalid_or_expiring"
	PublisherUnavailable      Reason = "check_publisher_pin_or_child_protocol"
	AdmissionBlocked          Reason = "check_if_project_is_paused"
	LedgerUnavailable         Reason = "check_attempt_ledger"
	ProvisionFailed           Reason = "check_worker_image_and_tart"
	ExecutorFailed            Reason = "check_worker_executor_and_host_app_server"
	TurnFailed                Reason = "agent_turn_failed"
	RequestDenied             Reason = "provider_request_denied_by_guard"
	InferenceLimitReached     Reason = "owner_inference_limit_reached"
	ProviderUnavailable       Reason = "provider_transport_failed_upstream_outcome_unknown"
	ProviderRejected          Reason = "provider_rejected_request"
	ProviderConnectFailed     Reason = "provider_connection_failed_before_send"
	ProviderTransient         Reason = "provider_returned_transient_http_status"
	ProviderStreamTransient   Reason = "provider_stream_transient_error"
	StreamInterrupted         Reason = "provider_stream_interrupted_after_http_200"
	ProviderUsageExhausted    Reason = "provider_usage_limit_reached"
	ProviderCredential        Reason = "provider_rejected_subscription_credentials"
	StreamInvalid             Reason = "provider_stream_invalid_or_interrupted"
	StreamMediaUnexpected     Reason = "provider_response_media_type_unexpected"
	StreamEncodingUnsupported Reason = "provider_response_encoding_unsupported"
	UsageIncomplete           Reason = "provider_usage_incomplete"
	ExportFailed              Reason = "worker_patch_export_failed"
	PatchRejected             Reason = "patch_staging_or_validation_failed"
	CleanupFailed             Reason = "verify_cleanup_before_retrying"
	TokenRevocationFailed     Reason = "token_revocation_request_failed"
	TokenVerificationFailed   Reason = "token_revocation_verification_failed"
	SigningFailed             Reason = "check_app_key_and_signing_authorization"
	ScopeFailed               Reason = "check_github_app_installation_scope"
	legacyProtectionFailed    Reason = "check_required_github_protections_and_ruleset_access"
	BaseFailed                Reason = "check_pinned_github_base"
	legacyBaseFailed          Reason = "check_pinned_github_main"
	CommitFailed              Reason = "github_commit_preparation_failed"
	BranchFailed              Reason = "reconcile_job_branch_before_retrying"
	DraftFailed               Reason = "reconcile_draft_before_retrying"
	TreeWriteFailed           Reason = "github_tree_creation_failed"
	CommitWriteFailed         Reason = "github_commit_creation_failed"
	RefWriteFailed            Reason = "github_ref_mutation_failed"
	DraftWriteFailed          Reason = "github_draft_creation_failed"
	PublishVerifyFailed       Reason = "github_publication_verification_failed"
	PublishNotVisible         Reason = "github_publication_visibility_unconfirmed"
	PublishConflict           Reason = "github_publication_state_conflict"
	PolicyExpired             Reason = "standing_authorization_expired"
	TaskDurationLimit         Reason = "owner_task_duration_limit_reached"
	TimedOut                  Reason = "deadline_exceeded"
	Canceled                  Reason = "canceled"
)

type deadlineError struct {
	msg string
}

func (e deadlineError) Error() string { return e.msg }
func (e deadlineError) Unwrap() error { return context.DeadlineExceeded }

var (
	// ErrPolicyExpired is used as a context deadline cause when standing
	// authorization expires during execution. It wraps context.DeadlineExceeded.
	ErrPolicyExpired error = deadlineError{msg: "standing authorization expired"}

	// ErrTaskDurationLimit is used as a context deadline cause when an explicit
	// owner-configured task duration limit is reached. It wraps context.DeadlineExceeded.
	ErrTaskDurationLimit error = deadlineError{msg: "owner-configured task duration limit reached"}
)

// The table constrains both stage and reason, including data from a child.
var stageReasons = map[Stage][]Reason{
	Policy: {PolicyUnavailable, AllowanceExhausted}, Subscription: {
		SessionUnavailable, legacySessionUnavailable, SessionMissing, SessionStorage, SessionInvalid,
		RenewalNotReady, RenewalFailed, EligibilityFailed,
		ModelCatalogHTTPFailed, ModelCatalogMalformed, ModelCatalogNetworkFailed,
	},
	SubscriptionRenewal: {
		SessionUnavailable, SessionMissing, SessionStorage, SessionInvalid,
		RenewalNotReady, RenewalFailed, EligibilityFailed,
		ModelCatalogHTTPFailed, ModelCatalogMalformed, ModelCatalogNetworkFailed,
	},
	PublishingPreflight: {PublisherUnavailable}, Admission: {LedgerUnavailable, AllowanceExhausted, PolicyUnavailable, AdmissionBlocked},
	Provision: {ProvisionFailed}, Executor: {ExecutorFailed}, Turn: {TurnFailed},
	Provider: {
		RequestDenied, InferenceLimitReached, ProviderUnavailable, ProviderRejected,
		ProviderUsageExhausted, ProviderCredential, StreamInvalid, StreamMediaUnexpected, StreamEncodingUnsupported, UsageIncomplete,
	},
	Export: {ExportFailed}, WorkerCleanup: {CleanupFailed}, AgentCleanup: {CleanupFailed},
	Patch: {PatchRejected}, DraftCleanup: {CleanupFailed}, Publisher: {PublisherUnavailable}, PublisherPatch: {PatchRejected},
	AppSigning: {SigningFailed}, AppScope: {ScopeFailed}, legacyProtection: {legacyProtectionFailed}, Base: {BaseFailed, legacyBaseFailed},
	Commit:         {CommitFailed, TreeWriteFailed, CommitWriteFailed, PublishVerifyFailed, PublishNotVisible, PublishConflict},
	Branch:         {BranchFailed, RefWriteFailed, PublishVerifyFailed, PublishNotVisible, PublishConflict},
	Draft:          {DraftFailed, DraftWriteFailed, PublishVerifyFailed, PublishNotVisible, PublishConflict},
	TokenCleanup:   {CleanupFailed, TokenRevocationFailed, TokenVerificationFailed},
	SIWCRevocation: {CleanupFailed},
}

type Event struct {
	Stage       Stage    `json:"stage"`
	Outcome     Outcome  `json:"outcome"`
	Reason      Reason   `json:"reason,omitempty"`
	HTTPStatus  int      `json:"http_status,omitempty"`
	OSStatus    OSStatus `json:"os_status,omitempty"`
	PullRequest int64    `json:"pull_request,omitempty"`
}

func (e Event) Valid() bool {
	reasons, ok := stageReasons[e.Stage]
	if !ok || e.PullRequest < 0 || (e.Stage == Draft && e.Outcome == Passed) != (e.PullRequest > 0) {
		return false
	}
	if e.Outcome == Recoverable {
		if e.Stage != Provider || e.OSStatus != 0 {
			return false
		}
		switch e.Reason {
		case ProviderConnectFailed, StreamInterrupted:
			return e.HTTPStatus == 0
		case ProviderStreamTransient:
			return e.HTTPStatus == 0 || e.HTTPStatus == 200
		case ProviderTransient:
			switch e.HTTPStatus {
			case 408, 500, 502, 503, 504:
				return true
			}
		}
		return false
	}
	if e.Outcome != Failed {
		if e.Reason != "" || e.HTTPStatus != 0 || e.OSStatus != 0 {
			return false
		}
		return e.Outcome == Started || e.Outcome == Passed ||
			(e.Stage == Provider && (e.Outcome == Dispatched || e.Outcome == Forwarded))
	}
	if (e.HTTPStatus != 0 && (e.HTTPStatus < 100 || e.HTTPStatus > 599)) ||
		(e.OSStatus != 0 && (e.OSStatus < -99999 || e.OSStatus > -1)) {
		return false
	}
	if e.Reason == Canceled || e.Reason == TimedOut || e.Reason == PolicyExpired || e.Reason == TaskDurationLimit {
		return true
	}
	for _, reason := range reasons {
		if reason == e.Reason {
			return true
		}
	}
	return false
}

func (e Event) String() string {
	s := fmt.Sprintf("%s %s", e.Stage, e.Outcome)
	if e.Reason != "" {
		s += fmt.Sprintf(" (%s)", e.Reason)
	}
	if e.HTTPStatus != 0 {
		s += fmt.Sprintf(" HTTP %d", e.HTTPStatus)
	}
	if e.OSStatus != 0 {
		s += fmt.Sprintf(" macOS status %d", e.OSStatus)
	}
	if e.PullRequest > 0 {
		s += fmt.Sprintf(" PR #%d", e.PullRequest)
	}
	return s
}

type OSStatus int32

func (s OSStatus) Error() string { return fmt.Sprintf("macOS Security status %d", s) }

func Failure(stage Stage, reason Reason, err error) Event {
	if errors.Is(err, context.Canceled) {
		reason = Canceled
	} else if errors.Is(err, ErrPolicyExpired) {
		reason = PolicyExpired
	} else if errors.Is(err, ErrTaskDurationLimit) {
		reason = TaskDurationLimit
	} else if errors.Is(err, context.DeadlineExceeded) {
		reason = TimedOut
	}
	e := Event{Stage: stage, Outcome: Failed, Reason: reason}
	var osStatus OSStatus
	if errors.As(err, &osStatus) && osStatus >= -99999 && osStatus < 0 {
		e.OSStatus = osStatus
	}
	return e
}

type observerKey struct{}

func WithObserver(ctx context.Context, report func(Event) error) context.Context {
	return context.WithValue(ctx, observerKey{}, report)
}

func Record(ctx context.Context, e Event) error {
	if !e.Valid() {
		return errors.New("invalid execution evidence")
	}
	if report, _ := ctx.Value(observerKey{}).(func(Event) error); report != nil {
		return report(e)
	}
	return nil
}

func Mark(ctx context.Context, stage Stage, outcome Outcome) error {
	return Record(ctx, Event{Stage: stage, Outcome: outcome})
}

func Finish(ctx context.Context, stage Stage, reason Reason, err error) error {
	if err != nil {
		return errors.Join(err, Record(ctx, Failure(stage, reason, err)))
	}
	return Mark(ctx, stage, Passed)
}

// Admission lets the control server serialize the durable reservation with
// cancellation and pause. The standalone runner already owns its policy lock.
var ErrAdmissionBlocked = errors.New("control refused standing admission")

type admissionKey struct{}

func WithAdmission(ctx context.Context, admit func(context.Context, func() error) error) context.Context {
	return context.WithValue(ctx, admissionKey{}, admit)
}

func Admit(ctx context.Context, reserve func() error) error {
	if admit, _ := ctx.Value(admissionKey{}).(func(context.Context, func() error) error); admit != nil {
		return admit(ctx, reserve)
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	return reserve()
}
