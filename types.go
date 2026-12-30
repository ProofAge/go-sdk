package proofage

import (
	"io"
	"time"
)

// Bool returns a pointer to v, for optional boolean parameters such as
// CreateWebhookSubscriptionParams.IncludeDocumentData.
func Bool(v bool) *bool { return &v }

// String returns a pointer to v.
func String(v string) *string { return &v }

/* ---------------------------------------------------------------------------
 * Enums. All are open: a value the SDK does not know yet arrives as is.
 * ------------------------------------------------------------------------- */

// IsApproved reports whether the status is approved.
func (s VerificationStatus) IsApproved() bool { return s == StatusApproved }

// NeedsResubmission reports whether the person is asked to submit again.
func (s VerificationStatus) NeedsResubmission() bool { return s == StatusResubmissionRequested }

// MediaType is the kind of image an upload carries.
type MediaType string

// Media types.
const (
	MediaSelfie MediaType = "selfie"
	// MediaDocument needs Side and Document.
	MediaDocument MediaType = "document"
)

// DocumentSide is the side of a document photographed.
type DocumentSide string

// Document sides.
const (
	SideFront DocumentSide = "front"
	SideBack  DocumentSide = "back"
)

// DocumentType is the kind of identity document. In a result, DocumentOther is a readable
// document that is not an identity card, passport, driving licence or residence permit, such
// as a health insurance card; it is never sent in an upload.
type DocumentType string

// Document types.
const (
	DocumentID              DocumentType = "id"
	DocumentDriverLicense   DocumentType = "driver_license"
	DocumentPassport        DocumentType = "passport"
	DocumentResidencePermit DocumentType = "residence_permit"
	DocumentOther           DocumentType = "other"
)

// DocumentGender is the sex a document states. X means the document states that the sex
// is unspecified.
type DocumentGender string

// Document genders.
const (
	GenderFemale      DocumentGender = "F"
	GenderMale        DocumentGender = "M"
	GenderUnspecified DocumentGender = "X"
)

// BlockFaceReasonCode says why a face is being blocked. It is optional over the API and
// mandatory in the ProofAge consoles, so a block sent without one cannot be told apart from
// an automated block when the blocklist is reported on: send it whenever a person made the
// decision.
type BlockFaceReasonCode string

// Block-face reason codes.
const (
	// BlockPresentationAttack: the selfie or document was photographed from a screen, a print, or a mask.
	BlockPresentationAttack BlockFaceReasonCode = "presentation_attack"
	// BlockFraudulentDocument: the document is forged, edited, or not a real identity document.
	BlockFraudulentDocument BlockFaceReasonCode = "fraudulent_document"
	// BlockScamOrAbuse: the identity may be genuine; the person is blocked for what they did on your platform.
	BlockScamOrAbuse BlockFaceReasonCode = "scam_or_abuse"
	// BlockUnderage: the person is below the age the workspace verifies for.
	BlockUnderage BlockFaceReasonCode = "underage"
	// BlockOther: anything the codes above do not cover; explain it in Reason.
	BlockOther BlockFaceReasonCode = "other"
)

// ErasureReasonCode says why ErasePersonalData is asked for.
type ErasureReasonCode string

// Erasure reason codes.
const (
	// ErasureDataSubjectRequest: the verified person exercised their right to erasure.
	ErasureDataSubjectRequest ErasureReasonCode = "data_subject_request"
	// ErasureCustomerRequest: you are erasing it on your own initiative, not the person's.
	ErasureCustomerRequest ErasureReasonCode = "customer_request"
	// ErasureRetentionPolicy: your retention window elapsed.
	ErasureRetentionPolicy ErasureReasonCode = "retention_policy"
	// ErasureTestData: the session was a test or a synthetic run, not a real person.
	ErasureTestData ErasureReasonCode = "test_data"
	// ErasureOther: anything else; explain it in Reason, which other requires.
	ErasureOther ErasureReasonCode = "other"
)

// TestOutcome is an outcome SetTestOutcome can set.
type TestOutcome string

// Test outcomes.
const (
	OutcomeApproved              TestOutcome = "approved"
	OutcomeDeclined              TestOutcome = "declined"
	OutcomeReview                TestOutcome = "review"
	OutcomeResubmissionRequested TestOutcome = "resubmission_requested"
)

/* ---------------------------------------------------------------------------
 * Request parameters
 * ------------------------------------------------------------------------- */

// CreateVerificationParams is the body of POST /v1/verifications. Every field is optional.
type CreateVerificationParams struct {
	// CallbackURL is where the person is sent after the verification.
	CallbackURL string `json:"callback_url,omitempty"`
	// ExternalID is your own reference (at most 255 characters). List can filter on it.
	ExternalID string `json:"external_id,omitempty"`
	// ExternalMetadata is returned on the verification and in webhooks.
	ExternalMetadata map[string]any `json:"external_metadata,omitempty"`
	// Metadata is free-form data kept with the verification.
	Metadata map[string]any `json:"metadata,omitempty"`
	// ReferenceVerificationID makes the session a face re-verification: the ID of an
	// approved, document-based verification of the same workspace. The person takes a
	// selfie only, it is compared with the face of that verification and decided on the
	// spot. Not billed, and taken in the hosted page the returned URL opens. The response
	// and the webhooks carry a Reauth object.
	//
	// A refusal returns an *APIError: 404 REFERENCE_VERIFICATION_NOT_FOUND, 422
	// REFERENCE_NOT_APPROVED, 422 REFERENCE_NOT_SUPPORTED, 422 REFERENCE_UNAVAILABLE or 429
	// REAUTH_RATE_LIMITED.
	ReferenceVerificationID string `json:"reference_verification_id,omitempty"`
	// ExpectedDetails is the name and date of birth you expect, compared with the ID
	// document. Identity (KYC) workspaces only. A refusal returns an *APIError: 401
	// MISSING_SIGNATURE (the SDK always signs) or 422 with the field under expected_details.
	// Get, SetTestOutcome and the webhooks carry the comparison.
	ExpectedDetails *ExpectedDetailsInput `json:"expected_details,omitempty"`
}

// ExpectedDetailsInput is CreateVerificationParams.ExpectedDetails. Set FirstName and
// LastName, or FullName; DateOfBirth (YYYY-MM-DD, in the past) alone or with either. At
// least one field.
type ExpectedDetailsInput struct {
	FirstName   string `json:"first_name,omitempty"`
	LastName    string `json:"last_name,omitempty"`
	FullName    string `json:"full_name,omitempty"`
	DateOfBirth string `json:"date_of_birth,omitempty"`
}

// ListVerificationsParams is the query of GET /v1/verifications. Zero values are left out.
type ListVerificationsParams struct {
	// Status filters on one or more statuses; they are sent comma-separated. Use the
	// Status constants other than StatusDocumentsRequired.
	Status []VerificationStatus `query:"status"`
	// ExternalID is an exact, case-sensitive match (at most 255 characters).
	ExternalID string `query:"external_id"`
	// Limit is 1 to 100; the API defaults to 20.
	Limit int `query:"limit"`
	// Cursor is the NextCursor of the previous page. Send the same filters with it.
	Cursor string `query:"cursor"`
}

// AcceptConsentParams is the body of POST /v1/verifications/{id}/consent. Both values come
// from Workspace.Consent: ID and TextSHA256.
type AcceptConsentParams struct {
	ConsentVersionID int `json:"consent_version_id"`
	// TextSHA256 is 64 hex characters.
	TextSHA256 string `json:"text_sha256"`
}

// UploadMediaParams is the multipart request of POST /v1/verifications/{id}/media. Consent
// must be accepted first. A document upload needs Side and Document.
type UploadMediaParams struct {
	// File is the image bytes (10 MB at most; documents need at least 200 px on each
	// edge). Set exactly one of File and Reader.
	File []byte `form:"file"`
	// Reader is read once, fully, into memory: the file has to be hashed for the signature
	// and may be sent more than once.
	Reader io.Reader `form:"-"`
	// Filename is sent with the multipart part; default "upload.bin".
	Filename string `form:"-"`
	// ContentType of the part; default http.DetectContentType of the first 512 bytes.
	ContentType string `form:"-"`
	// Type is selfie or document.
	Type MediaType `form:"type"`
	// Side is front or back; required for a document.
	Side DocumentSide `form:"side"`
	// Document is the document type; required for a document.
	Document DocumentType `form:"document"`
}

// BlockFaceParams is the body of POST /v1/verifications/{id}/blocked-face.
type BlockFaceParams struct {
	ReasonCode BlockFaceReasonCode `json:"reason_code,omitempty"`
	// Reason is free-text detail, truncated to 1000 characters rather than rejected.
	Reason string `json:"reason,omitempty"`
}

// ErasePersonalDataParams is the body of DELETE /v1/verifications/{id}/personal-data.
type ErasePersonalDataParams struct {
	ReasonCode ErasureReasonCode `json:"reason_code"`
	// Reason is free-text detail, at most 1000 characters; required when ReasonCode is other.
	Reason string `json:"reason,omitempty"`
}

// SetTestOutcomeParams is the body of POST /v1/verifications/{id}/test-outcome. Test
// workspaces only.
type SetTestOutcomeParams struct {
	Status TestOutcome `json:"status"`
	// Reason is a note kept with a resubmission_requested outcome in the verification's
	// history (at most 1000 characters). It is not the decision reason code.
	Reason string `json:"reason,omitempty"`
	// Document chooses values the verification's document carries instead of made-up ones.
	// It is not allowed in a check that reads no document, and with OutcomeReview only when
	// the verification has expected details and the document would send it to review: that
	// is how to rehearse a mismatch.
	Document *TestDocument `json:"document,omitempty"`
}

// TestDocument is SetTestOutcomeParams.Document. Every field is optional, and one left empty
// stays made up. An age workspace takes Type, IssuingCountry, IssuingSubdivision, FirstName,
// LastName, DateOfBirth and DocumentNumber; an identity (KYC) workspace takes all of them.
type TestDocument struct {
	Type DocumentType `json:"type,omitempty"`
	// IssuingCountry is an ISO 3166-1 alpha-2 country code.
	IssuingCountry string `json:"issuing_country,omitempty"`
	// IssuingSubdivision is a bare uppercase subdivision code, such as FL.
	IssuingSubdivision string `json:"issuing_subdivision,omitempty"`
	FirstName          string `json:"first_name,omitempty"`
	MiddleName         string `json:"middle_name,omitempty"`
	LastName           string `json:"last_name,omitempty"`
	// DateOfBirth is YYYY-MM-DD, not in the future and not before 1900.
	DateOfBirth string         `json:"date_of_birth,omitempty"`
	Gender      DocumentGender `json:"gender,omitempty"`
	// Nationality is an ISO 3166-1 alpha-2 country code.
	Nationality  string `json:"nationality,omitempty"`
	PlaceOfBirth string `json:"place_of_birth,omitempty"`
	// Address is at most 1000 characters.
	Address        string `json:"address,omitempty"`
	DocumentNumber string `json:"document_number,omitempty"`
	// IssueDate and ExpiryDate are YYYY-MM-DD.
	IssueDate  string `json:"issue_date,omitempty"`
	ExpiryDate string `json:"expiry_date,omitempty"`
}

// CreateWebhookSubscriptionParams is the body of POST /v1/webhook-subscriptions.
type CreateWebhookSubscriptionParams struct {
	// URL is a public http(s) URL (at most 2048 characters); private, local and
	// cloud-metadata addresses are refused.
	URL string `json:"url"`
	// Statuses limits the subscription to these decision statuses (approved, declined,
	// resubmission_requested, abandoned, expired, review). Empty means every decision status.
	Statuses []VerificationStatus `json:"statuses,omitempty"`
	// IncludeDocumentData puts document, fingerprint_signals and manual_moderation.performed_by
	// into the deliveries. Without it (the default) personal data stays out of the
	// subscriber's logs.
	IncludeDocumentData *bool `json:"include_document_data,omitempty"`
}

/* ---------------------------------------------------------------------------
 * Responses. Nullable fields are pointers; fields the API always sends are values.
 * Unknown fields are ignored, so a new API field never breaks an older SDK.
 * ------------------------------------------------------------------------- */

// WorkspaceInfo is the answer of GET /v1/workspace.
type WorkspaceInfo struct {
	ID               string  `json:"id"`
	Name             string  `json:"name"`
	FlowType         string  `json:"flow_type"`
	Mode             string  `json:"mode"`
	AgeMode          *string `json:"age_mode"`
	AgeThreshold     *int    `json:"age_threshold"`
	VerificationType string  `json:"verification_type"`
	RedirectURL      *string `json:"redirect_url"`
	WebhookURL       *string `json:"webhook_url"`
	// WebhookIncludeDocumentData says whether webhooks to WebhookURL carry document,
	// fingerprint_signals and manual_moderation.performed_by. When false, data.updated is
	// not sent there either.
	WebhookIncludeDocumentData bool `json:"webhook_include_document_data"`
	AllowExpiredDocuments      bool `json:"allow_expired_documents"`
	AllowDuplicateAccounts     bool `json:"allow_duplicate_accounts"`
	// PrivacyMode is "private" or "protected": how new verifications handle personal data. It
	// is changed in the console or through the MCP server, not through the API.
	PrivacyMode string `json:"privacy_mode"`
	// PrivateDiscardMedia says whether Private mode deletes photos, video and document data
	// right after the decision; nil in Protected mode.
	PrivateDiscardMedia *bool `json:"private_discard_media"`
	// PrivateSkipDeviceSignals is true when no device fingerprint, IP address or device data is
	// collected; nil in Protected mode.
	PrivateSkipDeviceSignals *bool `json:"private_skip_device_signals"`
}

// ConsentInfo is the answer of GET /v1/consent.
type ConsentInfo struct {
	// ID and TextSHA256 are what AcceptConsentParams takes.
	ID int `json:"id"`
	// Version is the consent version number; informational.
	Version    int    `json:"version"`
	TextSHA256 string `json:"text_sha256"`
	URL        string `json:"url"`
}

// DuplicateCheck is the duplicate-face check on the verification's latest attempt.
type DuplicateCheck struct {
	Checked        bool        `json:"checked"`
	DuplicateCount int         `json:"duplicate_count"`
	Duplicates     []Duplicate `json:"duplicates"`
}

// Duplicate is one earlier verification of the same face.
type Duplicate struct {
	VerificationID  string     `json:"verification_id"`
	ExternalID      *string    `json:"external_id"`
	SimilarityScore float64    `json:"similarity_score"`
	VerifiedAt      *time.Time `json:"verified_at"`
}

// Erasure is set once the verification's personal data has been erased.
type Erasure struct {
	ErasedAt time.Time `json:"erased_at"`
	// Scope is currently always "personal_data".
	Scope string `json:"scope"`
	// Reason is the erasure reason code, such as data_subject_request; nil if unrecorded.
	Reason *string `json:"reason"`
	// RequestedVia says who asked: customer, proofage or retention; nil if unrecorded.
	RequestedVia *string `json:"requested_via"`
}

// Reauth is the reauth object of a face re-verification, in the API response and in the
// webhook. Ordinary verifications have none. Nothing of the reference's document is in it.
type Reauth struct {
	// ReferenceVerificationID is the earlier approved document verification the face was
	// compared with; nil once that verification is deleted.
	ReferenceVerificationID *string `json:"reference_verification_id"`
	// ReferenceVerifiedAt is when the reference verification was approved.
	ReferenceVerifiedAt *time.Time `json:"reference_verified_at"`
}

// ExpectedDetailsResult is how an expected value compares with the document. It is an open
// string: a value this version does not know passes through.
type ExpectedDetailsResult string

// Expected details results. ExpectedDetailsPartial is approved: one of two surnames, or an
// initial.
const (
	ExpectedDetailsMatch       ExpectedDetailsResult = "match"
	ExpectedDetailsPartial     ExpectedDetailsResult = "partial"
	ExpectedDetailsMismatch    ExpectedDetailsResult = "mismatch"
	ExpectedDetailsNotCompared ExpectedDetailsResult = "not_compared"
)

// ExpectedDetails is the comparison of the expected details with the document.
type ExpectedDetails struct {
	// Result is the worst of the fields; nil until a document has been compared.
	Result *ExpectedDetailsResult `json:"result"`
	// Fields has one entry for each field you sent: first_name, last_name, full_name,
	// date_of_birth.
	Fields map[string]ExpectedDetailsField `json:"fields"`
}

// ExpectedDetailsField is one compared field.
type ExpectedDetailsField struct {
	// Result is nil until a document has been compared.
	Result *ExpectedDetailsResult `json:"result"`
	// Expected is the value you sent; nil after erasure.
	Expected *string `json:"expected"`
	// Document is what the document says; nil until compared, and after erasure.
	Document *string `json:"document"`
}

// Verification is the answer of GET /v1/verifications/{id}.
type Verification struct {
	ID         string  `json:"id"`
	ExternalID *string `json:"external_id"`
	// ExternalMetadata is what you sent as ExternalMetadata, passed through raw: usually a
	// map[string]any, but the API also returns an empty or list value as a []any, or nil.
	ExternalMetadata any                `json:"external_metadata"`
	RedirectURL      *string            `json:"redirect_url"`
	Status           VerificationStatus `json:"status"`
	// Reason is a reason code, only on resubmission_requested, declined and a review caused
	// by expected details; nil otherwise,
	// a resubmission_requested without a reason included. ReasonInfo looks it up.
	Reason         *string        `json:"reason"`
	DuplicateCheck DuplicateCheck `json:"duplicate_check"`
	Erasure        *Erasure       `json:"erasure"`
	// PrivacyMode is the workspace's privacy mode when the verification was created: "private"
	// or "protected".
	PrivacyMode string `json:"privacy_mode"`
	// PrivateDiscardMedia says whether Private mode deletes the photos, video and document data
	// right after the decision; nil in Protected mode.
	PrivateDiscardMedia *bool `json:"private_discard_media"`
	// PrivateSkipDeviceSignals is true when no device fingerprint, IP address or device data is
	// collected; nil in Protected mode.
	PrivateSkipDeviceSignals *bool `json:"private_skip_device_signals"`
	// PrivateDataDeletedAt is when Private mode finished deleting the photos, video and document
	// data, normally within a minute of the final status. It is nil until then, and always nil in
	// Protected mode and when PrivateDiscardMedia is false.
	PrivateDataDeletedAt *time.Time `json:"private_data_deleted_at"`
	ConsentAcceptedAt    *time.Time `json:"consent_accepted_at"`
	CreatedAt            time.Time  `json:"created_at"`
	UpdatedAt            time.Time  `json:"updated_at"`
	// Reauth is only on a face re-verification (created with ReferenceVerificationID).
	Reauth *Reauth `json:"reauth,omitempty"`
	// ExpectedDetails is only on a verification created with expected details. Get and
	// SetTestOutcome carry it; Create, List, All and ErasePersonalData leave it nil.
	ExpectedDetails *ExpectedDetails `json:"expected_details,omitempty"`
}

// ReasonInfo returns what the API spec says about Reason (its outcome and scope). It
// returns false when there is no reason, or the code is one this version of the SDK does not
// know (a retired one, or one added later): handle that as a reason you cannot classify,
// not as an error. Reason itself is never changed.
func (v *Verification) ReasonInfo() (ReasonInfo, bool) {
	if v == nil || v.Reason == nil {
		return ReasonInfo{}, false
	}
	return LookupReason(*v.Reason)
}

// CreatedVerification is the answer of POST /v1/verifications: the verification and the
// hosted session URL to send the person to.
type CreatedVerification struct {
	Verification
	URL string `json:"url"`
}

// VerificationList is a page of verifications, newest first.
type VerificationList struct {
	// Data holds each verification in the shape Verifications.Get returns.
	Data []Verification `json:"data"`
	// NextCursor is the cursor for the next page; nil on the last page.
	NextCursor *string `json:"next_cursor"`
}

// AcceptConsentResult is the answer of POST /v1/verifications/{id}/consent.
type AcceptConsentResult struct {
	ConsentVersionID  int       `json:"consent_version_id"`
	ConsentAcceptedAt time.Time `json:"consent_accepted_at"`
}

// DocumentFields are the fields read from the document. Identity (KYC) workspaces receive
// all of them; age workspaces receive only FirstName, LastName, DateOfBirth and
// DocumentNumber, so the others are nil there. Dates are YYYY-MM-DD.
type DocumentFields struct {
	FirstName  *string `json:"first_name"`
	MiddleName *string `json:"middle_name,omitempty"`
	LastName   *string `json:"last_name"`
	// DateOfBirth is YYYY-MM-DD.
	DateOfBirth *string         `json:"date_of_birth"`
	Gender      *DocumentGender `json:"gender,omitempty"`
	// Nationality is an ISO 3166-1 alpha-2 country code.
	Nationality  *string `json:"nationality,omitempty"`
	PlaceOfBirth *string `json:"place_of_birth,omitempty"`
	// Address is the printed text as read: not parsed, may contain line breaks. KYC workspaces only.
	Address        *string `json:"address,omitempty"`
	DocumentNumber *string `json:"document_number"`
	// IssueDate and ExpiryDate are YYYY-MM-DD.
	IssueDate  *string `json:"issue_date,omitempty"`
	ExpiryDate *string `json:"expiry_date,omitempty"`
}

// DocumentInfo is the document block of GET /v1/verifications/{id}/document and of webhooks.
type DocumentInfo struct {
	Type *DocumentType `json:"type,omitempty"`
	// IssuingCountry is an ISO 3166-1 alpha-2 code (XK for Kosovo).
	IssuingCountry *string `json:"issuing_country,omitempty"`
	// IssuingSubdivision is the state or province of issuance as a bare code (FL with US);
	// filled for US driving licences and ID cards.
	IssuingSubdivision *string        `json:"issuing_subdivision,omitempty"`
	Fields             DocumentFields `json:"fields"`
}

// MediaItem is one media file of a verification.
type MediaItem struct {
	ID   string `json:"id"`
	Type string `json:"type"`
	// URL is the download endpoint of this media; nil once purged or past retention. Pass
	// ID to Verifications.DownloadMedia.
	URL *string `json:"url"`
}

// DocumentMeta is the meta block of a document answer.
type DocumentMeta struct {
	AttemptID *string `json:"attempt_id"`
}

// VerificationDocument is the answer of GET /v1/verifications/{id}/document.
type VerificationDocument struct {
	Document DocumentInfo `json:"document"`
	Media    []MediaItem  `json:"media"`
	Meta     DocumentMeta `json:"meta"`
}

// AgeThreshold is the age check of an estimation.
type AgeThreshold struct {
	Minimum    *float64 `json:"minimum"`
	Passed     *bool    `json:"passed"`
	Confidence *float64 `json:"confidence"`
}

// GenderEstimate is the estimated gender: Value is 0 for female and 1 for male.
type GenderEstimate struct {
	Value      *int     `json:"value"`
	Confidence *float64 `json:"confidence"`
}

// AgeEstimation is the answer of GET /v1/verifications/{id}/estimation.
type AgeEstimation struct {
	VerificationID string          `json:"verification_id"`
	AttemptID      *string         `json:"attempt_id"`
	AgeThreshold   AgeThreshold    `json:"age_threshold"`
	Gender         *GenderEstimate `json:"gender"`
}

// WebhookSubscription is the answer of POST /v1/webhook-subscriptions, and each entry of
// the list.
type WebhookSubscription struct {
	ID  string `json:"id"`
	URL string `json:"url"`
	// Statuses is nil when the subscription receives every decision status.
	Statuses            []VerificationStatus `json:"statuses"`
	IncludeDocumentData bool                 `json:"include_document_data"`
	CreatedAt           time.Time            `json:"created_at"`
}

// WebhookSubscriptionList is every subscription of the workspace, newest first.
type WebhookSubscriptionList struct {
	Data []WebhookSubscription `json:"data"`
}
