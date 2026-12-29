package proofage

import (
	"bytes"
	"context"
	"crypto/rand"
	"io"
	"iter"
	"mime/multipart"
	"net/http"
	"net/textproto"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"

	"github.com/ProofAge/go-sdk/signature"
)

// VerificationsService creates and manages verifications. Every method that takes an id
// returns a *ConfigError before anything is sent when it is empty.
type VerificationsService struct{ c *core }

func verificationPath(id string) (string, error) {
	if id == "" {
		return "", &ConfigError{Field: "id", Message: "the verification ID is required"}
	}
	if isDotSegment(id) {
		return "", &ConfigError{Field: "id", Message: "the verification ID must not be a . or .. path segment"}
	}
	return "verifications/" + url.PathEscape(id), nil
}

// Create creates a verification (POST /v1/verifications) and returns it with the hosted
// session URL to send the person to. It sends an Idempotency-Key (a fresh UUID v4 unless
// WithIdempotencyKey is given), so the call is retried on a 5xx, a timeout or a dropped
// connection without creating a second verification.
func (s *VerificationsService) Create(ctx context.Context, params CreateVerificationParams, opts ...RequestOption) (*CreatedVerification, error) {
	o := applyOptions(opts)
	if o.idempotencyKey == "" {
		key, err := newUUIDv4()
		if err != nil {
			return nil, uuidError(err)
		}
		o.idempotencyKey = key
	}
	var out CreatedVerification
	if err := s.c.do(ctx, "POST", "verifications", nil, params, &out, o); err != nil {
		return nil, err
	}
	return &out, nil
}

// List returns a page of the workspace's verifications, newest first (GET /v1/verifications),
// each in the shape Get returns. Page with NextCursor of the previous page, which is nil on
// the last page, and send the same filters with the cursor.
func (s *VerificationsService) List(ctx context.Context, params ListVerificationsParams) (*VerificationList, error) {
	query := map[string]string{
		"external_id": params.ExternalID,
		"cursor":      params.Cursor,
	}
	if len(params.Status) > 0 {
		statuses := make([]string, len(params.Status))
		for i, st := range params.Status {
			statuses[i] = string(st)
		}
		query["status"] = strings.Join(statuses, ",")
	}
	if params.Limit != 0 {
		query["limit"] = strconv.Itoa(params.Limit)
	}
	var out VerificationList
	if err := s.c.do(ctx, "GET", "verifications", query, nil, &out, requestOptions{}); err != nil {
		return nil, err
	}
	return &out, nil
}

// All iterates every verification that List would return, page after page, following
// NextCursor until it is nil (GET /v1/verifications). It takes the same filters as List,
// starts at params.Cursor, and fetches a page only when the previous one is used up.
// params.Limit is the page size, not a total. The returned sequence can be ranged over
// more than once: every walk starts again from params.Cursor.
//
//	for v, err := range client.Verifications.All(ctx, proofage.ListVerificationsParams{Status: []proofage.VerificationStatus{proofage.StatusApproved}}) {
//		if err != nil {
//			return err // yielded once; the sequence ends
//		}
//		fmt.Println(v.ID)
//	}
//
// A failed page is yielded once as (nil, err) and ends the sequence, and so does a
// next_cursor the walk has already used (an *APIError matching ErrUnexpectedResponse). After
// a break no further request is made.
func (s *VerificationsService) All(ctx context.Context, params ListVerificationsParams) iter.Seq2[*Verification, error] {
	return func(yield func(*Verification, error) bool) {
		// Each walk starts from the params the caller gave, so the same sequence can be
		// ranged over again and starts from page one every time.
		p := params
		seen := map[string]bool{}
		if p.Cursor != "" {
			seen[p.Cursor] = true
		}
		for {
			page, err := s.List(ctx, p)
			if err != nil {
				yield(nil, err)
				return
			}
			for i := range page.Data {
				v := page.Data[i]
				if !yield(&v, nil) {
					return
				}
			}
			if page.NextCursor == nil {
				return
			}
			next := *page.NextCursor
			if seen[next] {
				// A cursor that repeats would loop forever.
				yield(nil, &APIError{
					StatusCode: http.StatusOK, Method: http.MethodGet, Path: "/" + s.c.version + "/verifications",
					Message:    "the API answered a next_cursor that this walk already used; stopping instead of looping",
					unexpected: true,
				})
				return
			}
			seen[next] = true
			p.Cursor = next
		}
	}
}

// Get returns one verification (GET /v1/verifications/{id}).
func (s *VerificationsService) Get(ctx context.Context, id string) (*Verification, error) {
	p, err := verificationPath(id)
	if err != nil {
		return nil, err
	}
	var out Verification
	if err := s.c.do(ctx, "GET", p, nil, nil, &out, requestOptions{}); err != nil {
		return nil, err
	}
	return &out, nil
}

// AcceptConsent records that the person accepted the consent text
// (POST /v1/verifications/{id}/consent). ConsentVersionID and TextSHA256 come from
// Workspace.Consent. Consent must be accepted before media is uploaded.
func (s *VerificationsService) AcceptConsent(ctx context.Context, id string, params AcceptConsentParams) (*AcceptConsentResult, error) {
	p, err := verificationPath(id)
	if err != nil {
		return nil, err
	}
	var out AcceptConsentResult
	if err := s.c.do(ctx, "POST", p+"/consent", nil, params, &out, requestOptions{}); err != nil {
		return nil, err
	}
	return &out, nil
}

// UploadMedia uploads one image (POST /v1/verifications/{id}/media, multipart). Consent must
// be accepted first. A document upload needs Side and Document.
//
// The API answers 200 with an empty body. A rejected image returns an *APIError matching
// ErrValidation whose Code says why, such as FACE_NOT_FOUND.
//
// A Reader is read once, fully, into memory: the file has to be hashed for the signature
// and may be sent more than once.
func (s *VerificationsService) UploadMedia(ctx context.Context, id string, params UploadMediaParams) error {
	p, err := verificationPath(id)
	if err != nil {
		return err
	}
	if params.File != nil && params.Reader != nil {
		return &ConfigError{Field: "UploadMediaParams", Message: "set exactly one of File and Reader, not both"}
	}
	file := params.File
	if params.Reader != nil {
		if file, err = io.ReadAll(params.Reader); err != nil {
			return &ConfigError{Field: "Reader", Message: "cannot read the file: " + err.Error()}
		}
	} else if params.File == nil {
		return &ConfigError{Field: "UploadMediaParams", Message: "set exactly one of File and Reader"}
	}

	fields := map[string]string{}
	for k, v := range map[string]string{"type": string(params.Type), "side": string(params.Side), "document": string(params.Document)} {
		if v != "" {
			fields[k] = v
		}
	}
	filename := params.Filename
	if filename == "" {
		filename = "upload.bin"
	}
	contentType := params.ContentType
	if contentType == "" {
		contentType = http.DetectContentType(file[:min(len(file), 512)])
	}

	body, formType, err := buildMultipart(fields, filename, contentType, file)
	if err != nil {
		return &ConfigError{Field: "UploadMediaParams", Message: "cannot build the multipart body: " + err.Error()}
	}
	signed := make(map[string]any, len(fields))
	for k, v := range fields {
		signed[k] = v
	}
	cl := &call{
		method:      http.MethodPost,
		endpoint:    p + "/media",
		body:        body,
		contentType: formType,
		multipart:   true,
		fields:      signed,
		fileHashes:  []string{signature.SHA256Hex(file)},
		accept:      "application/json",
	}
	return s.c.run(ctx, cl, nil)
}

// buildMultipart writes the form once, with one random boundary, so every attempt of a
// call sends the same bytes.
func buildMultipart(fields map[string]string, filename, contentType string, file []byte) (body []byte, formType string, err error) {
	var buf bytes.Buffer
	w := multipart.NewWriter(&buf)
	if err := w.SetBoundary(randomBoundary()); err != nil {
		return nil, "", err
	}
	names := make([]string, 0, len(fields))
	for name := range fields {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		if err := w.WriteField(name, fields[name]); err != nil {
			return nil, "", err
		}
	}
	h := textproto.MIMEHeader{}
	h.Set("Content-Disposition", `form-data; name="file"; filename="`+escapeQuotes(filename)+`"`)
	h.Set("Content-Type", sanitizeHeaderValue(contentType))
	part, err := w.CreatePart(h)
	if err != nil {
		return nil, "", err
	}
	if _, err := part.Write(file); err != nil {
		return nil, "", err
	}
	if err := w.Close(); err != nil {
		return nil, "", err
	}
	return buf.Bytes(), w.FormDataContentType(), nil
}

func randomBoundary() string {
	var b [24]byte
	_, _ = rand.Read(b[:])
	const hexDigits = "0123456789abcdef"
	out := make([]byte, 0, 48)
	for _, c := range b {
		out = append(out, hexDigits[c>>4], hexDigits[c&0xF])
	}
	return string(out)
}

func sanitizeHeaderValue(s string) string {
	return strings.Map(func(r rune) rune {
		if r == '\r' || r == '\n' {
			return '_'
		}
		return r
	}, s)
}

func escapeQuotes(s string) string {
	return strings.NewReplacer("\\", "\\\\", `"`, "\\\"").Replace(sanitizeHeaderValue(s))
}

// Submit submits the uploaded media for processing (POST /v1/verifications/{id}/submit). The
// API answers 200 with an empty body; missing media returns an *APIError matching
// ErrValidation with Code MISSING_REQUIRED_MEDIA.
func (s *VerificationsService) Submit(ctx context.Context, id string) error {
	p, err := verificationPath(id)
	if err != nil {
		return err
	}
	return s.c.do(ctx, "POST", p+"/submit", nil, nil, nil, requestOptions{})
}

// Document returns the data read from the document and the verification's media
// (GET /v1/verifications/{id}/document). After an erasure its fields are nil and its media
// have no URL.
func (s *VerificationsService) Document(ctx context.Context, id string) (*VerificationDocument, error) {
	p, err := verificationPath(id)
	if err != nil {
		return nil, err
	}
	var out VerificationDocument
	if err := s.c.do(ctx, "GET", p+"/document", nil, nil, &out, requestOptions{}); err != nil {
		return nil, err
	}
	return &out, nil
}

// DownloadMedia streams one media file belonging to the verification
// (GET /v1/verifications/{id}/media/{media}), under the same key and signature as every other
// call. mediaID is MediaItem.ID from Document; check that the item's URL is not nil first,
// because nil means the media has been purged or is past its retention window. Media that
// does not belong to the verification, or is no longer available, answers 404.
//
// The caller must close the returned reader. The body is never decoded or buffered. An HTTP
// status is never retried (a download usually runs from a queue whose own backoff owns the
// wait); Timeout bounds the wait for the response headers, and after them only ctx bounds
// the stream.
func (s *VerificationsService) DownloadMedia(ctx context.Context, id, mediaID string) (io.ReadCloser, error) {
	p, err := verificationPath(id)
	if err != nil {
		return nil, err
	}
	if mediaID == "" {
		return nil, &ConfigError{Field: "mediaID", Message: "the media ID is required"}
	}
	if isDotSegment(mediaID) {
		return nil, &ConfigError{Field: "mediaID", Message: "the media ID must not be a . or .. path segment"}
	}
	return s.c.download(ctx, p+"/media/"+url.PathEscape(mediaID))
}

// DownloadMediaTo downloads one media file to path without holding it in memory. It writes
// a temporary file in the same directory and renames it into place after a complete
// download, so a failure never leaves a partial file at path.
func (s *VerificationsService) DownloadMediaTo(ctx context.Context, id, mediaID, path string) error {
	rc, err := s.DownloadMedia(ctx, id, mediaID)
	if err != nil {
		return err
	}
	defer rc.Close()
	tmp, err := os.CreateTemp(filepath.Dir(path), ".proofage-download-*")
	if err != nil {
		return err
	}
	ok := false
	defer func() {
		if !ok {
			tmp.Close()
			os.Remove(tmp.Name())
		}
	}()
	if _, err := io.Copy(tmp, rc); err != nil {
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmp.Name(), path); err != nil {
		return err
	}
	ok = true
	return nil
}

// Estimation returns the age estimation of the verification
// (GET /v1/verifications/{id}/estimation).
func (s *VerificationsService) Estimation(ctx context.Context, id string) (*AgeEstimation, error) {
	p, err := verificationPath(id)
	if err != nil {
		return nil, err
	}
	var out AgeEstimation
	if err := s.c.do(ctx, "GET", p+"/estimation", nil, nil, &out, requestOptions{}); err != nil {
		return nil, err
	}
	return &out, nil
}

// BlockFace blocks the verification's face for future duplicate (AML) checks
// (POST /v1/verifications/{id}/blocked-face; the API answers 204 No Content).
//
// Pass ReasonCode whenever a person made the decision: it is what blocklist reporting
// counts, and the ProofAge consoles require it. Reason is optional free-text detail.
func (s *VerificationsService) BlockFace(ctx context.Context, id string, params BlockFaceParams) error {
	p, err := verificationPath(id)
	if err != nil {
		return err
	}
	return s.c.do(ctx, "POST", p+"/blocked-face", nil, params, nil, requestOptions{})
}

// ErasePersonalData irreversibly erases the verification's personal data
// (DELETE /v1/verifications/{id}/personal-data): images, recordings, document fields,
// analysis results and device data. The status, reason, dates and the fact of the erasure
// stay; the returned verification carries an Erasure block, and Document then reads nil
// fields and media without a URL. No webhook is sent.
//
// Only approved, declined, abandoned, expired and live review verifications can be erased: any other
// status returns an error matching ErrValidation with Code VERIFICATION_NOT_FINAL, and a
// missing or unknown reason code, or other without a Reason, one with VALIDATION_ERROR.
// Calling it again on an erased verification returns the verification again.
//
// An error matching ErrConflict means try again in about 3 seconds:
// VERIFICATION_PROCESSING (the decision was made a moment ago and the pipeline is
// finishing) or ERASURE_IN_PROGRESS (another erasure of it is running). The SDK does not
// retry it. The limit is 60 calls a minute per workspace; a 429 is retried.
func (s *VerificationsService) ErasePersonalData(ctx context.Context, id string, params ErasePersonalDataParams) (*Verification, error) {
	p, err := verificationPath(id)
	if err != nil {
		return nil, err
	}
	var out Verification
	if err := s.c.do(ctx, "DELETE", p+"/personal-data", nil, params, &out, requestOptions{}); err != nil {
		return nil, err
	}
	return &out, nil
}

// SetTestOutcome finishes the verification with params.Status without a person going through
// the widget (POST /v1/verifications/{id}/test-outcome), so the integration's handling of each
// outcome can be tested end to end. Test workspaces only. The decision webhooks are sent as
// for a real decision.
//
// In a document check every outcome but review fills the document with made-up values;
// params.Document chooses some of them.
//
// A live workspace returns an error matching ErrPermissionDenied with Code
// TEST_WORKSPACE_ONLY; a verification already in a final status, one matching ErrValidation
// with Code INVALID_STATUS. It is never retried on a 5xx: the outcome may already be set.
func (s *VerificationsService) SetTestOutcome(ctx context.Context, id string, params SetTestOutcomeParams) (*Verification, error) {
	p, err := verificationPath(id)
	if err != nil {
		return nil, err
	}
	var out Verification
	if err := s.c.do(ctx, "POST", p+"/test-outcome", nil, params, &out, requestOptions{}); err != nil {
		return nil, err
	}
	return &out, nil
}
