package proofage

import (
	"bytes"
	"context"
	"errors"
	"io"
	"mime"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func parseMultipart(t *testing.T, r seenRequest) (fields map[string]string, filename, partType string, file []byte, boundary string) {
	t.Helper()
	mt, params, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if err != nil || mt != "multipart/form-data" {
		t.Fatalf("content type %q: %v", r.Header.Get("Content-Type"), err)
	}
	mr := multipart.NewReader(bytes.NewReader(r.Body), params["boundary"])
	fields = map[string]string{}
	for {
		p, err := mr.NextPart()
		if err == io.EOF {
			break
		}
		if err != nil {
			t.Fatal(err)
		}
		data, _ := io.ReadAll(p)
		if p.FormName() == "file" {
			// The raw filename parameter: Part.FileName() applies filepath.Base, which on
			// Windows treats a backslash as a path separator and drops part of the name.
			_, disposition, err := mime.ParseMediaType(p.Header.Get("Content-Disposition"))
			if err != nil {
				t.Fatal(err)
			}
			filename, partType, file = disposition["filename"], p.Header.Get("Content-Type"), data
		} else {
			fields[p.FormName()] = string(data)
		}
	}
	return fields, filename, partType, file, params["boundary"]
}

var pngBytes = append([]byte("\x89PNG\r\n\x1a\n"), bytes.Repeat([]byte{0}, 32)...)

func TestUploadMediaSendsOneFilePartAndFlatFields(t *testing.T) {
	c, tr, _ := testClient(t, respond(200, ""))
	err := c.Verifications.UploadMedia(context.Background(), vid, UploadMediaParams{
		File: pngBytes, Type: MediaDocument, Side: SideFront, Document: DocumentPassport, Filename: `fr"ont\.png`,
	})
	if err != nil {
		t.Fatal(err)
	}
	r := tr.Seen()[0]
	if !strings.HasSuffix(r.RequestURI, "/v1/verifications/"+vid+"/media") || r.Method != "POST" {
		t.Fatalf("%s %s", r.Method, r.RequestURI)
	}
	fields, filename, partType, file, _ := parseMultipart(t, r)
	if len(fields) != 3 || fields["type"] != "document" || fields["side"] != "front" || fields["document"] != "passport" {
		t.Fatalf("fields %v", fields)
	}
	if filename != `fr"ont\.png` || partType != "image/png" || !bytes.Equal(file, pngBytes) {
		t.Fatalf("file part: %q %q", filename, partType)
	}
	if r.Header.Get("Accept") != "application/json" {
		t.Fatal("accept")
	}
}

func TestUploadMediaDefaultsAndReader(t *testing.T) {
	c, tr, _ := testClient(t, respond(200, ""))
	err := c.Verifications.UploadMedia(context.Background(), vid, UploadMediaParams{Reader: bytes.NewReader([]byte("plain text")), Type: MediaSelfie})
	if err != nil {
		t.Fatal(err)
	}
	fields, filename, partType, file, _ := parseMultipart(t, tr.Seen()[0])
	if len(fields) != 1 || fields["type"] != "selfie" || filename != "upload.bin" || !strings.HasPrefix(partType, "text/plain") || string(file) != "plain text" {
		t.Fatalf("%v %q %q %q", fields, filename, partType, file)
	}
	err = c.Verifications.UploadMedia(context.Background(), vid, UploadMediaParams{File: []byte{1, 2}, Type: MediaSelfie, ContentType: "image/jpeg"})
	if err != nil {
		t.Fatal(err)
	}
	if _, _, pt, _, _ := parseMultipart(t, tr.Seen()[1]); pt != "image/jpeg" {
		t.Fatalf("content type %q", pt)
	}
	// A zero-byte file is a file.
	if err := c.Verifications.UploadMedia(context.Background(), vid, UploadMediaParams{File: []byte{}, Type: MediaSelfie}); err != nil {
		t.Fatal(err)
	}
}

func TestUploadMediaNeedsExactlyOneSource(t *testing.T) {
	c, tr, _ := testClient(t, respond(200, ""))
	ctx := context.Background()
	for name, p := range map[string]UploadMediaParams{
		"neither": {Type: MediaSelfie},
		"both":    {File: []byte("a"), Reader: strings.NewReader("b"), Type: MediaSelfie},
	} {
		var ce *ConfigError
		if err := c.Verifications.UploadMedia(ctx, vid, p); !errors.As(err, &ce) {
			t.Errorf("%s: %v", name, err)
		}
	}
	if len(tr.Seen()) != 0 {
		t.Fatal("sent")
	}
}

func TestUploadMediaBodyAndBoundaryAreTheSameOnEveryAttempt(t *testing.T) {
	c, tr, _ := testClient(t, respond(429, rateLimit), respond(429, rateLimit), respond(200, ""))
	if err := c.Verifications.UploadMedia(context.Background(), vid, UploadMediaParams{File: pngBytes, Type: MediaSelfie}); err != nil {
		t.Fatal(err)
	}
	seen := tr.Seen()
	if len(seen) != 3 {
		t.Fatalf("%d attempts", len(seen))
	}
	_, _, _, _, b0 := parseMultipart(t, seen[0])
	for i, s := range seen {
		_, _, _, _, b := parseMultipart(t, s)
		if b != b0 || !bytes.Equal(s.Body, seen[0].Body) {
			t.Fatalf("attempt %d changed the multipart body", i)
		}
		if i > 0 && s.Header.Get("X-Hmac-Signature") == seen[i-1].Header.Get("X-Hmac-Signature") {
			t.Fatalf("attempt %d reused the signature", i)
		}
	}
	// A new call draws a new boundary.
	_ = c.Verifications.UploadMedia(context.Background(), vid, UploadMediaParams{File: pngBytes, Type: MediaSelfie})
	_, _, _, _, b3 := parseMultipart(t, tr.Seen()[3])
	if b3 == b0 {
		t.Fatal("boundary repeated across calls")
	}
}

func TestUploadRejectionIsAValidationError(t *testing.T) {
	c, _, _ := testClient(t, respond(422, `{"code":"FACE_NOT_FOUND","message":"No face"}`))
	err := c.Verifications.UploadMedia(context.Background(), vid, UploadMediaParams{File: pngBytes, Type: MediaSelfie})
	var apiErr *APIError
	if !errors.As(err, &apiErr) || apiErr.Code != "FACE_NOT_FOUND" || !errors.Is(err, ErrValidation) {
		t.Fatalf("%v", err)
	}
}

func TestResponseDecoding(t *testing.T) {
	c, _, _ := testClient(t, respond(200, `{"document":{"type":"passport","issuing_country":"DE","fields":{"first_name":"Erika","last_name":"Mustermann","date_of_birth":"1990-01-02","document_number":"X1","gender":"F"}},"media":[{"id":"m1","type":"document","url":"https://api.proofage.net/v1/verifications/v/media/m1"},{"id":"m2","type":"selfie","url":null}],"meta":{"attempt_id":null}}`))
	doc, err := c.Verifications.Document(context.Background(), vid)
	if err != nil {
		t.Fatal(err)
	}
	if *doc.Document.Type != DocumentPassport || *doc.Document.Fields.FirstName != "Erika" || *doc.Document.Fields.Gender != GenderFemale ||
		doc.Document.Fields.Address != nil || doc.Media[1].URL != nil || doc.Meta.AttemptID != nil || *doc.Media[0].URL == "" {
		t.Fatalf("%+v", doc)
	}

	c, _, _ = testClient(t, respond(200, `{"verification_id":"v","attempt_id":"a","age_threshold":{"minimum":18,"passed":true,"confidence":0.97},"gender":{"value":1,"confidence":0.9}}`))
	est, err := c.Verifications.Estimation(context.Background(), vid)
	if err != nil || *est.AgeThreshold.Minimum != 18 || !*est.AgeThreshold.Passed || *est.Gender.Value != 1 {
		t.Fatalf("%v %+v", err, est)
	}
	c, _, _ = testClient(t, respond(200, `{"verification_id":"v","attempt_id":null,"age_threshold":{"minimum":null,"passed":null,"confidence":null},"gender":null}`))
	if est, err = c.Verifications.Estimation(context.Background(), vid); err != nil || est.Gender != nil || est.AgeThreshold.Passed != nil {
		t.Fatalf("%v %+v", err, est)
	}

	c, _, _ = testClient(t, respond(200, `{"id":"`+vid+`","external_id":null,"external_metadata":{"a":1},"redirect_url":"https://x","status":"brand_new_status","reason":"document.expired","duplicate_check":{"checked":true,"duplicate_count":1,"duplicates":[{"verification_id":"o","external_id":null,"similarity_score":0.99,"verified_at":"2026-12-01T10:00:00.123456Z"}]},"erasure":{"erased_at":"2026-12-06T10:00:00+00:00","scope":"personal_data","reason":null,"requested_via":"customer"},"consent_accepted_at":"2026-12-06T09:00:00+02:00","created_at":"2026-12-06T10:00:00+00:00","updated_at":"2026-12-06T10:00:00+00:00","reauth":{"reference_verification_id":null,"reference_verified_at":null},"a_future_field":1}`))
	v, err := c.Verifications.Get(context.Background(), vid)
	if err != nil {
		t.Fatal(err)
	}
	if v.Status != "brand_new_status" || v.Erasure == nil || *v.Erasure.RequestedVia != "customer" || v.Reauth == nil ||
		v.DuplicateCheck.Duplicates[0].VerifiedAt.Year() != 2026 || v.ConsentAcceptedAt.UTC().Hour() != 7 || v.ExternalMetadata.(map[string]any)["a"] == nil {
		t.Fatalf("%+v", v)
	}

	c, _, _ = testClient(t, respond(200, `{"data":[`+verificationJSON+`],"next_cursor":"abc"}`))
	list, err := c.Verifications.List(context.Background(), ListVerificationsParams{})
	if err != nil || len(list.Data) != 1 || *list.NextCursor != "abc" {
		t.Fatalf("%v", err)
	}

	c, _, _ = testClient(t, respond(201, `{"id":"s1","url":"https://x/h","statuses":null,"include_document_data":false,"created_at":"2026-12-06T10:00:00+00:00"}`))
	sub, err := c.WebhookSubscriptions.Create(context.Background(), CreateWebhookSubscriptionParams{URL: "https://x/h"})
	if err != nil || sub.Statuses != nil || sub.ID != "s1" {
		t.Fatalf("%v %+v", err, sub)
	}
}

func TestRequestBodies(t *testing.T) {
	c, tr, _ := testClient(t, respond(201, `{"id":"s1","url":"u","statuses":["approved"],"include_document_data":true,"created_at":"2026-12-06T10:00:00+00:00"}`))
	_, err := c.WebhookSubscriptions.Create(context.Background(), CreateWebhookSubscriptionParams{
		URL: "https://x/h", Statuses: []VerificationStatus{StatusApproved}, IncludeDocumentData: Bool(false),
	})
	if err != nil {
		t.Fatal(err)
	}
	if got := string(tr.Seen()[0].Body); got != `{"url":"https://x/h","statuses":["approved"],"include_document_data":false}` {
		t.Fatalf("%s", got)
	}
	c, tr, _ = testClient(t, respond(200, createdJSON))
	_, _ = c.Verifications.AcceptConsent(context.Background(), vid, AcceptConsentParams{ConsentVersionID: 3, TextSHA256: "ab"})
	_, _ = c.Verifications.SetTestOutcome(context.Background(), vid, SetTestOutcomeParams{Status: OutcomeApproved})
	_, _ = c.Verifications.ErasePersonalData(context.Background(), vid, ErasePersonalDataParams{ReasonCode: ErasureOther, Reason: "x"})
	_, _ = c.Verifications.SetTestOutcome(context.Background(), vid, SetTestOutcomeParams{
		Status: OutcomeApproved, Document: &TestDocument{Type: DocumentPassport, FirstName: "Erika", DateOfBirth: "1990-01-02"},
	})
	seen := tr.Seen()
	if got := string(seen[3].Body); got != `{"status":"approved","document":{"type":"passport","first_name":"Erika","date_of_birth":"1990-01-02"}}` {
		t.Fatalf("%s", got)
	}
	if string(seen[0].Body) != `{"consent_version_id":3,"text_sha256":"ab"}` ||
		string(seen[1].Body) != `{"status":"approved"}` ||
		string(seen[2].Body) != `{"reason_code":"other","reason":"x"}` || seen[2].Method != "DELETE" {
		t.Fatalf("%s | %s | %s %s", seen[0].Body, seen[1].Body, seen[2].Method, seen[2].Body)
	}
}

func TestDownloadMediaToIsAtomic(t *testing.T) {
	dir := t.TempDir()
	dest := filepath.Join(dir, "front.jpg")

	c, _, _ := testClient(t, respond(200, "JPEGBYTES", "Content-Type", "image/jpeg"))
	if err := c.Verifications.DownloadMediaTo(context.Background(), vid, "m1", dest); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(dest); string(b) != "JPEGBYTES" {
		t.Fatalf("%q", b)
	}

	// A failure leaves neither the target nor a temporary file behind.
	dest2 := filepath.Join(dir, "gone.jpg")
	c, _, _ = testClient(t, respond(404, `{"message":"Not found"}`))
	if err := c.Verifications.DownloadMediaTo(context.Background(), vid, "m1", dest2); !errors.Is(err, ErrNotFound) {
		t.Fatalf("%v", err)
	}
	// A body cut short in the middle.
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Length", "1000")
		w.WriteHeader(200)
		_, _ = w.Write([]byte("partial"))
	}))
	defer srv.Close()
	c3, _ := NewClient(Config{APIKey: testAPIKey, SecretKey: testSecretKey, BaseURL: srv.URL})
	if err := c3.Verifications.DownloadMediaTo(context.Background(), vid, "m1", dest2); err == nil {
		t.Fatal("a truncated download succeeded")
	}
	entries, _ := os.ReadDir(dir)
	if len(entries) != 1 || entries[0].Name() != "front.jpg" {
		t.Fatalf("leftovers: %v", entries)
	}
	// An existing file is replaced only on success.
	if err := os.WriteFile(dest, []byte("OLD"), 0o600); err != nil {
		t.Fatal(err)
	}
	c, _, _ = testClient(t, respond(500, `{}`))
	_ = c.Verifications.DownloadMediaTo(context.Background(), vid, "m1", dest)
	if b, _ := os.ReadFile(dest); string(b) != "OLD" {
		t.Fatalf("%q", b)
	}
}

func TestPathSegmentsAreEscaped(t *testing.T) {
	c, tr, _ := testClient(t, respond(200, verificationJSON))
	_, _ = c.Verifications.Get(context.Background(), "a/b c?d")
	if got := tr.Seen()[0].RequestURI; got != "/v1/verifications/a%2Fb%20c%3Fd" {
		t.Fatalf("%s", got)
	}
}

func TestFreeFormFieldsAcceptListsAndNull(t *testing.T) {
	for name, md := range map[string]string{"empty array": `[]`, "list": `["a"]`, "null": `null`, "object": `{"a":1}`} {
		t.Run(name, func(t *testing.T) {
			body := strings.Replace(verificationJSON, `"external_metadata":null`, `"external_metadata":`+md, 1)
			c, _, _ := testClient(t, respond(200, body), respond(200, `{"data":[`+body+`],"next_cursor":null}`))
			v, err := c.Verifications.Get(context.Background(), vid)
			if err != nil {
				t.Fatalf("get: %v", err)
			}
			if (md == "null") != (v.ExternalMetadata == nil) {
				t.Fatalf("%#v", v.ExternalMetadata)
			}
			if l, err := c.Verifications.List(context.Background(), ListVerificationsParams{}); err != nil || len(l.Data) != 1 {
				t.Fatalf("list: %v", err)
			}
		})
	}
}

func listPage(ids []string, next string) string {
	items := make([]string, len(ids))
	for i, id := range ids {
		items[i] = strings.Replace(verificationJSON, "0192a3b4-c5d6-7e8f-9a0b-1c2d3e4f5a6b", id, 1)
	}
	cursor := "null"
	if next != "" {
		cursor = `"` + next + `"`
	}
	return `{"data":[` + strings.Join(items, ",") + `],"next_cursor":` + cursor + `}`
}

func TestAllContinuesPastAnEmptyPageThatHasACursor(t *testing.T) {
	c, tr, _ := testClient(t, respond(200, listPage(nil, "c2")), respond(200, listPage([]string{"a", "b"}, "")))
	var ids []string
	for v, err := range c.Verifications.All(context.Background(), ListVerificationsParams{}) {
		if err != nil {
			t.Fatal(err)
		}
		ids = append(ids, v.ID)
	}
	if strings.Join(ids, ",") != "a,b" || len(tr.Seen()) != 2 || !strings.Contains(tr.Seen()[1].RequestURI, "cursor=c2") {
		t.Fatalf("%v %v", ids, tr.Seen())
	}
}

func TestAllYieldsTheErrorOfALaterPageOnceAndStops(t *testing.T) {
	c, tr, _ := testClient(t, respond(200, listPage([]string{"a", "b"}, "c2")), respond(404, `{"message":"gone"}`))
	var ids []string
	var errs []error
	for v, err := range c.Verifications.All(context.Background(), ListVerificationsParams{}) {
		if err != nil {
			if v != nil {
				t.Error("an item came with the error")
			}
			errs = append(errs, err)
			continue
		}
		ids = append(ids, v.ID)
	}
	if strings.Join(ids, ",") != "a,b" || len(errs) != 1 || !errors.Is(errs[0], ErrNotFound) || len(tr.Seen()) != 2 {
		t.Fatalf("%v %v %d", ids, errs, len(tr.Seen()))
	}
}

func TestAllStopsWithoutARequestAfterBreak(t *testing.T) {
	c, tr, _ := testClient(t, respond(200, listPage([]string{"a", "b"}, "c2")), respond(200, listPage([]string{"c"}, "")))
	for range c.Verifications.All(context.Background(), ListVerificationsParams{}) {
		break
	}
	if len(tr.Seen()) != 1 {
		t.Fatalf("%d requests", len(tr.Seen()))
	}
}

func TestAllYieldsEachItemAsItsOwnValue(t *testing.T) {
	c, _, _ := testClient(t, respond(200, listPage([]string{"a", "b"}, "")))
	var got []*Verification
	for v, err := range c.Verifications.All(context.Background(), ListVerificationsParams{}) {
		if err != nil {
			t.Fatal(err)
		}
		got = append(got, v)
	}
	if got[0] == got[1] || got[0].ID != "a" || got[1].ID != "b" {
		t.Fatalf("%v", got)
	}
}

func TestAllCanBeRangedOverTwice(t *testing.T) {
	c, tr, _ := testClient(t, respond(200, listPage([]string{"a"}, "c2")), respond(200, listPage([]string{"b"}, "")),
		respond(200, listPage([]string{"a"}, "c2")), respond(200, listPage([]string{"b"}, "")))
	seq := c.Verifications.All(context.Background(), ListVerificationsParams{Limit: 1})
	for round := 0; round < 2; round++ {
		var ids []string
		for v, err := range seq {
			if err != nil {
				t.Fatal(err)
			}
			ids = append(ids, v.ID)
		}
		if strings.Join(ids, ",") != "a,b" {
			t.Fatalf("round %d: %v", round, ids)
		}
	}
	seen := tr.Seen()
	if len(seen) != 4 || strings.Contains(seen[0].RequestURI, "cursor") || strings.Contains(seen[2].RequestURI, "cursor") ||
		!strings.Contains(seen[1].RequestURI, "cursor=c2") || !strings.Contains(seen[3].RequestURI, "cursor=c2") {
		t.Fatalf("requests: %v", seen)
	}
}

func TestAllStopsWithAnErrorOnARepeatedCursor(t *testing.T) {
	for name, steps := range map[string][]step{
		"same cursor again":  {respond(200, listPage([]string{"a"}, "c2")), respond(200, listPage([]string{"b"}, "c2"))},
		"back to an earlier": {respond(200, listPage([]string{"a"}, "c2")), respond(200, listPage([]string{"b"}, "c3")), respond(200, listPage([]string{"c"}, "c2"))},
	} {
		c, tr, _ := testClient(t, steps...)
		var ids []string
		var errs []error
		for v, err := range c.Verifications.All(context.Background(), ListVerificationsParams{}) {
			if err != nil {
				if v != nil {
					t.Error("an item came with the error")
				}
				errs = append(errs, err)
				continue
			}
			ids = append(ids, v.ID)
		}
		if len(errs) != 1 || !errors.Is(errs[0], ErrUnexpectedResponse) || !errors.Is(errs[0], ErrProofAge) || len(ids) == 0 {
			t.Errorf("%s: ids %v errs %v", name, ids, errs)
		}
		if len(tr.Seen()) > len(steps) {
			t.Errorf("%s: %d requests, the walk went on", name, len(tr.Seen()))
		}
	}
	// A starting cursor counts as seen.
	c, _, _ := testClient(t, respond(200, listPage([]string{"a"}, "c1")))
	n := 0
	for _, err := range c.Verifications.All(context.Background(), ListVerificationsParams{Cursor: "c1"}) {
		if err != nil {
			n++
		}
	}
	if n != 1 {
		t.Errorf("a next_cursor equal to the starting cursor must stop the walk with one error, got %d", n)
	}
}

func TestPrivacyFields(t *testing.T) {
	workspace := func(privacy string) *WorkspaceInfo {
		c, _, _ := testClient(t, respond(200, `{"id":"ws_1","name":"W","flow_type":"age","mode":"live",`+privacy+`}`))
		w, err := c.Workspace.Get(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		return w
	}
	verification := func(privacy string) *Verification {
		c, _, _ := testClient(t, respond(200, strings.TrimSuffix(verificationJSON, "}")+","+privacy+"}"))
		v, err := c.Verifications.Get(context.Background(), vid)
		if err != nil {
			t.Fatal(err)
		}
		return v
	}

	private := `"privacy_mode":"private","private_discard_media":true,"private_skip_device_signals":false`
	w := workspace(private)
	if w.PrivacyMode != "private" || !*w.PrivateDiscardMedia || *w.PrivateSkipDeviceSignals {
		t.Fatalf("%+v", w)
	}
	v := verification(private + `,"private_data_deleted_at":"2026-12-30T14:03:20+00:00"`)
	if v.PrivacyMode != "private" || !*v.PrivateDiscardMedia || *v.PrivateSkipDeviceSignals ||
		!v.PrivateDataDeletedAt.Equal(time.Date(2026, 12, 30, 14, 3, 20, 0, time.UTC)) {
		t.Fatalf("%+v", v)
	}

	protected := `"privacy_mode":"protected","private_discard_media":null,"private_skip_device_signals":null`
	if w = workspace(protected); w.PrivacyMode != "protected" || w.PrivateDiscardMedia != nil || w.PrivateSkipDeviceSignals != nil {
		t.Fatalf("%+v", w)
	}
	v = verification(protected + `,"private_data_deleted_at":null`)
	if v.PrivacyMode != "protected" || v.PrivateDiscardMedia != nil || v.PrivateSkipDeviceSignals != nil || v.PrivateDataDeletedAt != nil {
		t.Fatalf("%+v", v)
	}
}
