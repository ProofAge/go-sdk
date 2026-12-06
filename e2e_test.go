package proofage_test

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	proofage "github.com/ProofAge/go-sdk"
	"github.com/ProofAge/go-sdk/internal/standin"
)

func newStandin(t *testing.T) *standin.Server {
	t.Helper()
	s := standin.New()
	t.Cleanup(s.Close)
	return s
}

func clientFor(t *testing.T, s *standin.Server, mutate ...func(*proofage.Config)) *proofage.Client {
	t.Helper()
	cfg := proofage.Config{
		APIKey: standin.APIKey, SecretKey: standin.SecretKey, BaseURL: s.URL,
		SDKTokens: []string{"e2e-suite/1.0.0"}, RetryDelay: 10 * time.Millisecond, Timeout: 5 * time.Second,
	}
	for _, m := range mutate {
		m(&cfg)
	}
	c, err := proofage.NewClient(cfg)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

var jpegBytes = append([]byte{0xFF, 0xD8, 0xFF, 0xE0, 0, 0x10, 'J', 'F', 'I', 'F', 0}, bytes.Repeat([]byte("pixel"), 100)...)

func TestE2EEveryOperationIsAcceptedByTheStandin(t *testing.T) {
	s := newStandin(t)
	c := clientFor(t, s)
	ctx := context.Background()
	id := standin.VerificationID

	check := func(name string, err error) {
		t.Helper()
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
	}

	ws, err := c.Workspace.Get(ctx)
	check("workspace.get", err)
	if ws.ID != "ws_1" || *ws.AgeThreshold != 18 || ws.WebhookURL == nil {
		t.Fatalf("%+v", ws)
	}
	consent, err := c.Workspace.Consent(ctx)
	check("workspace.consent", err)
	if consent.ID != 3 || len(consent.TextSHA256) != 64 {
		t.Fatalf("%+v", consent)
	}

	created, err := c.Verifications.Create(ctx, proofage.CreateVerificationParams{
		ExternalID: "order-42", CallbackURL: "https://shop.example.com/back?x=1&y=<2>", ExternalMetadata: map[string]any{"plan": "pro", "name": "Jürgen / —"},
	})
	check("verifications.create", err)
	if created.ID != id || created.URL == "" || *created.ExternalID != "order-42" || created.ExternalMetadata.(map[string]any)["plan"] != "pro" {
		t.Fatalf("%+v", created)
	}

	list, err := c.Verifications.List(ctx, proofage.ListVerificationsParams{
		Status: []proofage.VerificationStatus{proofage.StatusApproved, proofage.StatusDeclined}, ExternalID: "order 42&x", Limit: 5, Cursor: "c/1==",
	})
	check("verifications.list", err)
	if md, ok := list.Data[0].ExternalMetadata.([]any); !ok || len(md) != 0 {
		t.Fatalf("an empty PHP array must decode: %#v", list.Data[0].ExternalMetadata)
	}
	if len(list.Data) != 1 || *list.NextCursor != "cursor-2" {
		t.Fatalf("%+v", list)
	}

	got, err := c.Verifications.Get(ctx, id)
	check("verifications.get", err)
	if got.Status != proofage.StatusApproved || got.CreatedAt.Year() != 2026 {
		t.Fatalf("%+v", got)
	}

	res, err := c.Verifications.AcceptConsent(ctx, id, proofage.AcceptConsentParams{ConsentVersionID: consent.ID, TextSHA256: consent.TextSHA256})
	check("verifications.accept_consent", err)
	if res.ConsentVersionID != 3 {
		t.Fatalf("%+v", res)
	}

	check("verifications.upload_media", c.Verifications.UploadMedia(ctx, id, proofage.UploadMediaParams{
		File: jpegBytes, Filename: "front.jpg", Type: proofage.MediaDocument, Side: proofage.SideFront, Document: proofage.DocumentPassport,
	}))
	check("verifications.submit", c.Verifications.Submit(ctx, id))

	doc, err := c.Verifications.Document(ctx, id)
	check("verifications.document", err)
	if *doc.Document.Fields.FirstName != "Erika" || len(doc.Media) != 1 || doc.Media[0].URL == nil {
		t.Fatalf("%+v", doc)
	}

	rc, err := c.Verifications.DownloadMedia(ctx, id, doc.Media[0].ID)
	check("verifications.download_media", err)
	data, err := io.ReadAll(rc)
	rc.Close()
	check("download read", err)
	if !bytes.Equal(data, jpegBytes) {
		t.Fatalf("downloaded %d bytes, uploaded %d", len(data), len(jpegBytes))
	}
	dest := filepath.Join(t.TempDir(), "front.jpg")
	check("verifications.download_media_to", c.Verifications.DownloadMediaTo(ctx, id, doc.Media[0].ID, dest))
	if b, _ := os.ReadFile(dest); !bytes.Equal(b, jpegBytes) {
		t.Fatal("file differs from the upload")
	}

	est, err := c.Verifications.Estimation(ctx, id)
	check("verifications.estimation", err)
	if !*est.AgeThreshold.Passed || *est.Gender.Value != 0 {
		t.Fatalf("%+v", est)
	}

	check("verifications.block_face", c.Verifications.BlockFace(ctx, id, proofage.BlockFaceParams{ReasonCode: proofage.BlockScamOrAbuse, Reason: "chargeback — \"fraud\""}))

	erased, err := c.Verifications.ErasePersonalData(ctx, id, proofage.ErasePersonalDataParams{ReasonCode: proofage.ErasureDataSubjectRequest})
	check("verifications.erase_personal_data", err)
	if erased.Erasure == nil || *erased.Erasure.Reason != "data_subject_request" {
		t.Fatalf("%+v", erased)
	}

	outcome, err := c.Verifications.SetTestOutcome(ctx, id, proofage.SetTestOutcomeParams{Status: proofage.OutcomeResubmissionRequested, Reason: "blurry"})
	check("verifications.set_test_outcome", err)
	if outcome.Status != proofage.StatusResubmissionRequested {
		t.Fatalf("%+v", outcome)
	}

	sub, err := c.WebhookSubscriptions.Create(ctx, proofage.CreateWebhookSubscriptionParams{
		URL: "https://example.com/hook", Statuses: []proofage.VerificationStatus{proofage.StatusApproved}, IncludeDocumentData: proofage.Bool(true),
	})
	check("webhook_subscriptions.create", err)
	if sub.ID != "whs_1" || !sub.IncludeDocumentData {
		t.Fatalf("%+v", sub)
	}
	subs, err := c.WebhookSubscriptions.List(ctx)
	check("webhook_subscriptions.list", err)
	if len(subs.Data) != 1 {
		t.Fatalf("%+v", subs)
	}
	check("webhook_subscriptions.delete", c.WebhookSubscriptions.Delete(ctx, sub.ID))

	// Every request was accepted by the stand-in's own signature check.
	accepted := s.Accepted()
	for _, e := range s.Log() {
		if e.Verdict != "accepted" {
			t.Errorf("%s %s was refused: %s", e.Method, e.RequestURI, e.Verdict)
		}
	}
	want := []string{
		"GET /v1/workspace", "GET /v1/consent", "POST /v1/verifications", "GET /v1/verifications?", "GET /v1/verifications/" + id,
		"POST /v1/verifications/" + id + "/consent", "POST /v1/verifications/" + id + "/media", "POST /v1/verifications/" + id + "/submit",
		"GET /v1/verifications/" + id + "/document", "GET /v1/verifications/" + id + "/media/media-1", "GET /v1/verifications/" + id + "/estimation",
		"POST /v1/verifications/" + id + "/blocked-face", "DELETE /v1/verifications/" + id + "/personal-data",
		"POST /v1/verifications/" + id + "/test-outcome", "POST /v1/webhook-subscriptions", "GET /v1/webhook-subscriptions", "DELETE /v1/webhook-subscriptions/whs_1",
	}
	for _, w := range want {
		found := false
		for _, e := range accepted {
			line := e.Method + " " + e.RequestURI
			if line == w || strings.HasSuffix(w, "?") && strings.HasPrefix(line, w) {
				found = true
				break
			}
		}
		if !found {
			t.Errorf("no accepted request for %s", w)
		}
	}
	// The list query reached the wire normalised.
	for _, e := range accepted {
		if strings.HasPrefix(e.RequestURI, "/v1/verifications?") {
			if e.RequestURI != "/v1/verifications?cursor=c%2F1%3D%3D&external_id=order%2042%26x&limit=5&status=approved%2Cdeclined" {
				t.Errorf("list uri %s", e.RequestURI)
			}
		}
	}
	// Identification on every request, and a UUID idempotency key on the two creates.
	uuid := regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$`)
	for _, e := range accepted {
		if e.SDK != "e2e-suite/1.0.0 go/"+proofage.Version || !strings.HasPrefix(e.UserAgent, "ProofAge-Go/"+proofage.Version+" (Go ") {
			t.Errorf("%s: identification %q / %q", e.RequestURI, e.SDK, e.UserAgent)
		}
		isCreate := e.Method == "POST" && (e.RequestURI == "/v1/verifications" || e.RequestURI == "/v1/webhook-subscriptions")
		if isCreate != (e.IdempotencyKey != "") || (isCreate && !uuid.MatchString(e.IdempotencyKey)) {
			t.Errorf("%s %s: idempotency key %q", e.Method, e.RequestURI, e.IdempotencyKey)
		}
	}
}

// tamper is a RoundTripper that changes a signed request after the SDK signed it.
type tamper struct {
	next   http.RoundTripper
	mutate func(*http.Request)
}

func (t tamper) RoundTrip(r *http.Request) (*http.Response, error) {
	r = r.Clone(r.Context())
	t.mutate(r)
	return t.next.RoundTrip(r)
}

func TestE2EControlTamperedRequestsAreRefused(t *testing.T) {
	s := newStandin(t)
	ctx := context.Background()

	run := func(name string, mutate func(*http.Request), call func(*proofage.Client) error) {
		t.Run(name, func(t *testing.T) {
			c := clientFor(t, s, func(cfg *proofage.Config) {
				cfg.HTTPClient = &http.Client{Transport: tamper{http.DefaultTransport, mutate}}
				cfg.RetryAttempts = 1
			})
			err := call(c)
			var apiErr *proofage.APIError
			if !errors.As(err, &apiErr) || apiErr.StatusCode != 401 || apiErr.Code != "INVALID_SIGNATURE" {
				t.Fatalf("a tampered request was accepted or failed differently: %v", err)
			}
		})
	}

	run("body", func(r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		body = bytes.Replace(body, []byte("order-42"), []byte("order-43"), 1)
		r.Body = io.NopCloser(bytes.NewReader(body))
		r.ContentLength = int64(len(body))
	}, func(c *proofage.Client) error {
		_, err := c.Verifications.Create(ctx, proofage.CreateVerificationParams{ExternalID: "order-42"})
		return err
	})
	run("path", func(r *http.Request) {
		r.URL.Path = strings.Replace(r.URL.Path, "estimation", "document", 1)
		r.URL.RawPath = ""
	}, func(c *proofage.Client) error {
		_, err := c.Verifications.Estimation(ctx, standin.VerificationID)
		return err
	})
	run("query", func(r *http.Request) { r.URL.RawQuery = "limit=6" }, func(c *proofage.Client) error {
		_, err := c.Verifications.List(ctx, proofage.ListVerificationsParams{Limit: 5})
		return err
	})
	run("method", func(r *http.Request) { r.Method = "PUT" }, func(c *proofage.Client) error {
		return c.Verifications.Submit(ctx, standin.VerificationID)
	})
	run("file bytes", func(r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		body = bytes.Replace(body, []byte("pixel"), []byte("PIXEL"), 1)
		r.Body = io.NopCloser(bytes.NewReader(body))
	}, func(c *proofage.Client) error {
		return c.Verifications.UploadMedia(ctx, standin.VerificationID, proofage.UploadMediaParams{File: jpegBytes, Type: proofage.MediaSelfie})
	})
	run("multipart field", func(r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		body = bytes.Replace(body, []byte("selfie"), []byte("docume"), 1)
		r.Body = io.NopCloser(bytes.NewReader(body))
	}, func(c *proofage.Client) error {
		return c.Verifications.UploadMedia(ctx, standin.VerificationID, proofage.UploadMediaParams{File: jpegBytes, Type: proofage.MediaSelfie})
	})

	// A wrong secret and a wrong API key are refused too.
	bad, _ := proofage.NewClient(proofage.Config{APIKey: standin.APIKey, SecretKey: "sk_wrong_secret_key", BaseURL: s.URL, RetryAttempts: 1})
	if _, err := bad.Workspace.Get(ctx); !errors.Is(err, proofage.ErrAuthentication) {
		t.Fatalf("%v", err)
	}
	badKey, _ := proofage.NewClient(proofage.Config{APIKey: "pk_wrong", SecretKey: standin.SecretKey, BaseURL: s.URL, RetryAttempts: 1})
	if _, err := badKey.Workspace.Get(ctx); !errors.Is(err, proofage.ErrAuthentication) {
		t.Fatalf("%v", err)
	}
}

func TestE2ERetriesOnInjectedStatuses(t *testing.T) {
	s := newStandin(t)
	c := clientFor(t, s)
	ctx := context.Background()

	s.Inject(
		standin.Injection{Match: "GET /v1/workspace", Status: 500, Body: `{"error":{"code":"SERVER_ERROR","message":"boom"}}`},
		standin.Injection{Match: "GET /v1/workspace", Status: 503},
	)
	if _, err := c.Workspace.Get(ctx); err != nil {
		t.Fatal(err)
	}
	entries := s.Log()
	if len(entries) != 3 || entries[0].Status != 500 || entries[1].Status != 503 || entries[2].Status != 200 {
		t.Fatalf("%+v", entries)
	}
	if entries[0].Verdict != "accepted" {
		t.Fatalf("an injected answer is sent after the signature check: %s", entries[0].Verdict)
	}

	// A keyed create is retried with the same key.
	s.Inject(standin.Injection{Match: "POST /v1/verifications", Status: 500})
	if _, err := c.Verifications.Create(ctx, proofage.CreateVerificationParams{ExternalID: "x"}); err != nil {
		t.Fatal(err)
	}
	log := s.Log()
	n := len(log)
	if log[n-1].IdempotencyKey == "" || log[n-1].IdempotencyKey != log[n-2].IdempotencyKey {
		t.Fatalf("keys %q %q", log[n-2].IdempotencyKey, log[n-1].IdempotencyKey)
	}

	// A plain POST is not retried on a 5xx.
	s.Inject(standin.Injection{Match: "POST /v1/verifications/" + standin.VerificationID + "/submit", Status: 500})
	before := len(s.Log())
	if err := c.Verifications.Submit(ctx, standin.VerificationID); !errors.Is(err, proofage.ErrServer) {
		t.Fatalf("%v", err)
	}
	if len(s.Log())-before != 1 {
		t.Fatal("a plain POST was retried on a 5xx")
	}
}

func TestE2EClockSkewIsCorrected(t *testing.T) {
	s := newStandin(t)
	slow := func(cfg *proofage.Config) { cfg.Clock = func() time.Time { return time.Now().Add(-10 * time.Minute) } }
	c := clientFor(t, s, slow)
	ctx := context.Background()

	if _, err := c.Workspace.Get(ctx); err != nil {
		t.Fatal(err)
	}
	log := s.Log()
	if len(log) != 2 || !strings.Contains(log[0].Verdict, "outside the window") || log[1].Verdict != "accepted" {
		t.Fatalf("%+v", log)
	}
	// The offset is kept: the next calls need no resend, a POST included.
	if err := c.Verifications.Submit(ctx, standin.VerificationID); err != nil {
		t.Fatal(err)
	}
	if got := len(s.Log()); got != 3 {
		t.Fatalf("%d requests: the learned offset was not used", got)
	}
	// Downloads learn it too.
	s2 := newStandin(t)
	c2 := clientFor(t, s2, slow)
	rc, err := c2.Verifications.DownloadMedia(ctx, standin.VerificationID, "media-1")
	if err != nil {
		t.Fatal(err)
	}
	rc.Close()
	if l := s2.Log(); len(l) != 2 || l[1].Verdict != "accepted" {
		t.Fatalf("%+v", l)
	}
}

func TestE2EReplayedRequestIsSignedAgainInANewSecond(t *testing.T) {
	s := newStandin(t)
	c := clientFor(t, s)
	s.Inject(standin.Injection{Match: "POST /v1/verifications/" + standin.VerificationID + "/submit", Status: 401,
		Body: `{"error":{"code":"REPLAYED_REQUEST","message":"replayed"}}`})
	start := time.Now()
	if err := c.Verifications.Submit(context.Background(), standin.VerificationID); err != nil {
		t.Fatal(err)
	}
	log := s.Log()
	if len(log) != 2 || log[0].Timestamp == log[1].Timestamp || log[0].Signature == log[1].Signature || log[1].Status != 200 {
		t.Fatalf("%+v", log)
	}
	if time.Since(start) > 4*time.Second {
		t.Fatal("too slow")
	}
}

func TestE2ETwoIdenticalPostsInTheSameSecondAreBothSent(t *testing.T) {
	// The real API refuses a signature it has seen; the stand-in does too. The SDK must
	// recover on its own.
	s := newStandin(t)
	c := clientFor(t, s)
	ctx := context.Background()
	for i := 0; i < 2; i++ {
		if err := c.Verifications.Submit(ctx, standin.VerificationID); err != nil {
			t.Fatalf("submit %d: %v", i, err)
		}
	}
}

func TestE2EBaseURLPrefix(t *testing.T) {
	s := standin.NewWithPrefix("/proofage-proxy")
	defer s.Close()
	c, err := proofage.NewClient(proofage.Config{APIKey: standin.APIKey, SecretKey: standin.SecretKey, BaseURL: s.URL + "/proofage-proxy/"})
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	if _, err := c.Verifications.List(ctx, proofage.ListVerificationsParams{Limit: 3}); err != nil {
		t.Fatal(err)
	}
	log := s.Log()
	if len(log) != 1 || log[0].Verdict != "accepted" || log[0].RequestURI != "/proofage-proxy/v1/verifications?limit=3" {
		t.Fatalf("%+v", log)
	}
}

func TestE2EDoReachesAnEndpointTheSDKDoesNotModel(t *testing.T) {
	s := newStandin(t)
	c := clientFor(t, s)
	var out struct {
		Data []struct {
			ID string `json:"id"`
		} `json:"data"`
	}
	err := c.Do(context.Background(), "GET", "webhook-subscriptions", map[string]string{"zeta": "a b", "alpha": "1"}, nil, &out)
	if err != nil || len(out.Data) != 1 {
		t.Fatalf("%v", err)
	}
	if u := s.Log()[0].RequestURI; u != "/v1/webhook-subscriptions?alpha=1&zeta=a%20b" || s.Log()[0].Verdict != "accepted" {
		t.Fatalf("%s %s", u, s.Log()[0].Verdict)
	}
}

func TestE2ENotFoundIsAnErrNotFound(t *testing.T) {
	s := newStandin(t)
	c := clientFor(t, s)
	err := c.WebhookSubscriptions.Delete(context.Background(), "missing")
	var apiErr *proofage.APIError
	if !errors.Is(err, proofage.ErrNotFound) || !errors.As(err, &apiErr) || apiErr.Code != "NOT_FOUND" {
		t.Fatalf("%v", err)
	}
}

// droppingServer answers the first request on a connection, then reads the second and
// closes without answering: a dropped keep-alive connection. After that it behaves.
type droppingServer struct {
	ln   net.Listener
	mu   sync.Mutex
	sigs []string
	seen map[string]bool
}

func (d *droppingServer) serve() {
	for {
		conn, err := d.ln.Accept()
		if err != nil {
			return
		}
		go d.conn(conn)
	}
}

func (d *droppingServer) conn(c net.Conn) {
	defer c.Close()
	br := bufio.NewReader(c)
	first := true
	for {
		req, err := http.ReadRequest(br)
		if err != nil {
			return
		}
		_, _ = io.Copy(io.Discard, req.Body)
		sig := req.Header.Get("X-HMAC-Signature")
		d.mu.Lock()
		d.sigs = append(d.sigs, sig)
		n := len(d.sigs)
		replay := d.seen[sig]
		d.seen[sig] = true
		d.mu.Unlock()
		if n == 2 && !first {
			return // the keep-alive connection drops under the second request
		}
		status, body := "201 Created", `{"id":"s1","url":"https://x","statuses":null,"include_document_data":false,"created_at":"2026-12-06T10:00:00+00:00"}`
		if replay {
			status, body = "401 Unauthorized", `{"error":{"code":"REPLAYED_REQUEST","message":"replayed"}}`
		}
		_, _ = io.WriteString(c, "HTTP/1.1 "+status+"\r\nContent-Type: application/json\r\nContent-Length: "+itoa(len(body))+"\r\n\r\n"+body)
		first = false
	}
}

func itoa(n int) string { return strconv.Itoa(n) }

func TestE2EGoResendsAKeyedRequestOnADroppedKeepAliveConnection(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	d := &droppingServer{ln: ln, seen: map[string]bool{}}
	go d.serve()
	defer ln.Close()

	c, err := proofage.NewClient(proofage.Config{APIKey: standin.APIKey, SecretKey: standin.SecretKey, BaseURL: "http://" + ln.Addr().String(), RetryDelay: time.Millisecond})
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	if _, err := c.WebhookSubscriptions.Create(ctx, proofage.CreateWebhookSubscriptionParams{URL: "https://example.com/a"}); err != nil {
		t.Fatal(err)
	}
	// The second create goes out on the kept-alive connection, which the server drops. net/http
	// resends it (it carries an Idempotency-Key) with the same signature; the server calls that
	// a replay, and the SDK signs it again in a new second.
	if _, err := c.WebhookSubscriptions.Create(ctx, proofage.CreateWebhookSubscriptionParams{URL: "https://example.com/b"}); err != nil {
		t.Fatal(err)
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	if len(d.sigs) != 4 {
		t.Fatalf("%d requests seen: %v", len(d.sigs), d.sigs)
	}
	if d.sigs[1] != d.sigs[2] {
		t.Fatal("net/http's own resend must carry the same signature")
	}
	if d.sigs[3] == d.sigs[2] {
		t.Fatal("the SDK's resend after REPLAYED_REQUEST must sign anew")
	}
}

func TestE2EDoSignsExactlyWhatIsSentForEscapedEndpoints(t *testing.T) {
	s := newStandin(t)
	c := clientFor(t, s)
	for _, ep := range []string{"x/a%7Cb", "x/caf%C3%A9", "x/a%2Fb", "x/a,b;c=d:e@f"} {
		err := c.Do(context.Background(), "GET", ep, nil, nil, nil)
		var apiErr *proofage.APIError
		if !errors.As(err, &apiErr) || apiErr.StatusCode != 404 {
			t.Fatalf("%s: %v", ep, err) // 404 NOT_FOUND, not a signature refusal
		}
	}
	for _, e := range s.Log() {
		if e.Verdict != "accepted" {
			t.Errorf("%s: %s", e.RequestURI, e.Verdict)
		}
	}
	if got := s.Log()[0].RequestURI; got != "/v1/x/a%7Cb" {
		t.Fatalf("%s", got)
	}
}
