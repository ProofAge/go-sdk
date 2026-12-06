//go:build live

package proofage_test

// The live check of the design spec (section 9.5). It runs against the owner's TEST
// workspace with keys from a gitignored .env, as `go test -tags live ./...`, and is never
// part of CI. Without keys every test here is skipped.

import (
	"bufio"
	"bytes"
	"context"
	"image"
	"image/color"
	"image/png"
	"os"
	"strings"
	"testing"
	"time"

	proofage "github.com/ProofAge/go-sdk"
)

// loadDotEnv reads KEY=VALUE lines from .env into the process environment.
func loadDotEnv(t *testing.T) {
	t.Helper()
	f, err := os.Open(".env")
	if err != nil {
		return
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if k, v, ok := strings.Cut(line, "="); ok {
			t.Setenv(strings.TrimSpace(k), strings.Trim(strings.TrimSpace(v), `"'`))
		}
	}
}

func liveClient(t *testing.T) *proofage.Client {
	t.Helper()
	loadDotEnv(t)
	if os.Getenv("PROOFAGE_API_KEY") == "" || os.Getenv("PROOFAGE_SECRET_KEY") == "" {
		t.Skip("PROOFAGE_API_KEY and PROOFAGE_SECRET_KEY are not set (put them in a gitignored .env)")
	}
	c, err := proofage.NewClient(proofage.Config{})
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func TestLiveWorkspaceAndConsent(t *testing.T) {
	c := liveClient(t)
	ctx := context.Background()
	ws, err := c.Workspace.Get(ctx)
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("workspace %s (%s, %s)", ws.Name, ws.Mode, ws.FlowType)
	consent, err := c.Workspace.Consent(ctx)
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("consent %d %s", consent.ID, consent.URL)
}

func TestLiveVerificationLifecycle(t *testing.T) {
	c := liveClient(t)
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	ws, err := c.Workspace.Get(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if ws.Mode != "test" {
		t.Skipf("workspace mode is %q: the live check needs a TEST workspace", ws.Mode)
	}
	externalID := "go-sdk-live-" + time.Now().UTC().Format("20060102T150405")

	created, err := c.Verifications.Create(ctx, proofage.CreateVerificationParams{ExternalID: externalID})
	if err != nil {
		t.Fatal(err)
	}
	got, err := c.Verifications.Get(ctx, created.ID)
	if err != nil || got.ExternalID == nil || *got.ExternalID != externalID {
		t.Fatalf("get: %v %+v", err, got)
	}
	list, err := c.Verifications.List(ctx, proofage.ListVerificationsParams{ExternalID: externalID, Limit: 5})
	if err != nil || len(list.Data) != 1 {
		t.Fatalf("list: %v %+v", err, list)
	}

	// Consent and an uploaded test image (a plain gradient has no face, so a rejection with a
	// code is the expected answer from a live analyser; in a test workspace nothing is analysed).
	consent, err := c.Workspace.Consent(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.Verifications.AcceptConsent(ctx, created.ID, proofage.AcceptConsentParams{ConsentVersionID: consent.ID, TextSHA256: consent.TextSHA256}); err != nil {
		t.Logf("accept consent: %v", err)
	}
	var buf bytes.Buffer
	img := image.NewRGBA(image.Rect(0, 0, 400, 400))
	for x := 0; x < 400; x++ {
		for y := 0; y < 400; y++ {
			img.Set(x, y, color.RGBA{uint8(x / 2), uint8(y / 2), 128, 255})
		}
	}
	if err := png.Encode(&buf, img); err != nil {
		t.Fatal(err)
	}
	if err := c.Verifications.UploadMedia(ctx, created.ID, proofage.UploadMediaParams{File: buf.Bytes(), Filename: "test.png", Type: proofage.MediaSelfie}); err != nil {
		t.Logf("upload: %v", err)
	}

	approved, err := c.Verifications.SetTestOutcome(ctx, created.ID, proofage.SetTestOutcomeParams{Status: proofage.OutcomeApproved})
	if err != nil || approved.Status != proofage.StatusApproved {
		t.Fatalf("set test outcome: %v %+v", err, approved)
	}
	if again, err := c.Verifications.Get(ctx, created.ID); err != nil || again.Status != proofage.StatusApproved {
		t.Fatalf("get after outcome: %v %+v", err, again)
	}
	t.Cleanup(func() {
		_, _ = c.Verifications.ErasePersonalData(context.Background(), created.ID, proofage.ErasePersonalDataParams{ReasonCode: proofage.ErasureTestData})
	})
}

func TestLiveWebhookSubscriptions(t *testing.T) {
	c := liveClient(t)
	ctx := context.Background()
	sub, err := c.WebhookSubscriptions.Create(ctx, proofage.CreateWebhookSubscriptionParams{
		URL: "https://example.com/proofage-go-sdk-live", Statuses: []proofage.VerificationStatus{proofage.StatusApproved},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := c.WebhookSubscriptions.Delete(ctx, sub.ID); err != nil {
			t.Errorf("delete: %v", err)
		}
	}()
	list, err := c.WebhookSubscriptions.List(ctx)
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, s := range list.Data {
		found = found || s.ID == sub.ID
	}
	if !found {
		t.Fatal("the new subscription is not listed")
	}
}

// TestLiveWebhookDelivery verifies one real delivery. Save the exact request (headers and
// body, for example from the MCP's get-webhook-delivery-request) into the files named by
// PROOFAGE_LIVE_WEBHOOK_BODY and PROOFAGE_LIVE_WEBHOOK_HEADERS (one "Name: value" per line).
func TestLiveWebhookDelivery(t *testing.T) {
	_ = liveClient(t)
	bodyPath, headersPath := os.Getenv("PROOFAGE_LIVE_WEBHOOK_BODY"), os.Getenv("PROOFAGE_LIVE_WEBHOOK_HEADERS")
	if bodyPath == "" || headersPath == "" {
		t.Skip("PROOFAGE_LIVE_WEBHOOK_BODY and PROOFAGE_LIVE_WEBHOOK_HEADERS are not set")
	}
	body, err := os.ReadFile(bodyPath)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(headersPath)
	if err != nil {
		t.Fatal(err)
	}
	h := map[string][]string{}
	for _, line := range strings.Split(string(raw), "\n") {
		if k, v, ok := strings.Cut(line, ":"); ok {
			h[strings.TrimSpace(k)] = append(h[strings.TrimSpace(k)], strings.TrimSpace(v))
		}
	}
	// The delivery is old by now: widen the window for this check only.
	ev, err := proofage.VerifyWebhook(body, h, proofage.WebhookOptions{Tolerance: 10 * 365 * 24 * time.Hour})
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("verified %s %s (delivery %s)", ev.VerificationID, ev.Status, ev.DeliveryID)
}
