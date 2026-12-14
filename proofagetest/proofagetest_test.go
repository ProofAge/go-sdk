package proofagetest_test

import (
	"encoding/json"
	"errors"
	"math"
	"regexp"
	"strings"
	"testing"
	"time"

	proofage "github.com/ProofAge/go-sdk"
	"github.com/ProofAge/go-sdk/proofagetest"
	"github.com/ProofAge/go-sdk/signature"
)

const (
	apiKey    = "pk_test_0123456789abcdef"
	secretKey = "sk_test_TOPSECRET_9876543210"
)

func TestSignedWebhookRefusesAnEmptyKey(t *testing.T) {
	for name, o := range map[string]proofagetest.Options{
		"no API key":    {SecretKey: secretKey},
		"no secret key": {APIKey: apiKey},
	} {
		hook, err := proofagetest.SignedWebhook(map[string]any{"status": "approved"}, o)
		if err == nil || hook != nil || !errors.Is(err, proofage.ErrProofAge) {
			t.Errorf("%s: %v %v", name, hook, err)
		}
	}
	if _, err := proofagetest.SignedWebhook(math.NaN(), proofagetest.Options{APIKey: apiKey, SecretKey: secretKey}); err == nil || !errors.Is(err, proofage.ErrProofAge) {
		t.Errorf("a payload that does not encode: %v", err)
	}
	if _, err := proofagetest.SignedWebhook(func() {}, proofagetest.Options{APIKey: apiKey, SecretKey: secretKey}); err == nil {
		t.Error("a func payload was accepted")
	}
}

func TestSignedWebhookIsAcceptedByVerifyWebhook(t *testing.T) {
	at := time.Unix(1795049078, 0)
	hook, err := proofagetest.SignedWebhook(map[string]any{
		"verification_id": "0192a3b4-c5d6-7e8f-9a0b-1c2d3e4f5a6b",
		"status":          "declined",
		"reason":          "document.face.mismatch",
		"note":            "a/b <c> & é",
	}, proofagetest.Options{APIKey: apiKey, SecretKey: secretKey, Timestamp: at, DeliveryID: "dlv-1"})
	if err != nil {
		t.Fatal(err)
	}
	// Encoded once, no HTML escaping, no trailing newline, and signed as returned.
	if strings.HasSuffix(string(hook.Body), "\n") || !strings.Contains(string(hook.Body), `"a/b <c> & é"`) {
		t.Fatalf("body %s", hook.Body)
	}
	if hook.Header.Get("X-HMAC-Signature") != signature.SignWebhook(hook.Body, secretKey, at.Unix()) ||
		hook.Header.Get("X-Timestamp") != "1795049078" || hook.Header.Get("X-Auth-Client") != apiKey ||
		hook.Header.Get("X-ProofAge-Webhook-Delivery-Id") != "dlv-1" {
		t.Fatalf("headers %v", hook.Header)
	}
	ev, err := proofage.VerifyWebhook(hook.Body, hook.Header, proofage.WebhookOptions{
		APIKey: apiKey, SecretKey: secretKey, Now: func() time.Time { return at },
	})
	if err != nil {
		t.Fatal(err)
	}
	// The payload had no event: it reads as status.updated, and the delivery ID is the header's.
	if ev.Event != proofage.EventStatusUpdated || ev.DeliveryID != "dlv-1" || ev.Status != proofage.StatusDeclined {
		t.Fatalf("%+v", ev)
	}
}

func TestSignedWebhookMakesUpADeliveryIDAndDefaultsToNow(t *testing.T) {
	a, err := proofagetest.SignedWebhook(map[string]any{"status": "approved"}, proofagetest.Options{APIKey: apiKey, SecretKey: secretKey})
	if err != nil {
		t.Fatal(err)
	}
	b, _ := proofagetest.SignedWebhook(map[string]any{"status": "approved"}, proofagetest.Options{APIKey: apiKey, SecretKey: secretKey})
	uuid := regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$`)
	if !uuid.MatchString(a.Header.Get("X-ProofAge-Webhook-Delivery-Id")) || a.Header.Get("X-ProofAge-Webhook-Delivery-Id") == b.Header.Get("X-ProofAge-Webhook-Delivery-Id") {
		t.Errorf("delivery IDs %q %q", a.Header.Get("X-ProofAge-Webhook-Delivery-Id"), b.Header.Get("X-ProofAge-Webhook-Delivery-Id"))
	}
	if _, err := proofage.VerifyWebhook(a.Body, a.Header, proofage.WebhookOptions{APIKey: apiKey, SecretKey: secretKey}); err != nil {
		t.Fatalf("a webhook signed now is refused: %v", err)
	}
}

func TestSignedWebhookTakesRawJSONAsGiven(t *testing.T) {
	at := time.Unix(1795049078, 0)
	raw := []byte(`{"status": "approved",  "verification_id":"v1"}` + "\n")
	for name, payload := range map[string]any{"bytes": raw, "raw message": json.RawMessage(raw)} {
		hook, err := proofagetest.SignedWebhook(payload, proofagetest.Options{APIKey: apiKey, SecretKey: secretKey, Timestamp: at})
		if err != nil || string(hook.Body) != string(raw) {
			t.Fatalf("%s: %q %v", name, hook.Body, err)
		}
		if hook.Header.Get("X-HMAC-Signature") != signature.SignWebhook(raw, secretKey, at.Unix()) {
			t.Errorf("%s: not signed over the bytes as given", name)
		}
		if _, err := proofage.VerifyWebhook(hook.Body, hook.Header, proofage.WebhookOptions{APIKey: apiKey, SecretKey: secretKey, Now: func() time.Time { return at }}); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
	if _, err := proofagetest.SignedWebhook([]byte(`{"status":`), proofagetest.Options{APIKey: apiKey, SecretKey: secretKey}); err == nil || !errors.Is(err, proofage.ErrProofAge) {
		t.Errorf("invalid raw JSON: %v", err)
	}
}
