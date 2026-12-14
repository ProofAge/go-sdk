// Package proofagetest builds signed ProofAge webhook requests for tests, so a handler can
// be tried without ProofAge sending anything. It is for tests and mock senders, not for
// production code.
//
//	hook, err := proofagetest.SignedWebhook(map[string]any{
//		"verification_id": "0192a3b4-c5d6-7e8f-9a0b-1c2d3e4f5a6b",
//		"event":           "status.updated",
//		"status":          "approved",
//	}, proofagetest.Options{APIKey: apiKey, SecretKey: secretKey})
//	req := httptest.NewRequest("POST", "/webhooks/proofage", bytes.NewReader(hook.Body))
//	req.Header = hook.Header
package proofagetest

import (
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"strconv"
	"time"

	"github.com/ProofAge/go-sdk/signature"
)

// Options says how a webhook is signed.
type Options struct {
	// APIKey is sent as X-Auth-Client. Required.
	APIKey string
	// SecretKey signs the body. Required.
	SecretKey string
	// Timestamp is the signing time; the zero value means now.
	Timestamp time.Time
	// DeliveryID is the X-ProofAge-Webhook-Delivery-Id; empty means a new UUID v4.
	DeliveryID string
}

// Webhook is a signed webhook request: the body and the headers that go with it.
type Webhook struct {
	// Body is the exact bytes that were signed.
	Body []byte
	// Header carries X-HMAC-Signature, X-Timestamp, X-Auth-Client and
	// X-ProofAge-Webhook-Delivery-Id.
	Header http.Header
}

// SignedWebhook signs a webhook payload the way ProofAge does. Body is the JSON of payload
// encoded once, with HTML escaping off and no trailing newline, and the signature is over
// exactly those bytes. An empty key, or a payload that does not encode as JSON, is an error
// that matches signature.ErrProofAge (and proofage.ErrProofAge).
func SignedWebhook(payload any, o Options) (*Webhook, error) {
	if o.APIKey == "" {
		return nil, fmt.Errorf("proofagetest: the API key is required: %w", signature.ErrProofAge)
	}
	if o.SecretKey == "" {
		return nil, fmt.Errorf("proofagetest: the secret key is required: %w", signature.ErrProofAge)
	}
	if !signature.KeyUsable(o.SecretKey) {
		return nil, fmt.Errorf("proofagetest: the secret key cannot be used to sign (FIPS 140-only mode needs at least 14 bytes): %w", signature.ErrProofAge)
	}
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(payload); err != nil {
		return nil, fmt.Errorf("proofagetest: the payload does not encode as JSON: %v: %w", err, signature.ErrProofAge)
	}
	body := bytes.TrimRight(buf.Bytes(), "\n")

	at := o.Timestamp
	if at.IsZero() {
		at = time.Now()
	}
	deliveryID := o.DeliveryID
	if deliveryID == "" {
		var err error
		if deliveryID, err = newUUIDv4(); err != nil {
			return nil, fmt.Errorf("proofagetest: no random bytes for a delivery ID: %v: %w", err, signature.ErrProofAge)
		}
	}
	h := http.Header{}
	h.Set("X-HMAC-Signature", signature.SignWebhook(body, o.SecretKey, at.Unix()))
	h.Set("X-Timestamp", strconv.FormatInt(at.Unix(), 10))
	h.Set("X-Auth-Client", o.APIKey)
	h.Set("X-ProofAge-Webhook-Delivery-Id", deliveryID)
	return &Webhook{Body: body, Header: h}, nil
}

func newUUIDv4() (string, error) {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	b[6] = b[6]&0x0F | 0x40
	b[8] = b[8]&0x3F | 0x80
	h := hex.EncodeToString(b[:])
	return h[0:8] + "-" + h[8:12] + "-" + h[12:16] + "-" + h[16:20] + "-" + h[20:], nil
}
