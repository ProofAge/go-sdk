package proofage

import (
	"context"
	"net/url"
)

// WebhookSubscriptionsService manages webhook subscriptions (REST hooks): URLs that
// receive the decision webhooks in addition to the workspace webhook URL set in the
// console. Subscribe when an automation is turned on and delete the subscription when it
// is turned off. A workspace can have up to 50.
//
// Each delivery has the workspace webhook's body and headers, signed with the secret key
// that created the subscription while that key exists, then with the active secret key. A
// delivery answered with 410 Gone deletes the subscription.
type WebhookSubscriptionsService struct{ c *core }

// Create subscribes params.URL to the decision webhooks (POST /v1/webhook-subscriptions),
// optionally only for some Statuses. Without IncludeDocumentData the deliveries leave out
// document, fingerprint_signals and manual_moderation.performed_by.
//
// A 51st subscription returns an *APIError with Code WEBHOOK_SUBSCRIPTION_LIMIT. It sends
// an Idempotency-Key (a fresh UUID v4 unless WithIdempotencyKey is given), so a 5xx, a
// timeout or a dropped connection is retried without creating a second subscription.
func (s *WebhookSubscriptionsService) Create(ctx context.Context, params CreateWebhookSubscriptionParams, opts ...RequestOption) (*WebhookSubscription, error) {
	o := applyOptions(opts)
	if o.idempotencyKey == "" {
		key, err := newUUIDv4()
		if err != nil {
			return nil, uuidError(err)
		}
		o.idempotencyKey = key
	}
	var out WebhookSubscription
	if err := s.c.do(ctx, "POST", "webhook-subscriptions", nil, params, &out, o); err != nil {
		return nil, err
	}
	return &out, nil
}

// List returns every subscription of the workspace, newest first
// (GET /v1/webhook-subscriptions).
func (s *WebhookSubscriptionsService) List(ctx context.Context) (*WebhookSubscriptionList, error) {
	var out WebhookSubscriptionList
	if err := s.c.do(ctx, "GET", "webhook-subscriptions", nil, nil, &out, requestOptions{}); err != nil {
		return nil, err
	}
	return &out, nil
}

// Delete removes a subscription; deliveries already queued for it are not sent
// (DELETE /v1/webhook-subscriptions/{id}, which answers 204 No Content). An unknown ID
// returns an error matching ErrNotFound. Retried like a POST: on a 429 or a connection
// that was never made, never on a 5xx.
func (s *WebhookSubscriptionsService) Delete(ctx context.Context, id string) error {
	if id == "" {
		return &ConfigError{Field: "id", Message: "the subscription ID is required"}
	}
	if isDotSegment(id) {
		return &ConfigError{Field: "id", Message: "the subscription ID must not be a . or .. path segment"}
	}
	return s.c.do(ctx, "DELETE", "webhook-subscriptions/"+url.PathEscape(id), nil, nil, nil, requestOptions{})
}
