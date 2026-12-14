// Package proofage is the Go client for the ProofAge identity and age verification API.
//
// It signs every request (HMAC-SHA256 over the canonical request, with a timestamp),
// retries only where a repeat cannot duplicate work, corrects a skewed clock, survives
// replays, and verifies webhooks. It uses the standard library only.
//
// # Quick start
//
// Set PROOFAGE_API_KEY and PROOFAGE_SECRET_KEY, then:
//
//	client, err := proofage.NewClient(proofage.Config{})
//	if err != nil {
//		log.Fatal(err)
//	}
//	created, err := client.Verifications.Create(ctx, proofage.CreateVerificationParams{
//		ExternalID: "order-42",
//	})
//	if err != nil {
//		log.Fatal(err)
//	}
//	fmt.Println(created.URL) // send the person here
//
// Verify a webhook in one call:
//
//	http.Handle("/webhooks/proofage", proofage.WebhookHandler(
//		func(ctx context.Context, e *proofage.WebhookEvent) error {
//			// de-duplicate on e.DeliveryID, then update your records
//			return nil
//		}, proofage.WebhookOptions{}))
//
// # Errors
//
// A call returns an *APIError for an answer with an error status, a *TransportError when
// there is no answer and a *ConfigError for a setting or argument refused before sending.
// Use errors.Is with the Err sentinels (ErrNotFound, ErrValidation, ...) and errors.As for
// the details; APIError.Code carries the API's machine-readable code.
//
// # Signing and webhooks without the client
//
// The signature subpackage builds the canonical request and verifies webhooks without
// importing net/http, so it builds for wasip1 and TinyGo.
//
// See AGENTS.md next to the source for the full response contract.
package proofage

//go:generate go run ./internal/cmd/genfacts
