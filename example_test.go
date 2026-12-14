package proofage_test

import (
	"context"
	"errors"
	"fmt"
	"log"
	"net/http"
	"os"
	"time"

	proofage "github.com/ProofAge/go-sdk"
)

func ExampleNewClient() {
	// Keys come from PROOFAGE_API_KEY and PROOFAGE_SECRET_KEY.
	client, err := proofage.NewClient(proofage.Config{})
	if err != nil {
		log.Fatal(err)
	}

	// Or explicitly, with your own settings.
	_, err = proofage.NewClient(proofage.Config{
		APIKey:        os.Getenv("MY_PROOFAGE_KEY"),
		SecretKey:     os.Getenv("MY_PROOFAGE_SECRET"),
		Timeout:       10 * time.Second,
		RetryAttempts: 5,
	})
	if err != nil {
		log.Fatal(err)
	}
	_ = client
}

func ExampleVerificationsService_Create() {
	client, err := proofage.NewClient(proofage.Config{})
	if err != nil {
		log.Fatal(err)
	}
	created, err := client.Verifications.Create(context.Background(), proofage.CreateVerificationParams{
		ExternalID:  "order-42",
		CallbackURL: "https://shop.example.com/verified",
	})
	if err != nil {
		log.Fatal(err)
	}
	fmt.Println(created.URL) // send the person here
}

func ExampleVerificationsService_Create_idempotencyKey() {
	client, _ := proofage.NewClient(proofage.Config{})
	// Repeat the call after a crash with the same key and at most one verification is created.
	_, err := client.Verifications.Create(context.Background(),
		proofage.CreateVerificationParams{ExternalID: "order-42"},
		proofage.WithIdempotencyKey("order-42-v1"))
	if err != nil {
		log.Fatal(err)
	}
}

func ExampleVerificationsService_List() {
	client, _ := proofage.NewClient(proofage.Config{})
	ctx := context.Background()
	var cursor string
	for {
		page, err := client.Verifications.List(ctx, proofage.ListVerificationsParams{
			Status: []proofage.VerificationStatus{proofage.StatusApproved, proofage.StatusDeclined},
			Limit:  100,
			Cursor: cursor,
		})
		if err != nil {
			log.Fatal(err)
		}
		for _, v := range page.Data {
			fmt.Println(v.ID, v.Status)
		}
		if page.NextCursor == nil {
			break
		}
		cursor = *page.NextCursor
	}
}

func ExampleVerificationsService_UploadMedia() {
	client, _ := proofage.NewClient(proofage.Config{})
	ctx := context.Background()
	image, err := os.ReadFile("passport-front.jpg")
	if err != nil {
		log.Fatal(err)
	}
	err = client.Verifications.UploadMedia(ctx, "VERIFICATION_ID", proofage.UploadMediaParams{
		File:     image,
		Filename: "passport-front.jpg",
		Type:     proofage.MediaDocument,
		Side:     proofage.SideFront,
		Document: proofage.DocumentPassport,
	})
	if err != nil {
		log.Fatal(err)
	}
}

func ExampleVerificationsService_All() {
	client, _ := proofage.NewClient(proofage.Config{})
	params := proofage.ListVerificationsParams{Status: []proofage.VerificationStatus{proofage.StatusApproved}, Limit: 100}
	for v, err := range client.Verifications.All(context.Background(), params) {
		if err != nil {
			log.Fatal(err)
		}
		fmt.Println(v.ID, v.Status)
	}
}

func ExampleVerificationsService_DownloadMediaTo() {
	client, _ := proofage.NewClient(proofage.Config{})
	err := client.Verifications.DownloadMediaTo(context.Background(), "VERIFICATION_ID", "MEDIA_ID", "front.jpg")
	if err != nil {
		log.Fatal(err)
	}
}

func ExampleAPIError() {
	client, _ := proofage.NewClient(proofage.Config{})
	_, err := client.Verifications.Get(context.Background(), "unknown-id")

	var apiErr *proofage.APIError
	switch {
	case err == nil:
	case errors.Is(err, proofage.ErrNotFound):
		fmt.Println("no such verification")
	case errors.As(err, &apiErr) && apiErr.Code == "TEST_WORKSPACE_ONLY":
		fmt.Println("this call needs a test workspace")
	case errors.Is(err, proofage.ErrRateLimited):
		fmt.Println("slow down")
	default:
		log.Fatal(err)
	}
}

func ExampleWebhookHandler() {
	handler := proofage.WebhookHandler(func(ctx context.Context, e *proofage.WebhookEvent) error {
		if e.Event == proofage.EventDataUpdated {
			return nil // corrected document fields, not a decision
		}
		// ProofAge retries a delivery, so drop a DeliveryID you have already processed.
		fmt.Println(e.VerificationID, e.Status, e.DeliveryID)
		return nil // a returned error answers 500 and ProofAge retries
	}, proofage.WebhookOptions{}) // keys come from the environment

	http.Handle("/webhooks/proofage", handler)
	log.Fatal(http.ListenAndServe(":8080", nil))
}

func ExampleVerifyWebhookRequest() {
	http.HandleFunc("/webhooks/proofage", func(w http.ResponseWriter, r *http.Request) {
		event, err := proofage.VerifyWebhookRequest(r, proofage.WebhookOptions{})
		if err != nil {
			var we *proofage.WebhookError
			if errors.As(err, &we) {
				w.WriteHeader(we.HTTPStatus)
				return
			}
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		fmt.Println(event.VerificationID, event.Status)
		w.WriteHeader(http.StatusOK)
	})
}

func ExampleClient_Do() {
	client, _ := proofage.NewClient(proofage.Config{})
	// A signed call to an endpoint or field the SDK does not model yet.
	var out map[string]any
	err := client.Do(context.Background(), "GET", "verifications",
		map[string]string{"limit": "1"}, nil, &out)
	if err != nil {
		log.Fatal(err)
	}
}
