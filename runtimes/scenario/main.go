// Command scenario is the one program every runtime target runs (see ../run.sh). It calls a
// stand-in API through the SDK and checks webhook verification, then prints one JSON line:
//
//	{"target":"...","ok":true,"checks":[...]}
//
// The stand-in is the Node SDK's runtimes/stand-in.mjs: a second implementation of the
// server's canonical request, in another language, that refuses a wrong signature with 401.
// So a target whose crypto, URL encoding or multipart body goes wrong fails here.
//
// Settings come from the environment: PROOFAGE_BASE_URL (the stand-in), PROOFAGE_API_KEY,
// PROOFAGE_SECRET_KEY and SCENARIO_TARGET (a label for the report).
package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"runtime"
	"strconv"
	"time"

	proofage "github.com/ProofAge/go-sdk"
	"github.com/ProofAge/go-sdk/signature"
)

type check struct {
	Name  string `json:"name"`
	OK    bool   `json:"ok"`
	Error string `json:"error,omitempty"`
}

type report struct {
	Target  string  `json:"target"`
	Go      string  `json:"go"`
	OSArch  string  `json:"os_arch"`
	OK      bool    `json:"ok"`
	Checks  []check `json:"checks"`
	Elapsed string  `json:"elapsed"`
}

func main() {
	started := time.Now()
	r := report{
		Target: os.Getenv("SCENARIO_TARGET"),
		Go:     runtime.Version(),
		OSArch: runtime.GOOS + "/" + runtime.GOARCH,
		OK:     true,
	}
	run := func(name string, fn func() error) {
		err := fn()
		c := check{Name: name, OK: err == nil}
		if err != nil {
			c.Error = err.Error()
			r.OK = false
		}
		r.Checks = append(r.Checks, c)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()

	client, err := proofage.NewClient(proofage.Config{})
	if err != nil {
		run("new client", func() error { return err })
		finish(r, started)
		return
	}

	var verificationID string
	image := []byte("\xff\xd8\xff\xe0 not really a jpeg, but bytes of every kind: \x00\x01\x7f\x80\xfe")

	run("workspace.get", func() error {
		w, err := client.Workspace.Get(ctx)
		if err != nil {
			return err
		}
		if w.ID == "" {
			return errors.New("empty workspace id")
		}
		return nil
	})
	run("verifications.create", func() error {
		created, err := client.Verifications.Create(ctx, proofage.CreateVerificationParams{
			ExternalID:       "runtime-" + r.Target,
			ExternalMetadata: map[string]any{"name": "Jürgen", "path": "a/b <&>"},
		})
		if err != nil {
			return err
		}
		if created.URL == "" || created.ID == "" {
			return fmt.Errorf("create returned %+v", created)
		}
		verificationID = created.ID
		return nil
	})
	run("verifications.list", func() error {
		list, err := client.Verifications.List(ctx, proofage.ListVerificationsParams{
			Status: []proofage.VerificationStatus{proofage.VerificationStatus("approved"), proofage.VerificationStatus("declined")},
			Limit:  10,
		})
		if err != nil {
			return err
		}
		if len(list.Data) == 0 {
			return errors.New("empty list")
		}
		return nil
	})
	run("verifications.get", func() error {
		v, err := client.Verifications.Get(ctx, verificationID)
		if err != nil {
			return err
		}
		if v.ID != verificationID {
			return fmt.Errorf("got id %q", v.ID)
		}
		return nil
	})
	run("verifications.upload_media", func() error {
		return client.Verifications.UploadMedia(ctx, verificationID, proofage.UploadMediaParams{
			File:     image,
			Filename: "selfie.jpg",
			Type:     proofage.MediaSelfie,
		})
	})
	run("verifications.download_media", func() error {
		body, err := client.Verifications.DownloadMedia(ctx, verificationID, "media-1")
		if err != nil {
			return err
		}
		defer body.Close()
		got, err := io.ReadAll(body)
		if err != nil {
			return err
		}
		if !bytes.Equal(got, image) {
			return fmt.Errorf("downloaded %d bytes that differ from the %d uploaded", len(got), len(image))
		}
		return nil
	})
	run("refused when the secret is wrong", func() error {
		bad, err := proofage.NewClient(proofage.Config{SecretKey: "sk_wrong_but_long_enough_for_fips"})
		if err != nil {
			return err
		}
		_, err = bad.Workspace.Get(ctx)
		if !errors.Is(err, proofage.ErrAuthentication) {
			return fmt.Errorf("expected ErrAuthentication, got %v", err)
		}
		return nil
	})
	run("webhook verification", func() error {
		apiKey, secret := os.Getenv("PROOFAGE_API_KEY"), os.Getenv("PROOFAGE_SECRET_KEY")
		body := []byte(`{"verification_id":"550e8400-e29b-41d4-a716-446655440000","status":"approved"}`)
		ts := time.Now().Unix()
		sig := signature.SignWebhook(body, secret, ts)
		opts := signature.WebhookOptions{APIKey: apiKey, SecretKey: secret}
		if err := signature.VerifyWebhook(body, sig, strconv.FormatInt(ts, 10), apiKey, opts); err != nil {
			return fmt.Errorf("a valid delivery was refused: %w", err)
		}
		tampered := bytes.Replace(body, []byte("approved"), []byte("declined"), 1)
		if err := signature.VerifyWebhook(tampered, sig, strconv.FormatInt(ts, 10), apiKey, opts); err == nil {
			return errors.New("a tampered delivery was accepted")
		}
		old := ts - 301
		if err := signature.VerifyWebhook(body, signature.SignWebhook(body, secret, old), strconv.FormatInt(old, 10), apiKey, opts); err == nil {
			return errors.New("a delivery 301 s old was accepted")
		}
		event, err := proofage.ParseWebhookEvent(body)
		if err != nil {
			return err
		}
		if event.Status != "approved" {
			return fmt.Errorf("parsed status %q", event.Status)
		}
		return nil
	})

	finish(r, started)
}

func finish(r report, started time.Time) {
	r.Elapsed = time.Since(started).Round(time.Millisecond).String()
	line, _ := json.Marshal(r)
	fmt.Println(string(line))
	if !r.OK {
		os.Exit(1)
	}
}
