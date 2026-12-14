package proofage

import (
	"context"
	"errors"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"testing"
)

// breakingBody delivers some bytes and then fails with err, as a connection reset or a
// cancelled context does in the middle of a stream.
type breakingBody struct {
	data []byte
	err  error
}

func (b *breakingBody) Read(p []byte) (int, error) {
	if len(b.data) > 0 {
		n := copy(p, b.data)
		b.data = b.data[n:]
		return n, nil
	}
	return 0, b.err
}

func (b *breakingBody) Close() error { return nil }

func breakingStep(err error) step {
	return step{fn: func(r *http.Request) (*http.Response, error) {
		return &http.Response{StatusCode: 200, Header: http.Header{"Content-Type": {"image/jpeg"}}, Body: &breakingBody{data: []byte("part"), err: err}, Request: r}, nil
	}}
}

func TestADownloadReadErrorIsATransportErrorWithItsCause(t *testing.T) {
	reset := errors.New("connection reset by peer")
	for name, cause := range map[string]error{"reset": reset, "cancelled": context.Canceled, "timeout": context.DeadlineExceeded} {
		c, _, _ := testClient(t, breakingStep(cause))
		rc, err := c.Verifications.DownloadMedia(context.Background(), vid, "m1")
		if err != nil {
			t.Fatal(err)
		}
		got, err := io.ReadAll(rc)
		rc.Close()
		var te *TransportError
		if string(got) != "part" || !errors.As(err, &te) || !errors.Is(err, cause) || !errors.Is(err, ErrProofAge) || te.Method != "GET" {
			t.Errorf("%s: %q %v", name, got, err)
		}
	}
	// A clean end of the stream is still io.EOF, not an error of the SDK.
	c, _, _ := testClient(t, respond(200, "ok", "Content-Type", "image/jpeg"))
	rc, _ := c.Verifications.DownloadMedia(context.Background(), vid, "m1")
	if b, err := io.ReadAll(rc); err != nil || string(b) != "ok" {
		t.Fatalf("%q %v", b, err)
	}
	rc.Close()
}

func TestDownloadMediaToWrapsAStreamErrorAndLeavesNothingBehind(t *testing.T) {
	dir := t.TempDir()
	dest := filepath.Join(dir, "front.jpg")
	c, _, _ := testClient(t, breakingStep(errors.New("connection reset by peer")))
	err := c.Verifications.DownloadMediaTo(context.Background(), vid, "m1", dest)
	var te *TransportError
	if !errors.As(err, &te) || !errors.Is(err, ErrProofAge) {
		t.Fatalf("%v", err)
	}
	if entries, _ := os.ReadDir(dir); len(entries) != 0 {
		t.Fatalf("left behind: %v", entries)
	}
}

func TestDownloadMediaToReturnsLocalFileErrorsAsTheyAre(t *testing.T) {
	c, _, _ := testClient(t, respond(200, "bytes", "Content-Type", "image/jpeg"))
	err := c.Verifications.DownloadMediaTo(context.Background(), vid, "m1", filepath.Join(t.TempDir(), "no-such-dir", "front.jpg"))
	var pe *os.PathError
	if !errors.As(err, &pe) || errors.Is(err, ErrProofAge) {
		t.Fatalf("a local file error is returned as is, and is not an SDK error: %v", err)
	}
}

func TestADownload429OfReauthCarriesNoWait(t *testing.T) {
	c, _, _ := testClient(t, respond(429, reauthLimit, "Retry-After", "5"))
	_, err := c.Verifications.DownloadMedia(context.Background(), vid, "m1")
	var apiErr *APIError
	if !errors.As(err, &apiErr) || !errors.Is(err, ErrRateLimited) || apiErr.RetryAfter != 0 {
		t.Fatalf("%v", err)
	}
	c, _, _ = testClient(t, respond(429, rateLimit, "Retry-After", "5"))
	_, err = c.Verifications.DownloadMedia(context.Background(), vid, "m1")
	if !errors.As(err, &apiErr) || apiErr.RetryAfter.Seconds() != 5 {
		t.Fatalf("%v", err)
	}
}
