package proofage

import (
	"errors"
	"net/http"
	"os"
	"os/exec"
	"runtime"
	"strings"
	"testing"

	"github.com/ProofAge/go-sdk/signature"
)

// In Go's FIPS 140-only mode crypto/hmac panics for a key under 14 bytes. The SDK must
// refuse such a secret instead. The checks run in a subprocess started with
// GODEBUG=fips140=only, because the mode is fixed at process start.

func TestShortSecretNeverPanicsUnderFIPSOnly(t *testing.T) {
	if os.Getenv("PROOFAGE_FIPS_HELPER") == "1" {
		fipsHelper(t)
		return
	}
	if runtime.GOOS == "js" || runtime.GOOS == "wasip1" {
		t.Skip("cannot start a subprocess here")
	}
	cmd := exec.Command(os.Args[0], "-test.run=^TestShortSecretNeverPanicsUnderFIPSOnly$", "-test.v")
	cmd.Env = append(os.Environ(), "GODEBUG=fips140=only", "PROOFAGE_FIPS_HELPER=1")
	out, err := cmd.CombinedOutput()
	if err != nil || !strings.Contains(string(out), "helper checked") {
		t.Fatalf("subprocess failed: %v\n%s", err, out)
	}
}

func fipsHelper(t *testing.T) {
	_, err := NewClient(Config{APIKey: testAPIKey, SecretKey: "short"})
	var ce *ConfigError
	if !errors.As(err, &ce) || ce.Field != "SecretKey" || !strings.Contains(err.Error(), "FIPS 140-only") || !strings.Contains(err.Error(), "14 bytes") {
		t.Fatalf("NewClient with a short secret: %v", err)
	}
	if _, err := NewClient(Config{APIKey: testAPIKey, SecretKey: "exactly14bytes"}); err != nil {
		t.Fatalf("a 14-byte secret must work: %v", err)
	}
	h := http.Header{}
	h.Set("X-HMAC-Signature", "00")
	h.Set("X-Timestamp", "1800000000")
	h.Set("X-Auth-Client", testAPIKey)
	_, err = VerifyWebhook([]byte("{}"), h, WebhookOptions{APIKey: testAPIKey, SecretKey: "short", Now: webhookOpts().Now})
	wantWebhookError(t, err, "CONFIGURATION_ERROR", 500)
	err = signature.VerifyWebhook([]byte("{}"), "00", "1800000000", testAPIKey, signature.WebhookOptions{APIKey: testAPIKey, SecretKey: "short", Now: webhookOpts().Now})
	wantWebhookError(t, err, "CONFIGURATION_ERROR", 500)
	if signature.KeyUsable("short") || !signature.KeyUsable("exactly14bytes") {
		t.Fatal("KeyUsable")
	}
	t.Log("helper checked")
}
