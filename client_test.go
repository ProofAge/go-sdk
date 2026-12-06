package proofage

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/ProofAge/go-sdk/signature"
)

func clearEnv(t *testing.T) {
	t.Helper()
	for _, k := range []string{"PROOFAGE_API_KEY", "PROOFAGE_SECRET_KEY", "PROOFAGE_BASE_URL", "PROOFAGE_VERSION",
		"PROOFAGE_TIMEOUT", "PROOFAGE_RETRY_ATTEMPTS", "PROOFAGE_RETRY_DELAY", "PROOFAGE_WEBHOOK_TOLERANCE"} {
		t.Setenv(k, "")
		os.Unsetenv(k)
	}
}

func TestNewClientFromEnvironment(t *testing.T) {
	clearEnv(t)
	t.Setenv("PROOFAGE_API_KEY", "pk_env")
	t.Setenv("PROOFAGE_SECRET_KEY", "sk_env_secret_key")
	t.Setenv("PROOFAGE_BASE_URL", "https://api.example.test/v1")
	t.Setenv("PROOFAGE_VERSION", "v2")
	t.Setenv("PROOFAGE_TIMEOUT", "12")       // seconds
	t.Setenv("PROOFAGE_RETRY_ATTEMPTS", "5") //
	t.Setenv("PROOFAGE_RETRY_DELAY", "250")  // milliseconds
	c, err := NewClient(Config{})
	if err != nil {
		t.Fatal(err)
	}
	k := c.core
	if k.sign([]byte("m")) != signature.HMACHex("sk_env_secret_key", []byte("m")) {
		t.Fatal("secret key not taken from the environment")
	}
	if k.apiKey != "pk_env" || k.version != "v2" || k.baseURL != "https://api.example.test/v1" {
		// The /v1 suffix is only stripped when it is the configured version.
		t.Fatalf("%+v", k)
	}
	if k.timeout != 12*time.Second || k.retryAttempts != 5 || k.retryDelay != 250*time.Millisecond {
		t.Fatalf("timeout %v attempts %d delay %v: units are seconds and milliseconds", k.timeout, k.retryAttempts, k.retryDelay)
	}
}

func TestNewClientFieldsBeatEnvironmentAndDefaults(t *testing.T) {
	clearEnv(t)
	t.Setenv("PROOFAGE_API_KEY", "pk_env")
	c, err := NewClient(Config{APIKey: "pk_cfg", SecretKey: "sk_cfg_secret_key", Timeout: 3 * time.Second, RetryAttempts: 1, RetryDelay: time.Millisecond})
	if err != nil {
		t.Fatal(err)
	}
	k := c.core
	if k.apiKey != "pk_cfg" || k.timeout != 3*time.Second || k.retryAttempts != 1 || k.retryDelay != time.Millisecond {
		t.Fatalf("%+v", k)
	}
	c, _ = NewClient(Config{APIKey: "a", SecretKey: "secret_key_for_tests"})
	k = c.core
	if k.baseURL != "https://api.proofage.net" || k.version != "v1" || k.timeout != 30*time.Second || k.retryAttempts != 3 || k.retryDelay != time.Second {
		t.Fatalf("defaults: %+v", k)
	}
	// An explicit PROOFAGE_RETRY_DELAY=0 means no delay.
	t.Setenv("PROOFAGE_RETRY_DELAY", "0")
	c, _ = NewClient(Config{APIKey: "a", SecretKey: "secret_key_for_tests"})
	if c.core.retryDelay != 0 {
		t.Fatalf("delay %v", c.core.retryDelay)
	}
}

func TestNewClientMissingKeysNameTheVariable(t *testing.T) {
	clearEnv(t)
	_, err := NewClient(Config{})
	var ce *ConfigError
	if !errors.As(err, &ce) || ce.Field != "APIKey" || !strings.Contains(err.Error(), "PROOFAGE_API_KEY") {
		t.Fatalf("%v", err)
	}
	_, err = NewClient(Config{APIKey: "pk"})
	if !errors.As(err, &ce) || ce.Field != "SecretKey" || !strings.Contains(err.Error(), "PROOFAGE_SECRET_KEY") {
		t.Fatalf("%v", err)
	}
}

func TestNewClientRejectsBadSettings(t *testing.T) {
	clearEnv(t)
	base := Config{APIKey: "pk", SecretKey: "sk_secret_for_tests"}
	cases := map[string]func(*Config){
		"BaseURL relative":    func(c *Config) { c.BaseURL = "api.proofage.net" },
		"BaseURL scheme":      func(c *Config) { c.BaseURL = "ftp://api.proofage.net" },
		"BaseURL query":       func(c *Config) { c.BaseURL = "https://api.proofage.net?x=1" },
		"BaseURL fragment":    func(c *Config) { c.BaseURL = "https://api.proofage.net/#x" },
		"BaseURL credentials": func(c *Config) { c.BaseURL = "https://u:p@api.proofage.net" },
		"BaseURL no host":     func(c *Config) { c.BaseURL = "https:///v1" },
		"SDKTokens":           func(c *Config) { c.SDKTokens = []string{"nope"} },
		"UserAgent":           func(c *Config) { c.UserAgent = "bad\nagent" },
		"negative timeout":    func(c *Config) { c.Timeout = -1 },
		"negative attempts":   func(c *Config) { c.RetryAttempts = -1 },
		"negative delay":      func(c *Config) { c.RetryDelay = -1 },
	}
	for name, mutate := range cases {
		t.Run(name, func(t *testing.T) {
			cfg := base
			mutate(&cfg)
			_, err := NewClient(cfg)
			var ce *ConfigError
			if !errors.As(err, &ce) {
				t.Fatalf("%v", err)
			}
			if strings.Contains(err.Error(), "sk") && strings.Contains(err.Error(), "SecretKey: ") {
				t.Fatal("leak")
			}
		})
	}
	for _, env := range []struct{ k, v string }{
		{"PROOFAGE_TIMEOUT", "abc"}, {"PROOFAGE_TIMEOUT", "0"}, {"PROOFAGE_TIMEOUT", "1.5"},
		{"PROOFAGE_RETRY_ATTEMPTS", "x"}, {"PROOFAGE_RETRY_DELAY", "-5"}, {"PROOFAGE_RETRY_DELAY", "1s"},
	} {
		t.Run(env.k+"="+env.v, func(t *testing.T) {
			clearEnv(t)
			t.Setenv(env.k, env.v)
			if _, err := NewClient(base); err == nil {
				t.Fatal("accepted")
			}
		})
	}
}

func TestBaseURLNormalisation(t *testing.T) {
	cases := map[string]string{
		"https://api.proofage.net":           "https://api.proofage.net",
		"https://api.proofage.net/":          "https://api.proofage.net",
		"https://api.proofage.net/v1":        "https://api.proofage.net",
		"https://api.proofage.net/v1/":       "https://api.proofage.net",
		"http://localhost:8080":              "http://localhost:8080",
		"https://gw.example.com/proofage":    "https://gw.example.com/proofage",
		"https://gw.example.com/proofage/v1": "https://gw.example.com/proofage",
		"https://gw.example.com/a%20b/":      "https://gw.example.com/a%20b",
		"https://api.proofage.net/v10":       "https://api.proofage.net/v10",
	}
	for in, want := range cases {
		got, err := normalizeBaseURL(in, "v1")
		if err != nil || got != want {
			t.Errorf("%s: got %q, %v want %q", in, got, err, want)
		}
	}
}

func TestSecretKeyNeverPrints(t *testing.T) {
	clearEnv(t)
	cfg := Config{APIKey: testAPIKey, SecretKey: testSecretKey}
	c, err := NewClient(cfg)
	if err != nil {
		t.Fatal(err)
	}
	wo := WebhookOptions{APIKey: testAPIKey, SecretKey: testSecretKey}
	so := signature.WebhookOptions{APIKey: testAPIKey, SecretKey: testSecretKey}
	subjects := []any{c, *c, cfg, &cfg, wo, &wo, so, &so}
	verbs := []string{"%v", "%+v", "%#v", "%s", "%q", "%x", "%X", "%d", "%t", "%c", "%U", "%e", "%f", "%g", "%o", "%b", "%p", "%T", "%10v", "%-12s", "%08d"}
	for _, s := range subjects {
		for _, verb := range verbs {
			// fmt prints a struct value under %p through its own error path, which skips every
			// method (Formatter included); `go vet` rejects it. Pointers are safe.
			if verb == "%p" && reflect.TypeOf(s).Kind() != reflect.Pointer {
				continue
			}
			out := fmt.Sprintf(verb, s)
			if verb == "%x" || verb == "%X" {
				// a hex dump of the printed text is fine; the secret's own bytes are not
				if strings.Contains(strings.ToLower(out), fmt.Sprintf("%x", testSecretKey)) {
					t.Errorf("%s of %T leaks the secret", verb, s)
				}
			}
			if strings.Contains(out, testSecretKey) || strings.Contains(out, "TOPSECRET") {
				t.Errorf("%s of %T leaks the secret: %s", verb, s, out)
			}
		}
		var buf bytes.Buffer
		slog.New(slog.NewJSONHandler(&buf, nil)).Info("x", "v", s, slog.Any("w", s))
		if strings.Contains(buf.String(), "TOPSECRET") {
			t.Errorf("slog of %T leaks the secret: %s", s, buf.String())
		}
	}
	if s := c.String(); !strings.Contains(s, "pk_test_") || strings.Contains(s, testAPIKey) || !strings.Contains(s, "***") {
		t.Fatalf("String() = %s", s)
	}
	// Errors never carry it either.
	tr := &scriptTransport{steps: []step{respondFresh(500, `{"message":"x"}`), failWith(dropped())}}
	c2, _ := NewClient(Config{APIKey: testAPIKey, SecretKey: testSecretKey, HTTPClient: &http.Client{Transport: tr}, RetryAttempts: 1})
	for i := 0; i < 2; i++ {
		_, err := c2.Workspace.Get(context.Background())
		for _, verb := range []string{"%v", "%+v", "%#v"} {
			if out := fmt.Sprintf(verb, err); strings.Contains(out, "TOPSECRET") {
				t.Errorf("%s of error leaks: %s", verb, out)
			}
		}
	}
	_, err = NewClient(Config{APIKey: testAPIKey, SecretKey: testSecretKey, BaseURL: "nope"})
	if strings.Contains(fmt.Sprintf("%#v", err), "TOPSECRET") {
		t.Error("config error leaks")
	}
}

func TestIdentificationHeadersOnTheWire(t *testing.T) {
	tr := &scriptTransport{steps: []step{respondFresh(200, `{"id":"w"}`)}}
	c, err := NewClient(Config{APIKey: testAPIKey, SecretKey: testSecretKey, HTTPClient: &http.Client{Transport: tr},
		SDKTokens: []string{"shopify-app/1.4.0", "GO/0.0.1"}, UserAgent: "my-shop/2"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.Workspace.Get(context.Background()); err != nil {
		t.Fatal(err)
	}
	h := tr.Seen()[0].Header
	if h.Get("X-ProofAge-Sdk") != "shopify-app/1.4.0 go/"+Version || h.Get("User-Agent") != "my-shop/2" {
		t.Fatalf("%q %q", h.Get("X-ProofAge-Sdk"), h.Get("User-Agent"))
	}
}

func TestDefaultHTTPClientDoesNotFollowRedirectsAndHasNoClientTimeout(t *testing.T) {
	hc := defaultHTTPClient()
	if hc.Timeout != 0 {
		t.Fatal("the http.Client must have no Timeout; the per-attempt timeout is a context deadline")
	}
	if err := hc.CheckRedirect(nil, nil); !errors.Is(err, http.ErrUseLastResponse) {
		t.Fatalf("%v", err)
	}
}
