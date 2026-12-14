package proofage

import (
	"context"
	"fmt"
	"log/slog"
	"math"
	"net"
	"net/http"
	"net/url"
	"os"
	"runtime"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"github.com/ProofAge/go-sdk/signature"
)

const (
	defaultBaseURL       = "https://api.proofage.net"
	defaultVersion       = "v1"
	defaultTimeout       = 30 * time.Second
	defaultRetryAttempts = 3
	defaultRetryDelay    = time.Second
	// defaultRetryAfterCap is the longest Retry-After a call waits for, the same in every
	// ProofAge SDK; Config.RetryAfterCap changes it.
	defaultRetryAfterCap = 60 * time.Second
	dialTimeout          = 10 * time.Second
)

// Config configures a Client. Every empty field falls back to its environment
// variable, then to the default.
//
// Units in the environment differ from the Go types, on purpose: PROOFAGE_TIMEOUT is in
// seconds and PROOFAGE_RETRY_DELAY in milliseconds, as in the Laravel, PHP and Python
// SDKs. The Node SDK reads both in milliseconds.
type Config struct {
	// APIKey is the workspace's public key (pk_...); env PROOFAGE_API_KEY. Required.
	APIKey string
	// SecretKey is the workspace's secret key (sk_...); env PROOFAGE_SECRET_KEY. Required.
	// It signs every request and is never sent, logged or printed.
	SecretKey string
	// BaseURL is the API origin; env PROOFAGE_BASE_URL; default https://api.proofage.net.
	// A path prefix (a proxy) is allowed, and a trailing /v1 is stripped, so the servers
	// entry of the OpenAPI document works as is.
	BaseURL string
	// Version is the API version in the path; env PROOFAGE_VERSION; default "v1".
	Version string
	// Timeout bounds each attempt; env PROOFAGE_TIMEOUT (seconds); default 30s.
	Timeout time.Duration
	// RetryAttempts is the number of attempts; env PROOFAGE_RETRY_ATTEMPTS; default 3.
	// 1 means no retries.
	RetryAttempts int
	// RetryDelay is the base of the linear backoff (delay x attempt); env
	// PROOFAGE_RETRY_DELAY (milliseconds); default 1s.
	RetryDelay time.Duration
	// RetryAfterCap is the longest Retry-After a call waits for: a 429 (or a key-in-progress
	// 409) whose Retry-After is at most the cap is waited out and retried; one above it is
	// returned at once as the error, carrying the wait in APIError.RetryAfter. Retry-After: 0
	// is at most any cap, so it is retried at once. Env PROOFAGE_RETRY_AFTER_CAP (whole
	// seconds, the same in every ProofAge SDK); default 60s. It is a time.Duration, as Timeout
	// and RetryDelay are: a bare number would be nanoseconds here.
	//
	// The zero value means "unset": the environment variable, then 60s. To never wait, set
	// PROOFAGE_RETRY_AFTER_CAP=0, or pass any value below one second such as time.Nanosecond:
	// Retry-After is in whole seconds, so every positive one then exceeds the cap. A negative
	// value is a *ConfigError. In code that serves a request, or in a job with a short
	// timeout, lower the cap or catch the error and use its wait. A wait that would run past
	// the context's deadline is not started either: the error is returned at once.
	RetryAfterCap time.Duration
	// HTTPClient is used as given: proxies, otelhttp, custom TLS, test doubles. The SDK
	// never changes it, closes it or sets its Timeout. The default client dials with a 10 s
	// connect timeout and does not follow redirects. With your own client, keep its dialer's
	// timeout below Timeout, or an unreachable host cannot be told from a lost answer and a
	// POST is not retried; and make it return redirects instead of following them.
	HTTPClient *http.Client
	// SDKTokens are "<name>/<version>" tokens of packages that wrap this SDK, outermost
	// first, sent ahead of go/<Version> in X-ProofAge-Sdk.
	SDKTokens []string
	// UserAgent replaces the default User-Agent. Printable ASCII only.
	UserAgent string
	// Clock returns the current time; the default is time.Now. For tests.
	Clock func() time.Time
}

// String shows the base URL, the version and the first 8 characters of the API key; the
// secret key is never shown.
func (c Config) String() string {
	return describe(c.BaseURL, c.Version, c.APIKey, c.SecretKey)
}

// GoString is String, so %#v does not print the secret key either.
func (c Config) GoString() string { return c.String() }

// Format prints String for every verb: fmt calls String only for %v %s %x %X %q, and
// would print the fields (the secret key included) for %d, %t, %c and the rest.
func (c Config) Format(f fmt.State, _ rune) { _, _ = f.Write([]byte(c.String())) }

// LogValue keeps the secret key out of structured logs (log/slog).
func (c Config) LogValue() slog.Value { return slog.StringValue(c.String()) }

func describe(baseURL, version, apiKey, secretKey string) string {
	secret := ""
	if secretKey != "" {
		secret = "***"
	}
	prefix := apiKey
	if len(prefix) > 8 {
		prefix = prefix[:8] + "..."
	}
	return "proofage{BaseURL: " + baseURL + ", Version: " + version + ", APIKey: " + prefix + ", SecretKey: " + secret + "}"
}

// Client is the ProofAge API client. It is safe for concurrent use by many goroutines.
type Client struct {
	// Workspace reads the workspace and its consent text.
	Workspace *WorkspaceService
	// Verifications creates and manages verifications.
	Verifications *VerificationsService
	// WebhookSubscriptions manages REST-hook webhook subscriptions.
	WebhookSubscriptions *WebhookSubscriptionsService

	core *core
}

// core is the state shared by the client and its services.
type core struct {
	apiKey string
	// sign returns the hex HMAC-SHA256 of a message under the secret key. The key lives only
	// in this closure, so no reflection-based printing of a Client (fmt reaches unexported
	// fields) can show it.
	sign          func(message []byte) string
	baseURL       string // origin plus any proxy path prefix, no version, no trailing slash
	version       string
	timeout       time.Duration
	retryAttempts int
	retryDelay    time.Duration
	retryAfterCap time.Duration
	hc            *http.Client
	sdkHeader     string
	userAgent     string
	clock         func() time.Time

	// offsetMillis is the server's clock minus the local one, learned from the Date
	// header of a TIMESTAMP_OUT_OF_RANGE answer.
	offsetMillis atomic.Int64

	// sleep waits for d or until ctx ends. Tests replace it.
	sleep func(ctx context.Context, d time.Duration) error
}

// String shows the base URL, the version and the first 8 characters of the API key; the
// secret key is never shown.
func (c *Client) String() string {
	if c == nil || c.core == nil {
		return "proofage{}"
	}
	return describe(c.core.baseURL, c.core.version, c.core.apiKey, "set")
}

// GoString is String, so %#v does not print the secret key either.
func (c *Client) GoString() string { return c.String() }

// Format prints String for every verb, on a Client and on a *Client.
func (c Client) Format(f fmt.State, _ rune) { _, _ = f.Write([]byte((&c).String())) }

// LogValue keeps the keys out of structured logs (log/slog).
func (c *Client) LogValue() slog.Value { return slog.StringValue(c.String()) }

// NewClient validates the configuration and returns a client. Missing keys, an invalid
// base URL, a bad SDKTokens entry or UserAgent, and unparseable environment numbers
// return a *ConfigError.
func NewClient(cfg Config) (*Client, error) {
	apiKey := firstNonEmpty(cfg.APIKey, os.Getenv("PROOFAGE_API_KEY"))
	if apiKey == "" {
		return nil, &ConfigError{Field: "APIKey", Message: "the API key is required: set PROOFAGE_API_KEY or Config.APIKey"}
	}
	secretKey := firstNonEmpty(cfg.SecretKey, os.Getenv("PROOFAGE_SECRET_KEY"))
	if secretKey == "" {
		return nil, &ConfigError{Field: "SecretKey", Message: "the secret key is required: set PROOFAGE_SECRET_KEY or Config.SecretKey"}
	}
	if !signature.KeyUsable(secretKey) {
		return nil, &ConfigError{Field: "SecretKey", Message: "the secret key cannot be used to sign: in Go's FIPS 140-only mode (GODEBUG=fips140=only) HMAC keys must be at least 14 bytes"}
	}
	version := strings.Trim(firstNonEmpty(cfg.Version, os.Getenv("PROOFAGE_VERSION"), defaultVersion), "/")
	if version == "" || isDotSegment(version) {
		return nil, &ConfigError{Field: "Version", Message: "must be a path segment such as v1"}
	}
	for i := 0; i < len(version); i++ {
		ch := version[i]
		if !(ch >= 'A' && ch <= 'Z' || ch >= 'a' && ch <= 'z' || ch >= '0' && ch <= '9' || ch == '.' || ch == '_' || ch == '-') {
			return nil, &ConfigError{Field: "Version", Message: "may contain only letters, digits, '.', '_' and '-'"}
		}
	}
	baseURL, err := normalizeBaseURL(firstNonEmpty(cfg.BaseURL, os.Getenv("PROOFAGE_BASE_URL"), defaultBaseURL), version)
	if err != nil {
		return nil, err
	}

	timeout := cfg.Timeout
	if timeout < 0 {
		return nil, &ConfigError{Field: "Timeout", Message: "must not be negative"}
	}
	if timeout == 0 {
		timeout = defaultTimeout
		if s := os.Getenv("PROOFAGE_TIMEOUT"); s != "" {
			n, err := strconv.Atoi(strings.TrimSpace(s))
			if err != nil || n <= 0 {
				return nil, &ConfigError{Field: "Timeout", Message: "PROOFAGE_TIMEOUT must be a positive whole number of seconds"}
			}
			timeout = time.Duration(n) * time.Second
		}
	}

	attempts := cfg.RetryAttempts
	if attempts < 0 {
		return nil, &ConfigError{Field: "RetryAttempts", Message: "must not be negative"}
	}
	if attempts == 0 {
		attempts = defaultRetryAttempts
		if s := os.Getenv("PROOFAGE_RETRY_ATTEMPTS"); s != "" {
			n, err := strconv.Atoi(strings.TrimSpace(s))
			if err != nil || n < 0 {
				return nil, &ConfigError{Field: "RetryAttempts", Message: "PROOFAGE_RETRY_ATTEMPTS must be a whole number"}
			}
			attempts = max(n, 1)
		}
	}

	delay := cfg.RetryDelay
	if delay < 0 {
		return nil, &ConfigError{Field: "RetryDelay", Message: "must not be negative"}
	}
	if delay == 0 {
		delay = defaultRetryDelay
		if s := os.Getenv("PROOFAGE_RETRY_DELAY"); s != "" {
			n, err := strconv.Atoi(strings.TrimSpace(s))
			if err != nil || n < 0 {
				return nil, &ConfigError{Field: "RetryDelay", Message: "PROOFAGE_RETRY_DELAY must be a whole number of milliseconds"}
			}
			delay = time.Duration(n) * time.Millisecond
		}
	}

	retryAfterCap := cfg.RetryAfterCap
	if retryAfterCap < 0 {
		return nil, &ConfigError{Field: "RetryAfterCap", Message: "must not be negative"}
	}
	if retryAfterCap == 0 {
		retryAfterCap = defaultRetryAfterCap
		if s := os.Getenv("PROOFAGE_RETRY_AFTER_CAP"); s != "" {
			n, err := strconv.Atoi(strings.TrimSpace(s))
			if err != nil || n < 0 || int64(n) > math.MaxInt64/int64(time.Second) {
				return nil, &ConfigError{Field: "RetryAfterCap", Message: "PROOFAGE_RETRY_AFTER_CAP must be a whole number of seconds, not negative and not too large"}
			}
			retryAfterCap = time.Duration(n) * time.Second
		}
	}

	sdkHeader, err := buildSDKHeader(cfg.SDKTokens)
	if err != nil {
		return nil, err
	}
	userAgent, err := resolveUserAgent(cfg.UserAgent)
	if err != nil {
		return nil, err
	}

	hc := cfg.HTTPClient
	if hc == nil {
		hc = defaultHTTPClient()
	}
	clock := cfg.Clock
	if clock == nil {
		clock = time.Now
	}

	c := &core{
		apiKey:        apiKey,
		sign:          func(message []byte) string { return signature.HMACHex(secretKey, message) },
		baseURL:       baseURL,
		version:       version,
		timeout:       timeout,
		retryAttempts: attempts,
		retryDelay:    delay,
		retryAfterCap: retryAfterCap,
		hc:            hc,
		sdkHeader:     sdkHeader,
		userAgent:     userAgent,
		clock:         clock,
		sleep:         sleepContext,
	}
	return &Client{
		Workspace:            &WorkspaceService{c: c},
		Verifications:        &VerificationsService{c: c},
		WebhookSubscriptions: &WebhookSubscriptionsService{c: c},
		core:                 c,
	}, nil
}

func firstNonEmpty(values ...string) string {
	for _, v := range values {
		if v != "" {
			return v
		}
	}
	return ""
}

// normalizeBaseURL reduces the base URL to the API origin plus any proxy path prefix,
// without the version: a trailing /{version}, as in the OpenAPI servers entry, is stripped.
func normalizeBaseURL(raw, version string) (string, error) {
	u, err := url.Parse(raw)
	if err != nil || !u.IsAbs() || u.Host == "" || (u.Scheme != "http" && u.Scheme != "https") {
		return "", &ConfigError{Field: "BaseURL", Message: "expected the API origin as an absolute http(s) URL, e.g. https://api.proofage.net (without /" + version + ")"}
	}
	if u.RawQuery != "" || u.ForceQuery || u.Fragment != "" || strings.Contains(raw, "#") {
		return "", &ConfigError{Field: "BaseURL", Message: "must not carry a query string or fragment"}
	}
	if u.User != nil {
		return "", &ConfigError{Field: "BaseURL", Message: "must not carry credentials"}
	}
	path := strings.TrimRight(u.EscapedPath(), "/")
	path = strings.TrimSuffix(path, "/"+version)
	return u.Scheme + "://" + u.Host + path, nil
}

// defaultHTTPClient builds the client used when Config.HTTPClient is nil: http.DefaultTransport
// cloned with a 10 s connect timeout when it is still an *http.Transport (a wrapper an
// application installed, such as otelhttp, is used as is), and no redirects.
func defaultHTTPClient() *http.Client {
	var rt http.RoundTripper = http.DefaultTransport
	// On js/wasm the transport goes through fetch and has no dialer to set.
	if t, ok := http.DefaultTransport.(*http.Transport); ok && runtime.GOOS != "js" {
		clone := t.Clone()
		clone.DialContext = (&net.Dialer{Timeout: dialTimeout, KeepAlive: 30 * time.Second}).DialContext
		rt = clone
	}
	return &http.Client{
		Transport: rt,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
}

func sleepContext(ctx context.Context, d time.Duration) error {
	if d <= 0 {
		return ctx.Err()
	}
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}
